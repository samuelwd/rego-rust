//! URLs, parsed, resolved, and written as Go's `net/url` does. OPA's answers
//! depend on Go's rules in `uri.parse`, a schema's `$ref`, `http.send`, a
//! certificate's names, and the requests that AWS signs. Libraries that follow
//! the WHATWG rules give different answers.
//! <https://pkg.go.dev/net/url>

use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Path,
    User,
    Host,
    Zone,
    Fragment,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Url {
    pub scheme: String,
    pub opaque: String,
    pub user: Option<(Vec<u8>, Option<Vec<u8>>)>,
    /// The host and its port.
    pub host: Vec<u8>,
    pub path: Vec<u8>,
    /// The path as written, or empty if Go would write `path` the same way.
    pub raw_path: String,
    /// Whether the URL has a scheme and a path that starts with `/`, but no
    /// `//`.
    pub omit_host: bool,
    /// Whether the URL has an explicit `?` with an empty query before any
    /// fragment.
    pub force_query: bool,
    pub query: String,
    pub fragment: Vec<u8>,
    pub raw_fragment: String,
}

/// Parses an IP address as Go's `netip.ParseAddr` does. A zone is accepted only
/// for IPv6, and isn't in the result.
pub fn address(text: &str) -> Option<IpAddr> {
    match text.split_once('%') {
        Some((_, "")) => None,
        Some((address, _)) => address.parse().ok().filter(IpAddr::is_ipv6),
        None => text.parse().ok(),
    }
}

fn escapes(c: u8, mode: Mode) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => return false,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':'
        | b'[' | b']' | b'<' | b'>' | b'"'
            if matches!(mode, Mode::Host | Mode::Zone) =>
        {
            return false;
        }
        _ => {}
    }
    match c {
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
            Mode::Path => c == b'?',
            Mode::User => matches!(c, b'@' | b'/' | b'?' | b':'),
            Mode::Host | Mode::Zone => true,
            Mode::Fragment => false,
        },
        b'!' | b'(' | b')' | b'*' => mode != Mode::Fragment,
        _ => true,
    }
}

fn escaped(bytes: &[u8], mode: Mode) -> String {
    let mut out = String::with_capacity(bytes.len());
    for byte in bytes {
        if escapes(*byte, mode) {
            out.push_str(&format!("%{byte:02X}"));
        } else {
            out.push(char::from(*byte));
        }
    }
    out
}

fn unescaped(text: &str, mode: Mode) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let c = bytes[at];
        if c == b'%' {
            let digits = text.get(at + 1..at + 3);
            let digits = digits.filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()));
            let value = digits.and_then(|d| u8::from_str_radix(d, 16).ok());
            let shown = || {
                let end = (at + 3).min(bytes.len());
                let part = String::from_utf8_lossy(&bytes[at..end]);
                format!("invalid URL escape {part:?}")
            };
            let value = value.ok_or_else(shown)?;
            let refused = match mode {
                Mode::Host => value < 0x80 && value != b'%',
                Mode::Zone => value != b'%' && value != b' ' && escapes(value, Mode::Host),
                _ => false,
            };
            if refused {
                return Err(shown());
            }
            out.push(value);
            at += 3;
            continue;
        }
        if matches!(mode, Mode::Host | Mode::Zone) && c < 0x80 && escapes(c, mode) {
            let shown = char::from(c).to_string();
            return Err(format!("invalid character {shown:?} in host name"));
        }
        out.push(c);
        at += 1;
    }
    Ok(out)
}

/// Returns `raw` if it is a valid encoding of `value`, or else the standard
/// encoding of `value`.
fn written(raw: &str, value: &[u8], mode: Mode) -> String {
    let fine = |c: u8| b"!$&'()*+,;=:@[]%".contains(&c) || !escapes(c, mode);
    if !raw.is_empty() && raw.bytes().all(fine) && unescaped(raw, mode).is_ok_and(|v| v == value) {
        return raw.into();
    }
    escaped(value, mode)
}

fn scheme(text: &str) -> Result<(&str, &str), String> {
    for (at, c) in text.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if at > 0 => {}
            b':' if at == 0 => return Err("missing protocol scheme".into()),
            b':' => return Ok((&text[..at], &text[at + 1..])),
            _ => break,
        }
    }
    Ok(("", text))
}

fn port_is_fine(text: &str) -> bool {
    text.is_empty()
        || text
            .strip_prefix(':')
            .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()))
}

impl Url {
    pub fn parse(text: &str) -> Result<Url, String> {
        let (before, fragment) = text.split_once('#').unwrap_or((text, ""));
        let mut url = Url::without_fragment(before)
            .map_err(|why| format!("parse {}: {why}", super::sprintf::quoted(before)))?;
        url.fragment = unescaped(fragment, Mode::Fragment)
            .map_err(|why| format!("parse {}: {why}", super::sprintf::quoted(text)))?;
        if escaped(&url.fragment, Mode::Fragment) != fragment {
            url.raw_fragment = fragment.into();
        }
        Ok(url)
    }

    fn without_fragment(text: &str) -> Result<Url, String> {
        if text.bytes().any(|b| b < b' ' || b == 0x7f) {
            return Err("net/url: invalid control character in URL".into());
        }
        let mut url = Url::default();
        if text == "*" {
            url.path = b"*".into();
            return Ok(url);
        }
        let (scheme, mut rest) = scheme(text)?;
        url.scheme = scheme.to_ascii_lowercase();
        if rest.ends_with('?') && rest.matches('?').count() == 1 {
            url.force_query = true;
            rest = &rest[..rest.len() - 1];
        } else if let Some((path, query)) = rest.split_once('?') {
            url.query = query.into();
            rest = path;
        }
        if !rest.starts_with('/') {
            if !url.scheme.is_empty() {
                url.opaque = rest.into();
                return Ok(url);
            }
            if rest.split('/').next().is_some_and(|s| s.contains(':')) {
                return Err("first path segment in URL cannot contain colon".into());
            }
        }
        if (!url.scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
            let end = rest[2..].find('/').map_or(rest.len(), |at| at + 2);
            url.authority(&rest[2..end])?;
            rest = &rest[end..];
        } else if !url.scheme.is_empty() && rest.starts_with('/') {
            url.omit_host = true;
        }
        url.set_path(rest)?;
        Ok(url)
    }

    fn authority(&mut self, text: &str) -> Result<(), String> {
        let (user, host) = match text.rsplit_once('@') {
            Some((user, host)) => (Some(user), host),
            None => (None, text),
        };
        self.host = self.read_host(host)?;
        if let Some(user) = user {
            let fine = |b: u8| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b);
            if !user.bytes().all(fine) {
                return Err("net/url: invalid userinfo".into());
            }
            self.user = Some(match user.split_once(':') {
                Some((name, password)) => (
                    unescaped(name, Mode::User)?,
                    Some(unescaped(password, Mode::User)?),
                ),
                None => (unescaped(user, Mode::User)?, None),
            });
        }
        Ok(())
    }

    fn read_host(&self, host: &str) -> Result<Vec<u8>, String> {
        match host.rfind('[') {
            Some(0) => {
                let end = host.rfind(']').ok_or("missing ']' in host")?;
                let port = &host[end + 1..];
                if !port_is_fine(port) {
                    return Err(format!("invalid port {port:?} after host"));
                }
                let name = &host[1..end];
                let cut = name.find("%25").unwrap_or(name.len());
                let mut inner = unescaped(&name[..cut], Mode::Host)?;
                inner.extend(unescaped(&name[cut..], Mode::Zone)?);
                let name = String::from_utf8_lossy(&inner);
                match address(&name) {
                    Some(IpAddr::V6(_)) => {}
                    Some(IpAddr::V4(_)) => return Err("invalid IP-literal".into()),
                    None => {
                        let shown = super::sprintf::quoted(&name);
                        return Err(format!(
                            "invalid host: ParseAddr({shown}): unable to parse IP"
                        ));
                    }
                }
                return Ok([b"[", &*inner, b"]", port.as_bytes()].concat());
            }
            Some(_) => return Err("invalid IP-literal".into()),
            None => {}
        }
        if let Some(first) = host.find(':') {
            let web = matches!(&*self.scheme, "http" | "https");
            let from = if web {
                first
            } else {
                host.rfind(':').unwrap_or(first)
            };
            let port = &host[from..];
            if !port_is_fine(port) {
                return Err(format!("invalid port {port:?} after host"));
            }
        }
        unescaped(host, Mode::Host)
    }

    fn set_path(&mut self, text: &str) -> Result<(), String> {
        self.path = unescaped(text, Mode::Path)?;
        self.raw_path = if escaped(&self.path, Mode::Path) == text {
            String::new()
        } else {
            text.into()
        };
        Ok(())
    }

    pub fn escaped_path(&self) -> String {
        if self.path == b"*" && self.raw_path.is_empty() {
            return "*".into();
        }
        written(&self.raw_path, &self.path, Mode::Path)
    }

    /// Returns the host without its port and brackets, and the port.
    pub fn host_and_port(&self) -> (String, String) {
        let (host, port) = self.host_and_port_bytes();
        let text = |bytes| String::from_utf8_lossy(bytes).into_owned();
        (text(host), text(port))
    }

    /// Like [`Url::host_and_port`], but as bytes, because the host may not be
    /// UTF-8.
    pub fn host_and_port_bytes(&self) -> (&[u8], &[u8]) {
        let colon = self.host.iter().rposition(|b| *b == b':');
        let (host, port) = match colon {
            Some(at) if self.host[at + 1..].iter().all(u8::is_ascii_digit) => {
                (&self.host[..at], &self.host[at + 1..])
            }
            _ => (&*self.host, &b""[..]),
        };
        let inner = host.strip_prefix(b"[").and_then(|h| h.strip_suffix(b"]"));
        (inner.unwrap_or(host), port)
    }

    pub fn text(&self) -> String {
        let mut out = String::new();
        if !self.scheme.is_empty() {
            out = format!("{}:", self.scheme);
        }
        if self.opaque.is_empty() {
            let named = !self.host.is_empty() || self.user.is_some();
            if (!self.scheme.is_empty() && !self.omit_host) || named {
                if named || !self.path.is_empty() {
                    out.push_str("//");
                }
                if let Some((name, password)) = &self.user {
                    out.push_str(&escaped(name, Mode::User));
                    if let Some(password) = password {
                        out.push(':');
                        out.push_str(&escaped(password, Mode::User));
                    }
                    out.push('@');
                }
                out.push_str(&escaped(&self.host, Mode::Host));
            }
            let path = self.escaped_path();
            let mut path = path.as_str();
            if self.omit_host && !named && path.starts_with("//") {
                // A path that starts with `//` would be read as a host.
                out.push_str("%2F");
                path = &path[1..];
            }
            if !path.is_empty() && !path.starts_with('/') && !self.host.is_empty() {
                out.push('/');
            }
            if out.is_empty() && path.split('/').next().is_some_and(|s| s.contains(':')) {
                out.push_str("./");
            }
            out.push_str(path);
        } else {
            out.push_str(&self.opaque);
        }
        if self.force_query || !self.query.is_empty() {
            out.push('?');
            out.push_str(&self.query);
        }
        if !self.fragment.is_empty() {
            out.push('#');
            out.push_str(&written(&self.raw_fragment, &self.fragment, Mode::Fragment));
        }
        out
    }

    /// Returns this URL without its fragment.
    pub fn page(&self) -> Url {
        Url {
            fragment: Vec::new(),
            ..self.clone()
        }
    }

    /// Resolves `to` as a link on the page with this URL.
    pub fn resolve(&self, to: &Url) -> Url {
        let mut url = to.clone();
        if to.scheme.is_empty() {
            url.scheme.clone_from(&self.scheme);
        }
        let absolute = !to.scheme.is_empty() || !to.host.is_empty() || to.user.is_some();
        let bare = to.path.is_empty() && !to.force_query && to.query.is_empty();
        if !absolute && to.opaque.is_empty() && bare {
            url.query.clone_from(&self.query);
            if to.fragment.is_empty() {
                url.fragment.clone_from(&self.fragment);
                url.raw_fragment.clone_from(&self.raw_fragment);
            }
        }
        let hostless = !absolute && to.path.is_empty() && !self.opaque.is_empty();
        if !absolute && (!to.opaque.is_empty() || hostless) {
            if to.opaque.is_empty() {
                url.opaque.clone_from(&self.opaque);
            }
            url.user = None;
            url.host.clear();
            url.path.clear();
            return url;
        }
        let path = if absolute {
            joined(&to.escaped_path(), "")
        } else {
            url.host.clone_from(&self.host);
            url.user.clone_from(&self.user);
            joined(&self.escaped_path(), &to.escaped_path())
        };
        // `path` is made of paths that were already parsed, so parsing can't
        // fail.
        let _ = url.set_path(&path);
        url
    }
}

/// Resolves the path `to` against the path `base`, and removes `.` and `..`
/// segments.
fn joined(base: &str, to: &str) -> String {
    let full = match to {
        "" => base.into(),
        to if to.starts_with('/') => to.into(),
        to => format!("{}{to}", &base[..base.rfind('/').map_or(0, |at| at + 1)]),
    };
    if full.is_empty() {
        return full;
    }
    let mut out = String::from("/");
    let mut first = true;
    let mut last = "";
    for part in full.split('/') {
        last = part;
        match part {
            "." => first = false,
            ".." => {
                out.truncate(out[1..].rfind('/').map_or(1, |at| at + 1));
                first = out.len() == 1;
            }
            part => {
                if !first {
                    out.push('/');
                }
                out.push_str(part);
                first = false;
            }
        }
    }
    if last == "." || last == ".." {
        out.push('/');
    }
    if out[1..].starts_with('/') {
        out.remove(0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::Url;

    fn shown(text: &str) -> String {
        Url::parse(text).map_or_else(|why| why, |url| url.text())
    }

    fn from(base: &str, to: &str) -> Option<String> {
        let (base, to) = (Url::parse(base).ok()?, Url::parse(to).ok()?);
        Some(base.resolve(&to).text())
    }

    #[test]
    fn addresses_are_written_as_go_writes_them() {
        for same in [
            "http://a.example/b%2Fc?d#e",
            "http://u:p@[::1]:80/",
            "urn:a:b",
            "//a/b",
            "a/b?",
            "mailto:a@b",
            "file:///a",
        ] {
            assert_eq!(shown(same), same);
        }
        assert_eq!(shown("HTTP://a.example/a b"), "http://a.example/a%20b");
        assert_eq!(shown("a#"), "a");
        assert_eq!(shown("%2a"), "%2a");
        assert_eq!(shown("http://[::1%25a]/"), "http://[::1%25a]/");
        assert!(shown("http://[::1%25]/").contains("unable to parse IP"));
        assert_eq!(
            shown("http://a:b/"),
            "parse \"http://a:b/\": invalid port \":b\" after host"
        );
        assert_eq!(shown("%zz"), "parse \"%zz\": invalid URL escape \"%zz\"");
    }

    #[test]
    fn a_link_is_read_on_its_page() {
        let page = "http://a/b/c/d;p?q";
        for (link, want) in [
            ("g", "http://a/b/c/g"),
            ("../../../g", "http://a/g"),
            ("./", "http://a/b/c/"),
            ("?y", "http://a/b/c/d;p?y"),
            ("#s", "http://a/b/c/d;p?q#s"),
            ("//g", "http://g"),
            ("", page),
            ("urn:x", "urn:x"),
        ] {
            assert_eq!(from(page, link).as_deref(), Some(want), "{link}");
        }
        assert_eq!(from("", "#/a").as_deref(), Some("#/a"));
        assert_eq!(from("urn:x", "#/a").as_deref(), Some("urn:x#/a"));
    }
}
