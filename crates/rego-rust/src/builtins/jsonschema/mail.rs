//! Checks whether a text is an email address as Go's `net/mail` defines it:
//! `a@b.example`, `Name <a@b.example>`, or a group with one address.
//! <https://pkg.go.dev/net/mail>

use std::net::IpAddr;

struct Reader<'t> {
    rest: &'t str,
}

pub fn is_address(text: &str) -> bool {
    let mut reader = Reader { rest: text };
    let count = reader.address(true);
    count == Some(1) && reader.comments() && reader.rest.is_empty()
}

fn printable(c: char) -> bool {
    ('!'..='~').contains(&c) || !c.is_ascii()
}

fn in_atom(c: char) -> bool {
    printable(c) && !"()<>[]:;@\\,\"".contains(c)
}

/// Returns whether the word is an encoded word (`=?charset?q?text?=`) in a
/// character set that Go doesn't support.
fn foreign(word: &str) -> bool {
    let inner = word.strip_prefix("=?").and_then(|w| w.strip_suffix("?="));
    let parts: Vec<&str> = inner.unwrap_or_default().splitn(3, '?').collect();
    let [charset, encoding, _] = parts[..] else {
        return false;
    };
    let known = ["utf-8", "iso-8859-1", "us-ascii"];
    matches!(encoding, "q" | "Q" | "b" | "B")
        && !known.iter().any(|k| k.eq_ignore_ascii_case(charset))
}

impl Reader<'_> {
    fn take(&mut self, c: char) -> bool {
        let rest = self.rest.strip_prefix(c);
        self.rest = rest.unwrap_or(self.rest);
        rest.is_some()
    }

    fn spaces(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t']);
    }

    /// Skips spaces and comments. Returns `false` if a comment isn't closed.
    fn comments(&mut self) -> bool {
        self.spaces();
        while self.rest.starts_with('(') {
            if !self.comment() {
                return false;
            }
            self.spaces();
        }
        true
    }

    fn comment(&mut self) -> bool {
        let mut depth = 0usize;
        let mut chars = self.rest.char_indices();
        while let Some((at, c)) = chars.next() {
            match c {
                '\\' => {
                    chars.next();
                }
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        self.rest = &self.rest[at + 1..];
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// Reads an address and returns the number of addresses read. The number
    /// can differ from one only for a group.
    fn address(&mut self, group: bool) -> Option<usize> {
        self.spaces();
        if self.rest.is_empty() {
            return None;
        }
        if self.plain() {
            self.spaces();
            if self.rest.starts_with('(') && !self.comment() {
                return None;
            }
            return Some(1);
        }
        if !self.rest.starts_with('<') {
            self.phrase()?;
        }
        self.spaces();
        if group && self.take(':') {
            return self.group();
        }
        (self.take('<') && self.plain() && self.take('>')).then_some(1)
    }

    fn group(&mut self) -> Option<usize> {
        self.spaces();
        let mut count = 0;
        if self.take(';') {
            return self.comments().then_some(0);
        }
        loop {
            count += self.address(false)?;
            if !self.comments() {
                return None;
            }
            if self.take(';') {
                return self.comments().then_some(count);
            }
            if !self.take(',') {
                return None;
            }
        }
    }

    /// Reads `local@domain`. If the text doesn't match, returns `false` and
    /// leaves the position unchanged.
    fn plain(&mut self) -> bool {
        let before = self.rest;
        let found = self.local_and_domain();
        if !found {
            self.rest = before;
        }
        found
    }

    fn local_and_domain(&mut self) -> bool {
        self.spaces();
        let local = if self.rest.starts_with('"') {
            self.quoted().is_some_and(|empty| !empty)
        } else {
            self.atom(false)
        };
        if !local || !self.take('@') {
            return false;
        }
        self.spaces();
        if !self.take('[') {
            return self.atom(false);
        }
        let Some((inner, rest)) = self.rest.split_once(']') else {
            return false;
        };
        self.rest = rest;
        match inner.strip_prefix("IPv6:") {
            Some(ip) => ip.parse::<IpAddr>().is_ok(),
            None => match inner.parse::<IpAddr>() {
                Ok(IpAddr::V4(_)) => true,
                Ok(IpAddr::V6(ip)) => ip.to_ipv4_mapped().is_some(),
                Err(_) => false,
            },
        }
    }

    /// Reads the display name before `<` or the group name before `:`.
    fn phrase(&mut self) -> Option<()> {
        let mut found = false;
        loop {
            if found && !self.comments() {
                return None;
            }
            self.spaces();
            let before = self.rest;
            let read = if before.starts_with('"') {
                self.quoted().is_some()
            } else {
                self.atom(true) && !foreign(&before[..before.len() - self.rest.len()])
            };
            if !read {
                return found.then_some(());
            }
            found = true;
        }
    }

    fn atom(&mut self, any_dots: bool) -> bool {
        let end = self.rest.find(|c| !in_atom(c)).unwrap_or(self.rest.len());
        let (atom, rest) = self.rest.split_at(end);
        if atom.is_empty() {
            return false;
        }
        self.rest = rest;
        any_dots || !(atom.starts_with('.') || atom.ends_with('.') || atom.contains(".."))
    }

    /// Reads a quoted string, and returns whether it is empty.
    fn quoted(&mut self) -> Option<bool> {
        let mut escaped = false;
        let mut empty = true;
        for (at, c) in self.rest.char_indices().skip(1) {
            if !escaped && c == '"' {
                self.rest = &self.rest[at + 1..];
                return Some(empty);
            }
            if !escaped && c == '\\' {
                escaped = true;
                continue;
            }
            if !printable(c) && c != ' ' && c != '\t' {
                return None;
            }
            escaped = false;
            empty = false;
        }
        None
    }
}
