//! For which host a request is. A web page can point a name of its own at the
//! loopback address (DNS rebinding), and a browser then takes this server for a
//! part of the page's site. The name in the request gives it away.

use std::net::{IpAddr, Ipv6Addr};

use hyper::header::HOST;
use hyper::http::uri::Authority;
use hyper::{HeaderMap, StatusCode, Uri, Version};

use crate::config::Config;
use crate::server::Side;
use crate::socket::Address;

/// The names that a listener answers to.
pub(crate) struct Hosts {
    /// `None` if any name will do.
    names: Option<Vec<String>>,
}

impl Hosts {
    /// Another machine that reaches a listener needs no rebinding, so there names
    /// count only if the settings have some. No browser reaches a Unix socket.
    pub fn of(config: &Config, side: Side) -> Self {
        let address = match side {
            Side::Main => Some(&config.listen),
            Side::Admin => config.admin.as_ref(),
            Side::Metrics => config.metrics.as_ref(),
        };
        let names = match address {
            Some(Address::Tcp(address))
                if address.ip().is_loopback() || !config.allowed_hosts.is_empty() =>
            {
                Some(config.allowed_hosts.clone())
            }
            _ => None,
        };
        Hosts { names }
    }

    /// 400 for a request without exactly one valid `Host` (RFC 9112, section 3.2),
    /// and 421 for one with another name (RFC 9110, section 15.5.20).
    /// HTTP/1.0 has no such header, and no browser that could be tricked speaks it.
    pub fn check(
        &self,
        version: Version,
        headers: &HeaderMap,
        target: &Uri,
    ) -> Result<(), StatusCode> {
        if version < Version::HTTP_11 && !headers.contains_key(HOST) && target.authority().is_none()
        {
            return Ok(());
        }
        let mut values = headers.get_all(HOST).iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return Err(StatusCode::BAD_REQUEST);
        };
        let host = match value.as_bytes() {
            // Valid if the target has no authority.
            b"" => None,
            bytes => Some(Authority::try_from(bytes).map_err(|_| StatusCode::BAD_REQUEST)?),
        };
        // The target of an absolute URI comes before the header (section 3.2.2).
        let both = [host.as_ref(), target.authority()];
        if both.iter().flatten().any(|authority| !is_host(authority)) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let Some(names) = &self.names else {
            return Ok(());
        };
        let is_ours = |authority: &Authority| is_known(authority.host(), names);
        match host.is_some() && both.into_iter().flatten().all(is_ours) {
            true => Ok(()),
            false => Err(StatusCode::MISDIRECTED_REQUEST),
        }
    }
}

/// Whether there's a host and a port at most: no user, and nothing behind the bracket of
/// an address, which `Authority::host` leaves out.
fn is_host(authority: &Authority) -> bool {
    let rest = authority.as_str().strip_prefix(authority.host());
    rest.is_some_and(|rest| {
        rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

/// Whether the host of a URL or address in the settings is on this machine.
pub(crate) fn is_local(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']);
    let is_loopback = |address: IpAddr| address.is_loopback();
    host.eq_ignore_ascii_case("localhost") || host.parse().is_ok_and(is_loopback)
}

/// An address can't be rebound, and `localhost` is no name of the DNS.
fn is_known(host: &str, names: &[String]) -> bool {
    let is_address = match host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        Some(inner) => inner.parse::<Ipv6Addr>().is_ok(),
        None => host.parse::<IpAddr>().is_ok(),
    };
    is_address
        || host.eq_ignore_ascii_case("localhost")
        || names.iter().any(|name| host.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use hyper::header::HeaderValue;

    use super::*;

    fn check(names: Option<&[&str]>, target: &str, hosts: &[&str]) -> u16 {
        let names = names.map(|names| names.iter().map(|name| (*name).to_owned()).collect());
        let mut headers = HeaderMap::new();
        for host in hosts {
            headers.append(HOST, HeaderValue::from_str(host).unwrap());
        }
        Hosts { names }
            .check(Version::HTTP_11, &headers, &target.parse().unwrap())
            .map_or_else(|status| status.as_u16(), |()| 200)
    }

    #[test]
    fn a_name_must_be_known() {
        let own = Some(&["opa.example"][..]);
        for good in [
            "127.0.0.1",
            "127.0.0.1:8080",
            "[::1]:8080",
            "[::1]",
            "localhost",
            "LocalHost:1",
            "OPA.example:80",
        ] {
            assert_eq!(check(own, "/v1/data", &[good]), 200, "{good}");
        }
        for bad in [
            "evil.example",
            "evil.example:8080",
            "localhost.evil.example",
            "xlocalhost",
            "opa",
            "127.0.0.1.x",
            "",
        ] {
            assert_eq!(check(own, "/v1/data", &[bad]), 421, "{bad}");
            assert_eq!(check(None, "/v1/data", &[bad]), 200, "{bad}");
        }
        assert_eq!(check(Some(&[]), "/v1/data", &["opa.example"]), 421);
        assert_eq!(check(own, "http://localhost/v1/data", &["localhost"]), 200);
        assert_eq!(
            check(own, "http://evil.example/v1/data", &["localhost"]),
            421
        );
        assert_eq!(
            check(own, "http://localhost/v1/data", &["evil.example"]),
            421
        );
    }

    #[test]
    fn there_is_one_host() {
        for names in [None, Some(&[][..])] {
            assert_eq!(check(names, "/v1/data", &[]), 400);
            assert_eq!(check(names, "http://localhost/v1/data", &[]), 400);
            assert_eq!(check(names, "/v1/data", &["localhost", "localhost"]), 400);
            assert_eq!(check(names, "/v1/data", &["local host"]), 400);
            assert_eq!(check(names, "/v1/data", &["localhost@evil.example"]), 400);
            assert_eq!(check(names, "/v1/data", &["[::1]evil.example"]), 400);
            assert_eq!(check(names, "http://[::1]x/v1/data", &["localhost"]), 400);
        }
        // The version before the header.
        let old = |target: &str| {
            let hosts = Hosts {
                names: Some(Vec::new()),
            };
            hosts.check(
                Version::HTTP_10,
                &HeaderMap::new(),
                &target.parse().unwrap(),
            )
        };
        assert_eq!(old("/v1/data"), Ok(()));
        assert_eq!(
            old("http://evil.example/v1/data"),
            Err(StatusCode::BAD_REQUEST)
        );
    }
}
