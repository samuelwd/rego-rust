//! Decides which hosts and addresses may be reached.

use super::{Kind, Made, Unsent, Used};
use crate::error::EvalCode;
use crate::host::Network;
use crate::stop::{Places, Stop};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

/// Returns the normalized form of a host in a URL, for comparisons.
fn plain(host: &str) -> String {
    let host = host.strip_suffix('.').unwrap_or(host);
    let inner = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    let host = inner.unwrap_or(host);
    match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical().to_string(),
        Err(_) => host.to_ascii_lowercase(),
    }
}

/// Returns the host of an entry in the allow-list, and the port if the entry
/// has one.
fn listed(entry: &str) -> (String, Option<u16>) {
    if entry.parse::<IpAddr>().is_ok() {
        return (plain(entry), None);
    }
    match entry.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => match port.parse() {
            Ok(port) => (plain(host), Some(port)),
            // An entry with an invalid port allows nothing.
            Err(_) => (String::new(), Some(0)),
        },
        _ => (plain(entry), None),
    }
}

/// Returns the host of a `Host` header or TLS name. A name whose port is invalid is
/// returned unchanged.
pub fn without_port(name: &str) -> String {
    match listed(name) {
        (host, Some(_)) if !host.is_empty() => host,
        _ => name.to_owned(),
    }
}

/// Returns whether the allow-list contains the host, and allows `port` if there
/// is one.
fn is_listed(network: &Network, host: &str, port: Option<u16>) -> bool {
    let host = plain(host);
    network
        .hosts
        .iter()
        .map(|entry| listed(entry))
        .any(|(name, only)| {
            !name.is_empty() && name == host && (only.is_none() || port.is_none() || only == port)
        })
}

/// Checks a host against the allow-list. The error has OPA's message.
pub fn check(network: &Network, host: &str, port: Option<u16>) -> Made<()> {
    if is_listed(network, host, port) {
        return Ok(());
    }
    Err(Unsent::refused(format!("disallowed host: {host}")))
}

/// Checks an alternative `Host` header or TLS name because one address can serve many
/// sites. Unless `allow_other_names` is set, the allow-list must permit the name for
/// both the connection port and any port specified with the name.
pub fn check_name(network: &Network, name: &str, port: u16) -> Made<()> {
    let (host, own) = listed(name);
    let is_listed = |port| is_listed(network, &host, Some(port));
    if network.allow_other_names || is_listed(port) && is_listed(own.unwrap_or(port)) {
        return Ok(());
    }
    let name = name.escape_debug();
    Err(Unsent::refused(format!("disallowed host: {name}")))
}

/// IPv4 ranges this engine treats as nonpublic, including loopback, private
/// networks, link-local addresses used for cloud credentials, documentation
/// and test ranges, and multicast addresses.
/// <https://www.iana.org/assignments/iana-ipv4-special-registry>
const NOT_PUBLIC: [(Ipv4Addr, u8); 17] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    // The address of the agent on Azure's virtual machines.
    (Ipv4Addr::new(168, 63, 129, 16), 32),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(192, 175, 48, 0), 24),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// IPv6 ranges within `2000::/3` that this engine treats as nonpublic.
/// Some embed an IPv4 address that a relay would connect to. After mapping
/// IPv4-mapped addresses to IPv4, the engine also excludes IPv6 addresses
/// outside `2000::/3`.
/// <https://www.iana.org/assignments/iana-ipv6-special-registry>
const NOT_PUBLIC_V6: [(Ipv6Addr, u8); 4] = [
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

fn is_in(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (ip.to_canonical(), network.to_canonical()) {
        (IpAddr::V4(ip), IpAddr::V4(network)) => {
            let free = 32u32.saturating_sub(prefix.into());
            (u32::from(ip) ^ u32::from(network)).checked_shr(free) == Some(0) || free == 32
        }
        (IpAddr::V6(ip), IpAddr::V6(network)) => {
            let free = 128u32.saturating_sub(prefix.into());
            (u128::from(ip) ^ u128::from(network)).checked_shr(free) == Some(0) || free == 128
        }
        _ => false,
    }
}

fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(_) => !NOT_PUBLIC.iter().any(|(n, p)| is_in(ip, (*n).into(), *p)),
        IpAddr::V6(_) => {
            is_in(ip, Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0).into(), 3)
                && !NOT_PUBLIC_V6
                    .iter()
                    .any(|(n, p)| is_in(ip, (*n).into(), *p))
        }
    }
}

/// Returns whether a connection to this address of a host is allowed.
fn may_reach(network: &Network, ip: IpAddr, port: u16) -> bool {
    is_public(ip)
        || network.private.iter().any(|(n, p)| is_in(ip, *n, *p))
        || is_listed(network, &ip.to_string(), Some(port))
}

/// How many look-ups of an engine may run at a time.
const MAX_LOOK_UPS: usize = 64;

/// Returns a host's addresses from the operating system's resolver.
fn resolve(look_ups: &Arc<Places>, stop: &Stop, host: &str, time: Duration) -> Made<Vec<IpAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let unknown = |why: &str| Unsent {
        kind: Kind::Network,
        message: format!("lookup {host}: {why}"),
        is_final: false,
    };
    let started = Instant::now();
    let own = stop
        .own_places(0)
        .map_err(|full| Unsent::limit(full.code, full.message))?;
    let place = look_ups
        .place(MAX_LOOK_UPS, stop, time)
        .ok_or_else(|| unknown("i/o timeout, behind other look-ups"))?;
    // The resolver has no time limit, so it runs on a thread that can outlive
    // this call.
    let (sender, receiver) = mpsc::channel();
    let name = host.to_owned();
    let thread = std::thread::Builder::new().name("rego look-up".into());
    let spawned = thread.spawn(move || {
        let found = (&*name, 0).to_socket_addrs();
        // The places are freed before the result is sent, because the
        // evaluation continues then and may need a place again.
        drop((place, own));
        let _ = sender.send(found.map(|all| all.map(|a| a.ip()).collect::<Vec<_>>()));
    });
    spawned.map_err(|_| unknown("no thread to look it up"))?;
    let time = time.saturating_sub(started.elapsed());
    match stop.wait(time, |time| receiver.recv_timeout(time).ok()) {
        Some(Ok(mut found)) if !found.is_empty() => {
            let mut seen = Vec::new();
            found.retain(|ip| {
                !seen.contains(ip) && {
                    seen.push(*ip);
                    true
                }
            });
            Ok(found)
        }
        Some(_) => Err(unknown("no such host")),
        None => Err(unknown("i/o timeout")),
    }
}

/// Returns the addresses to which a request to the host may be sent.
pub fn find(
    network: &Network,
    used: &Used,
    host: &str,
    port: u16,
    time: Duration,
) -> Made<Vec<IpAddr>> {
    check(network, host, Some(port))?;
    let name = host.strip_suffix('.').unwrap_or(host);
    let mut found = resolve(&used.look_ups, &used.stop, name, time)?;
    found.retain(|ip| may_reach(network, *ip, port));
    if found.is_empty() {
        // The message leaves out the address, so that a policy can't use it to
        // learn a private address.
        let message = format!("disallowed address: {host} is not a public host");
        return Err(Unsent::refused(message));
    }
    Ok(found)
}

/// `net.lookup_ip_addr` returns a literal IP address without a lookup,
/// converting an IPv4-mapped IPv6 address to IPv4.
pub fn look_up(used: &mut Used, network: &Network, name: &str) -> Made<Vec<IpAddr>> {
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Ok(vec![ip.to_canonical()]);
    }
    if let Some((ip, zone)) = name.split_once('%')
        && !zone.is_empty()
        && ip.parse::<Ipv6Addr>().is_ok()
    {
        let why = "an address that names an interface is not supported";
        return Err(Unsent::limit(EvalCode::Internal, why));
    }
    check(network, name, None)?;
    let time = used.next(network)?;
    let started = Instant::now();
    let found = resolve(&used.look_ups, &used.stop, name, time);
    used.time += started.elapsed();
    match found {
        Err(_) if used.stop.is_due() => Err(Unsent::stopped()),
        Err(_) if used.time >= network.time => Err(Unsent::late()),
        found => found,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cancel;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn addresses_that_are_not_public() {
        for text in [
            "0.0.0.0",
            "10.1.2.3",
            "100.127.0.1",
            "127.0.0.1",
            "127.255.255.254",
            "168.63.129.16",
            "169.254.169.254",
            "172.31.255.255",
            "192.168.0.1",
            "198.19.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2001:db8::1",
            "2002:7f00:1::",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip(text)), "{text}");
        }
        for text in [
            "1.1.1.1",
            "100.63.255.255",
            "172.32.0.1",
            "198.20.0.1",
            "::ffff:8.8.8.8",
            "2606:4700::1111",
        ] {
            assert!(is_public(ip(text)), "{text}");
        }
    }

    /// A place stays taken until its look-up ends, even if no evaluation waits
    /// for the result anymore. Further look-ups wait for a free place.
    #[test]
    fn look_ups_wait_for_a_place() {
        let look_ups = Arc::new(Places::default());
        let short = Duration::from_millis(20);
        let mut places: Vec<_> = (0..MAX_LOOK_UPS)
            .map(|_| {
                look_ups
                    .place(MAX_LOOK_UPS, &Stop::default(), short)
                    .unwrap()
            })
            .collect();
        let late = resolve(&look_ups, &Stop::default(), "localhost", short).unwrap_err();
        assert!(late.message.contains("i/o timeout"), "{}", late.message);
        assert!(!late.is_final);
        // An IP address needs no look-up, and therefore no place.
        assert!(resolve(&look_ups, &Stop::default(), "10.0.0.1", short).is_ok());
        let one = places.pop();
        let waits = std::thread::spawn({
            let look_ups = look_ups.clone();
            move || {
                look_ups
                    .place(MAX_LOOK_UPS, &Stop::default(), Duration::from_secs(60))
                    .is_some()
            }
        });
        drop(one);
        assert!(waits.join().unwrap());
        assert!(
            resolve(
                &look_ups,
                &Stop::default(),
                "localhost",
                Duration::from_secs(60)
            )
            .is_ok()
        );
        drop(places);
    }

    #[test]
    fn who_waits_for_a_place_can_be_told_to_stop() {
        let look_ups = Arc::new(Places::default());
        let _places: Vec<_> = (0..MAX_LOOK_UPS)
            .map(|_| look_ups.free(MAX_LOOK_UPS, 0, 0).ok())
            .collect();
        let cancel = Cancel::new();
        let stop = Stop {
            cancel: Some(cancel.clone()),
            deadline: None,
            calls: None,
        };
        let waits = std::thread::spawn(move || {
            resolve(&look_ups, &stop, "localhost", Duration::from_secs(600)).is_err()
        });
        std::thread::sleep(Duration::from_millis(30));
        let told = Instant::now();
        cancel.cancel();
        assert!(waits.join().unwrap());
        assert!(told.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_name_in_place_of_the_hosts() {
        let network = Network::to(["a.example", "b.example:443", "10.0.0.1:80"]);
        for (name, port, is) in [
            ("A.example", 80, true),
            ("a.example:8080", 80, true),
            ("b.example", 443, true),
            ("b.example", 80, false),
            ("b.example:443", 80, false),
            ("b.example:80", 443, false),
            ("b.example.", 443, true),
            ("10.0.0.1:80", 80, true),
            ("x.a.example", 80, false),
            ("a.example:x", 80, false),
            ("a.example/", 80, false),
            ("a.example, c.example", 80, false),
            (" a.example", 80, false),
            ("c@a.example", 80, false),
            ("", 80, false),
        ] {
            assert_eq!(check_name(&network, name, port).is_ok(), is, "{name:?}");
        }
        let any = Network {
            allow_other_names: true,
            ..network
        };
        assert!(check_name(&any, "c.example", 80).is_ok());
    }

    #[test]
    fn a_listed_host_and_port() {
        let network = Network::to(["A.example.", "b.example:443", "[::1]:80", "c.example:x", ""]);
        for (host, port, is) in [
            ("a.example", 1, true),
            ("a.example.", 1, true),
            ("x.a.example", 1, false),
            ("B.example", 443, true),
            ("b.example", 80, false),
            ("0:0::1", 80, true),
            ("::1", 81, false),
            ("c.example", 0, false),
            ("", 0, false),
        ] {
            assert_eq!(is_listed(&network, host, Some(port)), is, "{host}:{port}");
        }
        let network = Network {
            private: vec![(ip("10.0.0.0"), 8)],
            ..Network::to(["10.0.0.1", "192.168.0.1:80"])
        };
        assert!(may_reach(&network, ip("10.9.9.9"), 1));
        assert!(may_reach(&network, ip("::ffff:192.168.0.1"), 80));
        assert!(!may_reach(&network, ip("192.168.0.1"), 81));
        assert!(!may_reach(&network, ip("192.168.0.2"), 80));
    }
}
