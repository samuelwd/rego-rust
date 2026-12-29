//! The names a chain's authorities may give, after Go's `constraints.go`.

use super::cert::Cert;
use super::extensions::{Range, Subtrees, domain, mailbox};
use super::{Context, Failure};
use crate::builtins::gourl;
use std::net::IpAddr;

/// Whether every name in the chain is one that each authority above it may
/// give. The chain goes from the leaf to the root.
pub fn hold(context: &mut Context, chain: &[&Cert<'_>]) -> Result<bool, Failure> {
    for (at, cert) in chain.iter().enumerate() {
        if !cert.extensions.has_names {
            continue;
        }
        let above: Vec<&(Subtrees, Subtrees, bool)> = chain[at + 1..]
            .iter()
            .filter_map(|cert| cert.extensions.constraints.as_ref())
            .collect();
        if above.is_empty() {
            break;
        }
        context.tick(1 + cert.raw.len() as u64 / 16)?;
        // One name that cannot be read fails, whatever the constraints are on.
        let Some(names) = read(cert) else {
            return Ok(false);
        };
        let size = names.size();
        for (permitted, excluded, _) in above {
            context.tick(cost(size, weight(permitted), weight(excluded)))?;
            if !allowed(&names, permitted, excluded) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// How many names or rules there are, and how many bytes in them all.
#[derive(Clone, Copy)]
struct Size {
    count: u64,
    bytes: u64,
}

/// What it takes to hold every name against every rule: a step for each pair,
/// and more for long texts. Two texts are compared over the length of the
/// shorter at most, so all the comparisons together read no more than each
/// rule's bytes once for each name, nor than each name's once for each rule.
fn cost(names: Size, permitted: Size, excluded: Size) -> u64 {
    let rules = permitted.count + excluded.count;
    let bytes = permitted.bytes + excluded.bytes;
    let compared = (names.count * bytes).min(rules * names.bytes);
    (1 + names.count) * (1 + rules) + (compared + names.bytes + bytes) / 16
}

fn weight(of: &Subtrees) -> Size {
    let texts = [&of.dns, &of.emails, &of.uris];
    let count = of.ranges.len() + texts.iter().map(|list| list.len()).sum::<usize>();
    let bytes: usize = texts.into_iter().flatten().map(String::len).sum();
    Size {
        count: count as u64,
        bytes: bytes as u64,
    }
}

/// A domain, of a name or of a rule, read once for all it is held against.
struct Domain<'a> {
    text: &'a str,
    /// What follows the first label, from its dot on.
    parent: Option<&'a str>,
}

impl<'a> Domain<'a> {
    fn rule(text: &'a str) -> Self {
        let parent = text.find('.').map(|at| &text[at..]);
        Domain { text, parent }
    }

    /// The parent of a name matters only where the name begins with a wildcard.
    fn name(text: &'a str) -> Self {
        match text.starts_with('*') {
            true => Domain::rule(text),
            false => Domain { text, parent: None },
        }
    }
}

struct Names<'a> {
    addresses: &'a [IpAddr],
    dns: Vec<Domain<'a>>,
    /// The hosts of URIs.
    hosts: Vec<Domain<'a>>,
    /// What comes before the `@`, and the domain after it.
    emails: Vec<(Vec<u8>, Domain<'a>)>,
}

impl Names<'_> {
    fn size(&self) -> Size {
        let count = self.addresses.len() + self.dns.len() + self.hosts.len() + self.emails.len();
        let domains = self.dns.iter().chain(&self.hosts);
        let bytes: usize = domains.map(|name| name.text.len()).sum();
        let emails = self.emails.iter();
        let emails: usize = emails.map(|(l, d)| l.len() + d.text.len()).sum();
        Size {
            count: count as u64,
            bytes: (bytes + emails) as u64,
        }
    }
}

/// The host of `host:port` as Go's `net.SplitHostPort` finds it: a bracket
/// stands around the whole host or nowhere, and only then may the host have a
/// colon of its own.
fn without_port(both: &str) -> Option<&str> {
    let (host, port) = both.rsplit_once(':')?;
    let (host, odd): (_, &[char]) = match host.strip_prefix('[') {
        Some(inner) => (inner.strip_suffix(']')?, &['[', ']']),
        None => (host, &['[', ']', ':']),
    };
    (!host.contains(odd) && !port.contains(odd)).then_some(host)
}

fn read<'a>(cert: &'a Cert<'_>) -> Option<Names<'a>> {
    let names = &cert.extensions.names;
    let mut hosts = Vec::new();
    for uri in &names.uris {
        // A name that is no text is no domain either.
        let mut host = std::str::from_utf8(&uri.host).ok()?;
        if host.is_empty() {
            return None;
        }
        if host.contains(':') && !host.ends_with(']') {
            host = without_port(host)?;
        }
        if gourl::address(host).is_some() || host.starts_with('[') && host.ends_with(']') {
            return None;
        }
        hosts.push(host);
    }
    let mut emails = Vec::new();
    for email in &names.emails {
        let (local, domain) = mailbox(email)?;
        emails.push((local, Domain::name(domain)));
    }
    let sound = |name: &str| domain(name.as_bytes(), false);
    if !names.dns.iter().all(|name| sound(name)) || !hosts.iter().all(|name| sound(name)) {
        return None;
    }
    Some(Names {
        addresses: &names.addresses,
        dns: names.dns.iter().map(|name| Domain::name(name)).collect(),
        hosts: hosts.into_iter().map(Domain::name).collect(),
        emails,
    })
}

fn allowed(names: &Names<'_>, permitted: &Subtrees, excluded: &Subtrees) -> bool {
    let within = |ranges: &[Range], ip: &IpAddr| ranges.iter().any(|range| contains(range, ip));
    let addresses = names.addresses.iter().all(|ip| {
        (permitted.ranges.is_empty() || within(&permitted.ranges, ip))
            && !within(&excluded.ranges, ip)
    });
    addresses
        && domains(&names.dns, &permitted.dns, &excluded.dns)
        && domains(&names.hosts, &permitted.uris, &excluded.uris)
        && mailboxes(&names.emails, &permitted.emails, &excluded.emails)
}

fn domains(names: &[Domain<'_>], permitted: &[String], excluded: &[String]) -> bool {
    let excluded: Vec<Domain<'_>> = excluded.iter().map(|rule| Domain::rule(rule)).collect();
    names.iter().all(|name| {
        (permitted.is_empty() || permitted.iter().any(|rule| under(rule, name.text)))
            && !excluded
                .iter()
                .any(|rule| under(rule.text, name.text) || beside(rule, name))
    })
}

fn mailboxes(names: &[(Vec<u8>, Domain<'_>)], permitted: &[String], excluded: &[String]) -> bool {
    let permitted: Vec<Mail<'_>> = permitted.iter().map(|rule| Mail::of(rule)).collect();
    let excluded: Vec<Mail<'_>> = excluded.iter().map(|rule| Mail::of(rule)).collect();
    names.iter().all(|name| {
        (permitted.is_empty() || permitted.iter().any(|rule| rule.holds(name, false)))
            && !excluded.iter().any(|rule| rule.holds(name, true))
    })
}

/// A rule on addresses, read once for all the names it is held against.
enum Mail<'a> {
    Domain(Domain<'a>),
    Box(Vec<u8>, &'a str),
    /// One that cannot be read holds for nothing. Its certificate was refused.
    Unread,
}

impl<'a> Mail<'a> {
    fn of(rule: &'a str) -> Self {
        if !rule.contains('@') {
            return Mail::Domain(Domain::rule(rule));
        }
        mailbox(rule).map_or(Mail::Unread, |(local, domain)| Mail::Box(local, domain))
    }

    fn holds(&self, (local, domain): &(Vec<u8>, Domain<'_>), excluded: bool) -> bool {
        match self {
            Mail::Domain(rule) => under(rule.text, domain.text) || excluded && beside(rule, domain),
            Mail::Box(own, of) => own == local && of.eq_ignore_ascii_case(domain.text),
            Mail::Unread => false,
        }
    }
}

fn contains(range: &Range, ip: &IpAddr) -> bool {
    let same = |a: &[u8], b: &[u8]| {
        a.len() == b.len()
            && a.iter()
                .zip(b)
                .zip(&range.mask)
                .all(|((a, b), m)| a & m == b & m)
    };
    match (range.address, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => same(&a.octets(), &b.octets()),
        (IpAddr::V6(a), IpAddr::V6(b)) => same(&a.octets(), &b.octets()),
        _ => false,
    }
}

/// Go's `dnsHasSuffix`: the name is the rule's, or lies below it. A rule that
/// begins with a dot holds for what is below it alone, and an empty one for all.
fn under(rule: &str, name: &str) -> bool {
    let (rule, name) = (rule.as_bytes(), name.as_bytes());
    let Some(at) = name.len().checked_sub(rule.len()) else {
        return false;
    };
    name[at..].eq_ignore_ascii_case(rule)
        && (at == 0 || rule.is_empty() || rule[0] == b'.' || name[at - 1] == b'.')
}

/// Whether a name with a wildcard could stand for the one excluded.
fn beside(rule: &Domain<'_>, name: &Domain<'_>) -> bool {
    match (rule.parent, name.parent) {
        (Some(one), Some(other)) => one.eq_ignore_ascii_case(other),
        _ => false,
    }
}
