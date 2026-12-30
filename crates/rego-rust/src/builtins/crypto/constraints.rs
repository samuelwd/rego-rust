//! Checks the names in a chain against the name constraints of its authorities.
//! Follows Go's `constraints.go`.

use super::cert::Cert;
use super::extensions::{Range, Subtrees, domain, mailbox};
use super::{Context, Failure};
use crate::builtins::gourl;
use std::net::IpAddr;

/// Returns whether every name in the chain is allowed by all authorities above
/// it. The chain goes from the leaf to the root.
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
        // If a single name is invalid, the check fails, even if no constraint
        // applies to names of its kind.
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

/// The number of names or rules, and their total length in bytes.
#[derive(Clone, Copy)]
struct Size {
    count: u64,
    bytes: u64,
}

/// Returns the steps for checking every name against every rule: one step for
/// each pair, and more for long texts. Comparing two texts reads at most the
/// length of the shorter one. All comparisons together therefore read at most
/// the bytes of all rules once for each name, and at most the bytes of all names
/// once for each rule.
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

/// The domain of a name or a rule, split once for all comparisons.
struct Domain<'a> {
    text: &'a str,
    /// The part after the first label, including the dot.
    parent: Option<&'a str>,
}

impl<'a> Domain<'a> {
    fn rule(text: &'a str) -> Self {
        let parent = text.find('.').map(|at| &text[at..]);
        Domain { text, parent }
    }

    /// The parent of a name is needed only if the name starts with a wildcard.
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
    /// The part before the `@`, and the domain after it.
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

/// Returns the host of `host:port` like Go's `net.SplitHostPort`. Brackets are
/// allowed only around the whole host, and only a host in brackets can contain a
/// colon.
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
        // A name that isn't UTF-8 isn't a valid domain either.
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

/// A rule for email addresses, parsed once for all names.
enum Mail<'a> {
    Domain(Domain<'a>),
    Box(Vec<u8>, &'a str),
    /// An invalid rule, which matches nothing. A certificate with such a rule
    /// was already refused.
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

/// Go's `dnsHasSuffix`: returns whether the name is equal to the rule or a
/// subdomain of it. A rule that starts with a dot matches only subdomains, and
/// an empty rule matches every name.
fn under(rule: &str, name: &str) -> bool {
    let (rule, name) = (rule.as_bytes(), name.as_bytes());
    let Some(at) = name.len().checked_sub(rule.len()) else {
        return false;
    };
    name[at..].eq_ignore_ascii_case(rule)
        && (at == 0 || rule.is_empty() || rule[0] == b'.' || name[at - 1] == b'.')
}

/// Returns whether a name with a wildcard could match the excluded name.
fn beside(rule: &Domain<'_>, name: &Domain<'_>) -> bool {
    match (rule.parent, name.parent) {
        (Some(one), Some(other)) => one.eq_ignore_ascii_case(other),
        _ => false,
    }
}
