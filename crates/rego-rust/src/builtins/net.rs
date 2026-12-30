//! Networks and semantic versions.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/net>
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/semver>

use super::{Context, Failure, Out, failed, text};
use crate::error::{EvalCode, Fault};
use crate::value::{Repr, Value};
use std::cmp::Ordering;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A network: its first address, and the number of bits in which its addresses
/// may differ.
#[derive(Clone, Copy)]
struct Net {
    v4: bool,
    first: u128,
    free: u32,
}

fn address(ip: IpAddr) -> (bool, u128) {
    match ip.to_canonical() {
        IpAddr::V4(v4) => (true, u128::from(u32::from(v4))),
        IpAddr::V6(v6) => (false, u128::from(v6)),
    }
}

/// Returns a mask of the lowest `free` bits, which are the bits after a
/// network's prefix.
fn below(free: u32) -> u128 {
    1u128.checked_shl(free).unwrap_or(0).wrapping_sub(1)
}

impl Net {
    fn new(ip: IpAddr, free: u32) -> Net {
        let (v4, bits) = address(ip);
        Net {
            v4,
            first: bits & !below(free),
            free,
        }
    }

    /// Parses a network as Go's `net.ParseCIDR` does. The prefix length may
    /// start with zeros.
    fn parse(text: &str) -> Option<Net> {
        let (ip, prefix) = text.split_once('/')?;
        let ip: IpAddr = ip.parse().ok()?;
        let size = if ip.is_ipv4() { 32 } else { 128 };
        let digits = !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit());
        let prefix: u32 = digits.then(|| prefix.parse().ok())??;
        let free = u32::checked_sub(size, prefix)?;
        // Go treats an IPv4 address in IPv6 notation as IPv4, unless the
        // network is larger than the whole IPv4 range.
        Some(match ip {
            IpAddr::V6(v6) if free > 32 => Net {
                v4: false,
                first: u128::from(v6) & !below(free),
                free,
            },
            _ => Net::new(ip, free),
        })
    }

    fn last(self) -> u128 {
        self.first | below(self.free)
    }

    fn holds(self, other: Net) -> bool {
        self.v4 == other.v4 && self.first <= other.first && other.last() <= self.last()
    }

    fn show(self) -> String {
        let size = if self.v4 { 32 } else { 128 };
        format!("{}/{}", ip_text(self.v4, self.first), size - self.free)
    }
}

fn ip_text(v4: bool, bits: u128) -> String {
    match u32::try_from(bits) {
        Ok(short) if v4 => Ipv4Addr::from(short).to_string(),
        _ => Ipv6Addr::from(bits).to_string(),
    }
}

fn net(text: &str) -> Result<Net, Failure> {
    Net::parse(text).ok_or_else(|| Failure::Failed(format!("invalid CIDR address: {text}")))
}

/// Parses a network, or a single address as a network of its own.
fn net_or_ip(text: &str) -> Result<Net, Failure> {
    match text.parse::<IpAddr>() {
        Ok(ip) => Ok(Net::new(ip, 0)),
        Err(_) => net(text),
    }
}

pub fn cidr_contains(_: &mut Context, args: &[Value]) -> Out {
    Ok(net(text(args, 0)?)?
        .holds(net_or_ip(text(args, 1)?)?)
        .into())
}

pub fn cidr_intersects(_: &mut Context, args: &[Value]) -> Out {
    let (a, b) = (net(text(args, 0)?)?, net(text(args, 1)?)?);
    Ok((a.holds(b) || b.holds(a)).into())
}

pub fn cidr_is_valid(_: &mut Context, args: &[Value]) -> Out {
    Ok(args[0]
        .as_str()
        .is_some_and(|t| Net::parse(t).is_some())
        .into())
}

pub fn cidr_expand(context: &mut Context, args: &[Value]) -> Out {
    let net = net(text(args, 0)?)?;
    let count = below(net.free).saturating_add(1);
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    context.room(count.saturating_mul(32))?;
    context.tick(count as u64)?;
    let all = (net.first..=net.last()).map(|ip| ip_text(net.v4, ip).into());
    Ok(Value::set(all.collect()))
}

/// Returns each member with the value that identifies it in the result: the
/// value itself for a string or a member of a set, the index for an array, and
/// the key for an object. Any other value has no members.
fn named(value: &Value) -> Vec<(Value, &Value)> {
    let items = value.items().unwrap_or_default();
    match value {
        Value(Repr::String(..)) => vec![(value.clone(), value)],
        Value(Repr::Array(_)) => {
            let items = items.iter().enumerate();
            items
                .map(|(i, v)| (Value(Repr::Number(i.into())), v))
                .collect()
        }
        Value(Repr::Set(_)) => items.iter().map(|v| (v.clone(), v)).collect(),
        _ => {
            let entries = value.pairs().unwrap_or_default().iter();
            entries.map(|(k, v)| (k.clone(), v)).collect()
        }
    }
}

/// Returns the text of a member's network: the member itself, or its first item
/// if it is an array.
fn member(value: &Value, operand: usize) -> Result<&str, Failure> {
    let text = match value {
        Value(Repr::Array(_)) => value.items().and_then(<[_]>::first),
        other => Some(other),
    };
    match text.and_then(Value::as_str) {
        Some(text) => Ok(text),
        None => failed(format!(
            "operand {operand}: element must be string or non-empty array"
        )),
    }
}

pub fn cidr_contains_matches(context: &mut Context, args: &[Value]) -> Out {
    context.within(args)?;
    let (nets, others) = (named(&args[0]), named(&args[1]));
    context.tick((nets.len() * others.len()) as u64)?;
    // OPA parses members pair by pair. With no pairs, no network is parsed.
    // Only members of the first operand are still checked for being strings
    // or nonempty arrays.
    if nets.is_empty() || others.is_empty() {
        for (_, value) in &nets {
            let list = matches!(value, Value(Repr::Array(_)));
            if !list || value.items().is_some_and(<[_]>::is_empty) {
                member(value, 1)?;
            }
        }
        return Ok(Value::set(Vec::new()));
    }
    let read = |all: &[(Value, &Value)], operand, net: fn(&str) -> Result<Net, Failure>| {
        let nets = all.iter().map(|(_, value)| net(member(value, operand)?));
        nets.collect::<Result<Vec<Net>, Failure>>()
    };
    let (left, right) = (read(&nets, 1, net)?, read(&others, 2, net_or_ip)?);
    let mut out = Vec::new();
    for ((name, _), net) in nets.iter().zip(&left) {
        context.pulse(others.len() as u64)?;
        for ((other_name, _), other) in others.iter().zip(&right) {
            if net.holds(*other) {
                context.grow(48)?;
                out.push(Value::array(vec![name.clone(), other_name.clone()]));
            }
        }
    }
    Ok(context.set(out)?)
}

/// The first of the IPv6 addresses that represent IPv4 addresses.
const MAPPED: u128 = 0xffff << 32;

/// Returns the smallest set of networks that covers the same addresses. As in
/// OPA, an IPv6 network that covers the whole IPv4 range also absorbs the IPv4
/// networks in the list.
pub fn cidr_merge(context: &mut Context, args: &[Value]) -> Out {
    context.within(args)?;
    let mut ranges = Vec::new();
    let mut other_name = false;
    for item in super::texts(args, 0)? {
        // If a bare IPv4 address isn't merged, keep its host bits and append
        // the default prefix length for its address class.
        let mut alone = None;
        let net = match item.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
            // Go gives an address without a prefix length the default mask of
            // its old address class.
            Ok(IpAddr::V4(v4)) => {
                let free = match v4.octets()[0] {
                    0..128 => 24,
                    128..192 => 16,
                    192.. => 8,
                };
                alone = Some(format!("{v4}/{}", 32 - free));
                Net::new(v4.into(), free)
            }
            Ok(IpAddr::V6(_)) => return failed("IPv6 invalid: needs prefix length"),
            Err(_) => net(item)?,
        };
        other_name |= net.v4 && item.contains(':');
        let from = if net.v4 { MAPPED } else { 0 };
        ranges.push((from | net.first, from | net.last(), alone));
    }
    // Programs can read the two notations as different address ranges, and a
    // result that covers too much could allow too much access.
    if other_name && ranges.len() > 1 {
        let message = "an IPv4 network written as IPv6 cannot be merged with another";
        return Err(Fault::new(EvalCode::Internal, message).into());
    }
    ranges.sort_unstable();
    context.tick(ranges.len() as u64)?;
    let mut joined: Vec<(u128, u128, Option<String>)> = Vec::new();
    for (first, last, alone) in ranges {
        // The IPv6 addresses next to 0.0.0.0 and 255.255.255.255 don't continue
        // the IPv4 range.
        let edge = first == MAPPED || first == MAPPED + (1 << 32);
        let before = first.saturating_sub(u128::from(!edge));
        match joined.last_mut() {
            Some(held) if before <= held.1 => {
                held.1 = held.1.max(last);
                held.2 = None;
            }
            _ => joined.push((first, last, alone)),
        }
    }
    let mut out = Vec::new();
    for (mut first, last, alone) in joined {
        if let Some(alone) = alone {
            out.push(alone.into());
            continue;
        }
        let v4 = first >> 32 == MAPPED >> 32;
        let size = if v4 { 32 } else { 128 };
        loop {
            // The largest network that starts at `first` and doesn't extend
            // past `last`.
            let mut free = first.trailing_zeros().min(size);
            while first | below(free) > last {
                free -= 1;
            }
            let from = if v4 { first ^ MAPPED } else { first };
            let net = Net {
                v4,
                first: from,
                free,
            };
            out.push(net.show().into());
            match (first | below(free)).checked_add(1) {
                Some(next) if next <= last => first = next,
                _ => break,
            }
        }
    }
    Ok(Value::set(out))
}

/// A version's three numbers and its pre-release identifiers.
type Version<'t> = ([&'t str; 3], Option<Vec<&'t str>>);

/// Parses a version by the grammar of <https://semver.org>. As in OPA, a
/// leading `v` is accepted.
fn version(text: &str) -> Option<Version<'_>> {
    let text = text.strip_prefix('v').unwrap_or(text);
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let number = |s: &str| digits(s) && (s.len() == 1 || !s.starts_with('0'));
    let word = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let (text, build) = match text.split_once('+') {
        Some((text, build)) => (text, Some(build)),
        None => (text, None),
    };
    if build.is_some_and(|b| !b.split('.').all(word)) {
        return None;
    }
    let (core, pre) = match text.split_once('-') {
        Some((core, pre)) => (core, Some(pre.split('.').collect::<Vec<_>>())),
        None => (text, None),
    };
    let fits = |part: &&str| word(part) && (!digits(part) || number(part));
    if pre.as_ref().is_some_and(|parts| !parts.iter().all(fits)) {
        return None;
    }
    let mut parts = core.split('.');
    let numbers = [parts.next()?, parts.next()?, parts.next()?];
    // Go parses each of the three numbers into 64 bits.
    let fits = |n: &&str| number(n) && n.parse::<i64>().is_ok();
    (parts.next().is_none() && numbers.iter().all(fits)).then_some((numbers, pre))
}

/// Compares numbers of any length. They must not have leading zeros.
fn by_number(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn by_part(a: &str, b: &str) -> Ordering {
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    match (digits(a), digits(b)) {
        (true, true) => by_number(a, b),
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.cmp(b),
    }
}

pub fn semver_compare(_: &mut Context, args: &[Value]) -> Out {
    let read = |at: usize| {
        let text = text(args, at)?;
        version(text).ok_or_else(|| {
            Failure::Failed(format!(
                "operand {}: string {text:?} is not a valid SemVer",
                at + 1
            ))
        })
    };
    let (a, b) = (read(0)?, read(1)?);
    let core = a.0.iter().zip(&b.0).map(|(a, b)| by_number(a, b));
    let core = core.fold(Ordering::Equal, Ordering::then);
    let order = core.then_with(|| match (&a.1, &b.1) {
        (None, None) => Ordering::Equal,
        // A pre-release version precedes its release.
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => {
            let parts = a.iter().zip(b).map(|(a, b)| by_part(a, b));
            parts
                .fold(Ordering::Equal, Ordering::then)
                .then(a.len().cmp(&b.len()))
        }
    });
    Ok(Value::int(order as i64))
}

pub fn semver_is_valid(_: &mut Context, args: &[Value]) -> Out {
    Ok(args[0]
        .as_str()
        .is_some_and(|t| version(t).is_some())
        .into())
}
