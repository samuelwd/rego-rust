//! Reads DER like Go's `cryptobyte` and `encoding/asn1`. The `der` crate reads the
//! lengths for `cryptobyte`'s rules, and this module converts the content to
//! values.

use super::{Failure, MAX_BITS, failed, too_large};
use ::der::{Decode as _, Length, Reader as _, SliceReader};
use jiff::civil::DateTime;
use num_bigint::BigInt;
use std::fmt::Write as _;

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BITS: u8 = 0x03;
pub const OCTETS: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const UTC_TIME: u8 = 0x17;
pub const GENERAL_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

/// The tag `[n]` of an element that contains a value.
pub const fn context(n: u8) -> u8 {
    0x80 | n
}

/// The tag `[n]` of an element that contains other elements.
pub const fn inside(n: u8) -> u8 {
    0xa0 | n
}

/// The numbers of an object identifier.
pub type Oid = Vec<u32>;

/// An element: its tag, all of its bytes, and the bytes of its value.
#[derive(Clone, Copy)]
pub struct Element<'a> {
    pub tag: u8,
    pub full: &'a [u8],
    pub body: &'a [u8],
}

impl<'a> Element<'a> {
    pub fn inner(&self) -> Der<'a> {
        Der(self.body)
    }
}

/// A bit string: its bytes, and the number of unused bits at the end.
#[derive(Clone, Copy)]
pub struct Bits<'a> {
    pub bytes: &'a [u8],
    pub unused: u8,
}

impl Bits<'_> {
    /// Returns the bytes with the unused bits moved to the front, like Go's
    /// `RightAlign`.
    pub fn aligned(&self) -> Vec<u8> {
        if self.unused == 0 {
            return self.bytes.to_vec();
        }
        let mut carried = 0;
        let shift = |byte: &u8| {
            let out = byte >> self.unused | carried;
            carried = byte << (8 - self.unused);
            out
        };
        self.bytes.iter().map(shift).collect()
    }

    pub fn at(&self, bit: usize) -> bool {
        self.bytes
            .get(bit / 8)
            .is_some_and(|b| b & 0x80 >> (bit % 8) != 0)
    }
}

/// A time, and its text in JSON.
#[derive(Clone)]
pub struct Time {
    pub seconds: i64,
    pub text: String,
}

/// The bytes that remain to be read.
#[derive(Clone, Copy)]
pub struct Der<'a>(pub &'a [u8]);

pub fn malformed<T>(what: &str) -> Result<T, Failure> {
    failed(format!("malformed {what}"))
}

impl<'a> Der<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn peek(&self, tag: u8) -> bool {
        self.0.first() == Some(&tag)
    }

    /// Returns the tag of the next element, its length, and the position of its
    /// value.
    fn header(&self) -> Option<(u8, Length, usize)> {
        let tag = *self.0.first()?;
        // `cryptobyte` doesn't support tags above 30, which take more than one
        // byte.
        if tag & 0x1f == 0x1f {
            return None;
        }
        // The tag isn't read with `der`, which refuses tags that it doesn't define
        // but Go accepts.
        let mut reader = SliceReader::new(&self.0[1..]).ok()?;
        let length = Length::decode(&mut reader).ok()?;
        Some((tag, length, 1 + usize::try_from(reader.position()).ok()?))
    }

    /// Reads the next element, whatever its tag.
    pub fn any(&mut self) -> Option<Element<'a>> {
        let (tag, length, start) = self.header()?;
        let end = start.checked_add(usize::try_from(length).ok()?)?;
        let (full, rest) = self.0.split_at_checked(end)?;
        self.0 = rest;
        let body = &full[start..];
        Some(Element { tag, full, body })
    }

    /// Returns the first byte of the next element's tag, its length, and the
    /// position of its value, like `parseTagAndLength` of `encoding/asn1`. A tag
    /// above 30 takes several bytes, and its first byte differs from every tag of a
    /// single byte.
    fn field(&self) -> Option<(u8, usize, usize)> {
        let (tag, mut rest) = self.0.split_first()?;
        if tag & 0x1f == 0x1f {
            let last = rest.iter().take(5).position(|byte| byte & 0x80 == 0)?;
            let seven = |number: u64, byte: &u8| number << 7 | u64::from(byte & 0x7f);
            let number = rest[..=last].iter().fold(0, seven);
            if rest[0] == 0x80 || !(31..1 << 31).contains(&number) {
                return None;
            }
            rest = &rest[last + 1..];
        }
        let (first, mut rest) = rest.split_first()?;
        let mut length = usize::from(first & 0x7f);
        if first & 0x80 != 0 {
            let (bytes, after) = rest.split_at_checked(length)?;
            // The length can take at most four bytes, and must use the shortest
            // form.
            if bytes.len() > 4 || matches!(bytes, [] | [0, ..] | [0..=0x7f]) {
                return None;
            }
            length = bytes.iter().fold(0, |n, byte| n << 8 | usize::from(*byte));
            if length >= 1 << 31 {
                return None;
            }
            rest = after;
        }
        Some((*tag, length, self.0.len() - rest.len()))
    }

    /// Reads the next element, whatever its tag, like a `RawValue` of
    /// `encoding/asn1`.
    pub fn any_field(&mut self) -> Option<Element<'a>> {
        let (tag, length, start) = self.field()?;
        let (full, rest) = self.0.split_at_checked(start.checked_add(length)?)?;
        self.0 = rest;
        let body = &full[start..];
        Some(Element { tag, full, body })
    }

    /// Returns whether the next element has this tag, for a field that is
    /// `optional` in `encoding/asn1`. As in Go, an element with another tag must
    /// also have a valid tag and length.
    pub fn has_field(&self, tag: u8, what: &str) -> Result<bool, Failure> {
        if self.is_empty() {
            return Ok(false);
        }
        match self.field() {
            Some((own, ..)) => Ok(own == tag),
            None => malformed(what),
        }
    }

    /// Reads the next element, which must have this tag.
    pub fn element(&mut self, tag: u8, what: &str) -> Result<Element<'a>, Failure> {
        if self.peek(tag)
            && let Some(element) = self.any()
        {
            return Ok(element);
        }
        malformed(what)
    }

    pub fn read(&mut self, tag: u8, what: &str) -> Result<Der<'a>, Failure> {
        Ok(self.element(tag, what)?.inner())
    }

    /// Reads the next element if it has this tag. Otherwise, returns `None`.
    pub fn optional(&mut self, tag: u8, what: &str) -> Result<Option<Der<'a>>, Failure> {
        if self.peek(tag) {
            self.read(tag, what).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Reads the element with this tag inside a wrapping element, like a field that
    /// is `explicit` in `encoding/asn1`. The outer length isn't compared with the
    /// inner one. Returns `None`, and reads nothing, if there's no further element
    /// or if either tag is different. An empty wrapper is an error.
    pub fn wrapped(
        &mut self,
        outer: u8,
        tag: u8,
        what: &str,
    ) -> Result<Option<Element<'a>>, Failure> {
        const CONSTRUCTED: u8 = 0x20;
        if self.is_empty() {
            return Ok(None);
        }
        let Some((own, length, start)) = self.field() else {
            return malformed(what);
        };
        let mut inner = Der(&self.0[start..]);
        // Go refuses a wrapper with nothing after its header before it checks the
        // tag.
        if inner.is_empty() {
            return malformed(what);
        }
        let same = own | CONSTRUCTED == outer | CONSTRUCTED;
        if !same || own & CONSTRUCTED == 0 && length != 0 {
            return Ok(None);
        }
        if length == 0 {
            return malformed(what);
        }
        if !inner.has_field(tag, what)? {
            return Ok(None);
        }
        let element = inner.element(tag, what)?;
        *self = inner;
        Ok(Some(element))
    }

    /// Returns the bytes of a whole number, which must have the shortest form.
    fn whole(&mut self, tag: u8, what: &str) -> Result<&'a [u8], Failure> {
        let body = self.element(tag, what)?.body;
        match body {
            [] | [0, 0..=0x7f, ..] | [0xff, 0x80..=0xff, ..] => malformed(what),
            _ if body.len() > MAX_BITS / 8 + 1 => too_large(what),
            _ => Ok(body),
        }
    }

    pub fn integer(&mut self, what: &str) -> Result<BigInt, Failure> {
        Ok(BigInt::from_signed_bytes_be(self.whole(INTEGER, what)?))
    }

    pub fn small(&mut self, what: &str) -> Result<i64, Failure> {
        self.small_as(INTEGER, what)
    }

    pub fn small_as(&mut self, tag: u8, what: &str) -> Result<i64, Failure> {
        let body = self.whole(tag, what)?;
        if body.len() > 8 {
            return malformed(what);
        }
        let first = if body[0] & 0x80 == 0 { 0 } else { -1 };
        Ok(body.iter().fold(first, |n, b| n << 8 | i64::from(*b)))
    }

    pub fn boolean(&mut self, what: &str) -> Result<bool, Failure> {
        match self.element(BOOLEAN, what)?.body {
            [0] => Ok(false),
            [0xff] => Ok(true),
            _ => malformed(what),
        }
    }

    pub fn bits(&mut self, what: &str) -> Result<Bits<'a>, Failure> {
        let body = self.element(BITS, what)?.body;
        let Some((unused, bytes)) = body.split_first() else {
            return malformed(what);
        };
        let last = bytes.last().copied().unwrap_or(0);
        if *unused > 7 || bytes.is_empty() && *unused != 0 || last & ((1 << unused) - 1) != 0 {
            return malformed(what);
        }
        Ok(Bits {
            bytes,
            unused: *unused,
        })
    }

    pub fn oid(&mut self, what: &str) -> Result<Oid, Failure> {
        let body = self.element(OID, what)?.body;
        match oid(body) {
            Some(oid) => Ok(oid),
            None => malformed(what),
        }
    }

    /// Reads a time in one of the two forms that certificates use.
    pub fn time(&mut self) -> Result<Time, Failure> {
        const WHAT: &str = "time";
        let long = self.peek(GENERAL_TIME);
        let tag = if long { GENERAL_TIME } else { UTC_TIME };
        let body = self.element(tag, WHAT)?.body;
        match time(body, long) {
            Some(time) => Ok(time),
            None => malformed(WHAT),
        }
    }
}

/// Returns the numbers of an object identifier. As in Go, each can have at most 31
/// bits.
pub fn oid(body: &[u8]) -> Option<Oid> {
    if body.last()? & 0x80 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() + 1);
    for part in body.split_inclusive(|b| b & 0x80 == 0) {
        if part[0] == 0x80 || part.len() > 5 {
            return None;
        }
        let n = part.iter().fold(0u64, |n, b| n << 7 | u64::from(b & 0x7f));
        let n = u32::try_from(n).ok().filter(|n| *n <= i32::MAX as u32)?;
        if !out.is_empty() {
            out.push(n);
        } else if n < 80 {
            out.extend([n / 40, n % 40]);
        } else {
            out.extend([2, n - 80]);
        }
    }
    Some(out)
}

/// Parses `YYMMDDhhmm[ss]` or `YYYYMMDDhhmmss`, followed by `Z` or `±hhmm`.
fn time(body: &[u8], long: bool) -> Option<Time> {
    let at = body.iter().position(|b| !b.is_ascii_digit())?;
    let (digits, zone) = body.split_at(at);
    let two = |from: usize| -> Option<i16> {
        let pair = digits.get(from..from + 2)?;
        Some(i16::from(pair[0] - b'0') * 10 + i16::from(pair[1] - b'0'))
    };
    let (year, rest) = if long {
        (two(0)? * 100 + two(2)?, 4)
    } else {
        // Two digits stand for the years 1950 to 2049.
        let year = two(0)?;
        (if year >= 50 { 1900 + year } else { 2000 + year }, 2)
    };
    let seconds = match digits.len() - rest {
        10 => two(rest + 8)?,
        8 if !long => 0,
        _ => return None,
    };
    let part = |from: usize| i8::try_from(two(rest + from)?).ok();
    let (month, day, hour, minute) = (part(0)?, part(2)?, part(4)?, part(6)?);
    // Go first parses the day in the year 20YY, and then subtracts 100 years.
    if !long && year < 1969 {
        jiff::civil::Date::new(year + 100, month, day).ok()?;
    }
    let second = i8::try_from(seconds).ok().filter(|s| *s < 60)?;
    let civil = DateTime::new(year, month, day, hour, minute, second, 0).ok()?;
    let offset = match zone {
        b"Z" => 0,
        [sign @ (b'+' | b'-'), digits @ ..] if digits.len() == 4 => {
            let digits = std::str::from_utf8(digits).ok()?;
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let (hours, minutes): (i64, i64) =
                (digits[..2].parse().ok()?, digits[2..].parse().ok()?);
            let all = hours * 60 + minutes;
            // Go accepts an offset of zero only as `Z`.
            if all == 0 || hours > 23 || minutes > 59 {
                return None;
            }
            if *sign == b'-' { -all } else { all }
        }
        _ => return None,
    };
    let since = civil.duration_since(DateTime::constant(1970, 1, 1, 0, 0, 0, 0));
    let mut text = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    if offset == 0 {
        text.push('Z');
    } else {
        let sign = if offset < 0 { '-' } else { '+' };
        let _ = write!(
            text,
            "{sign}{:02}:{:02}",
            offset.abs() / 60,
            offset.abs() % 60
        );
    }
    Some(Time {
        seconds: since.as_secs() - offset * 60,
        text,
    })
}
