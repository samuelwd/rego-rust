//! Go's time layouts: the reference time `Mon Jan 2 15:04:05 MST 2006`
//! written the way a time is to be read or written.
//! <https://pkg.go.dev/time#Layout>

use super::{DAY, SECOND, days};
use std::fmt::Write as _;

pub const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// The layouts OPA knows by name.
/// <https://www.openpolicyagent.org/docs/policy-reference/builtins/time>
pub fn named(layout: &str) -> &str {
    match layout {
        "ANSIC" => "Mon Jan _2 15:04:05 2006",
        "UnixDate" => "Mon Jan _2 15:04:05 MST 2006",
        "RubyDate" => "Mon Jan 02 15:04:05 -0700 2006",
        "RFC822" => "02 Jan 06 15:04 MST",
        "RFC822Z" => "02 Jan 06 15:04 -0700",
        "RFC850" => "Monday, 02-Jan-06 15:04:05 MST",
        "RFC1123" => "Mon, 02 Jan 2006 15:04:05 MST",
        "RFC1123Z" => "Mon, 02 Jan 2006 15:04:05 -0700",
        "RFC3339" => "2006-01-02T15:04:05Z07:00",
        "RFC3339Nano" => "2006-01-02T15:04:05.999999999Z07:00",
        other => other,
    }
}

/// What a piece of a layout stands for.
#[derive(Clone, Copy, PartialEq)]
enum Piece {
    LongMonth,
    Month,
    NumMonth,
    ZeroMonth,
    LongWeekday,
    Weekday,
    Day,
    UnderDay,
    ZeroDay,
    UnderYearDay,
    ZeroYearDay,
    Hour,
    Hour12,
    ZeroHour12,
    Minute,
    ZeroMinute,
    Second,
    ZeroSecond,
    LongYear,
    Year,
    UpperPm,
    LowerPm,
    ZoneName,
    /// An offset: `Z` for UTC, colons, how many of hours, minutes, seconds.
    Offset(bool, bool, u8),
    /// A fraction of a second: digits, and whether zeros at its end go.
    Fraction(usize, bool),
}

/// The pieces, each after any of which it is the start.
const PIECES: &[(&str, Piece)] = &[
    ("January", Piece::LongMonth),
    ("Jan", Piece::Month),
    ("Monday", Piece::LongWeekday),
    ("Mon", Piece::Weekday),
    ("MST", Piece::ZoneName),
    ("01", Piece::ZeroMonth),
    ("002", Piece::ZeroYearDay),
    ("02", Piece::ZeroDay),
    ("03", Piece::ZeroHour12),
    ("04", Piece::ZeroMinute),
    ("05", Piece::ZeroSecond),
    ("06", Piece::Year),
    ("15", Piece::Hour),
    ("1", Piece::NumMonth),
    ("2006", Piece::LongYear),
    ("2", Piece::Day),
    ("__2", Piece::UnderYearDay),
    ("_2", Piece::UnderDay),
    ("3", Piece::Hour12),
    ("4", Piece::Minute),
    ("5", Piece::Second),
    ("PM", Piece::UpperPm),
    ("pm", Piece::LowerPm),
    ("-07:00:00", Piece::Offset(false, true, 3)),
    ("-070000", Piece::Offset(false, false, 3)),
    ("-07:00", Piece::Offset(false, true, 2)),
    ("-0700", Piece::Offset(false, false, 2)),
    ("-07", Piece::Offset(false, false, 1)),
    ("Z07:00:00", Piece::Offset(true, true, 3)),
    ("Z070000", Piece::Offset(true, false, 3)),
    ("Z07:00", Piece::Offset(true, true, 2)),
    ("Z0700", Piece::Offset(true, false, 2)),
    ("Z07", Piece::Offset(true, false, 1)),
];

/// The text before the layout's first piece, the piece, and what follows it.
fn next(layout: &str) -> (&str, Option<Piece>, &str) {
    for (at, c) in layout.char_indices() {
        let rest = &layout[at..];
        let piece = PIECES.iter().find(|(text, piece)| {
            rest.starts_with(text)
                // `Janet` holds no month.
                && !(*piece == Piece::Month && rest[3..].starts_with(|c: char| c.is_ascii_lowercase()))
        });
        // `_2006` is a `_` and a year.
        let year = rest.starts_with("_2006");
        if let Some((text, piece)) = piece.filter(|_| !year) {
            return (&layout[..at], Some(*piece), &rest[text.len()..]);
        }
        // `.000` or `,999`, with no digit after.
        if matches!(c, '.' | ',') {
            let digit = rest[1..].chars().next().filter(|d| matches!(d, '0' | '9'));
            if let Some(digit) = digit {
                let count = rest[1..].chars().take_while(|d| *d == digit).count();
                let after = &rest[1 + count..];
                if !after.starts_with(|c: char| c.is_ascii_digit()) {
                    let piece = Piece::Fraction(count, digit == '9');
                    return (&layout[..at], Some(piece), after);
                }
            }
        }
    }
    (layout, None, "")
}

/// A time's parts in its zone.
pub struct Moment {
    /// Since 1970, whatever the zone.
    pub ns: i128,
    /// Seconds east of UTC.
    pub offset: i32,
    zone: String,
    days: i64,
    pub year: i64,
    pub month: i64,
    pub day: i64,
    pub hour: i64,
    pub minute: i64,
    pub second: i64,
}

impl Moment {
    pub fn new(ns: i128, offset: i32, zone: &str) -> Moment {
        let seconds = i64::try_from(ns.div_euclid(SECOND)).unwrap_or(0) + i64::from(offset);
        let (since, within) = (seconds.div_euclid(DAY), seconds.rem_euclid(DAY));
        // The civil date of a day's number, by Howard Hinnant's method:
        // <https://howardhinnant.github.io/date_algorithms.html#civil_from_days>
        let shifted = since + 719_468;
        let era = shifted.div_euclid(146_097);
        let of_era = shifted.rem_euclid(146_097);
        let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
        let of_year = of_era - (365 * year + year / 4 - year / 100);
        let part = (5 * of_year + 2) / 153;
        let month = if part < 10 { part + 3 } else { part - 9 };
        Moment {
            ns,
            offset,
            zone: zone.into(),
            days: since,
            year: year + era * 400 + i64::from(month <= 2),
            month,
            day: of_year - (153 * part + 2) / 5 + 1,
            hour: within / 3600,
            minute: within / 60 % 60,
            second: within % 60,
        }
    }

    /// 0 for Sunday; 1 January 1970 was a Thursday.
    pub fn weekday(&self) -> usize {
        usize::try_from((self.days + 4).rem_euclid(7)).unwrap_or(0)
    }

    fn year_day(&self) -> i64 {
        self.days - days(self.year, 1, 1) + 1
    }

    pub fn format(&self, layout: &str) -> String {
        let mut out = String::new();
        let mut rest = layout;
        let month = MONTHS[usize::try_from(self.month - 1).unwrap_or(0)];
        let weekday = WEEKDAYS[self.weekday()];
        let twelve = (self.hour + 11) % 12 + 1;
        loop {
            let (before, piece, after) = next(rest);
            out.push_str(before);
            let Some(piece) = piece else { break };
            rest = after;
            let _ = match piece {
                Piece::LongMonth => write!(out, "{month}"),
                Piece::Month => write!(out, "{}", &month[..3]),
                Piece::NumMonth => write!(out, "{}", self.month),
                Piece::ZeroMonth => write!(out, "{:02}", self.month),
                Piece::LongWeekday => write!(out, "{weekday}"),
                Piece::Weekday => write!(out, "{}", &weekday[..3]),
                Piece::Day => write!(out, "{}", self.day),
                Piece::UnderDay => write!(out, "{:2}", self.day),
                Piece::ZeroDay => write!(out, "{:02}", self.day),
                Piece::UnderYearDay => write!(out, "{:3}", self.year_day()),
                Piece::ZeroYearDay => write!(out, "{:03}", self.year_day()),
                Piece::Hour => write!(out, "{:02}", self.hour),
                Piece::Hour12 => write!(out, "{twelve}"),
                Piece::ZeroHour12 => write!(out, "{twelve:02}"),
                Piece::Minute => write!(out, "{}", self.minute),
                Piece::ZeroMinute => write!(out, "{:02}", self.minute),
                Piece::Second => write!(out, "{}", self.second),
                Piece::ZeroSecond => write!(out, "{:02}", self.second),
                Piece::LongYear => write!(out, "{:04}", self.year),
                Piece::Year => write!(out, "{:02}", self.year.rem_euclid(100)),
                Piece::UpperPm => write!(out, "{}", if self.hour < 12 { "AM" } else { "PM" }),
                Piece::LowerPm => write!(out, "{}", if self.hour < 12 { "am" } else { "pm" }),
                Piece::ZoneName => write!(out, "{}", self.zone),
                Piece::Offset(z, colons, parts) => {
                    out.push_str(&self.offset_text(z, colons, parts));
                    Ok(())
                }
                Piece::Fraction(count, cut) => {
                    let ns = format!("{:09}", self.ns.rem_euclid(SECOND));
                    let mut digits = &ns[..count.min(9)];
                    if cut {
                        digits = digits.trim_end_matches('0');
                    }
                    if digits.is_empty() {
                        Ok(())
                    } else {
                        write!(out, ".{digits}")
                    }
                }
            };
        }
        out
    }

    fn offset_text(&self, z: bool, colons: bool, parts: u8) -> String {
        if z && self.offset == 0 {
            return "Z".into();
        }
        let sign = if self.offset < 0 { '-' } else { '+' };
        let size = self.offset.abs();
        let all = [size / 3600, size / 60 % 60, size % 60];
        let texts: Vec<String> = all[..usize::from(parts)]
            .iter()
            .map(|n| format!("{n:02}"))
            .collect();
        format!("{sign}{}", texts.join(if colons { ":" } else { "" }))
    }
}

/// Reads from the start of a text.
struct Reader<'t> {
    rest: &'t str,
}

type Read<T> = Result<T, &'static str>;

impl Reader<'_> {
    fn number(&mut self, least: usize, most: usize) -> Read<i64> {
        let count = self
            .rest
            .bytes()
            .take(most)
            .take_while(u8::is_ascii_digit)
            .count();
        if count < least {
            return Err("digits are missing");
        }
        let (digits, rest) = self.rest.split_at(count);
        self.rest = rest;
        digits.parse().map_err(|_| "digits are missing")
    }

    /// One of the names, however its letters are written.
    fn name(&mut self, names: &[&str], length: Option<usize>) -> Read<i64> {
        for (at, name) in names.iter().enumerate() {
            let name = &name[..length.unwrap_or(name.len())];
            if let Some(start) = self.rest.get(..name.len())
                && start.eq_ignore_ascii_case(name)
            {
                self.rest = &self.rest[name.len()..];
                return Ok(i64::try_from(at).unwrap_or(0));
            }
        }
        Err("no such name")
    }

    fn sign(&mut self) -> Read<i64> {
        let sign = match self.rest.as_bytes().first() {
            Some(b'+') => 1,
            Some(b'-') => -1,
            _ => return Err("an offset is missing"),
        };
        self.rest = &self.rest[1..];
        Ok(sign)
    }

    fn mark(&mut self, mark: &str) -> Read<()> {
        self.rest = self.rest.strip_prefix(mark).ok_or("the text differs")?;
        Ok(())
    }

    fn spaces(&mut self) {
        self.rest = self.rest.trim_start_matches(' ');
    }

    /// `.` or `,` and digits, as nanoseconds; digits past the ninth are lost.
    fn fraction(&mut self) -> Read<i64> {
        let digits = self.rest[1..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        let text = &self.rest[1..1 + digits];
        self.rest = &self.rest[1 + digits..];
        let nine: String = text.chars().chain("000000000".chars()).take(9).collect();
        nine.parse().map_err(|_| "a fraction is wrong")
    }
}

/// What was read so far; a part never read has Go's zero for it.
struct Parts {
    year: i64,
    month: i64,
    day: i64,
    year_day: Option<i64>,
    hour: i64,
    minute: i64,
    second: i64,
    nanos: i64,
    afternoon: Option<bool>,
    offset: i64,
}

/// Reads a time by its layout, as nanoseconds since 1970.
pub fn parse(layout: &str, text: &str) -> Result<i128, String> {
    let fail = |why: &str| format!("parsing time {text:?} as {layout:?}: {why}");
    let mut parts = Parts {
        year: 0,
        month: 1,
        day: 1,
        year_day: None,
        hour: 0,
        minute: 0,
        second: 0,
        nanos: 0,
        afternoon: None,
        offset: 0,
    };
    let mut reader = Reader { rest: text };
    let mut rest = layout;
    loop {
        let (before, piece, after) = next(rest);
        // Spaces in a layout stand for any number of them.
        for word in before.split_inclusive(' ') {
            let (word, space) = word.strip_suffix(' ').map_or((word, false), |w| (w, true));
            reader.mark(word).map_err(fail)?;
            if space {
                reader.spaces();
            }
        }
        let Some(piece) = piece else { break };
        rest = after;
        piece_from(piece, after, &mut reader, &mut parts).map_err(fail)?;
    }
    if !reader.rest.is_empty() {
        return Err(fail("extra text"));
    }
    parts.nanoseconds().map_err(fail)
}

fn piece_from(piece: Piece, after: &str, reader: &mut Reader, parts: &mut Parts) -> Read<()> {
    match piece {
        Piece::LongMonth => parts.month = reader.name(&MONTHS, None)? + 1,
        Piece::Month => parts.month = reader.name(&MONTHS, Some(3))? + 1,
        Piece::NumMonth => parts.month = reader.number(1, 2)?,
        Piece::ZeroMonth => parts.month = reader.number(2, 2)?,
        Piece::LongWeekday => drop(reader.name(&WEEKDAYS, None)?),
        Piece::Weekday => drop(reader.name(&WEEKDAYS, Some(3))?),
        Piece::Day | Piece::UnderDay => {
            reader.spaces();
            parts.day = reader.number(1, 2)?;
        }
        Piece::ZeroDay => parts.day = reader.number(2, 2)?,
        Piece::UnderYearDay => {
            reader.spaces();
            parts.year_day = Some(reader.number(1, 3)?);
        }
        Piece::ZeroYearDay => parts.year_day = Some(reader.number(3, 3)?),
        Piece::Hour => parts.hour = reader.number(1, 2)?,
        Piece::Hour12 => parts.hour = reader.number(1, 2)?,
        Piece::ZeroHour12 => parts.hour = reader.number(2, 2)?,
        Piece::Minute => parts.minute = reader.number(1, 2)?,
        Piece::ZeroMinute => parts.minute = reader.number(2, 2)?,
        Piece::Second | Piece::ZeroSecond => {
            parts.second = reader.number(if piece == Piece::Second { 1 } else { 2 }, 2)?;
            // A fraction may follow though the layout names none.
            let named = matches!(next(after), ("", Some(Piece::Fraction(..)), _));
            let bytes = reader.rest.as_bytes();
            let there = matches!(bytes.first(), Some(b'.' | b','))
                && bytes.get(1).is_some_and(u8::is_ascii_digit);
            if there && !named {
                parts.nanos = reader.fraction()?;
            }
        }
        Piece::LongYear => parts.year = reader.number(4, 4)?,
        Piece::Year => {
            let year = reader.number(2, 2)?;
            parts.year = if year >= 69 { 1900 + year } else { 2000 + year };
        }
        Piece::UpperPm | Piece::LowerPm => {
            let names = if piece == Piece::UpperPm {
                ["AM", "PM"]
            } else {
                ["am", "pm"]
            };
            let at = names
                .iter()
                .position(|n| reader.rest.starts_with(n))
                .ok_or("AM or PM is missing")?;
            reader.rest = &reader.rest[2..];
            parts.afternoon = Some(at == 1);
        }
        Piece::ZoneName => {
            zone_name(reader)?;
        }
        Piece::Offset(z, colons, count) => {
            parts.offset = offset(reader, z, colons, count.into())?;
        }
        Piece::Fraction(count, cut) => {
            let digits = reader
                .rest
                .bytes()
                .skip(1)
                .take_while(u8::is_ascii_digit)
                .count();
            let there = reader.rest.starts_with(['.', ',']) && digits > 0;
            if there && (cut || digits == count) {
                parts.nanos = reader.fraction()?;
            } else if !cut {
                return Err("a fraction is missing");
            }
        }
    }
    Ok(())
}

/// Go knows no zone by its letters but UTC and its own: the others it takes to
/// be UTC, and so does this.
fn zone_name(reader: &mut Reader) -> Read<()> {
    let count = reader
        .rest
        .bytes()
        .take_while(u8::is_ascii_uppercase)
        .count();
    if !(3..=5).contains(&count) {
        return Err("a time zone is missing");
    }
    reader.rest = &reader.rest[count..];
    Ok(())
}

/// Seconds east of UTC, written in so many parts: hours, minutes, seconds.
/// `Z` stands for none where the layout has it.
fn offset(reader: &mut Reader, z: bool, colons: bool, count: usize) -> Read<i64> {
    if z && let Some(rest) = reader.rest.strip_prefix('Z') {
        reader.rest = rest;
        return Ok(0);
    }
    let sign = reader.sign()?;
    let mut seconds = 0;
    let parts = [(3600, 24), (60, 60), (1, 60)];
    for (at, (size, most)) in parts.iter().take(count).enumerate() {
        if at > 0 && colons {
            reader.mark(":")?;
        }
        let part = reader.number(2, 2)?;
        if part > *most {
            return Err("time zone offset out of range");
        }
        seconds += part * size;
    }
    Ok(sign * seconds)
}

impl Parts {
    fn nanoseconds(mut self) -> Read<i128> {
        match self.afternoon {
            Some(true) if self.hour < 12 => self.hour += 12,
            Some(false) if self.hour == 12 => self.hour = 0,
            _ => {}
        }
        if self.hour > 23 || self.minute > 59 || self.second > 59 {
            return Err("the time of day is out of range");
        }
        if !(1..=12).contains(&self.month) {
            return Err("month out of range");
        }
        let first = days(self.year, self.month, 1);
        let after = days(self.year, self.month + 1, 1);
        let day = match self.year_day {
            Some(day) => {
                let start = days(self.year, 1, 1);
                start + day - 1
            }
            None if (1..=after - first).contains(&self.day) => first + self.day - 1,
            None => return Err("day out of range"),
        };
        let seconds = day * DAY + self.hour * 3600 + self.minute * 60 + self.second - self.offset;
        Ok(i128::from(seconds) * SECOND + i128::from(self.nanos))
    }
}
