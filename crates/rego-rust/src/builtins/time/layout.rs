//! Go's time layouts. A layout is the reference time `Mon Jan 2 15:04:05 MST 2006`
//! in the format in which times are parsed or written.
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

/// Returns the layout for a name that OPA defines, or the text itself if it
/// isn't such a name.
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

/// The part of a time that a piece of a layout stands for.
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
    /// An offset: whether `Z` stands for UTC, whether there are colons, and how
    /// many of hours, minutes, and seconds are written.
    Offset(bool, bool, u8),
    /// A fraction of a second: the number of digits, and whether zeros at the
    /// end are left out.
    Fraction(usize, bool),
}

/// The text of each piece. If one text starts with another, the longer one
/// comes first.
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

/// Returns the text before the layout's first piece, the piece, and the text
/// after it.
fn next(layout: &str) -> (&str, Option<Piece>, &str) {
    for (at, c) in layout.char_indices() {
        let rest = &layout[at..];
        let piece = PIECES.iter().find(|(text, piece)| {
            rest.starts_with(text)
                // `Janet` doesn't contain a month.
                && !(*piece == Piece::Month && rest[3..].starts_with(|c: char| c.is_ascii_lowercase()))
        });
        // `_2006` is a `_` followed by a year.
        let year = rest.starts_with("_2006");
        if let Some((text, piece)) = piece.filter(|_| !year) {
            return (&layout[..at], Some(*piece), &rest[text.len()..]);
        }
        // `.000` or `,999`, not followed by another digit.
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

/// A time, split into its parts in a time zone.
pub struct Moment {
    /// The nanoseconds since 1970 in UTC.
    pub ns: i128,
    /// The offset in seconds east of UTC.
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
        // Converts the number of a day to a date with Howard Hinnant's algorithm:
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

    /// Returns the weekday, with 0 for Sunday. January 1, 1970 was a Thursday.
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

    /// Reads an hour of a 12-hour clock. As in Go, it can be 0.
    fn hour12(&mut self, least: usize) -> Read<i64> {
        let hour = self.number(least, 2)?;
        if hour > 12 {
            return Err("hour out of range");
        }
        Ok(hour)
    }

    /// Reads one of the names, ignoring case, and returns its index.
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

    /// Reads a `.` or `,` and the digits after it, and returns nanoseconds.
    /// Digits after the ninth are ignored.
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

/// The parts that were read so far. The others have Go's default values.
struct Parts {
    year: i64,
    month: Option<i64>,
    day: Option<i64>,
    year_day: Option<i64>,
    hour: i64,
    minute: i64,
    second: i64,
    nanos: i64,
    afternoon: Option<bool>,
    offset: i64,
}

/// Parses a time with a layout, and returns the nanoseconds since 1970.
pub fn parse(layout: &str, text: &str) -> Result<i128, String> {
    let fail = |why: &str| format!("parsing time {text:?} as {layout:?}: {why}");
    let mut parts = Parts {
        year: 0,
        month: None,
        day: None,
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
        // A space in a layout matches any number of spaces.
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
        Piece::LongMonth => parts.month = Some(reader.name(&MONTHS, None)? + 1),
        Piece::Month => parts.month = Some(reader.name(&MONTHS, Some(3))? + 1),
        Piece::NumMonth => parts.month = Some(reader.number(1, 2)?),
        Piece::ZeroMonth => parts.month = Some(reader.number(2, 2)?),
        Piece::LongWeekday => drop(reader.name(&WEEKDAYS, None)?),
        Piece::Weekday => drop(reader.name(&WEEKDAYS, Some(3))?),
        Piece::Day | Piece::UnderDay => {
            reader.spaces();
            parts.day = Some(reader.number(1, 2)?);
        }
        Piece::ZeroDay => parts.day = Some(reader.number(2, 2)?),
        Piece::UnderYearDay => {
            reader.spaces();
            parts.year_day = Some(reader.number(1, 3)?);
        }
        Piece::ZeroYearDay => parts.year_day = Some(reader.number(3, 3)?),
        Piece::Hour => parts.hour = reader.number(1, 2)?,
        Piece::Hour12 => parts.hour = reader.hour12(1)?,
        Piece::ZeroHour12 => parts.hour = reader.hour12(2)?,
        Piece::Minute => parts.minute = reader.number(1, 2)?,
        Piece::ZeroMinute => parts.minute = reader.number(2, 2)?,
        Piece::Second | Piece::ZeroSecond => {
            parts.second = reader.number(if piece == Piece::Second { 1 } else { 2 }, 2)?;
            // A fraction may follow the seconds even if the layout has none.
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

/// Reads the abbreviation of a time zone: three to five uppercase letters. The
/// abbreviation doesn't change the offset. Go looks it up in its local time zone,
/// and this function doesn't.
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

/// Reads an offset with this many parts (hours, minutes, seconds), and returns
/// it in seconds east of UTC. If `z` is true, a `Z` means UTC.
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
    /// Returns the days since 1970 for a day of the year, from 1. Fails if the text also has a
    /// month or a day of the month that is another date.
    fn day_of_year(&self, year_day: i64) -> Read<i64> {
        let start = days(self.year, 1, 1);
        if !(1..=days(self.year + 1, 1, 1) - start).contains(&year_day) {
            return Err("day-of-year out of range");
        }
        let day = start + year_day - 1;
        let month = (2..=12)
            .rev()
            .find(|month| days(self.year, *month, 1) <= day)
            .unwrap_or(1);
        if self.month.is_some_and(|given| given != month) {
            return Err("day-of-year does not match month");
        }
        let of_month = day - days(self.year, month, 1) + 1;
        if self.day.is_some_and(|given| given != of_month) {
            return Err("day-of-year does not match day");
        }
        Ok(day)
    }

    fn nanoseconds(mut self) -> Read<i128> {
        match self.afternoon {
            Some(true) if self.hour < 12 => self.hour += 12,
            Some(false) if self.hour == 12 => self.hour = 0,
            _ => {}
        }
        if self.hour > 23 || self.minute > 59 || self.second > 59 {
            return Err("the time of day is out of range");
        }
        if self.month.is_some_and(|month| !(1..=12).contains(&month)) {
            return Err("month out of range");
        }
        let day = match self.year_day {
            Some(year_day) => self.day_of_year(year_day)?,
            None => {
                let (month, day) = (self.month.unwrap_or(1), self.day.unwrap_or(1));
                let first = days(self.year, month, 1);
                if !(1..=days(self.year, month + 1, 1) - first).contains(&day) {
                    return Err("day out of range");
                }
                first + day - 1
            }
        };
        let seconds = day * DAY + self.hour * 3600 + self.minute * 60 + self.second - self.offset;
        Ok(i128::from(seconds) * SECOND + i128::from(self.nanos))
    }
}
