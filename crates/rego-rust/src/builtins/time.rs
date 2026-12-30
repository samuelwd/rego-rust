//! Times, as 64-bit nanoseconds since 1970, like in Go.
//! <https://www.openpolicyagent.org/docs/policy-reference/builtins/time>
//!
//! `jiff` provides the time zones. `layout` handles Go's layouts.

pub(super) mod layout;

use super::{Context, Failure, Out, failed, text, whole, wrong};
use crate::number::Number;
use crate::value::{Repr, Value};
use jiff::Timestamp;
use jiff::tz::{TimeZone, TimeZoneDatabase};
use layout::Moment;
use std::sync::LazyLock;

const SECOND: i128 = 1_000_000_000;
const DAY: i64 = 86_400;

/// The time zones that are bundled with the library. No file of the machine is
/// read.
static ZONES: LazyLock<TimeZoneDatabase> = LazyLock::new(TimeZoneDatabase::bundled);

fn nanoseconds(value: i128) -> Out {
    match i64::try_from(value) {
        Ok(ns) => Ok(Value::int(ns)),
        Err(_) => failed("time outside of valid range"),
    }
}

pub fn now_ns(context: &mut Context, _: &[Value]) -> Out {
    // The time stays the same during an evaluation.
    let now = match context.now_ns {
        Some(now) => now,
        None => i64::try_from(Timestamp::now().as_nanosecond()).unwrap_or(i64::MAX),
    };
    context.now_ns = Some(now);
    Ok(Value::int(now))
}

/// Returns the time zone with this name, like Go's `LoadLocation`.
fn zone(name: &str) -> Result<TimeZone, Failure> {
    match name {
        // `Local` doesn't mean the machine's time zone here, because results
        // would then differ between machines.
        "" | "UTC" | "Local" => Ok(TimeZone::UTC),
        _ => ZONES
            .get(name)
            .map_err(|_| Failure::Failed(format!("unknown time zone {name}"))),
    }
}

/// Reads `ns` or an array of `ns`, an optional zone, and an optional layout.
/// The layout must be a string even if the caller doesn't use it. Like OPA,
/// ignores any further items.
fn given<'v>(
    context: &mut Context,
    args: &'v [Value],
    at: usize,
) -> Result<(i64, TimeZone, Option<&'v str>), Failure> {
    context.within(&args[at..=at])?;
    let one = std::slice::from_ref(&args[at]);
    let parts = match &args[at] {
        Value(Repr::Array(_)) => args[at].items().unwrap_or_default(),
        Value(Repr::Number(_)) => one,
        other => {
            return Err(wrong(
                at,
                "either number (ns) or array [number (ns), string (tz)]",
                other,
            ));
        }
    };
    let Some(Value(Repr::Number(ns))) = parts.first() else {
        return failed("a time must be a number, or an array of a number and a time zone");
    };
    let part = |i: usize| match parts.get(i) {
        None => Ok(None),
        Some(Value(Repr::String(text, _))) => Ok(Some(&**text)),
        Some(other) => Err(wrong(at, "an array with string zone and layout", other)),
    };
    let zone = zone(part(1)?.unwrap_or_default())?;
    context.tick(crate::number::work([ns]))?;
    Ok((nanos(ns)?, zone, part(2)?))
}

fn moment(context: &mut Context, args: &[Value], at: usize) -> Result<Moment, Failure> {
    let (ns, zone, _) = given(context, args, at)?;
    moment_in(ns, &zone)
}

fn nanos(ns: &Number) -> Result<i64, Failure> {
    // OPA rounds the number to 64 bits before it checks whether the number is
    // an integer.
    match ns.to_i64().or_else(|| ns.rounded().to_i64()) {
        Some(ns) => Ok(ns),
        None if ns.is_integer() => failed("timestamp too big"),
        None => Err(Failure::Type(
            "a time must be a whole number of nanoseconds".into(),
        )),
    }
}

fn moment_in(ns: i64, zone: &TimeZone) -> Result<Moment, Failure> {
    let stamp =
        Timestamp::from_nanosecond(ns.into()).map_err(|e| Failure::Failed(e.to_string()))?;
    let info = zone.to_offset_info(stamp);
    let offset = info.offset().seconds();
    // In Go, a zone without an abbreviation has its offset as its name.
    let name = if *zone == TimeZone::UTC {
        "UTC"
    } else {
        info.abbreviation()
    };
    Ok(Moment::new(i128::from(ns), offset, name))
}

pub fn date(context: &mut Context, args: &[Value]) -> Out {
    let moment = moment(context, args, 0)?;
    Ok(integers(&[moment.year, moment.month, moment.day]))
}

pub fn clock(context: &mut Context, args: &[Value]) -> Out {
    let moment = moment(context, args, 0)?;
    Ok(integers(&[moment.hour, moment.minute, moment.second]))
}

pub fn weekday(context: &mut Context, args: &[Value]) -> Out {
    Ok(layout::WEEKDAYS[moment(context, args, 0)?.weekday()].into())
}

fn integers(list: &[i64]) -> Value {
    Value::array(list.iter().map(|n| Value::int(*n)).collect())
}

pub fn format(context: &mut Context, args: &[Value]) -> Out {
    let (ns, zone, layout) = given(context, args, 0)?;
    let moment = moment_in(ns, &zone)?;
    // OPA treats an empty layout like a missing one.
    let layout = layout.filter(|l| !l.is_empty());
    let layout = layout::named(layout.unwrap_or("RFC3339Nano"));
    context.tick(layout.len() as u64)?;
    context.room(layout.len().saturating_mul(4))?;
    Ok(moment.format(layout).into())
}

pub fn parse_ns(context: &mut Context, args: &[Value]) -> Out {
    let layout = layout::named(text(args, 0)?);
    context.tick((layout.len() + text(args, 1)?.len()) as u64)?;
    nanoseconds(layout::parse(layout, text(args, 1)?).map_err(Failure::Failed)?)
}

pub fn parse_rfc3339_ns(context: &mut Context, args: &[Value]) -> Out {
    let layout = layout::named("RFC3339");
    context.tick(text(args, 0)?.len() as u64 / 4)?;
    nanoseconds(layout::parse(layout, text(args, 0)?).map_err(Failure::Failed)?)
}

/// Parses a duration such as `1h15m30.918s` like Go's `ParseDuration`, and also
/// accepts OPA's own units: days of 24 hours, weeks, and years of 365 days.
pub fn parse_duration_ns(context: &mut Context, args: &[Value]) -> Out {
    let all = text(args, 0)?;
    context.tick(all.len() as u64)?;
    let read = if all.contains(['d', 'w', 'y']) {
        in_hours(all).and_then(|all| duration(&all))
    } else {
        duration(all)
    };
    match read {
        Some(ns) => Ok(Value::int(ns)),
        None => failed(format!("time: invalid duration {all:?}")),
    }
}

/// Returns the duration with OPA's own units converted to hours. Each unit must
/// be a single letter or one of Go's.
fn in_hours(all: &str) -> Option<String> {
    let mut rest = all.strip_prefix(['-', '+']).unwrap_or(all);
    let mut out = all[..all.len() - rest.len()].to_string();
    while !rest.is_empty() {
        let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (digits, after) = rest.split_at(end);
        let known = ["ms", "us", "µs", "ns"];
        let unit = match known.into_iter().find(|unit| after.starts_with(unit)) {
            Some(unit) => unit,
            None => after
                .get(..1)
                .filter(|u| u.as_bytes()[0].is_ascii_lowercase())?,
        };
        if digits.is_empty() {
            return None;
        }
        let hours = match unit {
            "d" => 24.0,
            "w" => 7.0 * 24.0,
            "y" => 365.0 * 24.0,
            _ => 0.0,
        };
        if hours > 0.0 {
            let many = digits.parse::<f64>().ok().filter(|n| n.is_finite())?;
            out.push_str(&format!("{}h", many * hours));
        } else {
            out.push_str(digits);
            out.push_str(unit);
        }
        rest = &after[unit.len()..];
    }
    Some(out)
}

/// Parses a duration as Go's `ParseDuration` does, with fractions in floating
/// point.
fn duration(all: &str) -> Option<i64> {
    const MOST: u64 = 1 << 63;
    let negative = all.starts_with('-');
    let mut rest = all.strip_prefix(['-', '+']).unwrap_or(all);
    if rest == "0" {
        return Some(0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: u64 = 0;
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let (whole, after) = rest.split_at(end);
        let after_dot = after.strip_prefix('.');
        let after = after_dot.unwrap_or(after);
        let end = after.find(|c: char| !c.is_ascii_digit());
        let end = after_dot.map_or(0, |_| end.unwrap_or(after.len()));
        let (part, after) = after.split_at(end);
        if whole.is_empty() && part.is_empty() {
            return None;
        }
        let end = after.find(|c: char| c.is_ascii_digit() || c == '.');
        let (name, after) = after.split_at(end.unwrap_or(after.len()));
        rest = after;
        let unit: u64 = match name {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        let digit = |b: u8| u64::from(b - b'0');
        let mut count = 0_u64;
        for b in whole.bytes() {
            count = count.checked_mul(10)?.checked_add(digit(b))?;
            if count > MOST {
                return None;
            }
        }
        if count > MOST / unit {
            return None;
        }
        // Reads the digits only until the fraction would exceed 2^63. Further
        // digits don't count.
        let (mut fraction, mut scale) = (0_u64, 1.0_f64);
        for b in part.bytes() {
            if fraction > (MOST - 1) / 10 || fraction * 10 + digit(b) > MOST {
                break;
            }
            fraction = fraction * 10 + digit(b);
            scale *= 10.0;
        }
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_precision_loss,
            clippy::cast_sign_loss
        )]
        let part = (fraction as f64 * (unit as f64 / scale)) as u64;
        total = total.checked_add(count * unit + part)?;
        if total > MOST {
            return None;
        }
    }
    if negative {
        return Some(0_i64.wrapping_sub_unsigned(total));
    }
    i64::try_from(total).ok()
}

/// Returns the days since 1970. As in Go, a month or a day that is out of range
/// carries over: February 31 is March 2 or 3. An overflow of 64 bits wraps
/// around, also as in Go.
fn days(year: i64, month: i64, day: i64) -> i64 {
    /// Go counts from March 1 of the year that is this many years before the
    /// year 0.
    const YEARS: u64 = 292_277_022_400;
    let month = month.wrapping_sub(1);
    let year = year.wrapping_add(month.div_euclid(12)).cast_unsigned();
    let month = month.rem_euclid(12).cast_unsigned() + 1;
    let early = u64::from(month < 3);
    let year = year.wrapping_sub(early).wrapping_add(YEARS);
    let before = (979 * (month + 12 * early) - 2919) >> 5;
    let centuries = (year / 100).wrapping_mul(146_097) / 4;
    let since = centuries + 1461 * (year % 100) / 4 + before;
    // The days from there to January 1, 1970. 400 years have 146,097 days.
    let epoch = YEARS / 400 * 146_097 + 719_468;
    since
        .wrapping_sub(epoch)
        .cast_signed()
        .wrapping_add(day)
        .wrapping_sub(1)
}

pub fn add_date(context: &mut Context, args: &[Value]) -> Out {
    let (ns, zone, _) = given(context, args, 0)?;
    let (years, months, more) = (whole(args, 1)?, whole(args, 2)?, whole(args, 3)?);
    let from = moment_in(ns, &zone)?;
    let day = days(
        from.year.wrapping_add(years),
        from.month.wrapping_add(months),
        from.day.wrapping_add(more),
    );
    let local = day
        .wrapping_mul(DAY)
        .wrapping_add(from.hour * 3600 + from.minute * 60 + from.second);
    // Looks up the zone's offset as if the local time were UTC, and then again
    // at the resulting time.
    let offset = |seconds: i64| match Timestamp::from_second(seconds) {
        Ok(at) => Ok(i64::from(zone.to_offset_info(at).offset().seconds())),
        Err(_) => failed("time outside of valid range"),
    };
    let seconds = local - offset(local - offset(local)?)?;
    nanoseconds(i128::from(seconds) * SECOND + i128::from(ns).rem_euclid(SECOND))
}

/// Returns the difference in years, months, days, hours, minutes, and seconds.
/// Both times are converted to the time zone of the first.
pub fn diff(context: &mut Context, args: &[Value]) -> Out {
    let (ns, zone, _) = given(context, args, 0)?;
    let (a, b) = (
        moment_in(ns, &zone)?,
        moment_in(given(context, args, 1)?.0, &zone)?,
    );
    let (from, to) = if a.ns > b.ns { (b, a) } else { (a, b) };
    let mut out = [
        to.year - from.year,
        to.month - from.month,
        to.day - from.day,
        to.hour - from.hour,
        to.minute - from.minute,
        to.second - from.second,
    ];
    for (at, size) in [(5, 60), (4, 60), (3, 24)] {
        if out[at] < 0 {
            out[at] += size;
            out[at - 1] -= 1;
        }
    }
    if out[2] < 0 {
        // The number of days in the month of the earlier time.
        let (year, month) = (from.year, from.month);
        out[2] += days(year, month + 1, 1) - days(year, month, 1);
        out[1] -= 1;
    }
    if out[1] < 0 {
        out[1] += 12;
        out[0] -= 1;
    }
    Ok(integers(&out))
}
