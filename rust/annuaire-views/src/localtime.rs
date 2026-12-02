// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Local time of the screens, the same on every platform: an instant read in the time zone of
//! the system, a date typed in that zone, the day after, the numeric formats of the catalogue.
//! The zone and its rules come from the database of the system, read by `jiff`; the choices at
//! the changes of hour, the bounds and the formats are those GLib gave the GTK application
//! (`GDateTime`): years 1 to 9999, an hour that does not exist moved to the end of the gap, an
//! hour that exists twice read in standard time.

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::{AmbiguousOffset, TimeZone};

const DAY: i64 = 86_400;
/// 1970-01-01, in days counted from 0001-01-01 (day 1).
const UNIX_EPOCH_DAY: i64 = 719_163;
/// 9999-12-31.
const LAST_DAY: i64 = 3_652_059;

/// An instant in a time zone: the date and the time of the clocks there.
#[derive(Debug, Clone)]
pub struct LocalTime {
    zone: TimeZone,
    /// What the clocks show, in seconds from 1970-01-01T00:00:00 on the same clocks.
    wall: i64,
    /// Seconds east of UTC.
    offset: i32,
    /// Daylight saving time in force.
    dst: bool,
}

/// What a zone says at an instant: its offset, in seconds east of UTC, and whether it is
/// daylight saving time.
type Rule = (i32, bool);

/// 2999-01-01T00:00:00 UTC: GLib draws the changes of hour of a zone up to the year 2998.
const LAST_RULES: i64 = 32_472_144_000;

/// The offset and the daylight flag of `zone` at an instant, as `jiff` reads them; beyond its
/// instants (years -9999 and 9999), those of the nearest one.
fn rule_of_zone(zone: &TimeZone, unix: i64) -> Rule {
    let seconds = unix.clamp(Timestamp::MIN.as_second(), Timestamp::MAX.as_second());
    let instant = Timestamp::from_second(seconds).unwrap_or(Timestamp::UNIX_EPOCH);
    let info = zone.to_offset_info(instant);
    (info.offset().seconds(), info.dst().is_dst())
}

/// Where GLib stops changing the hour of `zone`, if its rules go on for ever: the instant of
/// the first start of daylight saving time in 2999, which GLib does not apply, and the
/// standard time kept from then on.
fn last_rule(zone: &TimeZone) -> Option<(i64, Rule)> {
    let end = Timestamp::from_second(LAST_RULES + 366 * DAY).ok()?;
    let start = zone
        .preceding(end)
        .take_while(|t| t.timestamp().as_second() >= LAST_RULES)
        .filter(|t| t.dst().is_dst())
        .last()?
        .timestamp()
        .as_second();
    Some((start, rule_of_zone(zone, start - 1)))
}

/// The offset and the daylight flag of `zone` at an instant, as GLib reads them.
fn rule_at(zone: &TimeZone, unix: i64) -> Rule {
    if unix >= LAST_RULES {
        if let Some((start, rule)) = last_rule(zone) {
            if unix >= start {
                return rule;
            }
        }
    }
    rule_of_zone(zone, unix)
}

fn leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if leap(year) => 29,
        2 => 28,
        _ => 31,
    }
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y.rem_euclid(400);
    let shifted = (month + 9) % 12;
    let day_of_year = (153 * shifted + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Year, month and day of a number of days from 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// The day of `wall` is one of the years 1 to 9999.
fn in_range(wall: i64) -> bool {
    (1..=LAST_DAY).contains(&(wall.div_euclid(DAY) + UNIX_EPOCH_DAY))
}

impl LocalTime {
    /// The instant `unix` (seconds from 1970, UTC) in the zone of the system
    /// (`g_date_time_new_from_unix_local`); None out of the years 1 to 9999.
    pub fn from_unix(unix: i64) -> Option<Self> {
        Self::from_unix_in(&TimeZone::system(), unix)
    }

    pub fn from_unix_in(zone: &TimeZone, unix: i64) -> Option<Self> {
        // GLib counts from the eve of 0001-01-01 and refuses what comes before, in UTC.
        if unix < -UNIX_EPOCH_DAY * DAY {
            return None;
        }
        let (offset, dst) = rule_at(zone, unix);
        let wall = unix.checked_add(i64::from(offset))?;
        in_range(wall).then(|| Self {
            zone: zone.clone(),
            wall,
            offset,
            dst,
        })
    }

    /// A date and a time of the clocks of the system (`g_date_time_new_local`); None if the
    /// calendar has no such date, or out of the years 1 to 9999. An hour skipped by a change
    /// of hour becomes the end of the gap; an hour that comes twice is the one of standard
    /// time.
    pub fn from_civil(
        year: i32,
        month: i32,
        day: i32,
        hour: i32,
        minute: i32,
        second: i32,
    ) -> Option<Self> {
        Self::from_civil_in(&TimeZone::system(), year, month, day, hour, minute, second)
    }

    pub fn from_civil_in(
        zone: &TimeZone,
        year: i32,
        month: i32,
        day: i32,
        hour: i32,
        minute: i32,
        second: i32,
    ) -> Option<Self> {
        let (year, month, day) = (i64::from(year), i64::from(month), i64::from(day));
        let valid = (1..=9999).contains(&year)
            && (1..=12).contains(&month)
            && (1..=days_in_month(year, month)).contains(&day)
            && (0..=23).contains(&hour)
            && (0..=59).contains(&minute)
            && (0..=59).contains(&second);
        if !valid {
            return None;
        }
        let wall = days_from_civil(year, month, day) * DAY
            + i64::from(hour) * 3600
            + i64::from(minute) * 60
            + i64::from(second);
        Self::resolve(zone, wall, false)
    }

    /// The same time of the clocks `days` later (`g_date_time_add_days`); at a change of hour,
    /// as [`LocalTime::from_civil`], but an hour that comes twice keeps the daylight saving or
    /// standard time of `self`.
    pub fn add_days(&self, days: i64) -> Option<Self> {
        let wall = self.wall.checked_add(days.checked_mul(DAY)?)?;
        if !in_range(wall) {
            return None;
        }
        Self::resolve(&self.zone, wall, self.dst)
    }

    /// The instant of the time `wall` of the clocks of `zone` (`g_time_zone_adjust_time`).
    fn resolve(zone: &TimeZone, wall: i64, prefer_dst: bool) -> Option<Self> {
        let (date, second_of_day) = (wall.div_euclid(DAY), wall.rem_euclid(DAY));
        let (year, month, day) = civil_from_days(date);
        let civil = DateTime::new(
            i16::try_from(year).ok()?,
            i8::try_from(month).ok()?,
            i8::try_from(day).ok()?,
            i8::try_from(second_of_day / 3600).ok()?,
            i8::try_from(second_of_day / 60 % 60).ok()?,
            i8::try_from(second_of_day % 60).ok()?,
            0,
        )
        .ok()?;
        let make = |wall: i64, offset: i32, dst: bool| Self {
            zone: zone.clone(),
            wall,
            offset,
            dst,
        };
        // The change of hour around `wall`, between the two offsets: its instant, then the
        // offset and the daylight flag on each side.
        let change = |before: i32, after: i32| -> Option<(i64, Rule, Rule)> {
            let earliest = wall - i64::from(before.max(after));
            let start = Timestamp::from_second(earliest).ok()?;
            let at = zone.following(start).next()?.timestamp().as_second();
            Some((at, rule_at(zone, at - 1), rule_at(zone, at)))
        };
        // From 2999 on, GLib knows a single time, without gap nor repeated hour.
        if wall >= LAST_RULES {
            if let Some((start, (offset, dst))) = last_rule(zone) {
                if wall - i64::from(offset) >= start {
                    return Some(make(wall, offset, dst));
                }
            }
        }
        match zone.to_ambiguous_timestamp(civil).offset() {
            AmbiguousOffset::Unambiguous { offset } => {
                let offset = offset.seconds();
                let (_, dst) = rule_at(zone, wall - i64::from(offset));
                Some(make(wall, offset, dst))
            }
            // The clocks never showed this time: the first one they showed after it.
            AmbiguousOffset::Gap { before, after } => {
                let (at, _, (offset, dst)) = change(before.seconds(), after.seconds())?;
                Some(make(at + i64::from(offset), offset, dst))
            }
            // The clocks showed this time twice. GLib starts from the side where the time,
            // read as UTC, falls, and leaves it for the other one only if its daylight flag
            // is not the wanted one.
            AmbiguousOffset::Fold { before, after } => {
                let (at, earlier, later) = change(before.seconds(), after.seconds())?;
                let (first, second) = if wall < at {
                    (earlier, later)
                } else {
                    (later, earlier)
                };
                let (offset, dst) = if first.1 == prefer_dst { first } else { second };
                Some(make(wall, offset, dst))
            }
        }
    }

    /// Seconds from 1970-01-01T00:00:00 UTC (`g_date_time_to_unix`).
    pub fn to_unix(&self) -> i64 {
        self.wall - i64::from(self.offset)
    }

    fn date(&self) -> (i64, i64, i64) {
        civil_from_days(self.wall.div_euclid(DAY))
    }

    pub fn year(&self) -> i32 {
        i32::try_from(self.date().0).unwrap_or(0)
    }

    pub fn month(&self) -> i32 {
        i32::try_from(self.date().1).unwrap_or(0)
    }

    pub fn day_of_month(&self) -> i32 {
        i32::try_from(self.date().2).unwrap_or(0)
    }

    /// The text of this time in a format of `strftime` (`g_date_time_format`), limited to the
    /// numeric fields that do not depend on the locale: `%d` `%e` `%m` `%Y` `%y` `%H` `%M`
    /// `%S` and `%%`. None for any other field.
    pub fn format(&self, format: &str) -> Option<String> {
        let (year, month, day) = self.date();
        let second_of_day = self.wall.rem_euclid(DAY);
        let mut out = String::with_capacity(format.len() + 8);
        let mut chars = format.chars();
        while let Some(c) = chars.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            // GLib drops a lone `%` at the end.
            let Some(field) = chars.next() else { break };
            match field {
                'd' => out.push_str(&format!("{day:02}")),
                // Padded by a figure space, as wide as a digit.
                'e' => out.push_str(&format!("{day:\u{2007}>2}")),
                'm' => out.push_str(&format!("{month:02}")),
                'Y' => out.push_str(&year.to_string()),
                'y' => out.push_str(&format!("{:02}", year % 100)),
                'H' => out.push_str(&format!("{:02}", second_of_day / 3600)),
                'M' => out.push_str(&format!("{:02}", second_of_day / 60 % 60)),
                'S' => out.push_str(&format!("{:02}", second_of_day % 60)),
                '%' => out.push('%'),
                _ => return None,
            }
        }
        Some(out)
    }
}

fn digits(text: &[u8]) -> Option<i64> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// The seconds of an ISO 8601 time, `ss` or `ss.fraction` (a comma is accepted): the whole
/// seconds, below 60; a leap second (60, 61) is read as 59.
fn iso8601_seconds(text: &[u8]) -> Option<i64> {
    let mut value: u64 = 0;
    let mut divisor: u64 = 1;
    let (whole, fraction) = (text.get(..2)?, text.get(2..)?);
    for c in whole {
        if !c.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u64::from(c - b'0');
    }
    if value == 60 || value == 61 {
        value = 59;
    }
    if let Some((mark, fraction)) = fraction.split_first() {
        if (*mark != b'.' && *mark != b',') || fraction.is_empty() {
            return None;
        }
        // GLib reads the digits in a 64-bit integer and refuses what overflows it.
        for c in fraction {
            if !c.is_ascii_digit() {
                return None;
            }
            let digit = u64::from(c - b'0');
            if value > (u64::MAX - digit) / 10 || divisor > u64::MAX / 10 {
                return None;
            }
            value = value * 10 + digit;
            divisor *= 10;
        }
    }
    // The division of GLib, in floating point: a fraction of nines may round up to 60.
    let seconds = value as f64 / divisor as f64;
    (seconds < 60.0).then_some(seconds as i64)
}

/// Hour, minute and second of `hh:mm:ss` or `hhmmss`, with an optional fraction.
fn iso8601_time(text: &[u8]) -> Option<(i64, i64, i64)> {
    if text.len() >= 8 && text.get(2) == Some(&b':') && text.get(5) == Some(&b':') {
        Some((
            digits(text.get(..2)?)?,
            digits(text.get(3..5)?)?,
            iso8601_seconds(text.get(6..)?)?,
        ))
    } else if text.len() >= 6 {
        Some((
            digits(text.get(..2)?)?,
            digits(text.get(2..4)?)?,
            iso8601_seconds(text.get(4..)?)?,
        ))
    } else {
        None
    }
}

/// The offset at the end of an ISO 8601 time, `Z`, `±hh:mm`, `±hhmm` or `±hh`: where it
/// starts, and its seconds east of UTC.
fn iso8601_offset(text: &[u8]) -> Option<(usize, i64)> {
    if text.last() == Some(&b'Z') {
        return Some((text.len() - 1, 0));
    }
    let at = text.iter().rposition(|c| *c == b'+' || *c == b'-')?;
    let sign = if text.get(at) == Some(&b'-') { -1 } else { 1 };
    let (hours, minutes) = match text.len() - at {
        6 if text.get(at + 3) == Some(&b':') => (
            digits(text.get(at + 1..at + 3)?)?,
            digits(text.get(at + 4..at + 6)?)?,
        ),
        5 => (
            digits(text.get(at + 1..at + 3)?)?,
            digits(text.get(at + 3..at + 5)?)?,
        ),
        3 => (digits(text.get(at + 1..at + 3)?)?, 0),
        _ => return None,
    };
    // The bounds of the zones of GLib (`+hh:mm` as an identifier).
    if hours > 24 || minutes > 59 {
        return None;
    }
    Some((at, sign * (hours * 3600 + minutes * 60)))
}

/// Days from 1970-01-01 of an ISO 8601 date: `YYYY-MM-DD`, `YYYYMMDD`, the ordinal dates
/// `YYYY-DDD` and `YYYYDDD`, the week dates `YYYY-Www-D` and `YYYYWwwD`.
fn iso8601_date(text: &[u8]) -> Option<i64> {
    let at = |i: usize| text.get(i).copied();
    let calendar = |year: i64, month: i64, day: i64| {
        let valid = (1..=9999).contains(&year)
            && (1..=12).contains(&month)
            && (1..=days_in_month(year, month)).contains(&day);
        valid.then(|| days_from_civil(year, month, day))
    };
    let year_days = |year: i64| if leap(year) { 366 } else { 365 };
    let ordinal = |year: i64, day: i64| {
        let valid = (1..=9999).contains(&year) && (1..=year_days(year)).contains(&day);
        valid.then(|| days_from_civil(year, 1, 1) + day - 1)
    };
    let week = |mut year: i64, week: i64, week_day: i64| {
        // The years of 53 weeks, by the formula of GLib.
        let p = (year * 365 + year / 4 - year / 100 + year / 400) % 7;
        let weeks = if p == 4 { 53 } else { 52 };
        if !(1..=9999).contains(&year)
            || !(1..=weeks).contains(&week)
            || !(1..=7).contains(&week_day)
        {
            return None;
        }
        // Day of the week of the 4th of January, Monday 1 to Sunday 7 (1970-01-01: Thursday).
        let fourth = (days_from_civil(year, 1, 4) + 3).rem_euclid(7) + 1;
        let mut day = week * 7 + week_day - (fourth + 3);
        if day < 0 {
            year -= 1;
            day += year_days(year);
        } else if day > year_days(year) {
            day -= year_days(year);
            year += 1;
        }
        ordinal(year, day)
    };
    match text.len() {
        10 if at(4) == Some(b'-') && at(7) == Some(b'-') => calendar(
            digits(text.get(..4)?)?,
            digits(text.get(5..7)?)?,
            digits(text.get(8..)?)?,
        ),
        8 if at(4) == Some(b'-') => ordinal(digits(text.get(..4)?)?, digits(text.get(5..)?)?),
        10 if at(4) == Some(b'-') && at(5) == Some(b'W') && at(8) == Some(b'-') => week(
            digits(text.get(..4)?)?,
            digits(text.get(6..8)?)?,
            digits(text.get(9..)?)?,
        ),
        8 if at(4) == Some(b'W') => week(
            digits(text.get(..4)?)?,
            digits(text.get(5..7)?)?,
            digits(text.get(7..)?)?,
        ),
        8 => calendar(
            digits(text.get(..4)?)?,
            digits(text.get(4..6)?)?,
            digits(text.get(6..)?)?,
        ),
        7 => ordinal(digits(text.get(..4)?)?, digits(text.get(4..)?)?),
        _ => None,
    }
}

/// Seconds from 1970 (UTC) of an ISO 8601 date and time that states its offset, as the
/// journal writes them (`g_date_time_new_from_iso8601` without a default zone, then
/// `g_date_time_to_unix`); None for any other text.
pub fn unix_from_iso8601(text: &str) -> Option<i64> {
    let text = text.as_bytes();
    let split = text.iter().position(|c| matches!(c, b'T' | b't' | b' '))?;
    let (date, time) = (text.get(..split)?, text.get(split + 1..)?);
    let (zone_at, offset) = iso8601_offset(time)?;
    let (hour, minute, second) = iso8601_time(time.get(..zone_at)?)?;
    let days = iso8601_date(date)?;
    if hour > 23 || minute > 59 {
        return None;
    }
    Some(days * DAY + hour * 3600 + minute * 60 + second - offset)
}

#[cfg(test)]
mod tests {
    use jiff::tz::TimeZone;

    use super::{LocalTime, civil_from_days, days_from_civil, unix_from_iso8601};

    /// The hours of Paris, as a rule rather than a name: the tests do not need the time
    /// zone database of the system.
    fn paris() -> TimeZone {
        TimeZone::posix("CET-1CEST,M3.5.0,M10.5.0/3").expect("rule")
    }

    fn text(time: &LocalTime) -> String {
        time.format("%d/%m/%Y %H:%M:%S").expect("format")
    }

    #[test]
    fn calendar() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(days_from_civil(1, 1, 1), -719_162);
        assert_eq!(civil_from_days(days_from_civil(1601, 1, 1)), (1601, 1, 1));
        assert_eq!(civil_from_days(days_from_civil(2024, 2, 29)), (2024, 2, 29));
        assert_eq!(
            civil_from_days(days_from_civil(9999, 12, 31)),
            (9999, 12, 31)
        );
    }

    #[test]
    fn instants() {
        let paris = paris();
        let summer = LocalTime::from_unix_in(&paris, 1_782_900_000).unwrap();
        assert_eq!(text(&summer), "01/07/2026 12:00:00");
        assert_eq!(summer.to_unix(), 1_782_900_000);
        let winter = LocalTime::from_unix_in(&paris, 1_767_265_200).unwrap();
        assert_eq!(text(&winter), "01/01/2026 12:00:00");
        // Before 1970: the origin of the times of the directory.
        let old = LocalTime::from_unix_in(&paris, -11_644_473_600).unwrap();
        assert_eq!(text(&old), "01/01/1601 01:00:00");
        // From 2999 on, standard time all the year, as GLib.
        let far = LocalTime::from_unix_in(&paris, 32_487_825_600).unwrap();
        assert_eq!(text(&far), "01/07/2999 13:00:00");
        // FILETIME « never » (year 30828) and what precedes year 1 have no date.
        assert!(LocalTime::from_unix_in(&paris, 910_692_730_085).is_none());
        assert!(LocalTime::from_unix_in(&paris, i64::MAX).is_none());
        assert!(LocalTime::from_unix_in(&paris, -62_200_000_000).is_none());
        assert!(LocalTime::from_unix_in(&paris, i64::MIN).is_none());
        let last = LocalTime::from_unix_in(&TimeZone::UTC, 253_402_300_799).unwrap();
        assert_eq!(text(&last), "31/12/9999 23:59:59");
        assert!(LocalTime::from_unix_in(&TimeZone::UTC, 253_402_300_800).is_none());
    }

    #[test]
    fn clocks() {
        let paris = paris();
        let civil = |y, mo, d, h, mi, s| LocalTime::from_civil_in(&paris, y, mo, d, h, mi, s);
        assert_eq!(
            civil(2026, 7, 1, 12, 0, 0).unwrap().to_unix(),
            1_782_900_000
        );
        assert!(civil(2026, 2, 29, 0, 0, 0).is_none());
        assert!(civil(2024, 2, 29, 0, 0, 0).is_some());
        assert!(civil(0, 1, 1, 0, 0, 0).is_none());
        assert!(civil(10_000, 1, 1, 0, 0, 0).is_none());
        assert!(civil(2026, 1, 1, 24, 0, 0).is_none());
        assert!(civil(2026, 1, 1, 0, 0, 60).is_none());
        // 29 March 2026, 02:30 does not exist in Paris: the end of the gap.
        let gap = civil(2026, 3, 29, 2, 30, 0).unwrap();
        assert_eq!(text(&gap), "29/03/2026 03:00:00");
        assert_eq!(gap.to_unix(), 1_774_746_000);
        // 25 October 2026, 02:30 comes twice: the second one, in standard time.
        let fold = civil(2026, 10, 25, 2, 30, 0).unwrap();
        assert_eq!(fold.to_unix(), 1_792_891_800);
        // The day after keeps the time of the clocks, not the 24 hours.
        let eve = civil(2026, 3, 28, 12, 0, 0).unwrap();
        let next = eve.add_days(1).unwrap();
        assert_eq!(text(&next), "29/03/2026 12:00:00");
        assert_eq!(next.to_unix() - eve.to_unix(), 23 * 3600);
        assert_eq!(
            (next.year(), next.month(), next.day_of_month()),
            (2026, 3, 29)
        );
        assert!(civil(9999, 12, 31, 0, 0, 0).unwrap().add_days(1).is_none());
    }

    #[test]
    fn formats() {
        let time = LocalTime::from_civil_in(&TimeZone::UTC, 987, 6, 5, 4, 3, 2).unwrap();
        assert_eq!(time.format("%d/%m/%Y %H:%M").unwrap(), "05/06/987 04:03");
        assert_eq!(time.format("%e %y %S %%").unwrap(), "\u{2007}5 87 02 %");
        assert_eq!(time.format("%Y-%m-%d").unwrap(), "987-06-05");
        assert!(time.format("%B").is_none());
        assert_eq!(time.format("%d %").unwrap(), "05 ");
    }

    #[test]
    fn iso8601() {
        assert_eq!(
            unix_from_iso8601("2026-10-16T08:00:00+00:00"),
            Some(1_792_137_600)
        );
        assert_eq!(
            unix_from_iso8601("2026-10-16T10:00:00+02:00"),
            Some(1_792_137_600)
        );
        assert_eq!(unix_from_iso8601("20261016 080000.5Z"), Some(1_792_137_600));
        assert_eq!(
            unix_from_iso8601("2026-289t03:00:00-0500"),
            Some(1_792_137_600)
        );
        assert_eq!(
            unix_from_iso8601("2026-W42-5T08:00:00+00"),
            Some(1_792_137_600)
        );
        // Without an offset, or with anything else: not a date.
        assert_eq!(unix_from_iso8601("2026-10-16T08:00:00"), None);
        assert_eq!(unix_from_iso8601("2026-10-16"), None);
        assert_eq!(unix_from_iso8601("2026-02-30T08:00:00Z"), None);
        assert_eq!(unix_from_iso8601("2026-10-16T08:00:62Z"), None);
        // A leap second is the second before.
        assert_eq!(
            unix_from_iso8601("2026-10-16T07:59:60Z"),
            Some(1_792_137_599)
        );
        assert_eq!(unix_from_iso8601("yesterday"), None);
        assert_eq!(unix_from_iso8601(""), None);
    }
}
