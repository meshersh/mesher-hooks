// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Whether a request came from WorkOS, as "Validate the requests manually" on
//! <https://workos.com/docs/events/data-syncing/webhooks> says.
//!
//! `WorkOS-Signature` holds `t=`, when the event was issued in Unix
//! milliseconds, and `v1=`, the hex HMAC-SHA256 of that time, a `.` and the
//! raw body under the endpoint's secret as it is, delimited by a comma. The
//! time must be within [`TOLERANCE_MS`] of the host's, against replays:
//! WorkOS's libraries take three to five minutes.

use mesher_intake_sdk::{Request, equal, hmac_sha256_hex};

/// How far the signed timestamp may be from the host's time, in
/// milliseconds.
pub(crate) const TOLERANCE_MS: u64 = 5 * 60 * 1000;

/// `Ok` when `request` carries a signature of its body under `secret` the way
/// WorkOS signs it, at `now` (RFC 3339), else why not.
pub(crate) fn check(secret: &str, request: &Request, now: &str) -> Result<(), &'static str> {
    if secret.is_empty() {
        return Err("no signing secret is set");
    }
    let header = request
        .header("workos-signature")
        .ok_or("WorkOS-Signature is missing")?;
    let mut timestamp = None;
    let mut signatures = Vec::new();
    for element in header.split(',') {
        match element.trim().split_once('=') {
            Some(("t", t)) => {
                timestamp.get_or_insert(t);
            }
            Some(("v1", signature)) => signatures.push(signature),
            _ => {}
        }
    }
    let timestamp = timestamp.ok_or("WorkOS-Signature has no t= timestamp")?;
    let sent = digits(timestamp)
        .ok_or("the WorkOS-Signature timestamp is not a Unix time in milliseconds")?;
    if signatures.is_empty() {
        return Err("WorkOS-Signature has no v1 signature");
    }
    let mut signed_payload = Vec::with_capacity(timestamp.len() + 1 + request.body.len());
    signed_payload.extend_from_slice(timestamp.as_bytes());
    signed_payload.push(b'.');
    signed_payload.extend_from_slice(&request.body);
    let expected = hmac_sha256_hex(secret.as_bytes(), &signed_payload);
    if !signatures
        .iter()
        .any(|signature| equal(expected.as_bytes(), signature.as_bytes()))
    {
        return Err(
            "WorkOS-Signature has no v1 signature of its timestamp and the body under the signing secret",
        );
    }
    let now = rfc3339_seconds(now)
        .ok_or("the host gave no time to check the WorkOS-Signature timestamp")?;
    if (now * 1000).abs_diff(sent) > TOLERANCE_MS {
        return Err("the WorkOS-Signature timestamp is more than 5 minutes from now");
    }
    Ok(())
}

/// The Unix time of an RFC 3339 date-time such as `2026-12-08T09:59:06Z` or
/// `2026-12-08T10:59:06.123+01:00`, in whole seconds.
pub(crate) fn rfc3339_seconds(text: &str) -> Option<i64> {
    let at = |range: std::ops::Range<usize>| text.get(range).and_then(digits);
    let sep =
        |index: usize, want: &[u8]| text.as_bytes().get(index).is_some_and(|b| want.contains(b));
    if !(sep(4, b"-") && sep(7, b"-") && sep(10, b"Tt ") && sep(13, b":") && sep(16, b":")) {
        return None;
    }
    let (year, month, day) = (at(0..4)?, at(5..7)?, at(8..10)?);
    let (hour, minute, second) = (at(11..13)?, at(14..16)?, at(17..19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut rest = text.get(19..)?;
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction
            .find(|c: char| !c.is_ascii_digit())
            .filter(|&end| end > 0)?;
        rest = &fraction[end..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ => {
            let sign = match rest.get(..1)? {
                "+" => 1,
                "-" => -1,
                _ => return None,
            };
            if rest.len() != 6 || rest.get(3..4)? != ":" {
                return None;
            }
            let (hours, minutes) = (digits(rest.get(1..3)?)?, digits(rest.get(4..6)?)?);
            if hours > 23 || minutes > 59 {
                return None;
            }
            sign * (hours * 3600 + minutes * 60)
        }
    };
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

/// `text` as a number, when it is one to eighteen ASCII digits.
fn digits(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 18 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Days from 1970-01-01 to the proleptic Gregorian date `year-month-day`
/// (Howard Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::{days_from_civil, digits, rfc3339_seconds};

    #[test]
    fn rfc3339_times_are_read() {
        for (text, want) in [
            ("1970-01-01T00:00:00Z", Some(0)),
            ("2023-04-13T21:02:03Z", Some(1_681_419_723)),
            ("2023-04-13t21:02:03z", Some(1_681_419_723)),
            ("2023-04-13 21:02:03Z", Some(1_681_419_723)),
            ("2023-04-13T21:02:03.123456789Z", Some(1_681_419_723)),
            ("2023-04-13T23:32:03+02:30", Some(1_681_419_723)),
            ("2023-04-13T19:02:03-02:00", Some(1_681_419_723)),
            ("2024-02-29T00:00:00Z", Some(1_709_164_800)),
            ("1969-12-31T23:59:59Z", Some(-1)),
            ("", None),
            ("2023-04-13", None),
            ("2023-04-13T21:02:03", None),
            ("2023-04-13T21:02:03.Z", None),
            ("2023-04-13T21:02:03.5", None),
            ("2023-04-13T21:02:03+0200", None),
            ("2023-04-13T21:02:03+02-00", None),
            ("2023-04-13T21:02:03*02:00", None),
            ("2023-04-13T21:02:03+24:00", None),
            ("2023-04-13T21:02:03+02:60", None),
            ("2023-04-13T21:02:03+0x:00", None),
            ("2023/04/13T21:02:03Z", None),
            ("2023-13-13T21:02:03Z", None),
            ("2023-00-13T21:02:03Z", None),
            ("2023-04-32T21:02:03Z", None),
            ("2023-04-00T21:02:03Z", None),
            ("2023-04-13T24:02:03Z", None),
            ("2023-04-13T21:60:03Z", None),
            ("2023-04-13T21:02:61Z", None),
            ("2023-04-1xT21:02:03Z", None),
            ("2023-04-13T21:02:0", None),
            ("2023-04-13T21:02:03é", None),
            ("20é3-04-13T21:02:03Z", None),
        ] {
            assert_eq!(rfc3339_seconds(text), want, "{text}");
        }
    }

    #[test]
    fn unix_times_are_digits_only() {
        assert_eq!(digits("1744578123"), Some(1_744_578_123));
        for text in ["", "-1", "+1", "1.5", " 1", "1234567890123456789"] {
            assert_eq!(digits(text), None, "{text}");
        }
    }

    #[test]
    fn civil_days_count_from_the_epoch() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(1600, 1, 1), -135_140);
    }
}
