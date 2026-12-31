// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Whether a request came from Stytch, whose webhooks Svix sends and signs
//! (<https://stytch.com/docs/resources/workspace-management/webhooks>,
//! <https://docs.svix.com/receiving/verifying-payloads/how-manual>).
//!
//! `svix-signature` is a space-separated list of `v1,` and the base64
//! HMAC-SHA256 of `{svix-id}.{svix-timestamp}.{raw body}`, any one of
//! which may match: while a secret rotates, Svix signs with the old one and
//! the new one. The key is the endpoint's signing secret, `whsec_` and
//! base64: the bytes the base64 decodes to. `svix-timestamp` (Unix seconds)
//! must be within [`TOLERANCE`] of the host's time, against replays: five
//! minutes, what Svix's libraries take.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use mesher_intake_sdk::{Request, equal};
use sha2::Sha256;

/// How far `svix-timestamp` may be from the host's time, in seconds.
pub(crate) const TOLERANCE: u64 = 5 * 60;

/// What a signing secret starts with.
const SECRET_PREFIX: &str = "whsec_";

/// The HMAC key of a signing secret: `whsec_` and base64, or the base64
/// alone.
fn key(secret: &str) -> Result<Vec<u8>, &'static str> {
    let encoded = secret.strip_prefix(SECRET_PREFIX).unwrap_or(secret);
    let key = STANDARD
        .decode(encoded)
        .map_err(|_| "the signing secret is not whsec_ and base64")?;
    if key.is_empty() {
        return Err("the signing secret is empty");
    }
    Ok(key)
}

/// The Svix header `name` of `request`: `svix-<name>`, or `webhook-<name>`,
/// the name the Standard Webhooks specification gives it.
pub(crate) fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    ["svix", "webhook"]
        .iter()
        .find_map(|prefix| request.header(&format!("{prefix}-{name}")))
}

/// `Ok` when `request` is signed with `secret` the way Stytch signs at
/// `now` (RFC 3339), else why not.
pub(crate) fn check(secret: &str, request: &Request, now: &str) -> Result<(), &'static str> {
    let key = key(secret)?;
    let signatures = header(request, "signature").ok_or("svix-signature is missing")?;
    let id = header(request, "id").ok_or("svix-id is missing")?;
    let timestamp = header(request, "timestamp").ok_or("svix-timestamp is missing")?;
    let sent = digits(timestamp).ok_or("svix-timestamp is not a Unix time")?;
    let now = rfc3339_seconds(now).ok_or("the host gave no time to check svix-timestamp")?;
    if now.abs_diff(sent) > TOLERANCE {
        return Err("svix-timestamp is more than 5 minutes from now");
    }
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(&key).expect("HMAC takes a key of any length");
    for part in [
        id.as_bytes(),
        b".",
        timestamp.as_bytes(),
        b".",
        &request.body,
    ] {
        mac.update(part);
    }
    let expected = format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()));
    if signatures
        .split(' ')
        .any(|signature| equal(signature.as_bytes(), expected.as_bytes()))
    {
        Ok(())
    } else {
        Err("svix-signature does not match the signing secret")
    }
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
    use super::{days_from_civil, digits, key, rfc3339_seconds};

    #[test]
    fn a_secret_is_base64_with_or_without_whsec() {
        assert_eq!(key("whsec_aGk="), Ok(b"hi".to_vec()));
        assert_eq!(key("aGk="), Ok(b"hi".to_vec()));
        assert_eq!(
            key("whsec_not base64!"),
            Err("the signing secret is not whsec_ and base64")
        );
        assert_eq!(
            key("plain-secret"),
            Err("the signing secret is not whsec_ and base64")
        );
        assert_eq!(key(""), Err("the signing secret is empty"));
        assert_eq!(key("whsec_"), Err("the signing secret is empty"));
    }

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
