//! Timestamp normalization at the native session-record format boundary.

use evertrace_domain::evidence::EventTimeProvenance;

use crate::json_scan::extract_root_str_field;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParsedSourceTimestamp {
    pub timestamp_us: i64,
    pub provenance: EventTimeProvenance,
}

pub fn source_timestamp_us(value: &str) -> Option<i64> {
    parse_source_timestamp(value).map(|value| value.timestamp_us)
}

#[inline]
fn ascii_digit2(bytes: &[u8], offset: usize) -> Option<i64> {
    let a = bytes.get(offset)?.wrapping_sub(b'0');
    let b = bytes.get(offset + 1)?.wrapping_sub(b'0');
    (a < 10 && b < 10).then(|| i64::from(a) * 10 + i64::from(b))
}

#[inline]
fn ascii_digit4(bytes: &[u8], offset: usize) -> Option<i64> {
    Some(ascii_digit2(bytes, offset)? * 100 + ascii_digit2(bytes, offset + 2)?)
}

/// Normalizes a non-negative epoch-millisecond timestamp into `ParsedSourceTimestamp`.
pub fn parse_epoch_millis_timestamp(ms: i64) -> Option<ParsedSourceTimestamp> {
    let timestamp_us = ms.checked_mul(1_000)?;
    (timestamp_us >= 0).then_some(ParsedSourceTimestamp {
        timestamp_us,
        provenance: EventTimeProvenance::SourceTimestamp {
            utc_offset_seconds: 0,
            precision_us: 1_000,
            uncertainty_us: None,
        },
    })
}

/// The format supplies an offset and representation precision, not clock accuracy.
pub fn parse_source_timestamp(value: &str) -> Option<ParsedSourceTimestamp> {
    let bytes = value.as_bytes();
    if !value.is_ascii() || !(20..=32).contains(&bytes.len()) {
        return None;
    }
    let (local_end, offset_seconds) = if bytes[bytes.len() - 1] == b'Z' {
        (bytes.len() - 1, 0_i32)
    } else {
        let split = bytes.len().checked_sub(6)?;
        let offset = bytes.get(split..)?;
        let sign = match offset[0] {
            b'+' => 1_i32,
            b'-' if offset != b"-00:00" => -1_i32,
            _ => return None,
        };
        if offset[3] != b':' {
            return None;
        }
        let hour = i32::try_from(ascii_digit2(offset, 1)?).ok()?;
        let minute = i32::try_from(ascii_digit2(offset, 4)?).ok()?;
        if !(0..24).contains(&hour) || !(0..60).contains(&minute) {
            return None;
        }
        (split, sign * (hour * 3600 + minute * 60))
    };
    let local = &bytes[..local_end];
    if local.len() < 19
        || local[4] != b'-'
        || local[7] != b'-'
        || local[10] != b'T'
        || local[13] != b':'
        || local[16] != b':'
    {
        return None;
    }
    let frac = if local.len() == 19 {
        &[][..]
    } else if local[19] == b'.' && (21..=26).contains(&local.len()) {
        &local[20..]
    } else {
        return None;
    };
    let year = ascii_digit4(local, 0)?;
    let month = ascii_digit2(local, 5)?;
    let day = ascii_digit2(local, 8)?;
    let hour = ascii_digit2(local, 11)?;
    let minute = ascii_digit2(local, 14)?;
    let second = ascii_digit2(local, 17)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let months = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > months[usize::try_from(month - 1).ok()?]
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..60).contains(&second)
    {
        return None;
    }
    let mut micros = 0_i64;
    for &byte in frac {
        let d = byte.wrapping_sub(b'0');
        if d >= 10 {
            return None;
        }
        micros = micros * 10 + i64::from(d);
    }
    let precision_us = 10_u32.pow(u32::try_from(6 - frac.len()).ok()?);
    micros *= i64::from(precision_us);
    let leap_days = |year: i64| year / 4 - year / 100 + year / 400;
    let days = 365 * (year - 1970) + leap_days(year - 1) - leap_days(1969)
        + months[..usize::try_from(month - 1).ok()?]
            .iter()
            .sum::<i64>()
        + day
        - 1;
    let timestamp_us = ((days * 24 + hour) * 3600 + minute * 60 + second) * 1_000_000 + micros
        - i64::from(offset_seconds) * 1_000_000;
    (timestamp_us >= 0).then_some(ParsedSourceTimestamp {
        timestamp_us,
        provenance: EventTimeProvenance::SourceTimestamp {
            utc_offset_seconds: offset_seconds,
            precision_us,
            uncertainty_us: None,
        },
    })
}

/// Reads a fixed top-level RFC3339 timestamp field from a JSONL record without building a DOM.
pub fn record_source_timestamp_field(bytes: &[u8], field: &str) -> Option<ParsedSourceTimestamp> {
    let raw = extract_root_str_field(bytes, field)?;
    parse_source_timestamp(raw.as_ref())
}

/// Read only the fixed timestamp field, never an event time inferred from prose.
pub fn record_source_timestamp(bytes: &[u8]) -> Option<ParsedSourceTimestamp> {
    record_source_timestamp_field(bytes, "timestamp")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_timestamp_parses_utc_offsets_fractions_and_rejects_invalid() {
        let utc = parse_source_timestamp("2026-12-08T09:00:00Z").unwrap();
        assert_eq!(utc.timestamp_us, 1_796_720_400_000_000);
        assert_eq!(
            utc.provenance,
            EventTimeProvenance::SourceTimestamp {
                utc_offset_seconds: 0,
                precision_us: 1_000_000,
                uncertainty_us: None,
            }
        );

        let ms = parse_source_timestamp("2026-12-08T09:00:00.125+02:00").unwrap();
        assert_eq!(ms.timestamp_us, 1_796_720_400_125_000 - 7_200_000_000);
        assert_eq!(
            ms.provenance,
            EventTimeProvenance::SourceTimestamp {
                utc_offset_seconds: 7_200,
                precision_us: 1_000,
                uncertainty_us: None,
            }
        );

        assert!(parse_source_timestamp("2024-02-29T00:00:00Z").is_some());
        assert!(parse_source_timestamp("2025-02-29T00:00:00Z").is_none());
        assert!(parse_source_timestamp("2026-12-08T09:00:00-00:00").is_none());
        assert!(parse_source_timestamp("2026-12-08T09:00:00.Z").is_none());
        assert!(parse_source_timestamp("2026-12-08T09:00:00.1234567Z").is_none());
        assert!(parse_source_timestamp("1969-12-31T23:59:59Z").is_none());

        assert_eq!(
            parse_epoch_millis_timestamp(1_796_720_400_125).unwrap(),
            ParsedSourceTimestamp {
                timestamp_us: 1_796_720_400_125_000,
                provenance: EventTimeProvenance::SourceTimestamp {
                    utc_offset_seconds: 0,
                    precision_us: 1_000,
                    uncertainty_us: None,
                },
            }
        );
        assert!(parse_epoch_millis_timestamp(-1).is_none());
        assert!(parse_epoch_millis_timestamp(i64::MAX).is_none());
    }

    #[test]
    fn record_source_timestamp_field_handles_codex_and_agy_keys() {
        let codex =
            br#"{"timestamp":"2026-12-08T09:00:00.5Z","type":"event_msg","payload":{"big":1}}"#;
        assert_eq!(
            record_source_timestamp(codex).unwrap().timestamp_us,
            1_796_720_400_500_000
        );
        assert!(record_source_timestamp(br#"{"timestamp":123}"#).is_none());

        let agy = br#"{"created_at":"2026-12-08T09:00:00Z","type":"USER_INPUT"}"#;
        assert_eq!(
            record_source_timestamp_field(agy, "created_at")
                .unwrap()
                .timestamp_us,
            1_796_720_400_000_000
        );
    }
}
