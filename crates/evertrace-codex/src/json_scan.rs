//! Zero-DOM Serde streaming helpers shared across host session importers.

use std::borrow::Cow;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};

pub fn skip_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<(), A::Error> {
    while seq.next_element::<IgnoredAny>()?.is_some() {}
    Ok(())
}

pub fn skip_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
    while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
    Ok(())
}

/// Generates lenient fallback `Visitor` arms that silently consume/ignore unexpected JSON types.
#[macro_export]
macro_rules! lenient_visitor_fallbacks {
    ($default:expr; non_map) => {
        $crate::lenient_visitor_fallbacks!($default; bool, i64, u64, f64, str, unit, none, seq);
    };
    ($default:expr; non_seq) => {
        $crate::lenient_visitor_fallbacks!($default; bool, i64, u64, f64, str, unit, none, map);
    };
    ($default:expr; non_str) => {
        $crate::lenient_visitor_fallbacks!($default; bool, i64, u64, f64, unit, none, seq, map);
    };
    ($default:expr; non_int) => {
        $crate::lenient_visitor_fallbacks!($default; bool, f64, str, unit, none, seq, map);
    };
    ($default:expr; non_bool) => {
        $crate::lenient_visitor_fallbacks!($default; i64, u64, f64, str, unit, none, seq, map);
    };
    ($default:expr; non_str_or_seq) => {
        $crate::lenient_visitor_fallbacks!($default; bool, i64, u64, f64, unit, none, map);
    };
    ($default:expr; $($kind:ident),+ $(,)?) => {
        $(
            $crate::lenient_visitor_fallbacks!(@arm $default; $kind);
        )+
    };
    (@arm $default:expr; bool) => {
        fn visit_bool<E: ::serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok($default)
        }
    };
    (@arm $default:expr; i64) => {
        fn visit_i64<E: ::serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok($default)
        }
    };
    (@arm $default:expr; u64) => {
        fn visit_u64<E: ::serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok($default)
        }
    };
    (@arm $default:expr; f64) => {
        fn visit_f64<E: ::serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok($default)
        }
    };
    (@arm $default:expr; str) => {
        fn visit_str<E: ::serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Ok($default)
        }
    };
    (@arm $default:expr; unit) => {
        fn visit_unit<E: ::serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok($default)
        }
    };
    (@arm $default:expr; none) => {
        fn visit_none<E: ::serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok($default)
        }
    };
    (@arm $default:expr; seq) => {
        fn visit_seq<A: ::serde::de::SeqAccess<'de>>(
            self,
            seq: A,
        ) -> Result<Self::Value, A::Error> {
            $crate::json_scan::skip_seq(seq)?;
            Ok($default)
        }
    };
    (@arm $default:expr; map) => {
        fn visit_map<A: ::serde::de::MapAccess<'de>>(
            self,
            map: A,
        ) -> Result<Self::Value, A::Error> {
            $crate::json_scan::skip_map(map)?;
            Ok($default)
        }
    };
}

/// Leniently deserializes an optional JSON string, borrowing unescaped strings
/// and silently skipping any non-string JSON value as `None`.
#[derive(Default)]
pub struct LenientOptStr<'de>(pub Option<Cow<'de, str>>);

impl<'de> Deserialize<'de> for LenientOptStr<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = LenientOptStr<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                v: &'de str,
            ) -> Result<Self::Value, E> {
                Ok(LenientOptStr(Some(Cow::Borrowed(v))))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(LenientOptStr(Some(Cow::Owned(v.to_owned()))))
            }
            crate::lenient_visitor_fallbacks!(LenientOptStr(None); non_str);
        }
        deserializer.deserialize_any(V)
    }
}

/// Evaluates a predicate on a JSON string without allocating; non-strings evaluate to `false`.
pub struct LenientStrMatches<F>(pub F);

impl<'de, F: FnOnce(&str) -> bool> DeserializeSeed<'de> for LenientStrMatches<F> {
    type Value = bool;

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        struct V<F>(F);
        impl<'de, F: FnOnce(&str) -> bool> Visitor<'de> for V<F> {
            type Value = bool;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<bool, E> {
                Ok((self.0)(v))
            }
            crate::lenient_visitor_fallbacks!(false; non_str);
        }
        deserializer.deserialize_any(V(self.0))
    }
}

/// Checks whether a JSON value is a non-whitespace string without allocating.
#[derive(Default)]
pub struct LenientHasNonEmptyStr(pub bool);

impl<'de> Deserialize<'de> for LenientHasNonEmptyStr {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        LenientStrMatches(|v: &str| !v.trim().is_empty())
            .deserialize(deserializer)
            .map(LenientHasNonEmptyStr)
    }
}

/// Checks whether a JSON value is a non-empty JSON array without allocating.
#[derive(Default)]
pub struct LenientNonEmptyArray(pub bool);

impl<'de> Deserialize<'de> for LenientNonEmptyArray {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = LenientNonEmptyArray;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let non_empty = seq.next_element::<IgnoredAny>()?.is_some();
                skip_seq(seq)?;
                Ok(LenientNonEmptyArray(non_empty))
            }
            crate::lenient_visitor_fallbacks!(LenientNonEmptyArray(false); non_seq);
        }
        deserializer.deserialize_any(V)
    }
}

/// Leniently deserializes an optional JSON boolean, treating non-booleans as `None`.
#[derive(Default)]
pub struct LenientOptBool(pub Option<bool>);

impl<'de> Deserialize<'de> for LenientOptBool {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = LenientOptBool;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(LenientOptBool(Some(v)))
            }
            crate::lenient_visitor_fallbacks!(LenientOptBool(None); non_bool);
        }
        deserializer.deserialize_any(V)
    }
}

/// Leniently deserializes an optional signed 64-bit integer, skipping non-i64 values as `None`.
#[derive(Default)]
pub struct LenientOptI64(pub Option<i64>);

impl<'de> Deserialize<'de> for LenientOptI64 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = LenientOptI64;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(LenientOptI64(Some(v)))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(LenientOptI64(i64::try_from(v).ok()))
            }
            crate::lenient_visitor_fallbacks!(LenientOptI64(None); non_int);
        }
        deserializer.deserialize_any(V)
    }
}

/// Strict JSON string validator with zero heap allocation.
pub struct JsonStr;

impl<'de> Deserialize<'de> for JsonStr {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = JsonStr;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(JsonStr)
            }
        }
        deserializer.deserialize_str(V)
    }
}

/// Strict JSON string validator checking `!s.trim().is_empty()` with zero heap allocation.
pub struct JsonNonEmptyStrCheck(pub bool);

impl<'de> Deserialize<'de> for JsonNonEmptyStrCheck {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = JsonNonEmptyStrCheck;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(JsonNonEmptyStrCheck(!v.trim().is_empty()))
            }
        }
        deserializer.deserialize_str(V)
    }
}

/// Strict `Vec<T>` validator with zero heap allocation.
pub struct JsonSeqCheck<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonSeqCheck<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = JsonSeqCheck<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a sequence")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<T>()?.is_some() {}
                Ok(JsonSeqCheck(PhantomData))
            }
        }
        deserializer.deserialize_seq(V(PhantomData))
    }
}

/// Extracts a single top-level string field from a JSON object without allocating a DOM tree.
pub fn extract_root_str_field<'de>(bytes: &'de [u8], field: &str) -> Option<Cow<'de, str>> {
    struct Seed<'a>(&'a str);
    impl<'de, 'a> DeserializeSeed<'de> for Seed<'a> {
        type Value = Option<Cow<'de, str>>;
        fn deserialize<D: serde::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            struct V<'a>(&'a str);
            impl<'de, 'a> Visitor<'de> for V<'a> {
                type Value = Option<Cow<'de, str>>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("JSON object")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut found = None;
                    while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                        if key.as_ref() == self.0 {
                            found = map.next_value::<LenientOptStr<'de>>()?.0;
                        } else {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                    Ok(found)
                }
            }
            deserializer.deserialize_map(V(self.0))
        }
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = Seed(field).deserialize(&mut de).ok()?;
    de.end().ok()?;
    value
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsonRawStr {
    Unescaped(usize, usize),
    Escaped(usize, usize),
}

pub fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

pub fn scan_json_str(bytes: &[u8], pos: &mut usize) -> Option<JsonRawStr> {
    if bytes.get(*pos) != Some(&b'"') {
        return None;
    }
    let start = *pos + 1;
    *pos = start;
    let mut has_escape = false;
    while *pos < bytes.len() {
        let Some(rel) = bytes[*pos..].iter().position(|&b| b == b'"' || b == b'\\') else {
            *pos = bytes.len();
            return None;
        };
        *pos += rel;
        if bytes[*pos] == b'\\' {
            has_escape = true;
            *pos += 2;
            if *pos > bytes.len() {
                *pos = bytes.len();
                return None;
            }
            continue;
        }
        let end = *pos;
        *pos += 1;
        return Some(if has_escape {
            JsonRawStr::Escaped(start, end)
        } else {
            JsonRawStr::Unescaped(start, end)
        });
    }
    None
}

pub fn decode_json_str<'a>(bytes: &'a [u8], span: JsonRawStr) -> Option<Cow<'a, str>> {
    match span {
        JsonRawStr::Unescaped(start, end) => std::str::from_utf8(&bytes[start..end])
            .ok()
            .map(Cow::Borrowed),
        JsonRawStr::Escaped(start, end) => {
            serde_json::from_slice::<String>(&bytes[start - 1..end + 1])
                .ok()
                .map(Cow::Owned)
        }
    }
}

pub fn skip_json_value(bytes: &[u8], pos: &mut usize) -> bool {
    let Some(&first) = bytes.get(*pos) else {
        return false;
    };
    match first {
        b'"' => scan_json_str(bytes, pos).is_some(),
        b'{' | b'[' => {
            let mut depth = 0usize;
            while *pos < bytes.len() {
                match bytes[*pos] {
                    b'"' => {
                        if scan_json_str(bytes, pos).is_none() {
                            return false;
                        }
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        *pos += 1;
                    }
                    b'}' | b']' => {
                        *pos += 1;
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return true;
                        }
                    }
                    _ => *pos += 1,
                }
            }
            false
        }
        _ => {
            let start = *pos;
            while *pos < bytes.len()
                && !matches!(bytes[*pos], b',' | b'}' | b']')
                && !bytes[*pos].is_ascii_whitespace()
            {
                *pos += 1;
            }
            *pos > start
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopLevelScanOutcome {
    Closed,
    Stopped,
    Truncated,
    Malformed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopLevelFieldStep {
    Continue,
    Stop,
    Abort,
}

pub fn skip_json_field_value(bytes: &[u8], pos: &mut usize) -> TopLevelFieldStep {
    if skip_json_value(bytes, pos) {
        TopLevelFieldStep::Continue
    } else if *pos >= bytes.len() {
        TopLevelFieldStep::Stop
    } else {
        TopLevelFieldStep::Abort
    }
}

/// Scans top-level `"key": value` entries of a JSON object with comma and colon enforcement.
pub fn scan_top_level_json_object<F>(bytes: &[u8], mut on_field: F) -> TopLevelScanOutcome
where
    F: FnMut(JsonRawStr, &[u8], &mut usize) -> TopLevelFieldStep,
{
    let mut pos = 0usize;
    skip_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return TopLevelScanOutcome::Malformed;
    }
    pos += 1;
    let mut expect_comma = false;
    loop {
        skip_ws(bytes, &mut pos);
        match bytes.get(pos) {
            None => return TopLevelScanOutcome::Truncated,
            Some(b'}') => {
                pos += 1;
                skip_ws(bytes, &mut pos);
                return if pos == bytes.len() {
                    TopLevelScanOutcome::Closed
                } else {
                    TopLevelScanOutcome::Malformed
                };
            }
            Some(b',') if expect_comma => {
                pos += 1;
                skip_ws(bytes, &mut pos);
                if pos >= bytes.len() {
                    return TopLevelScanOutcome::Truncated;
                }
                if bytes[pos] == b'}' {
                    return TopLevelScanOutcome::Malformed;
                }
            }
            _ if expect_comma => return TopLevelScanOutcome::Malformed,
            _ => {}
        }
        let Some(key_span) = scan_json_str(bytes, &mut pos) else {
            return if pos >= bytes.len() {
                TopLevelScanOutcome::Truncated
            } else {
                TopLevelScanOutcome::Malformed
            };
        };
        skip_ws(bytes, &mut pos);
        match bytes.get(pos) {
            None => return TopLevelScanOutcome::Truncated,
            Some(b':') => pos += 1,
            Some(_) => return TopLevelScanOutcome::Malformed,
        }
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            return TopLevelScanOutcome::Truncated;
        }
        match on_field(key_span, bytes, &mut pos) {
            TopLevelFieldStep::Continue => {}
            TopLevelFieldStep::Stop => return TopLevelScanOutcome::Stopped,
            TopLevelFieldStep::Abort => return TopLevelScanOutcome::Malformed,
        }
        expect_comma = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lenient_visitors_handle_scalars_arrays_maps_and_escapes() {
        let s: LenientOptStr<'_> = serde_json::from_slice(br#""hello""#).unwrap();
        assert!(matches!(s.0, Some(Cow::Borrowed("hello"))));

        let esc: LenientOptStr<'_> = serde_json::from_slice(br#""a\nb""#).unwrap();
        assert_eq!(esc.0.as_deref(), Some("a\nb"));

        for raw in [
            b"null".as_slice(),
            b"true",
            b"123",
            b"-5",
            b"1.5",
            b"[1,2]",
            br#"{"a":1}"#,
        ] {
            assert!(
                serde_json::from_slice::<LenientOptStr<'_>>(raw)
                    .unwrap()
                    .0
                    .is_none()
            );
            assert!(
                !serde_json::from_slice::<LenientHasNonEmptyStr>(raw)
                    .unwrap()
                    .0
            );
        }

        assert!(
            serde_json::from_slice::<LenientHasNonEmptyStr>(br#""  ok  ""#)
                .unwrap()
                .0
        );
        assert!(
            !serde_json::from_slice::<LenientHasNonEmptyStr>(br#""   \t\n""#)
                .unwrap()
                .0
        );
        assert!(
            serde_json::from_slice::<LenientNonEmptyArray>(b"[1, 2]")
                .unwrap()
                .0
        );
        assert!(
            !serde_json::from_slice::<LenientNonEmptyArray>(b"[]")
                .unwrap()
                .0
        );
        assert!(
            !serde_json::from_slice::<LenientNonEmptyArray>(b"{}")
                .unwrap()
                .0
        );
        assert_eq!(
            serde_json::from_slice::<LenientOptBool>(b"true").unwrap().0,
            Some(true)
        );
        assert_eq!(
            serde_json::from_slice::<LenientOptBool>(br#""true""#)
                .unwrap()
                .0,
            None
        );
        assert_eq!(
            serde_json::from_slice::<LenientOptI64>(b"1765184400000")
                .unwrap()
                .0,
            Some(1765184400000)
        );
        assert_eq!(
            serde_json::from_slice::<LenientOptI64>(b"-42").unwrap().0,
            Some(-42)
        );
        assert_eq!(
            serde_json::from_slice::<LenientOptI64>(b"1.5").unwrap().0,
            None
        );
        assert!(serde_json::from_slice::<JsonStr>(br#""abc""#).is_ok());
        assert!(serde_json::from_slice::<JsonStr>(b"123").is_err());
        assert!(serde_json::from_slice::<JsonSeqCheck<JsonStr>>(br#"["a","b"]"#).is_ok());
        assert!(serde_json::from_slice::<JsonSeqCheck<JsonStr>>(br#"["a",1]"#).is_err());
    }

    #[test]
    fn extract_root_str_field_borrows_and_rejects_trailing_garbage() {
        let raw = br#"{"skip":{"big":[1,2,3]},"created_at":"2026-12-08T09:00:00Z"}"#;
        let ts = extract_root_str_field(raw, "created_at").unwrap();
        assert!(matches!(ts, Cow::Borrowed("2026-12-08T09:00:00Z")));
        assert_eq!(
            extract_root_str_field(br#"{"created_at":123}"#, "created_at"),
            None
        );
        assert_eq!(
            extract_root_str_field(
                br#"{"created_at":"2026-12-08T09:00:00Z"} extra"#,
                "created_at"
            ),
            None
        );
    }

    #[test]
    fn json_scan_cursor_handles_unescaped_escaped_nested_and_truncated_inputs() {
        let raw =
            br#" { "a" : "plain" , "b" : "esc\n\"x" , "c" : {"k":[1,true,"z"]} , "d" : 42 } "#;
        let mut pos = 0;
        skip_ws(raw, &mut pos);
        assert_eq!(raw[pos], b'{');
        pos += 1;
        skip_ws(raw, &mut pos);
        assert_eq!(
            scan_json_str(raw, &mut pos),
            Some(JsonRawStr::Unescaped(4, 5))
        );
        skip_ws(raw, &mut pos);
        assert_eq!(raw[pos], b':');
        pos += 1;
        skip_ws(raw, &mut pos);
        let span_a = scan_json_str(raw, &mut pos).unwrap();
        assert!(matches!(
            decode_json_str(raw, span_a),
            Some(Cow::Borrowed("plain"))
        ));

        skip_ws(raw, &mut pos);
        assert_eq!(raw[pos], b',');
        pos += 1;
        skip_ws(raw, &mut pos);
        assert!(scan_json_str(raw, &mut pos).is_some());
        skip_ws(raw, &mut pos);
        pos += 1;
        skip_ws(raw, &mut pos);
        let span_b = scan_json_str(raw, &mut pos).unwrap();
        assert!(matches!(span_b, JsonRawStr::Escaped(_, _)));
        assert_eq!(decode_json_str(raw, span_b).as_deref(), Some("esc\n\"x"));

        skip_ws(raw, &mut pos);
        pos += 1;
        skip_ws(raw, &mut pos);
        assert!(scan_json_str(raw, &mut pos).is_some());
        skip_ws(raw, &mut pos);
        pos += 1;
        skip_ws(raw, &mut pos);
        assert!(skip_json_value(raw, &mut pos));

        skip_ws(raw, &mut pos);
        pos += 1;
        skip_ws(raw, &mut pos);
        assert!(scan_json_str(raw, &mut pos).is_some());
        skip_ws(raw, &mut pos);
        pos += 1;
        skip_ws(raw, &mut pos);
        assert!(skip_json_value(raw, &mut pos));

        let mut trunc = 0;
        assert_eq!(scan_json_str(br#""unterminated"#, &mut trunc), None);
        assert_eq!(trunc, br#""unterminated"#.len());
        let mut trunc_obj = 0;
        assert!(!skip_json_value(br#"{"k":"unterminated"#, &mut trunc_obj));

        // Top-level object scanner checks commas, colons, trailing bytes, and truncation.
        let count_keys = |raw: &[u8]| -> (TopLevelScanOutcome, usize) {
            let mut count = 0usize;
            let outcome = scan_top_level_json_object(raw, |_, bytes, pos| {
                count += 1;
                skip_json_field_value(bytes, pos)
            });
            (outcome, count)
        };
        assert_eq!(
            count_keys(br#"{"a":1,"b":"x"}"#),
            (TopLevelScanOutcome::Closed, 2)
        );
        assert_eq!(count_keys(br#"{}"#), (TopLevelScanOutcome::Closed, 0));
        assert_eq!(
            count_keys(br#"{"a":1,"b":"unterminated"#),
            (TopLevelScanOutcome::Stopped, 2)
        );
        assert_eq!(
            count_keys(br#"{"a":1,"#),
            (TopLevelScanOutcome::Truncated, 1)
        );
        assert_eq!(
            count_keys(br#"{"a":1 "b":2}"#),
            (TopLevelScanOutcome::Malformed, 1)
        );
        assert_eq!(
            count_keys(br#"{"a":1,}"#),
            (TopLevelScanOutcome::Malformed, 1)
        );
        assert_eq!(
            count_keys(br#"{"a":1} extra"#),
            (TopLevelScanOutcome::Malformed, 1)
        );
    }
}
