//! One JSON value's exact source text, UTF-8 checked.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, Visitor};

/// `serde_json`'s private name for a raw capture; the tests below pin it.
const TOKEN: &str = "$serde_json::private::RawValue";

/// Like `serde_json`'s `RawValue`, which rejects a value holding an object
/// whose first key is [`TOKEN`]. `T` is `&str` for slice input, else `Box<str>`.
#[derive(Debug)]
pub(super) struct RawText<T>(pub(super) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for RawText<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_newtype_struct(TOKEN, RawTextVisitor(PhantomData))
    }
}

struct RawTextVisitor<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for RawTextVisitor<T> {
    type Value = RawText<T>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        if map.next_key::<IgnoredAny>()?.is_none() {
            return Err(A::Error::custom("no captured JSON text"));
        }
        map.next_value().map(RawText)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUES: &str =
        r#"[ {"$serde_json::private::RawValue" : 1, "a":[ 1.0 ,"\u0041"]} ,"é", 7 ,null,[]]"#;
    const EXPECTED: [&str; 5] = [
        r#"{"$serde_json::private::RawValue" : 1, "a":[ 1.0 ,"\u0041"]}"#,
        "\"é\"",
        "7",
        "null",
        "[]",
    ];

    #[test]
    fn slice_input_yields_each_value_verbatim_and_borrowed() {
        let values: Vec<RawText<&str>> = serde_json::from_slice(VALUES.as_bytes()).unwrap();
        assert!(values.iter().map(|v| v.0).eq(EXPECTED));
    }

    #[test]
    fn reader_input_yields_each_value_verbatim() {
        let values: Vec<RawText<Box<str>>> = serde_json::from_reader(VALUES.as_bytes()).unwrap();
        assert!(values.iter().map(|v| &*v.0).eq(EXPECTED));
    }

    #[test]
    fn invalid_utf8_and_malformed_json_are_errors() {
        for bad in [&b"[\"\xff\"]"[..], b"[{\"a\":}]", b"[{\"a\":1]", b"[tru]"] {
            assert!(serde_json::from_slice::<Vec<RawText<&str>>>(bad).is_err());
            assert!(serde_json::from_reader::<_, Vec<RawText<Box<str>>>>(bad).is_err());
        }
    }
}
