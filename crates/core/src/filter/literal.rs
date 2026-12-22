//! Full record parse that treats every object key as plain data.

use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// A `Value` whose object keys are all literal. `Value`'s own `Deserialize`
/// re-parses an object keyed by serde_json's private `RawValue` token.
#[derive(Debug, Clone, PartialEq)]
pub struct LiteralValue(pub Value);

impl<'de> Deserialize<'de> for LiteralValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(LiteralVisitor).map(LiteralValue)
    }
}

struct LiteralVisitor;

impl<'de> Visitor<'de> for LiteralVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some((key, LiteralValue(value))) = m.next_entry::<String, LiteralValue>()? {
            map.insert(key, value);
        }
        Ok(Value::Object(map))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(LiteralValue(value)) = s.next_element()? {
            items.push(value);
        }
        Ok(Value::Array(items))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::LiteralValue;
    use crate::testing::corpus;
    use serde_json::Value;

    #[test]
    fn matches_a_plain_value_parse_on_ordinary_json() {
        let edge_cases = [
            r#"{"a":1,"a":{"b":[null,true,-7,1.5e-7,9007199254740993,1e400]}}"#,
            r#"{"a":[-0.0,18446744073709551616,"\u00e9\n"]}"#,
            r#"{"a":"\ud800"}"#,
            r#"{"\ud800":1}"#,
            r#"{"a":1} x"#,
            r#"{"a":"#,
        ];
        let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
        let full = corpus::full_envelope();
        for json in edge_cases.into_iter().chain([deep.as_str(), full.as_str()]) {
            let plain = serde_json::from_str::<Value>(json).map_err(|e| e.to_string());
            let literal = serde_json::from_str::<LiteralValue>(json)
                .map(|v| v.0)
                .map_err(|e| e.to_string());
            assert_eq!(literal, plain, "{json}");
        }
    }
}
