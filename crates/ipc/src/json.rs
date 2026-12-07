//! JSON numbers and free-form values held to the protocol's rules.
//!
//! JavaScript, and JSON parsers modelled on it, read every number as a 64-bit float, so
//! integers beyond 2^53 change value on the way. The protocol therefore allows only
//! integers within ±(2^53 − 1) (`docs/plugins/ipc.md`, section 2): `u64` and `i64`
//! fields use [`u53`], [`opt_u53`] or [`i53`], which refuse larger values in both
//! directions. Free-form values (configuration, stored values, component trees) are
//! [`Json`], which also refuses duplicate object keys, which `serde_json` would
//! otherwise resolve by keeping the last one.

use crate::limits::MAX_JSON_DEPTH;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Number, Value};
use std::fmt;

/// Largest integer every JSON reader represents exactly: 2^53 − 1.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

fn safe_i64(value: i64) -> bool {
    value.unsigned_abs() <= MAX_SAFE_INTEGER
}

/// `serde(with = ...)` for `u64` fields: refuses values above 2^53 − 1.
pub mod u53 {
    use super::*;

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        if *value > MAX_SAFE_INTEGER {
            return Err(serde::ser::Error::custom("integer above 2^53 - 1"));
        }
        serializer.serialize_u64(*value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = u64::deserialize(deserializer)?;
        if value > MAX_SAFE_INTEGER {
            return Err(de::Error::custom("integer above 2^53 - 1"));
        }
        Ok(value)
    }
}

/// `serde(with = ...)` for `Option<u64>` fields: refuses values above 2^53 − 1.
pub mod opt_u53 {
    use super::*;

    pub fn serialize<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(v) => super::u53::serialize(v, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        let value = Option::<u64>::deserialize(deserializer)?;
        if value.is_some_and(|v| v > MAX_SAFE_INTEGER) {
            return Err(de::Error::custom("integer above 2^53 - 1"));
        }
        Ok(value)
    }
}

/// `serde(with = ...)` for `i64` fields: refuses values beyond ±(2^53 − 1).
pub mod i53 {
    use super::*;

    pub fn serialize<S: Serializer>(value: &i64, serializer: S) -> Result<S::Ok, S::Error> {
        if !safe_i64(*value) {
            return Err(serde::ser::Error::custom("integer beyond 2^53 - 1"));
        }
        serializer.serialize_i64(*value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
        let value = i64::deserialize(deserializer)?;
        if !safe_i64(value) {
            return Err(de::Error::custom("integer beyond 2^53 - 1"));
        }
        Ok(value)
    }
}

/// Why a value is not acceptable [`Json`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonError {
    /// Nested deeper than [`MAX_JSON_DEPTH`].
    TooDeep,
    /// A number beyond ±(2^53 − 1), or not finite.
    Number,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooDeep => write!(f, "JSON nested deeper than {MAX_JSON_DEPTH} levels"),
            Self::Number => f.write_str("JSON number beyond 2^53 - 1 or not finite"),
        }
    }
}

impl std::error::Error for JsonError {}

/// A free-form JSON value: no object with a key twice, no number beyond ±(2^53 − 1)
/// (floats included: a large integer written without a fraction reads as a float, and
/// would otherwise pass), at most [`MAX_JSON_DEPTH`] levels deep. Its size is checked
/// where it is used, since each use has its own limit.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Json(Value);

#[cfg(any(test, feature = "ts"))]
impl ts_rs::TS for Json {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(_: &ts_rs::Config) -> String {
        "unknown".to_owned()
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        Self::name(cfg)
    }
}

impl Json {
    /// `value`, or why it breaks the rules. Duplicate keys cannot occur in a [`Value`].
    pub fn new(value: Value) -> Result<Self, JsonError> {
        check(&value, 1)?;
        Ok(Self(value))
    }

    pub fn value(&self) -> &Value {
        &self.0
    }

    pub fn into_value(self) -> Value {
        self.0
    }

    /// Bytes of its compact serialization, the size limits are stated in.
    pub fn serialized_len(&self) -> usize {
        struct Counter(usize);
        impl std::io::Write for Counter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0 += buf.len();
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut counter = Counter(0);
        // Writing a `Value` to a writer that never fails cannot fail.
        match serde_json::to_writer(&mut counter, &self.0) {
            Ok(()) => counter.0,
            Err(_) => usize::MAX,
        }
    }
}

impl Default for Json {
    fn default() -> Self {
        Self(Value::Null)
    }
}

fn number_ok(number: &Number) -> bool {
    if let Some(u) = number.as_u64() {
        u <= MAX_SAFE_INTEGER
    } else if let Some(i) = number.as_i64() {
        safe_i64(i)
    } else {
        number
            .as_f64()
            .is_some_and(|f| f.is_finite() && f.abs() <= MAX_SAFE_INTEGER as f64)
    }
}

fn check(value: &Value, depth: usize) -> Result<(), JsonError> {
    match value {
        Value::Number(n) if !number_ok(n) => Err(JsonError::Number),
        Value::Array(items) => {
            if depth > MAX_JSON_DEPTH {
                return Err(JsonError::TooDeep);
            }
            items.iter().try_for_each(|v| check(v, depth + 1))
        }
        Value::Object(map) => {
            if depth > MAX_JSON_DEPTH {
                return Err(JsonError::TooDeep);
            }
            map.values().try_for_each(|v| check(v, depth + 1))
        }
        _ => Ok(()),
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Seed { depth: 1 }.deserialize(deserializer).map(Json)
    }
}

/// Builds a [`Value`] while it is read, refusing what [`Json`] refuses as soon as it
/// appears.
#[derive(Clone, Copy)]
struct Seed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for Seed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        if !safe_i64(v) {
            return Err(E::custom(JsonError::Number));
        }
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        if v > MAX_SAFE_INTEGER {
            return Err(E::custom(JsonError::Number));
        }
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        if !v.is_finite() || v.abs() > MAX_SAFE_INTEGER as f64 {
            return Err(E::custom(JsonError::Number));
        }
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom(JsonError::Number))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        self.deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        if self.depth > MAX_JSON_DEPTH {
            return Err(de::Error::custom(JsonError::TooDeep));
        }
        let inner = Seed {
            depth: self.depth + 1,
        };
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(inner)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        if self.depth > MAX_JSON_DEPTH {
            return Err(de::Error::custom(JsonError::TooDeep));
        }
        let inner = Seed {
            depth: self.depth + 1,
        };
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(de::Error::custom("duplicate key in a JSON object"));
            }
            let value = map.next_value_seed(inner)?;
            out.insert(key, value);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Json, serde_json::Error> {
        serde_json::from_str(text)
    }

    #[test]
    fn integers_are_accepted_up_to_two_to_the_53_and_refused_past_it() {
        assert!(parse("9007199254740991").is_ok());
        assert!(parse("-9007199254740991").is_ok());
        assert!(parse("9007199254740992").is_err());
        assert!(parse("-9007199254740992").is_err());
        assert!(parse("18446744073709551615").is_err());
        // Beyond u64, serde_json reads a float; it is refused all the same.
        assert!(parse("100000000000000000000000").is_err());
        assert!(parse("1e300").is_err());
        assert!(parse("1.5").is_ok());
    }

    #[test]
    fn duplicate_keys_are_refused_at_every_depth() {
        assert!(parse(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse(r#"{"x":[{"a":1,"b":{"c":1,"c":1}}]}"#).is_err());
        assert!(parse(r#"{"a":1,"b":2}"#).is_ok());
    }

    #[test]
    fn nesting_is_allowed_to_the_limit_and_refused_past_it() {
        let nest = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(parse(&nest(MAX_JSON_DEPTH)).is_ok());
        assert!(parse(&nest(MAX_JSON_DEPTH + 1)).is_err());
        let objects = |n: usize| format!("{}1{}", r#"{"a":"#.repeat(n), "}".repeat(n));
        assert!(parse(&objects(MAX_JSON_DEPTH)).is_ok());
        assert!(parse(&objects(MAX_JSON_DEPTH + 1)).is_err());
    }

    #[test]
    fn values_built_in_rust_follow_the_same_rules() {
        assert_eq!(
            Json::new(serde_json::json!({ "a": [1u64 << 53] })),
            Err(JsonError::Number)
        );
        let mut deep = Value::Null;
        for _ in 0..=MAX_JSON_DEPTH {
            deep = Value::Array(vec![deep]);
        }
        assert_eq!(Json::new(deep), Err(JsonError::TooDeep));
        assert!(Json::new(serde_json::json!({ "a": [1, "b", null, 2.5] })).is_ok());
    }

    #[test]
    fn serialized_length_is_the_compact_form() {
        let json = parse(r#"{ "a" : [ 1 , 2 ] }"#).unwrap();
        assert_eq!(json.serialized_len(), r#"{"a":[1,2]}"#.len());
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct Fields {
        #[serde(with = "u53")]
        a: u64,
        #[serde(with = "i53")]
        b: i64,
        #[serde(with = "opt_u53")]
        c: Option<u64>,
    }

    #[test]
    fn integer_fields_are_held_to_53_bits_both_ways() {
        let max = MAX_SAFE_INTEGER;
        let ok = format!(r#"{{"a":{max},"b":-{max},"c":{max}}}"#);
        assert!(serde_json::from_str::<Fields>(&ok).is_ok());
        for bad in [
            format!(r#"{{"a":{},"b":0,"c":null}}"#, max + 1),
            format!(r#"{{"a":0,"b":-{},"c":null}}"#, max + 1),
            format!(r#"{{"a":0,"b":{},"c":null}}"#, max + 1),
            format!(r#"{{"a":0,"b":0,"c":{}}}"#, max + 1),
        ] {
            assert!(serde_json::from_str::<Fields>(&bad).is_err(), "{bad}");
        }
        let big = Fields {
            a: max + 1,
            b: 0,
            c: None,
        };
        assert!(serde_json::to_string(&big).is_err());
        let small = Fields {
            a: 0,
            b: i64::MIN,
            c: None,
        };
        assert!(serde_json::to_string(&small).is_err());
    }
}
