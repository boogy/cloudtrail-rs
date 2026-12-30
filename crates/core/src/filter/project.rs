//! Projected parsing: read only the fields the ruleset references, skipping
//! every other subtree — the bulky `requestParameters`/`responseElements` a
//! rule never touches. ~1.3x cheaper end-to-end than parse-then-evaluate on
//! the corpus; `crates/core/benches/filter.rs` is the measurement.
//!
//! Correctness rule: this must agree with `path::visit_values` on a fully
//! parsed `Value` for every (record, path) pair, enforced by differential
//! test — a divergence silently changes which records are dropped.

use crate::filter::path::{Path, Segment};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Default)]
pub(crate) struct Node {
    pub(crate) keys: BTreeMap<String, Node>,
    /// Fixed array subscripts kept as `(index, child)` pairs rather than a
    /// map: rulesets touch only a handful of indices per array.
    pub(crate) indices: Vec<(usize, Node)>,
    pub(crate) terminals: Vec<usize>,
    /// Every path id whose terminal lives anywhere in this node's subtree.
    /// Lets a parent null a whole subtree in one flat loop before
    /// re-dispatching into a duplicate key, instead of walking the trie.
    pub(crate) subtree_terminals: Vec<usize>,
}

/// The set of field paths a ruleset references, arranged as a trie so one
/// pass over the JSON can fill them all.
pub(crate) struct Projection {
    pub(crate) root: Node,
    len: usize,
}

impl Projection {
    /// Build the trie. Path id `i` is `paths[i]`. A `[*]` path has no single
    /// value: use [`match_scalars`].
    pub(crate) fn build(paths: &[Path]) -> Projection {
        let mut root = Node::default();
        for (id, path) in paths.iter().enumerate() {
            let mut node = &mut root;
            node.subtree_terminals.push(id);
            for segment in &path.segments {
                node = match segment {
                    Segment::Key(k) => node.keys.entry(k.clone()).or_default(),
                    Segment::Index(i) => {
                        let pos = node.indices.iter().position(|(n, _)| n == i);
                        match pos {
                            Some(p) => &mut node.indices[p].1,
                            None => {
                                node.indices.push((*i, Node::default()));
                                &mut node.indices.last_mut().expect("just pushed").1
                            }
                        }
                    }
                    Segment::Wildcard => unreachable!("`[*]` paths are not projected"),
                };
                node.subtree_terminals.push(id);
            }
            node.terminals.push(id);
        }
        Projection {
            root,
            len: paths.len(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }
}

/// Walk `json` once against `projection`, capturing only the scalars its paths
/// name. Returns one slot per path id.
///
/// Errors exactly when `serde_json::from_str::<LiteralValue>` would: a skipped subtree
/// is walked and discarded via [`Skip`], which decodes string escapes rather
/// than skipping past them structurally the way `IgnoredAny` does.
pub(crate) fn project<'a>(
    json: &'a str,
    projection: &Projection,
) -> Result<Vec<Option<Cow<'a, str>>>, serde_json::Error> {
    let mut out: Vec<Option<Cow<'a, str>>> = vec![None; projection.len()];
    let mut de = serde_json::Deserializer::from_str(json);
    LevelSeed {
        node: &projection.root,
        out: &mut out,
    }
    .deserialize(&mut de)?;
    de.end()?;
    Ok(out)
}

/// `deserialize_str` decodes escapes the same way `next_key::<String>()` does,
/// so malformed keys still error identically — only the `.to_owned()` is skipped.
struct KeyLookup<'a> {
    keys: &'a BTreeMap<String, Node>,
}

impl<'de, 'a> DeserializeSeed<'de> for KeyLookup<'a> {
    type Value = Option<&'a Node>;

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de, 'a> Visitor<'de> for KeyLookup<'a> {
    type Value = Option<&'a Node>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(self.keys.get(v))
    }
    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
        Ok(self.keys.get(v))
    }
}

/// Walks one JSON value against one trie node.
struct LevelSeed<'a, 'de> {
    node: &'a Node,
    out: &'a mut Vec<Option<Cow<'de, str>>>,
}

impl<'de> LevelSeed<'_, 'de> {
    fn capture_terminals(&mut self, value: Option<Cow<'de, str>>) {
        match self.node.terminals.split_first() {
            None => {}
            Some((&first, rest)) => {
                for &id in rest {
                    self.out[id] = value.clone();
                }
                self.out[first] = value;
            }
        }
    }
}

impl<'de, 'a> DeserializeSeed<'de> for LevelSeed<'a, 'de> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de, 'a> Visitor<'de> for LevelSeed<'a, 'de> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<(), A::Error> {
        while let Some(found) = m.next_key_seed(KeyLookup {
            keys: &self.node.keys,
        })? {
            match found {
                None => {
                    m.next_value_seed(Skip)?;
                }
                Some(child) => {
                    // Last-wins: an earlier occurrence may have filled slots
                    // anywhere in `child`'s subtree, so null the whole subtree
                    // before re-dispatching or its stale values survive.
                    for &id in &child.subtree_terminals {
                        self.out[id] = None;
                    }
                    m.next_value_seed(LevelSeed {
                        node: child,
                        out: &mut *self.out,
                    })?;
                }
            }
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<(), A::Error> {
        let LevelSeed { node, out } = self;
        if node.indices.is_empty() {
            while s.next_element_seed(Skip)?.is_some() {}
            return Ok(());
        }
        let mut position = 0usize;
        loop {
            let consumed = match node.indices.iter().find(|(i, _)| *i == position) {
                Some((_, child)) => s
                    .next_element_seed(LevelSeed {
                        node: child,
                        out: &mut *out,
                    })?
                    .is_some(),
                None => s.next_element_seed(Skip)?.is_some(),
            };
            if !consumed {
                return Ok(());
            }
            position += 1;
        }
    }

    fn visit_str<E>(mut self, v: &str) -> Result<(), E> {
        self.capture_terminals(Some(Cow::Owned(v.to_string())));
        Ok(())
    }
    /// The escape-free case: the scalar is a slice of the record itself.
    fn visit_borrowed_str<E>(mut self, v: &'de str) -> Result<(), E> {
        self.capture_terminals(Some(Cow::Borrowed(v)));
        Ok(())
    }
    fn visit_string<E>(mut self, v: String) -> Result<(), E> {
        self.capture_terminals(Some(Cow::Owned(v)));
        Ok(())
    }
    fn visit_bool<E>(mut self, v: bool) -> Result<(), E> {
        self.capture_terminals(Some(Cow::Borrowed(if v { "true" } else { "false" })));
        Ok(())
    }
    fn visit_i64<E>(mut self, v: i64) -> Result<(), E> {
        self.capture_terminals(Some(Cow::Owned(v.to_string())));
        Ok(())
    }
    fn visit_u64<E>(mut self, v: u64) -> Result<(), E> {
        self.capture_terminals(Some(Cow::Owned(v.to_string())));
        Ok(())
    }
    fn visit_f64<E>(mut self, v: f64) -> Result<(), E> {
        // `f64::to_string()` disagrees with `Number`'s Display on float-lexed
        // literals (`1.0` -> "1"); go through `Number` to match `path::walk`.
        // `from_f64` is `None` only for NaN/infinity, which JSON cannot express.
        self.capture_terminals(serde_json::Number::from_f64(v).map(|n| Cow::Owned(n.to_string())));
        Ok(())
    }
    // `null` and a bare `visit_none` both yield nothing, as in `path::walk`:
    // the caller already nulled this node's whole subtree before dispatching.
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }
}

/// For each of `count` tests, whether any scalar `path` resolves to in `json`
/// passes it. `json` must already have been validated by [`project`].
pub(crate) fn match_scalars(
    json: &str,
    path: &Path,
    count: usize,
    test: &dyn Fn(usize, &str) -> bool,
) -> Result<Vec<bool>, serde_json::Error> {
    let mut hits = Hits {
        test,
        passed: vec![false; count],
        order: Vec::new(),
    };
    PathSeed {
        segments: &path.segments,
        hits: &mut hits,
    }
    .deserialize(&mut serde_json::Deserializer::from_str(json))?;
    Ok(hits.passed)
}

/// The tests passed so far, in the order they passed, so that a repeated key
/// can undo what its shadowed value contributed.
struct Hits<'a> {
    test: &'a dyn Fn(usize, &str) -> bool,
    passed: Vec<bool>,
    order: Vec<usize>,
}

impl Hits<'_> {
    fn mark(&self) -> usize {
        self.order.len()
    }
    fn reset(&mut self, mark: usize) {
        for i in self.order.drain(mark..) {
            self.passed[i] = false;
        }
    }
    fn push(&mut self, value: &str) {
        for (i, passed) in self.passed.iter_mut().enumerate() {
            if !*passed && (self.test)(i, value) {
                *passed = true;
                self.order.push(i);
            }
        }
    }
    /// Whether later array elements cannot change the result.
    fn done(&self) -> bool {
        self.order.len() == self.passed.len()
    }
}

/// Matches an object key against one name.
struct KeyIs<'a>(&'a str);

impl<'de> DeserializeSeed<'de> for KeyIs<'_> {
    type Value = bool;

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for KeyIs<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_str<E>(self, v: &str) -> Result<bool, E> {
        Ok(v == self.0)
    }
}

/// Walks one JSON value along the remaining `segments` of a path.
struct PathSeed<'a, 'h> {
    segments: &'a [Segment],
    hits: &'a mut Hits<'h>,
}

impl PathSeed<'_, '_> {
    fn display(self, value: impl fmt::Display) {
        if self.segments.is_empty() {
            self.hits.push(&value.to_string());
        }
    }
}

impl<'de> DeserializeSeed<'de> for PathSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for PathSeed<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<(), A::Error> {
        let Some((Segment::Key(name), segments)) = self.segments.split_first() else {
            while m.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            return Ok(());
        };
        let mark = self.hits.mark();
        while let Some(found) = m.next_key_seed(KeyIs(name))? {
            if found {
                self.hits.reset(mark);
                m.next_value_seed(PathSeed {
                    segments,
                    hits: &mut *self.hits,
                })?;
            } else {
                m.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<(), A::Error> {
        let (wanted, segments) = match self.segments.split_first() {
            Some((Segment::Index(i), rest)) => (Some(*i), rest),
            Some((Segment::Wildcard, rest)) => (None, rest),
            _ => {
                while s.next_element::<IgnoredAny>()?.is_some() {}
                return Ok(());
            }
        };
        let mut position = 0usize;
        loop {
            let skip = self.hits.done() || wanted.is_some_and(|i| i != position);
            let consumed = if skip {
                s.next_element::<IgnoredAny>()?.is_some()
            } else {
                s.next_element_seed(PathSeed {
                    segments,
                    hits: &mut *self.hits,
                })?
                .is_some()
            };
            if !consumed {
                return Ok(());
            }
            position += 1;
        }
    }

    fn visit_str<E>(self, v: &str) -> Result<(), E> {
        if self.segments.is_empty() {
            self.hits.push(v);
        }
        Ok(())
    }
    fn visit_bool<E>(self, v: bool) -> Result<(), E> {
        self.display(v);
        Ok(())
    }
    fn visit_i64<E>(self, v: i64) -> Result<(), E> {
        self.display(v);
        Ok(())
    }
    fn visit_u64<E>(self, v: u64) -> Result<(), E> {
        self.display(v);
        Ok(())
    }
    fn visit_f64<E>(self, v: f64) -> Result<(), E> {
        // Through `Number`, as in `LevelSeed::visit_f64`.
        if let Some(n) = serde_json::Number::from_f64(v) {
            self.display(n);
        }
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
}

/// Consumes and discards one JSON value in a subtree the projection does not
/// name — but, unlike `serde::de::IgnoredAny`, still *validates* it.
///
/// `IgnoredAny` scans past a value without decoding string content, so a lone
/// UTF-16 surrogate half in a `\uXXXX` escape silently passes where a full
/// parse rejects it. `Skip` drives `deserialize_any` instead, the same entry
/// point `serde_json::Value` uses, and recurses into itself for nested
/// subtrees.
struct Skip;

impl<'de> DeserializeSeed<'de> for Skip {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

/// See `KeyLookup`.
struct DiscardKey;

impl<'de> DeserializeSeed<'de> for DiscardKey {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for DiscardKey {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_str<E>(self, _v: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_borrowed_str<E>(self, _v: &'de str) -> Result<(), E> {
        Ok(())
    }
}

impl<'de> Visitor<'de> for Skip {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<(), A::Error> {
        while m.next_key_seed(DiscardKey)?.is_some() {
            m.next_value_seed(Skip)?;
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<(), A::Error> {
        while s.next_element_seed(Skip)?.is_some() {}
        Ok(())
    }

    fn visit_str<E>(self, _v: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_string<E>(self, _v: String) -> Result<(), E> {
        Ok(())
    }
    fn visit_bool<E>(self, _v: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _v: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _v: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _v: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::literal::LiteralValue;
    use crate::filter::path::parse_path;
    use crate::filter::path::visit_values;
    use serde_json::Value;

    fn paths(specs: &[&str]) -> Vec<Path> {
        specs
            .iter()
            .map(|s| parse_path(s).expect("must parse"))
            .collect()
    }

    fn first_value(v: &Value, path: &Path) -> Option<String> {
        let mut out = None;
        visit_values(v, path, &mut |value| {
            out = Some(value.into_owned());
            true
        });
        out
    }

    /// The property that makes projection safe: for every (record, path), the
    /// projected value equals what the fully-parsed `Value` resolves to.
    #[test]
    fn projection_agrees_with_visit_values() {
        let specs = [
            "eventName",
            "eventSource",
            "readOnly",
            "errorCode",
            "userIdentity.type",
            "userIdentity.sessionContext.sessionIssuer.arn",
            "requestParameters.roleArn",
            "missing.entirely",
        ];
        let p = paths(&specs);
        let proj = Projection::build(&p);

        let records = [
            r#"{"eventName":"Decrypt","eventSource":"kms.amazonaws.com","readOnly":true}"#,
            r#"{"userIdentity":{"type":"AssumedRole","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::1:role/R"}}},"eventName":"X"}"#,
            r#"{"eventName":"Y","requestParameters":{"roleArn":"arn:x","extra":{"deep":[1,2,3]}},"responseElements":null}"#,
            r#"{"errorCode":"AccessDenied","readOnly":false,"userIdentity":{"type":null}}"#,
            r#"{"eventName":{"not":"a scalar"},"eventSource":[1,2]}"#,
        ];

        for record in records {
            let value: Value = serde_json::from_str(record).expect("test record must parse");
            let projected = project(record, &proj).expect("must project");
            for (id, path) in p.iter().enumerate() {
                assert_eq!(
                    projected[id].as_deref(),
                    first_value(&value, path).as_deref(),
                    "path {:?} diverged on record {record}",
                    specs[id]
                );
            }
        }
    }

    /// Projection must follow `Value`'s last-wins, not a derived struct's
    /// `duplicate field` error, or a record that drops today would be kept.
    #[test]
    fn duplicate_keys_take_the_last_value() {
        let p = paths(&["eventName"]);
        let proj = Projection::build(&p);
        let json = r#"{"eventName":"first","eventName":"second"}"#;
        let value: Value = serde_json::from_str(json).expect("serde_json accepts duplicates");
        assert_eq!(value["eventName"], "second", "baseline: Value is last-wins");
        assert_eq!(
            project(json, &proj).expect("must project")[0].as_deref(),
            Some("second")
        );
    }

    #[test]
    fn malformed_json_in_skipped_subtrees_still_errors() {
        let p = paths(&["eventName"]);
        let proj = Projection::build(&p);
        let cases = [
            (r#"{"eventName":"A","other":{"a":[1,2,3]}}"#, true),
            (r#"{"eventName":"A","other":{"a":[1,2,3,]}}"#, false),
            (r#"{"eventName":"A","other":{a:1}}"#, false),
            (r#"{"eventName":"A","other":{"a":[1,2}"#, false),
            (r#"{"eventName":"A","other":{"a":NaN}}"#, false),
            (r#"{"eventName":"A","other":{"a":1}"#, false),
        ];
        for (json, should_parse) in cases {
            let full_ok = serde_json::from_str::<Value>(json).is_ok();
            let projected_ok = project(json, &proj).is_ok();
            assert_eq!(full_ok, should_parse, "baseline wrong for {json}");
            assert_eq!(
                projected_ok, full_ok,
                "projection disagreed with full parse on {json}"
            );
        }
    }

    #[test]
    fn shares_common_prefixes() {
        let p = paths(&["userIdentity.type", "userIdentity.accountId", "eventName"]);
        let proj = Projection::build(&p);
        assert_eq!(proj.len(), 3);
        assert_eq!(proj.root.keys.len(), 2, "userIdentity and eventName");
        let ui = proj.root.keys.get("userIdentity").expect("present");
        assert_eq!(ui.keys.len(), 2, "type and accountId share the prefix");
        assert_eq!(
            proj.root.keys.get("eventName").expect("present").terminals,
            vec![2]
        );
    }

    /// Regression for the specific literals `testing::corpus` carries
    /// deliberately (see its module doc).
    #[test]
    fn numeric_agreement_with_visit_values() {
        let specs = ["value"];
        let p = paths(&specs);
        let proj = Projection::build(&p);

        let records = [
            r#"{"value":1.0}"#,
            r#"{"value":1.5e-7}"#,
            r#"{"value":-0.0}"#,
            r#"{"value":9007199254740993}"#,
            r#"{"value":42}"#,
        ];

        for record in records {
            let value: Value = serde_json::from_str(record).expect("test record must parse");
            let projected = project(record, &proj).expect("must project");
            assert_eq!(
                projected[0].as_deref(),
                first_value(&value, &p[0]).as_deref(),
                "numeric literal diverged on record {record}"
            );
        }
    }

    #[test]
    fn numbers_resolve_to_the_normalized_text_the_docs_state() {
        let p = paths(&["value"]);
        let proj = Projection::build(&p);
        for (literal, text) in [
            ("1.50", "1.5"),
            ("1e2", "100.0"),
            ("1E2", "100.0"),
            ("-0", "-0.0"),
            ("-9223372036854775808", "-9223372036854775808"),
            ("18446744073709551615", "18446744073709551615"),
            ("18446744073709551616", "1.8446744073709552e+19"),
        ] {
            let record = format!(r#"{{"value":{literal}}}"#);
            let projected = project(&record, &proj).expect("must project");
            assert_eq!(projected[0].as_deref(), Some(text), "{literal}");
        }
    }

    /// Finding 2: a key that is both a terminal (`userIdentity`) and a branch
    /// (`userIdentity.type`) must still descend into its object value.
    #[test]
    fn terminal_and_descendant_both_resolve() {
        let specs = ["userIdentity", "userIdentity.type", "a.b", "a.b.c"];
        let p = paths(&specs);
        let proj = Projection::build(&p);
        let json = r#"{"userIdentity":{"type":"AssumedRole"},"a":{"b":{"c":"deep"}}}"#;
        let value: Value = serde_json::from_str(json).expect("test record must parse");
        let projected = project(json, &proj).expect("must project");
        for (id, path) in p.iter().enumerate() {
            assert_eq!(
                projected[id].as_deref(),
                first_value(&value, path).as_deref(),
                "path {:?} diverged",
                specs[id]
            );
        }
        // Pin the concrete expectation, not just agreement with the oracle.
        assert_eq!(projected[1].as_deref(), Some("AssumedRole"));
        assert_eq!(projected[3].as_deref(), Some("deep"));
    }

    /// Uses a terminal-and-branch key (`eventName` / `eventName.x`) to force a
    /// real descent: a plain single path passes even against the unfixed code,
    /// because its `ScalarSeed` fallback nulls every duplicate regardless.
    #[test]
    fn duplicate_key_second_occurrence_non_scalar_yields_none() {
        let p = paths(&["eventName", "eventName.x"]);
        let proj = Projection::build(&p);
        let json = r#"{"eventName":"A","eventName":{"x":1}}"#;
        let value: Value = serde_json::from_str(json).expect("serde_json accepts duplicates");
        assert_eq!(
            first_value(&value, &p[0]),
            None,
            "baseline: Value's last-wins entry is an object, which yields nothing"
        );
        assert_eq!(
            first_value(&value, &p[1]),
            Some("1".to_string()),
            "baseline: the surviving object's child is reachable"
        );
        let projected = project(json, &proj).expect("must project");
        assert_eq!(
            projected[0], None,
            "projection must not keep the stale first scalar"
        );
        assert_eq!(projected[1].as_deref(), Some("1"));
    }

    /// Reverse order: the branch occurrence first, the scalar last, so the
    /// descendant slot the earlier object filled must be cleared too.
    #[test]
    fn duplicate_key_reverse_order_clears_stale_descendant() {
        let p = paths(&["eventName", "eventName.x"]);
        let proj = Projection::build(&p);
        let json = r#"{"eventName":{"x":1},"eventName":"A"}"#;
        let value: Value = serde_json::from_str(json).expect("serde_json accepts duplicates");
        let projected = project(json, &proj).expect("must project");
        for (id, path) in p.iter().enumerate() {
            assert_eq!(
                projected[id].as_deref(),
                first_value(&value, path).as_deref(),
                "path {:?} diverged",
                p[id]
            );
        }
        assert_eq!(
            projected[0].as_deref(),
            Some("A"),
            "baseline: last-wins scalar survives"
        );
        assert_eq!(
            projected[1], None,
            "stale descendant from the shadowed first occurrence must not survive"
        );
    }

    #[test]
    fn duplicate_object_shadows_descendant_with_no_parent_terminal() {
        let p = paths(&["a.b"]);
        let proj = Projection::build(&p);
        let json = r#"{"a":{"b":1},"a":{"c":2}}"#;
        let value: Value = serde_json::from_str(json).expect("serde_json accepts duplicates");
        assert_eq!(
            first_value(&value, &p[0]),
            None,
            "baseline: Value's last-wins `a` has no `b`"
        );
        let projected = project(json, &proj).expect("must project");
        assert_eq!(
            projected[0], None,
            "stale value from the shadowed first `a.b` must not survive"
        );
    }

    /// Deeper shadowing: the stale value is two levels below the shared key,
    /// exercising subtree clearing through more than one intermediate node.
    #[test]
    fn duplicate_object_shadows_deeper_descendant() {
        let p = paths(&["a.b.c"]);
        let proj = Projection::build(&p);
        let json = r#"{"a":{"b":{"c":1}},"a":{"b":{}}}"#;
        let value: Value = serde_json::from_str(json).expect("serde_json accepts duplicates");
        assert_eq!(
            first_value(&value, &p[0]),
            None,
            "baseline: last-wins `a.b` has no `c`"
        );
        let projected = project(json, &proj).expect("must project");
        assert_eq!(
            projected[0], None,
            "stale value from the shadowed first `a.b.c` must not survive"
        );
    }

    #[test]
    fn duplicate_paths_get_distinct_ids() {
        let p = paths(&["eventName", "eventName"]);
        let proj = Projection::build(&p);
        assert_eq!(
            proj.root.keys.get("eventName").expect("present").terminals,
            vec![0, 1],
            "both ids must be filled, or one rule silently sees nothing"
        );
    }

    #[test]
    fn projects_fixed_array_subscripts() {
        let specs = ["resources[0].ARN", "resources[1].ARN", "resources[9].ARN"];
        let p = paths(&specs);
        let proj = Projection::build(&p);
        let record = r#"{"resources":[{"ARN":"a","type":"T"},{"ARN":"b"}],"eventName":"X"}"#;
        let value: Value = serde_json::from_str(record).expect("must parse");
        let projected = project(record, &proj).expect("must project");
        for (id, path) in p.iter().enumerate() {
            assert_eq!(
                projected[id].as_deref(),
                first_value(&value, path).as_deref(),
                "path {:?}",
                specs[id]
            );
        }
        assert_eq!(projected[0].as_deref(), Some("a"));
        assert_eq!(projected[1].as_deref(), Some("b"));
        assert_eq!(projected[2], None);
    }

    #[test]
    fn match_scalars_agrees_with_visit_values() {
        let specs = [
            "a[*]",
            "a[*].k",
            "a[0].k",
            "a[1][*]",
            "a[*][0]",
            "a[*][*]",
            "a[*].k[*]",
            "a[*].k.j",
            "b[*].k",
            "a.k[*]",
            "a[*].$serde_json::private::RawValue",
        ];
        let records = [
            r#"{"a":[{"k":"x"},{"k":"y"}]}"#,
            r#"{"a":[{"k":"x","k":"y"},{"k":null}]}"#,
            r#"{"a":[{"k":"x","k":{"j":"y"}}]}"#,
            r#"{"a":[{"k":"x"}],"a":[{"k":"z"}]}"#,
            r#"{"a":[{"k":"x"}],"a":"x"}"#,
            r#"{"a":"x","a":[["x","y"],["z"],[]]}"#,
            r#"{"a":[[["x"]],"x",{"k":["y","x"]}]}"#,
            r#"{"a":[1,-1,1.0,1.5e-7,-0.0,18446744073709551616,true,false,null,"\u0078"]}"#,
            r#"{"\u0061":[{"\u006b":"x"}]}"#,
            r#"{"a":{"k":["x","y"]},"b":[{"k":"x"},{}]}"#,
            r#"{"a":[],"b":{}}"#,
            r#"{"a":[{"$serde_json::private::RawValue":"x"}]}"#,
            r#"["x"]"#,
            r#""x""#,
        ];
        let wants = [
            "x",
            "y",
            "z",
            "1",
            "-1",
            "1.0",
            "1.5e-7",
            "-0.0",
            "1.8446744073709552e19",
            "true",
            "false",
            "null",
            "",
        ];
        let mut hits = 0;
        for record in records {
            let LiteralValue(value) = serde_json::from_str(record).expect("must parse");
            for path in paths(&specs) {
                let test = |i: usize, v: &str| i == wants.len() || v == wants[i];
                let got = match_scalars(record, &path, wants.len() + 1, &test).expect("must parse");
                for (i, got) in got.into_iter().enumerate() {
                    let want = visit_values(&value, &path, &mut |v| test(i, &v));
                    assert_eq!(got, want, "{path:?} test {i} on {record}");
                    let alone = match_scalars(record, &path, 1, &|_, v| test(i, v));
                    assert_eq!(
                        alone.expect("must parse"),
                        [want],
                        "{path:?} test {i} alone"
                    );
                    hits += usize::from(got);
                }
            }
        }
        assert!(hits > 40, "too few matches to prove anything: {hits}");
    }

    /// Covers only `Segment::Index` — wildcard semantics deliberately diverge
    /// from `visit_values` — across short array, scalar element, `null`
    /// element, object instead of array, empty array, and a missing key.
    #[test]
    fn projects_array_subscripts_agrees_with_visit_values() {
        let specs = ["resources[0].ARN", "resources[1].ARN", "resources[2].ARN"];
        let p = paths(&specs);
        let proj = Projection::build(&p);

        let records = [
            r#"{"resources":[{"ARN":"only-one"}]}"#,
            r#"{"resources":["not-an-object","also-not"]}"#,
            r#"{"resources":[null,{"ARN":"after-null"}]}"#,
            r#"{"resources":{"ARN":"not-an-array"}}"#,
            r#"{"resources":[{"ARN":"a"},{"ARN":"b"},{"ARN":"c"}]}"#,
            r#"{"resources":[]}"#,
            r#"{"resources":[{"type":"T"}]}"#,
        ];

        for record in records {
            let value: Value = serde_json::from_str(record).expect("test record must parse");
            let projected = project(record, &proj).expect("must project");
            for (id, path) in p.iter().enumerate() {
                assert_eq!(
                    projected[id].as_deref(),
                    first_value(&value, path).as_deref(),
                    "path {:?} diverged on record {record}",
                    specs[id]
                );
            }
        }
    }

    /// Each case plants its malformation inside `"other"`, a key no path in `p`
    /// names, so it exercises only the skip path — where `IgnoredAny` used to
    /// accept escapes a full parse rejects.
    #[test]
    fn skip_path_agrees_with_full_parse_on_malformed_escapes() {
        let p = paths(&["eventName"]);
        let proj = Projection::build(&p);

        let cases: &[(&str, &str)] = &[
            (
                "lone high surrogate",
                r#"{"eventName":"A","other":"\uD800"}"#,
            ),
            (
                "lone low surrogate",
                r#"{"eventName":"A","other":"\uDC00"}"#,
            ),
            (
                "truncated surrogate pair",
                r#"{"eventName":"A","other":"\uD800\u"}"#,
            ),
            (
                "valid surrogate pair (emoji) must NOT be rejected",
                r#"{"eventName":"A","other":"😀"}"#,
            ),
            (
                "invalid hex escape \\uZZZZ",
                r#"{"eventName":"A","other":"\uZZZZ"}"#,
            ),
            ("invalid escape \\q", r#"{"eventName":"A","other":"\q"}"#),
            (
                "unterminated string",
                r#"{"eventName":"A","other":"unterminated}"#,
            ),
            (
                "raw control byte (literal newline) inside a string",
                "{\"eventName\":\"A\",\"other\":\"line\nbreak\"}",
            ),
            (
                "trailing garbage after the top-level value",
                r#"{"eventName":"A","other":"fine"} garbage"#,
            ),
            ("truncated document", r#"{"eventName":"A","other":{"a":1"#),
        ];

        for (label, json) in cases {
            let full_ok = serde_json::from_str::<Value>(json).is_ok();
            let skip_ok = project(json, &proj).is_ok();
            assert_eq!(
                skip_ok, full_ok,
                "{label}: project() disagreed with a full parse on {json:?} \
                 (full_ok={full_ok}, project_ok={skip_ok})"
            );
        }
    }

    /// The same malformations inside a *projected* subtree, exercising
    /// `LevelSeed`'s captured-key path rather than `Skip`.
    #[test]
    fn captured_path_agrees_with_full_parse_on_malformed_escapes() {
        let p = paths(&["eventName"]);
        let proj = Projection::build(&p);

        let cases: &[(&str, &str)] = &[
            ("lone high surrogate", r#"{"eventName":"\uD800"}"#),
            ("lone low surrogate", r#"{"eventName":"\uDC00"}"#),
            ("truncated surrogate pair", r#"{"eventName":"\uD800\u"}"#),
            (
                "valid surrogate pair (emoji) must NOT be rejected",
                r#"{"eventName":"😀"}"#,
            ),
            ("invalid hex escape \\uZZZZ", r#"{"eventName":"\uZZZZ"}"#),
            ("invalid escape \\q", r#"{"eventName":"\q"}"#),
            ("unterminated string", r#"{"eventName":"unterminated}"#),
            (
                "raw control byte (literal newline) inside a string",
                "{\"eventName\":\"line\nbreak\"}",
            ),
        ];

        for (label, json) in cases {
            let full_ok = serde_json::from_str::<Value>(json).is_ok();
            let projected_ok = project(json, &proj).is_ok();
            assert_eq!(
                projected_ok, full_ok,
                "{label}: project() disagreed with a full parse on {json:?} \
                 (full_ok={full_ok}, project_ok={projected_ok})"
            );
        }
    }

    /// serde_json's 128-level nesting limit is enforced by the deserializer
    /// itself, not by the driving `Visitor` — checked rather than assumed, since
    /// `Skip` recurses through the same `Deserializer`.
    #[test]
    fn skip_path_enforces_the_same_recursion_limit_as_a_full_parse() {
        let p = paths(&["eventName"]);
        let proj = Projection::build(&p);

        for depth in [100usize, 127, 128, 129, 150, 500] {
            let mut nested = String::new();
            for _ in 0..depth {
                nested.push('[');
            }
            for _ in 0..depth {
                nested.push(']');
            }
            let json = format!(r#"{{"eventName":"A","other":{nested}}}"#);
            let full_ok = serde_json::from_str::<Value>(&json).is_ok();
            let skip_ok = project(&json, &proj).is_ok();
            assert_eq!(
                skip_ok, full_ok,
                "recursion-limit disagreement at depth {depth}: \
                 full parse ok={full_ok}, project() ok={skip_ok}"
            );
        }
    }
}
