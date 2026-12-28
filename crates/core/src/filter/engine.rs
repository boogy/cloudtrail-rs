//! Rule evaluation: compiles a `RuleSet` into regexes and evaluates records
//! against it. AND within a rule, OR across rules.
//!
//! `evaluate_linear` checks every rule in order — the correctness oracle, kept
//! permanently. `evaluate` narrows the same walk to the candidates a
//! `RuleIndex` selects. `evaluate_raw` is the entry point proper: it parses
//! only the fields the ruleset references and never builds a tree.

use regex::{Regex, RegexBuilder};
use serde_json::Value;

use crate::config::rules::{MatchOp, REGEX_SIZE_LIMIT, RuleSet};
use crate::error::ConfigError;
use crate::filter::index::{RuleIndex, RuleKeys, extract_literals};
use crate::filter::path::{Path, Segment, literal_path, parse_path, visit_values};
use crate::filter::project::{Projection, match_scalars, project};
use crate::filter::resolve;

/// Outcome of evaluating one record against the engine's rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// No rule matched: forward the record.
    Keep,
    /// The rule at `rule_idx` matched: drop the record. `rule_idx` indexes
    /// into the `RuleSet` the engine was built from.
    Drop { rule_idx: usize },
}

/// What a condition tests once its path has been resolved.
enum Op {
    /// The v1 operator, and still the general escape hatch.
    Regex(Regex),
    /// Exact string equality -- cheaper than a regex and directly indexable.
    Equals(String),
    /// Membership in a fixed literal set.
    AnyOf(std::collections::HashSet<String>),
    /// `true`: the path resolves to no scalar. `false`: it resolves to one.
    /// This is the condition v1 cannot express (spec F1).
    Absent(bool),
}

/// Where `evaluate_raw` finds the value(s) of a condition's path.
#[derive(Clone, Copy)]
enum PathId {
    /// Index into `Engine::projection`'s slot vector.
    Slot(usize),
    /// Id of a distinct `[*]` path.
    Wildcard(usize),
}

/// A `[*]` condition of a rule whose other conditions hold.
struct WildcardCheck<'e> {
    rule_idx: usize,
    path_id: usize,
    condition: &'e CompiledMatch,
    holds: Option<bool>,
}

/// One compiled condition: a parsed field path, the operator applied to the
/// value(s) it resolves to, and whether the result is inverted.
struct CompiledMatch {
    path: Path,
    op: Op,
    negate: bool,
    path_id: PathId,
}

/// One compiled rule: fires only if every `matches` condition matches (AND).
struct CompiledRule {
    name: String,
    matches: Vec<CompiledMatch>,
}

/// Compiled, ready-to-evaluate exclusion rules, built once at config load.
/// The per-record hot path compiles nothing and allocates nothing beyond what
/// `resolve` returns.
pub struct Engine {
    rules: Vec<CompiledRule>,
    index: RuleIndex,
    /// Projection over every distinct field path the rules reference, plus
    /// dedicated slots for `eventSource` and `eventName` at
    /// `event_source_slot` / `event_name_slot`.
    projection: Projection,
    event_source_slot: usize,
    event_name_slot: usize,
}

/// Cheap selectivity ordinal ordering a rule's conditions most-selective-first:
/// a both-ends-anchored literal before a `.*`-prefixed pattern. AND is
/// order-independent, so this only changes which field is resolved first.
fn selectivity_rank(pattern: &str) -> u8 {
    if pattern.starts_with(".*") || pattern.starts_with("^.*") {
        1
    } else {
        0
    }
}

/// Whether a compiled path is exactly the single top-level key `field`.
fn is_single_key(path: &Path, field: &str) -> bool {
    matches!(path.segments.as_slice(), [Segment::Key(k)] if k == field)
}

fn has_wildcard(path: &Path) -> bool {
    path.segments.contains(&Segment::Wildcard)
}

/// Literals from the first condition that restricts `field` to a known set, or
/// `None` if no condition does. A negated condition never yields index keys: it says which values
/// must NOT appear, which excludes nothing.
fn index_literals(matches: &[CompiledMatch], field: &str) -> Option<Vec<String>> {
    matches
        .iter()
        .filter(|m| !m.negate && is_single_key(&m.path, field))
        .find_map(|m| match &m.op {
            Op::Regex(re) => extract_literals(re.as_str()),
            Op::Equals(s) => Some(vec![s.clone()]),
            Op::AnyOf(set) => {
                let mut v: Vec<String> = set.iter().cloned().collect();
                v.sort();
                Some(v)
            }
            Op::Absent(_) => None,
        })
}

impl Engine {
    /// Compile every rule's regexes. Fatal if a pattern exceeds
    /// `REGEX_SIZE_LIMIT` — the same limit `RuleSet::parse` validates against,
    /// so a ruleset that passes validation cannot then fail to build.
    pub fn new(rules: RuleSet) -> Result<Engine, ConfigError> {
        // `RuleSet::parse` already validated `version`. v1's `field_name` must
        // lower to literal key segments, never parsed subscripts: a deployed v1
        // ruleset must keep evaluating exactly as it did before v2.
        let major = semver::Version::parse(&rules.version)
            .expect("RuleSet::parse already validated version")
            .major;
        let mut compiled = Vec::with_capacity(rules.rules.len());
        for rule in rules.rules {
            let mut matches = Vec::with_capacity(rule.matches.len());
            for m in rule.matches {
                let op = match m.op {
                    MatchOp::Regex(pattern) => Op::Regex(
                        RegexBuilder::new(&pattern)
                            .size_limit(REGEX_SIZE_LIMIT)
                            .build()
                            .map_err(|e| {
                                ConfigError::Parse(format!(
                                    "rule {:?}: invalid regex {:?}: {e}",
                                    rule.name, pattern
                                ))
                            })?,
                    ),
                    MatchOp::Equals(s) => Op::Equals(s),
                    MatchOp::AnyOf(v) => Op::AnyOf(v.into_iter().collect()),
                    MatchOp::Absent(b) => Op::Absent(b),
                };
                // v1 paths are literal dotted keys only and never fail to
                // build; v2's subscript syntax needs the fallible parser.
                let path = if major == 1 {
                    literal_path(&m.field)
                } else {
                    parse_path(&m.field).map_err(|e| {
                        ConfigError::Parse(format!(
                            "rule {:?}: invalid field path {:?}: {e}",
                            rule.name, m.field
                        ))
                    })?
                };
                matches.push(CompiledMatch {
                    path,
                    op,
                    negate: m.negate,
                    path_id: PathId::Slot(0),
                });
            }
            matches.sort_by_key(|m| match &m.op {
                Op::Regex(re) => selectivity_rank(re.as_str()),
                // A literal comparison is at least as selective as an anchored
                // literal regex, and an absence check is pure lookup.
                Op::Equals(_) | Op::AnyOf(_) | Op::Absent(_) => 0,
            });
            compiled.push(CompiledRule {
                name: rule.name,
                matches,
            });
        }

        // One projection over every *distinct* path the ruleset names.
        // Interning matters: the shipped example has 81 match paths but 16
        // distinct ones, and a per-occurrence slot would make
        // `capture_terminals` clone the captured `String` once per occurrence
        // per record — worth ~40% of `evaluate_raw`.
        let mut paths: Vec<Path> = Vec::new();
        let mut wildcard_paths: Vec<Path> = Vec::new();
        let intern = |paths: &mut Vec<Path>, path: &Path| -> usize {
            match paths.iter().position(|seen| seen == path) {
                Some(id) => id,
                None => {
                    paths.push(path.clone());
                    paths.len() - 1
                }
            }
        };
        for rule in &mut compiled {
            for m in &mut rule.matches {
                m.path_id = if has_wildcard(&m.path) {
                    PathId::Wildcard(intern(&mut wildcard_paths, &m.path))
                } else {
                    PathId::Slot(intern(&mut paths, &m.path))
                };
            }
        }
        // Dedicated slots for the index keys, so `evaluate_raw` selects
        // candidates without a second pass. They intern against the rule paths.
        let event_source_slot = intern(
            &mut paths,
            &parse_path("eventSource").expect("literal path is valid"),
        );
        let event_name_slot = intern(
            &mut paths,
            &parse_path("eventName").expect("literal path is valid"),
        );
        let projection = Projection::build(&paths);

        let keys: Vec<RuleKeys> = compiled
            .iter()
            .map(|rule| RuleKeys {
                event_source: index_literals(&rule.matches, "eventSource"),
                event_name: index_literals(&rule.matches, "eventName"),
            })
            .collect();
        let index = RuleIndex::build(&keys);

        Ok(Engine {
            rules: compiled,
            index,
            projection,
            event_source_slot,
            event_name_slot,
        })
    }

    /// Name of the rule at `rule_idx`, for the `RuleDrops` metrics dimension.
    pub fn rule_name(&self, rule_idx: usize) -> &str {
        &self.rules[rule_idx].name
    }

    /// Indices of rules the index could not narrow on `eventSource` or
    /// `eventName` — checked against every record. Exposed so the CLI can warn
    /// about each one by name.
    pub fn always_rules(&self) -> &[usize] {
        self.index.always()
    }

    /// Whether one condition holds against `record`.
    ///
    /// A condition whose path resolves to nothing is FALSE for every operator
    /// except `Absent(true)` -- a typo'd field must never make a rule fire on
    /// every record. `negate` inverts the whole clause, including that rule.
    fn match_fires(m: &CompiledMatch, record: &Value) -> bool {
        let holds = match &m.op {
            Op::Regex(re) => visit_values(record, &m.path, &mut |v| re.is_match(&v)),
            Op::Equals(want) => visit_values(record, &m.path, &mut |v| v == want.as_str()),
            Op::AnyOf(set) => visit_values(record, &m.path, &mut |v| set.contains(v.as_ref())),
            Op::Absent(want_absent) => {
                let present = visit_values(record, &m.path, &mut |_| true);
                present != *want_absent
            }
        };
        holds != m.negate
    }

    /// Whether the rule at `rule_idx` fires against `record` -- every one of
    /// its conditions holds (AND).
    fn rule_fires(&self, rule_idx: usize, record: &Value) -> bool {
        self.rules[rule_idx]
            .matches
            .iter()
            .all(|m| Self::match_fires(m, record))
    }

    /// Evaluate `record` against every rule in order, first match wins. The
    /// correctness oracle — no rule index, kept permanently so an indexed
    /// evaluator (`evaluate`) always has something to be checked against.
    pub fn evaluate_linear(&self, record: &Value) -> Decision {
        for rule_idx in 0..self.rules.len() {
            if self.rule_fires(rule_idx, record) {
                return Decision::Drop { rule_idx };
            }
        }
        Decision::Keep
    }

    /// Evaluate `record` against only the candidate rules the index selects,
    /// still in ascending `rule_idx` order so first-match-wins agrees with
    /// `evaluate_linear`.
    pub fn evaluate(&self, record: &Value) -> Decision {
        let event_source = resolve(record, "eventSource");
        let event_name = resolve(record, "eventName");
        let candidates = self
            .index
            .candidates_for(event_source.as_deref(), event_name.as_deref());
        for rule_idx in 0..self.index.rule_count() {
            if candidates.permits(rule_idx) && self.rule_fires(rule_idx, record) {
                return Decision::Drop { rule_idx };
            }
        }
        Decision::Keep
    }

    /// Whether `value` satisfies `op`, for one value a path resolves to.
    fn value_matches(op: &Op, value: &str) -> bool {
        match op {
            Op::Regex(re) => re.is_match(value),
            Op::Equals(want) => value == want,
            Op::AnyOf(set) => set.contains(value),
            Op::Absent(_) => true,
        }
    }

    /// Whether a condition holds, given whether any value satisfied its `op`.
    fn condition_holds(m: &CompiledMatch, any: bool) -> bool {
        let holds = match m.op {
            Op::Absent(want_absent) => any != want_absent,
            _ => any,
        };
        holds != m.negate
    }

    /// Evaluate a record from its raw JSON bytes, parsing only the fields the
    /// ruleset references. Returns `Err` exactly when
    /// `serde_json::from_str::<LiteralValue>` would.
    pub fn evaluate_raw(&self, record: &str) -> Result<Decision, serde_json::Error> {
        let slots = project(record, &self.projection)?;
        let event_source = slots[self.event_source_slot].as_deref();
        let event_name = slots[self.event_name_slot].as_deref();
        let candidates = self.index.candidates_for(event_source, event_name);
        let mut decision = Decision::Keep;
        let mut checks: Vec<WildcardCheck<'_>> = Vec::new();
        'rules: for (rule_idx, rule) in self.rules.iter().enumerate() {
            if !candidates.permits(rule_idx) {
                continue;
            }
            let first_check = checks.len();
            for m in &rule.matches {
                match m.path_id {
                    PathId::Slot(id) => {
                        let any = slots[id]
                            .as_deref()
                            .is_some_and(|v| Self::value_matches(&m.op, v));
                        if !Self::condition_holds(m, any) {
                            checks.truncate(first_check);
                            continue 'rules;
                        }
                    }
                    PathId::Wildcard(path_id) => checks.push(WildcardCheck {
                        rule_idx,
                        path_id,
                        condition: m,
                        holds: None,
                    }),
                }
            }
            if checks.len() == first_check {
                decision = Decision::Drop { rule_idx };
                break;
            }
        }
        match Self::first_wildcard_drop(record, &mut checks)? {
            Some(rule_idx) => Ok(Decision::Drop { rule_idx }),
            None => Ok(decision),
        }
    }

    /// The first rule in `checks` whose conditions all hold. Reads `record` at
    /// most once per distinct path.
    fn first_wildcard_drop(
        record: &str,
        checks: &mut [WildcardCheck<'_>],
    ) -> Result<Option<usize>, serde_json::Error> {
        let mut start = 0;
        while start < checks.len() {
            let rule_idx = checks[start].rule_idx;
            let len = checks[start..]
                .iter()
                .take_while(|c| c.rule_idx == rule_idx)
                .count();
            let mut fires = true;
            for i in start..start + len {
                if checks[i].holds.is_none() {
                    Self::resolve_path(record, &mut checks[i..])?;
                }
                if checks[i].holds == Some(false) {
                    fires = false;
                    break;
                }
            }
            if fires {
                return Ok(Some(rule_idx));
            }
            start += len;
        }
        Ok(None)
    }

    /// Fill in every check that shares the first one's path.
    fn resolve_path(
        record: &str,
        checks: &mut [WildcardCheck<'_>],
    ) -> Result<(), serde_json::Error> {
        let path_id = checks[0].path_id;
        let path = &checks[0].condition.path;
        let mut same_path: Vec<&mut WildcardCheck<'_>> =
            checks.iter_mut().filter(|c| c.path_id == path_id).collect();
        let ops: Vec<&Op> = same_path.iter().map(|c| &c.condition.op).collect();
        let any = match_scalars(record, path, ops.len(), &|i, value| {
            Self::value_matches(ops[i], value)
        })?;
        for (check, any) in same_path.iter_mut().zip(any) {
            check.holds = Some(Self::condition_holds(check.condition, any));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Decision, Engine};
    use crate::config::rules::RuleSet;
    use serde_json::{Value, json};

    const EXAMPLE_RULES: &[u8] = include_bytes!("../../tests/fixtures/rules.example.yaml");

    fn engine() -> Engine {
        let rule_set = RuleSet::parse(EXAMPLE_RULES).expect("example ruleset must parse");
        Engine::new(rule_set).expect("example ruleset must compile")
    }

    #[test]
    fn eks_kms_decrypt_drops_via_eks_kms_operations() {
        let engine = engine();
        let record = json!({
            "eventName": "Decrypt",
            "eventSource": "kms.amazonaws.com",
            "sourceIPAddress": "eks.amazonaws.com"
        });
        match engine.evaluate_linear(&record) {
            Decision::Drop { rule_idx } => {
                assert_eq!(engine.rule_name(rule_idx), "EKS KMS Operations");
            }
            Decision::Keep => panic!("expected the record to be dropped"),
        }
    }

    #[test]
    fn word_boundary_rule_drops_through_the_index() {
        let rules = br#"
version: 2.0.0
rules:
  - name: Word boundary
    matches:
      - field: eventName
        regex: '^\<Foo$'
"#;
        let engine = Engine::new(RuleSet::parse(rules).unwrap()).unwrap();
        let record = json!({"eventName": "Foo"});
        assert_eq!(
            engine.evaluate_linear(&record),
            Decision::Drop { rule_idx: 0 }
        );
        assert_eq!(engine.evaluate(&record), Decision::Drop { rule_idx: 0 });
    }

    #[test]
    fn a_wildcard_condition_does_not_outweigh_a_failed_one_after_it() {
        let rules = br#"
version: 2.0.0
rules:
  - name: Wildcard first
    matches:
      - field: a[*]
        equals: x
      - field: b
        equals: y
"#;
        let engine = Engine::new(RuleSet::parse(rules).unwrap()).unwrap();
        for (record, want) in [
            (r#"{"a":["x"],"b":"z"}"#, Decision::Keep),
            (r#"{"a":["x"],"b":"y"}"#, Decision::Drop { rule_idx: 0 }),
        ] {
            assert_eq!(engine.evaluate_raw(record).unwrap(), want, "{record}");
        }
    }

    #[test]
    fn rules_with_different_wildcard_paths_are_told_apart() {
        let rules = br#"
version: 2.0.0
rules:
  - name: Both
    matches:
      - field: a[*]
        equals: x
      - field: b[*]
        equals: y
  - name: Other value of the first path
    matches:
      - field: a[*]
        equals: y
  - name: No wildcard
    matches:
      - field: c
        equals: z
"#;
        let engine = Engine::new(RuleSet::parse(rules).unwrap()).unwrap();
        for (record, want) in [
            (r#"{"a":["x"],"b":["y"],"c":"z"}"#, Some(0)),
            (r#"{"a":["y"],"b":["y"],"c":"z"}"#, Some(1)),
            (r#"{"a":["x","y"],"b":["x"]}"#, Some(1)),
            (r#"{"a":["x"],"b":["x"],"c":"z"}"#, Some(2)),
            (r#"{"a":["x"],"b":["x"]}"#, None),
        ] {
            let want = want.map_or(Decision::Keep, |rule_idx| Decision::Drop { rule_idx });
            assert_eq!(engine.evaluate_raw(record).unwrap(), want, "{record}");
        }
    }

    #[test]
    fn a_wildcard_rule_does_not_change_how_serde_private_keys_are_read() {
        let rule = r#"
version: 2.0.0
rules:
  - name: Nested
    matches:
      - field: eventName
        equals: X
      - field: a.b
        equals: evil
"#;
        let wildcard = r#"
  - name: Unrelated
    matches:
      - field: zz[*]
        equals: never
"#;
        let build = |yaml: &str| Engine::new(RuleSet::parse(yaml.as_bytes()).unwrap()).unwrap();
        let projected = build(rule);
        let with_wildcard = build(&format!("{}{wildcard}", rule.trim_end()));
        let cases = [
            (
                r#"{"eventName":"X","a":{"$serde_json::private::RawValue":"{\"b\":\"evil\"}"}}"#,
                Decision::Keep,
            ),
            (
                r#"{"eventName":"X","a":{"\u0024serde_json::private::RawValue":"{\"b\":\"evil\"}"}}"#,
                Decision::Keep,
            ),
            (
                r#"{"eventName":"X","a":{"b":"evil"},"p":{"$serde_json::private::RawValue":1}}"#,
                Decision::Drop { rule_idx: 0 },
            ),
        ];
        for (record, want) in cases {
            assert_eq!(projected.evaluate_raw(record).unwrap(), want, "{record}");
            assert_eq!(
                with_wildcard.evaluate_raw(record).unwrap(),
                want,
                "{record}"
            );
        }
    }

    #[test]
    fn same_record_different_source_ip_is_kept() {
        let engine = engine();
        let record = json!({
            "eventName": "Decrypt",
            "eventSource": "kms.amazonaws.com",
            "sourceIPAddress": "203.0.113.5"
        });
        assert_eq!(engine.evaluate_linear(&record), Decision::Keep);
    }

    #[test]
    fn consolelogin_record_survives_all_24_rules() {
        let rule_set = RuleSet::parse(EXAMPLE_RULES).expect("example ruleset must parse");
        assert_eq!(rule_set.rules.len(), 24);
        let engine = Engine::new(rule_set).expect("example ruleset must compile");
        let record = json!({
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
            "sourceIPAddress": "203.0.113.5",
            "userIdentity": {
                "type": "IAMUser",
                "accountId": "123456789012"
            }
        });
        assert_eq!(engine.evaluate_linear(&record), Decision::Keep);
    }

    #[test]
    fn missing_invoked_by_is_kept_by_aws_config_recorder() {
        let engine = engine();
        let record = json!({
            "eventName": "DescribeConfigRules",
            "eventSource": "config.amazonaws.com",
            "userIdentity": {
                "type": "AssumedRole"
            }
        });
        assert_eq!(engine.evaluate_linear(&record), Decision::Keep);
    }

    #[test]
    fn exactly_two_of_25_example_rules_land_in_always() {
        let engine = engine();
        let mut always_names: Vec<&str> = engine
            .always_rules()
            .iter()
            .map(|&i| engine.rule_name(i))
            .collect();
        always_names.sort_unstable();
        // Only these two are unreducible: "AWS Config Recorder" (eventSource
        // unanchored at the start, eventName with a trailing `.*`) and
        // "Automated Tool Describe Operations" (no eventSource condition, and
        // `^Describe.*$`). Every other rule reduces to literals on one axis or
        // both.
        assert_eq!(
            always_names,
            vec!["AWS Config Recorder", "Automated Tool Describe Operations"]
        );
    }

    fn rule_idx_named(engine: &Engine, name: &str) -> usize {
        (0..25)
            .find(|&i| engine.rule_name(i) == name)
            .unwrap_or_else(|| panic!("no rule named {name:?}"))
    }

    #[test]
    fn aws_config_recorder_lands_in_always() {
        let engine = engine();
        let idx = rule_idx_named(&engine, "AWS Config Recorder");
        assert!(
            engine.always_rules().contains(&idx),
            "AWS Config Recorder's eventSource pattern (`.*\\.amazonaws\\.com$`) is not \
             anchored at the start and must fall back to always"
        );
    }

    #[test]
    fn iam_session_renewals_is_indexed_by_event_name_and_still_drops_with_no_event_source() {
        let engine = engine();
        let idx = rule_idx_named(&engine, "IAM Session Renewals");
        assert!(
            !engine.always_rules().contains(&idx),
            "IAM Session Renewals' eventName is the exact literal \"AssumeRole\", so it must \
             be indexed by eventName despite having no eventSource condition"
        );

        // No eventSource field at all: evaluate() must still consider this
        // rule via its eventName index entry, and its other conditions fire.
        let record = json!({
            "eventName": "AssumeRole",
            "requestParameters": {
                "roleArn": "arn:aws:iam::123456789012:role/deploy-target",
                "roleSessionName": "botocore-session-1690000000"
            },
            "userIdentity": {
                "type": "AssumedRole",
                "sessionContext": { "sessionIssuer": {
                    "arn": "arn:aws:iam::123456789012:role/deploy-automation"
                } }
            }
        });
        assert!(!record.as_object().unwrap().contains_key("eventSource"));
        match engine.evaluate(&record) {
            Decision::Drop { rule_idx } => assert_eq!(rule_idx, idx),
            Decision::Keep => panic!("expected the record to be dropped by IAM Session Renewals"),
        }
    }

    #[test]
    fn a_condition_without_literals_does_not_hide_a_later_one_on_the_same_field() {
        for first in ["absent: false", "regex: '^Dec.*'"] {
            let yaml = format!(
                "version: 2.0.0\nrules:\n  - name: r\n    matches:\n      - {{ field: eventName, {first} }}\n      - {{ field: eventName, any_of: [Decrypt] }}\n"
            );
            let engine = Engine::new(RuleSet::parse(yaml.as_bytes()).unwrap()).unwrap();
            assert!(engine.always_rules().is_empty(), "{first}");
            for name in ["Decrypt", "Describe", "Encrypt"] {
                let record = serde_json::json!({ "eventName": name });
                assert_eq!(
                    engine.evaluate(&record),
                    engine.evaluate_linear(&record),
                    "{first} {name}"
                );
            }
        }
    }

    #[test]
    fn inline_flag_pattern_lands_in_always() {
        let yaml = br#"
version: 1.0.0
rules:
  - name: Case Insensitive KMS
    matches:
      - field_name: eventSource
        regex: "(?i)^kms\\.amazonaws\\.com$"
"#;
        let rule_set = RuleSet::parse(yaml).expect("ruleset must parse");
        let engine = Engine::new(rule_set).expect("ruleset must compile");
        assert_eq!(engine.always_rules(), &[0]);
    }

    /// Deterministic corpus of CloudTrail-shaped records, varied enough to
    /// exercise both drops and keeps across the example rules.
    fn corpus() -> Vec<Value> {
        let event_sources: [Option<&str>; 8] = [
            Some("kms.amazonaws.com"),
            Some("ec2.amazonaws.com"),
            Some("logs.amazonaws.com"),
            Some("cloudwatch.amazonaws.com"),
            Some("s3.amazonaws.com"),
            Some("sts.amazonaws.com"),
            Some("signin.amazonaws.com"), // matches no rule's eventSource literal
            None,                         // no eventSource field at all
        ];
        let event_names = [
            "Decrypt",
            "AssumeRole",
            "DescribeLaunchTemplateVersions",
            "CreateLogStream",
            "GetObject",
            "DescribeInstances",
            "ConsoleLogin",
            "BatchImportFindings",
        ];
        let source_ips = ["eks.amazonaws.com", "ec2.amazonaws.com", "203.0.113.5"];
        let identity_types = ["AssumedRole", "IAMUser"];
        let invoked_by = [
            None,
            Some("config.amazonaws.com"),
            Some("lambda.amazonaws.com"),
            Some("rds.amazonaws.com"),
        ];
        let user_agents = [
            "aws-cli/2.0",
            "boto3/1.28",
            "Terraform/1.5",
            "health-check-agent/1.0",
        ];
        let role_session_names = [
            None,
            Some("botocore-session-12345"),
            Some("terraform-9876"),
            Some("other-session"),
        ];
        let session_issuer_arns = [
            None,
            Some("arn:aws:iam::123456789012:role/deploy-automation"),
            Some("arn:aws:iam::123456789012:role/inventory-scanner"),
            Some("arn:aws:iam::123456789012:role/api-handler-role"),
            Some(
                "arn:aws:iam::123456789012:role/aws-service-role/\
                 eks-nodegroup.amazonaws.com/AWSServiceRoleForAmazonEKSNodegroup",
            ),
            Some("arn:aws:iam::123456789012:role/datadog-integration"),
            Some(
                "arn:aws:iam::123456789012:role/aws-service-role/\
                 eks.amazonaws.com/AWSServiceRoleForAmazonEKS",
            ),
        ];

        let mut records = Vec::new();
        let mut i = 0usize;
        for es in event_sources {
            for name in event_names {
                for ip in source_ips {
                    for itype in identity_types {
                        for ib in invoked_by {
                            for ua in user_agents {
                                let mut user_identity = serde_json::Map::new();
                                user_identity.insert("type".into(), json!(itype));
                                user_identity.insert(
                                    "accountId".into(),
                                    json!(if i.is_multiple_of(5) {
                                        "amazon-cf"
                                    } else {
                                        "123456789012"
                                    }),
                                );
                                if let Some(ib) = ib {
                                    user_identity.insert("invokedBy".into(), json!(ib));
                                }
                                if let Some(arn) =
                                    session_issuer_arns[i % session_issuer_arns.len()]
                                {
                                    user_identity.insert(
                                        "sessionContext".into(),
                                        json!({
                                            "sessionIssuer": {
                                                "arn": arn,
                                                "type": "Role",
                                                "principalId": format!("AROAEXAMPLE{i}"),
                                            }
                                        }),
                                    );
                                }

                                let mut record = serde_json::Map::new();
                                record.insert("eventName".into(), json!(name));
                                record.insert("sourceIPAddress".into(), json!(ip));
                                record.insert("userAgent".into(), json!(ua));
                                record.insert("readOnly".into(), json!(i.is_multiple_of(2)));
                                record.insert(
                                    "errorCode".into(),
                                    if i.is_multiple_of(7) {
                                        json!("AccessDenied")
                                    } else {
                                        Value::Null
                                    },
                                );
                                record.insert("userIdentity".into(), Value::Object(user_identity));
                                if let Some(es) = es {
                                    record.insert("eventSource".into(), json!(es));
                                }

                                let mut request_parameters = serde_json::Map::new();
                                if let Some(rsn) = role_session_names[i % role_session_names.len()]
                                {
                                    request_parameters.insert("roleSessionName".into(), json!(rsn));
                                }
                                request_parameters.insert(
                                    "logGroupName".into(),
                                    json!(if i.is_multiple_of(3) {
                                        "/aws/vpc/flowlogs/eni-0123"
                                    } else {
                                        "/aws/lambda/some-function"
                                    }),
                                );
                                request_parameters.insert(
                                    "key".into(),
                                    json!(if i.is_multiple_of(4) {
                                        "env/prod/terraform.tfstate"
                                    } else {
                                        "env/prod/data.json"
                                    }),
                                );
                                request_parameters.insert(
                                    "roleArn".into(),
                                    json!(if i.is_multiple_of(6) {
                                        "arn:aws:iam::123456789012:role/myapp-eks-cluster-irsa-svc"
                                    } else {
                                        "arn:aws:iam::123456789012:role/other"
                                    }),
                                );
                                record.insert(
                                    "requestParameters".into(),
                                    Value::Object(request_parameters),
                                );

                                records.push(Value::Object(record));
                                i += 1;
                            }
                        }
                    }
                }
            }
        }
        records
    }

    /// The shipped v1 rule does the opposite of its name: `errorCode` being
    /// absent is inexpressible in v1.
    #[test]
    fn absent_operator_separates_noise_from_signal() {
        let yaml = br#"
version: 2.0.0
rules:
  - name: Automated Tool Describe Operations
    matches:
      - field: eventName
        regex: "^Describe"
      - field: userAgent
        regex: "^aws-cli"
      - field: errorCode
        absent: true
"#;
        let engine = Engine::new(RuleSet::parse(yaml).expect("must parse")).expect("must build");

        let successful = json!({
            "eventName": "DescribeInstances",
            "userAgent": "aws-cli/2.15.0",
        });
        let denied = json!({
            "eventName": "DescribeInstances",
            "userAgent": "aws-cli/2.15.0",
            "errorCode": "AccessDenied",
        });

        assert_eq!(
            engine.evaluate(&successful),
            Decision::Drop { rule_idx: 0 },
            "a successful automated Describe is noise and must be dropped"
        );
        assert_eq!(
            engine.evaluate(&denied),
            Decision::Keep,
            "an AccessDenied Describe is a security signal and must be kept"
        );
    }

    #[test]
    fn equals_and_any_of_operators() {
        let yaml = br#"
version: 2.0.0
rules:
  - name: Literals
    matches:
      - field: readOnly
        equals: "true"
      - field: eventSource
        any_of: ["kms.amazonaws.com", "ec2.amazonaws.com"]
"#;
        let engine = Engine::new(RuleSet::parse(yaml).expect("must parse")).expect("must build");
        assert_eq!(
            engine.evaluate(&json!({"readOnly": true, "eventSource": "kms.amazonaws.com"})),
            Decision::Drop { rule_idx: 0 }
        );
        assert_eq!(
            engine.evaluate(&json!({"readOnly": true, "eventSource": "s3.amazonaws.com"})),
            Decision::Keep,
            "eventSource outside the any_of set must not match"
        );
        assert_eq!(
            engine.evaluate(&json!({"readOnly": false, "eventSource": "kms.amazonaws.com"})),
            Decision::Keep,
            "equals is exact: false must not match \"true\""
        );
    }

    #[test]
    fn negate_inverts_a_single_clause() {
        let yaml = br#"
version: 2.0.0
rules:
  - name: Not S3
    matches:
      - field: eventName
        equals: "GetObject"
      - field: eventSource
        equals: "s3.amazonaws.com"
        negate: true
"#;
        let engine = Engine::new(RuleSet::parse(yaml).expect("must parse")).expect("must build");
        assert_eq!(
            engine.evaluate(&json!({"eventName": "GetObject", "eventSource": "s3.amazonaws.com"})),
            Decision::Keep
        );
        assert_eq!(
            engine.evaluate(&json!({"eventName": "GetObject", "eventSource": "other"})),
            Decision::Drop { rule_idx: 0 }
        );
    }

    /// Spec finding F2, end to end through the engine.
    #[test]
    fn wildcard_path_matches_any_array_element() {
        let yaml = br#"
version: 2.0.0
rules:
  - name: Noisy bucket
    matches:
      - field: "resources[*].ARN"
        equals: "arn:aws:s3:::noisy-bucket"
"#;
        let engine = Engine::new(RuleSet::parse(yaml).expect("must parse")).expect("must build");
        assert_eq!(
            engine.evaluate(&json!({
                "resources": [
                    {"ARN": "arn:aws:s3:::quiet-bucket"},
                    {"ARN": "arn:aws:s3:::noisy-bucket"}
                ]
            })),
            Decision::Drop { rule_idx: 0 }
        );
        assert_eq!(
            engine.evaluate(&json!({"resources": [{"ARN": "arn:aws:s3:::quiet-bucket"}]})),
            Decision::Keep
        );
    }

    #[test]
    fn v1_field_name_is_a_literal_key_never_a_parsed_subscript() {
        let yaml = br#"
version: 1.0.0
rules:
  - name: Literal Tag Key
    matches:
      - field_name: requestParameters.tag[0]
        regex: "^x$"
"#;
        let engine = Engine::new(RuleSet::parse(yaml).expect("must parse")).expect("must build");

        assert_eq!(
            engine.evaluate(&json!({"requestParameters": {"tag": ["x", "y"]}})),
            Decision::Keep,
            "v1 must not parse [0] as an array subscript"
        );
        assert_eq!(
            engine.evaluate(&json!({"requestParameters": {"tag[0]": "x"}})),
            Decision::Drop { rule_idx: 0 },
            "v1 must treat \"tag[0]\" as a literal object key"
        );
    }

    /// Same field text, v2: the opposite of the test above, because v2's
    /// `field` goes through `parse_path` and understands `[0]` as a subscript.
    #[test]
    fn v2_field_parses_the_same_text_as_a_subscript() {
        let yaml = br#"
version: 2.0.0
rules:
  - name: Literal Tag Key
    matches:
      - field: requestParameters.tag[0]
        equals: "x"
"#;
        let engine = Engine::new(RuleSet::parse(yaml).expect("must parse")).expect("must build");

        assert_eq!(
            engine.evaluate(&json!({"requestParameters": {"tag": ["x", "y"]}})),
            Decision::Drop { rule_idx: 0 },
            "v2 must index into the array"
        );
        assert_eq!(
            engine.evaluate(&json!({"requestParameters": {"tag[0]": "x"}})),
            Decision::Keep,
            "v2 must not treat \"tag[0]\" as a literal object key"
        );
    }

    #[test]
    fn v1_ruleset_with_a_malformed_field_name_builds_and_never_matches() {
        for bad in ["a[", "a..b", ".a", ""] {
            let yaml = format!(
                "version: 1.0.0\nrules:\n  - name: Malformed\n    matches:\n      - field_name: {bad:?}\n        regex: \".*\"\n"
            );
            let rule_set = RuleSet::parse(yaml.as_bytes())
                .unwrap_or_else(|e| panic!("v1 ruleset with field_name {bad:?} must parse: {e}"));
            let engine = Engine::new(rule_set)
                .unwrap_or_else(|e| panic!("v1 ruleset with field_name {bad:?} must build: {e}"));
            assert_eq!(
                engine.evaluate(&json!({"a": "x", "b": "y"})),
                Decision::Keep,
                "malformed v1 path {bad:?} must simply never match"
            );
        }
    }

    #[test]
    fn evaluate_agrees_with_evaluate_linear_over_full_corpus() {
        let engine = engine();
        let records = corpus();
        assert!(
            records.len() >= 500,
            "corpus must have at least 500 records, has {}",
            records.len()
        );

        let mut kept = 0;
        let mut dropped = 0;
        for record in &records {
            let linear = engine.evaluate_linear(record);
            let indexed = engine.evaluate(record);
            assert_eq!(
                indexed, linear,
                "evaluate() disagreed with evaluate_linear() for record {record}"
            );
            match linear {
                Decision::Keep => kept += 1,
                Decision::Drop { .. } => dropped += 1,
            }
        }
        assert!(kept > 0, "corpus never kept a record");
        assert!(dropped > 0, "corpus never dropped a record");
    }
}
