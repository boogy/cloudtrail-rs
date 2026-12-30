//! Parsing and structural validation for the exclusion rules YAML document.
//!
//! Shape only. Regex compilability is checked here with a throwaway `Regex`
//! build, but no compiled `Regex` or rule index is produced — that is
//! `Engine::new`.

use std::collections::HashSet;

use regex::RegexBuilder;
use regex_syntax::ast::{AssertionKind, Ast, LiteralKind};
use serde_yaml_ng::Value;

use crate::error::ConfigError;

/// serde_json's nesting limit: no parsed record is deeper.
const MAX_PATH_SEGMENTS: usize = 128;

/// Compiled-size ceiling for a single rule pattern, well below the `regex`
/// crate's own 10 MiB default, so a pathological pattern is rejected at config
/// load. `Engine::new` performs the real compile later and MUST use this same
/// constant — a smaller limit there would let a ruleset pass validation and
/// then fail to build, falling back to `on_config_error` at runtime.
pub(crate) const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// One exclusion rule: fires (drops the record) only if *all* of its
/// `matches` match (AND). Across rules, `Engine` ORs the result.
#[derive(Debug, Clone)]
pub struct Rule {
    pub name: String,
    pub matches: Vec<Match>,
}

/// What a condition tests, once its `field` path has been resolved.
#[derive(Debug, Clone)]
pub enum MatchOp {
    /// The v1 operator, and the general escape hatch in v2.
    Regex(String),
    Equals(String),
    AnyOf(Vec<String>),
    /// `true`: the path must resolve to no scalar; `false`: it must resolve to one.
    Absent(bool),
}

/// One condition within a rule: a field path into the record and the operator
/// its resolved value(s) must satisfy. Both schema versions parse into this.
#[derive(Debug, Clone)]
pub struct Match {
    pub field: String,
    pub op: MatchOp,
    pub negate: bool,
}

/// The parsed and structurally-validated rules document.
#[derive(Debug, Clone)]
pub struct RuleSet {
    pub version: String,
    /// Free-form: parsed but not schema-checked. Typing this as
    /// `HashMap<String, String>` breaks on the user's own file, because
    /// `created_at: 2024-01-01` resolves to a YAML date, not a string.
    pub meta: Option<serde_yaml_ng::Mapping>,
    pub rules: Vec<Rule>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRuleSet {
    version: String,
    #[serde(default)]
    meta: Option<serde_yaml_ng::Mapping>,
    #[serde(default)]
    rules: Vec<Value>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRuleV1 {
    name: String,
    matches: Vec<WireMatchV1>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMatchV1 {
    field_name: String,
    regex: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRuleV2 {
    name: String,
    matches: Vec<WireMatchV2>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMatchV2 {
    field: String,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    equals: Option<String>,
    #[serde(default)]
    any_of: Option<Vec<String>>,
    #[serde(default)]
    absent: Option<bool>,
    #[serde(default)]
    negate: bool,
}

impl WireMatchV2 {
    /// Exactly one operator per match: zero is meaningless, more than one is
    /// ambiguous. Both are fatal at load rather than resolved by precedence.
    fn into_match(self, rule_name: &str) -> Result<Match, ConfigError> {
        let mut ops: Vec<MatchOp> = Vec::new();
        if let Some(r) = self.regex {
            ops.push(MatchOp::Regex(r));
        }
        if let Some(e) = self.equals {
            ops.push(MatchOp::Equals(e));
        }
        if let Some(a) = self.any_of {
            if a.is_empty() {
                return Err(ConfigError::Parse(format!(
                    "rule {rule_name:?}: field {:?}: any_of must not be empty",
                    self.field
                )));
            }
            ops.push(MatchOp::AnyOf(a));
        }
        if let Some(b) = self.absent {
            ops.push(MatchOp::Absent(b));
        }
        if ops.len() != 1 {
            return Err(ConfigError::Parse(format!(
                "rule {rule_name:?}: field {:?}: expected exactly one of \
                 regex/equals/any_of/absent, found {}",
                self.field,
                ops.len()
            )));
        }
        Ok(Match {
            field: self.field,
            op: ops.pop().expect("length checked above"),
            negate: self.negate,
        })
    }
}

impl RuleSet {
    /// Parse a YAML rules document and validate it structurally.
    ///
    /// Accepts major version `1` (`field_name` + `regex`) and major version `2`
    /// (`field` + exactly one of `regex`/`equals`/`any_of`/`absent`, plus an
    /// optional `negate`). Both normalize into the same `Match`.
    ///
    /// Fatal at load (returns `Err`) on: invalid/non-semver `version`, a major
    /// version other than 1 or 2, an empty, uncompilable or oversized `regex`, a
    /// malformed v2 field path (v1's has no syntax to reject — see
    /// `validate`), a duplicate or empty rule `name`, an empty `matches`
    /// list (which would vacuously match, and drop, every record), or a `!tag`
    /// on the document or anywhere in `rules`.
    pub fn parse(bytes: &[u8]) -> Result<RuleSet, ConfigError> {
        let bytes = super::strip_bom(bytes);
        let raw: Value =
            serde_yaml_ng::from_slice(bytes).map_err(|e| ConfigError::Parse(e.to_string()))?;
        let root_tag = match &raw {
            Value::Tagged(t) => Some(t.tag.to_string()),
            _ => None,
        };
        if let Some(tag) = root_tag.or_else(|| raw.get("rules").and_then(find_tag)) {
            return Err(ConfigError::Parse(format!(
                "unsupported YAML tag {tag:?}: it would be ignored; quote the value if it is text"
            )));
        }
        let wire: WireRuleSet =
            serde_yaml_ng::from_slice(bytes).map_err(|e| ConfigError::Parse(e.to_string()))?;

        let version = semver::Version::parse(&wire.version)
            .map_err(|e| ConfigError::Parse(format!("invalid version {:?}: {e}", wire.version)))?;

        let rules = match version.major {
            1 => wire
                .rules
                .into_iter()
                .map(|raw| {
                    let r: WireRuleV1 = serde_yaml_ng::from_value(raw)
                        .map_err(|e| ConfigError::Parse(format!("invalid v1 rule: {e}")))?;
                    Ok(Rule {
                        name: r.name,
                        matches: r
                            .matches
                            .into_iter()
                            .map(|m| Match {
                                field: m.field_name,
                                op: MatchOp::Regex(m.regex),
                                negate: false,
                            })
                            .collect(),
                    })
                })
                .collect::<Result<Vec<_>, ConfigError>>()?,
            2 => wire
                .rules
                .into_iter()
                .map(|raw| {
                    let r: WireRuleV2 = serde_yaml_ng::from_value(raw)
                        .map_err(|e| ConfigError::Parse(format!("invalid v2 rule: {e}")))?;
                    let name = r.name;
                    let matches = r
                        .matches
                        .into_iter()
                        .map(|m| m.into_match(&name))
                        .collect::<Result<Vec<_>, ConfigError>>()?;
                    Ok(Rule { name, matches })
                })
                .collect::<Result<Vec<_>, ConfigError>>()?,
            other => {
                return Err(ConfigError::Parse(format!(
                    "unsupported rules version {} (major {other}): major version must be 1 or 2",
                    wire.version
                )));
            }
        };

        let parsed = RuleSet {
            version: wire.version,
            meta: wire.meta,
            rules,
        };
        parsed.validate(version.major)?;
        Ok(parsed)
    }

    /// `major` is the already-validated version's major component. A malformed
    /// v1 path is not fatal — it lowers to a literal dotted key with no syntax
    /// to reject — so only v2's `field`, which adds subscripts, is checked.
    fn validate(&self, major: u64) -> Result<(), ConfigError> {
        let mut names = HashSet::with_capacity(self.rules.len());
        for rule in &self.rules {
            if rule.name.is_empty() {
                return Err(ConfigError::Parse("rule name must not be empty".into()));
            }
            if !names.insert(rule.name.as_str()) {
                return Err(ConfigError::Parse(format!(
                    "duplicate rule name: {:?}",
                    rule.name
                )));
            }
            if rule.matches.is_empty() {
                return Err(ConfigError::Parse(format!(
                    "rule {:?} has no matches: an empty list would vacuously match, \
                     and drop, every record",
                    rule.name
                )));
            }
            for m in &rule.matches {
                let path = if major == 1 {
                    crate::filter::literal_path(&m.field)
                } else {
                    crate::filter::parse_path(&m.field).map_err(|e| {
                        ConfigError::Parse(format!(
                            "rule {:?}: invalid field path {:?}: {e}",
                            rule.name, m.field
                        ))
                    })?
                };
                if path.segments.len() > MAX_PATH_SEGMENTS {
                    return Err(ConfigError::Parse(format!(
                        "rule {:?}: field path has {} segments, the maximum is {MAX_PATH_SEGMENTS}",
                        rule.name,
                        path.segments.len()
                    )));
                }
                if let MatchOp::Regex(pattern) = &m.op {
                    if pattern.is_empty() {
                        return Err(ConfigError::Parse(format!(
                            "rule {:?}: empty regex for field {:?}: it would match every value",
                            rule.name, m.field
                        )));
                    }
                    RegexBuilder::new(pattern)
                        .size_limit(REGEX_SIZE_LIMIT)
                        .build()
                        .map_err(|e| {
                            ConfigError::Parse(format!(
                                "rule {:?}: invalid regex {pattern:?}: {e}",
                                rule.name
                            ))
                        })?;
                }
            }
        }
        Ok(())
    }

    /// Whether no condition narrows the rule to specific values, so it can match (and drop) most
    /// records.
    pub fn is_unanchored(&self, rule_idx: usize) -> bool {
        self.rules.get(rule_idx).is_some_and(|r| {
            !r.matches.iter().any(|m| {
                !m.negate
                    && match &m.op {
                        MatchOp::Absent(_) => false,
                        MatchOp::Regex(pattern) => !matches_anything(pattern),
                        MatchOp::Equals(_) | MatchOp::AnyOf(_) => true,
                    }
            })
        })
    }

    /// The rule's values that look mistyped: outer whitespace or an invisible character in
    /// `equals`/`any_of`; in a `regex`, an invisible character, a final newline, or whitespace
    /// before `^` or after `$`. Legal, but they seldom match.
    pub fn suspicious_values(&self, rule_idx: usize) -> Vec<(&str, &str)> {
        let Some(rule) = self.rules.get(rule_idx) else {
            return Vec::new();
        };
        rule.matches
            .iter()
            .flat_map(|m| {
                let (values, is_odd): (&[String], fn(&str) -> bool) = match &m.op {
                    MatchOp::Regex(p) => (std::slice::from_ref(p), is_suspicious_regex),
                    MatchOp::Equals(s) => (std::slice::from_ref(s), has_stray_characters),
                    MatchOp::AnyOf(v) => (v, has_stray_characters),
                    MatchOp::Absent(_) => (&[], has_stray_characters),
                };
                values
                    .iter()
                    .filter(move |v| is_odd(v))
                    .map(|v| (m.field.as_str(), v.as_str()))
            })
            .collect()
    }

    /// Describe the rule's `eventSource`/`eventName` conditions for
    /// diagnostics, or `None` if it has neither. Lets the CLI's `validate` stay
    /// out of `Match` internals, which differ between schema versions.
    pub fn index_key_description(&self, rule_idx: usize) -> Option<String> {
        let matches = &self.rules.get(rule_idx)?.matches;
        let parts: Vec<String> = ["eventSource", "eventName"]
            .into_iter()
            .filter_map(|field| {
                let m = matches
                    .iter()
                    .find(|m| !m.negate && m.field == field)
                    .or_else(|| matches.iter().find(|m| m.field == field))?;
                // Display, never Debug: the pattern must appear verbatim so a
                // user can find it in their YAML.
                let described = match &m.op {
                    MatchOp::Regex(p) => format!("regex \"{p}\""),
                    MatchOp::Equals(s) => format!("equals \"{s}\""),
                    MatchOp::AnyOf(v) => {
                        let items: Vec<String> = v.iter().map(|s| format!("\"{s}\"")).collect();
                        format!("any_of [{}]", items.join(", "))
                    }
                    MatchOp::Absent(b) => format!("absent {b}"),
                };
                let described = if m.negate {
                    format!("negated {described}")
                } else {
                    described
                };
                Some(format!("{field} {described}"))
            })
            .collect();
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(", "))
        }
    }
}

fn find_tag(v: &Value) -> Option<String> {
    match v {
        // A bare `!` only marks the value as a string.
        Value::Tagged(t) if t.tag == "!" => find_tag(&t.value),
        Value::Tagged(t) => Some(t.tag.to_string()),
        Value::Sequence(items) => items.iter().find_map(find_tag),
        Value::Mapping(map) => map
            .iter()
            .find_map(|(k, v)| find_tag(k).or_else(|| find_tag(v))),
        _ => None,
    }
}

fn has_stray_characters(s: &str) -> bool {
    s.trim() != s || s.chars().any(crate::filter::path::is_invisible)
}

fn is_suspicious_regex(pattern: &str) -> bool {
    pattern
        .chars()
        .any(|c| crate::filter::path::is_invisible(c) && !c.is_whitespace())
        || regex_syntax::ast::parse::Parser::new()
            .parse(pattern)
            .is_ok_and(|ast| {
                matches!(&ast, Ast::Concat(c) if c.asts.last().is_some_and(|a| stray_space(a) == Some('\n')))
                    || has_space_at_anchor(&ast)
            })
}

/// The character, if `ast` is whitespace typed as itself (so not escaped, classed or `(?x)`).
fn stray_space(ast: &Ast) -> Option<char> {
    match ast {
        Ast::Literal(l) if l.kind == LiteralKind::Verbatim && l.c.is_whitespace() => Some(l.c),
        _ => None,
    }
}

fn has_space_at_anchor(ast: &Ast) -> bool {
    // A newline is left out: `(?m)` can match one next to an anchor.
    let space = |a: &Ast| stray_space(a).is_some_and(|c| c != '\n');
    let anchor = |a: &Ast, kind| matches!(a, Ast::Assertion(x) if x.kind == kind);
    match ast {
        Ast::Concat(c) => {
            c.asts.windows(2).any(|w| {
                (space(&w[0]) && anchor(&w[1], AssertionKind::StartLine))
                    || (anchor(&w[0], AssertionKind::EndLine) && space(&w[1]))
            }) || c.asts.iter().any(has_space_at_anchor)
        }
        Ast::Alternation(a) => a.asts.iter().any(has_space_at_anchor),
        Ast::Group(g) => has_space_at_anchor(&g.ast),
        Ast::Repetition(r) => has_space_at_anchor(&r.ast),
        _ => false,
    }
}

fn matches_anything(pattern: &str) -> bool {
    const UNLIKELY_VALUES: [&str; 3] = [
        "\u{1}\u{1}\u{1}\u{1}\u{1}\u{1}\u{1}\u{1}",
        "Zqxjzqxj",
        "ZqxjzqxjZqxjzqxjZqxjzqxj",
    ];
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .is_ok_and(|re| UNLIKELY_VALUES.iter().any(|v| re.is_match(v)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Committed verbatim to both `examples/rules.example.yaml` and this
    /// crate's fixtures; the two must stay identical.
    const EXAMPLE_RULES: &[u8] = include_bytes!("../../tests/fixtures/rules.example.yaml");

    #[test]
    fn parses_example_ruleset_to_24_rules_with_expected_match_counts() {
        let rule_set = RuleSet::parse(EXAMPLE_RULES).expect("example ruleset must parse");
        assert_eq!(rule_set.rules.len(), 24);

        let expected: &[(&str, usize)] = &[
            ("EKS KMS Operations", 5),
            ("EKS Nodegroup Launch Templates", 5),
            ("EKS Describe Operations", 4),
            ("Service Role STS Operations", 4),
            ("IAM Session Renewals", 6),
            ("Lambda CloudWatch Logs", 5),
            ("DataDog Integration", 4),
            ("AWS Config Recorder", 5),
            ("S3 Automated Operations", 5),
            ("CloudFront S3 Access", 5),
            ("EC2 Instance Metadata", 5),
            ("Lambda Internal Operations", 5),
            ("Auto Scaling Health Checks", 5),
            ("RDS Automated Backups", 5),
            ("DynamoDB Auto Scaling", 4),
            ("VPC Flow Logs", 5),
            ("Route53 Health Checks", 5),
            ("GuardDuty Internal Operations", 5),
            ("CodeBuild Operations", 4),
            ("CodePipeline Executions", 4),
            ("Terraform State Operations", 7),
            ("Kubernetes Service Accounts", 6),
            ("Automated Tool Describe Operations", 5),
            ("CloudFormation Drift Detection", 4),
        ];
        let got: Vec<(&str, usize)> = rule_set
            .rules
            .iter()
            .map(|r| (r.name.as_str(), r.matches.len()))
            .collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn meta_free_form_date_field_does_not_break_parsing() {
        // `created_at: 2024-01-01` resolves to a YAML date, not a string —
        // why `meta` is a `Mapping` and not a typed `HashMap<String, String>`.
        let rule_set = RuleSet::parse(EXAMPLE_RULES).expect("example ruleset must parse");
        let meta = rule_set.meta.expect("example ruleset has meta");
        assert!(meta.contains_key("created_at"));
    }

    #[test]
    fn accepts_empty_rules_list() {
        let yaml = b"version: 1.0.0\nrules: []\n";
        let rule_set = RuleSet::parse(yaml).expect("empty rules list must be accepted");
        assert_eq!(rule_set.rules.len(), 0);
    }

    #[test]
    fn accepts_rules_omitted_entirely() {
        let yaml = b"version: 1.0.0\n";
        let rule_set = RuleSet::parse(yaml).expect("omitted rules must default to empty");
        assert_eq!(rule_set.rules.len(), 0);
    }

    #[test]
    fn rejects_field_names_typo() {
        let yaml = br#"
version: 1.0.0
rules:
  - name: Bad Rule
    matches:
      - field_names: eventSource
        regex: "^kms\\.amazonaws\\.com$"
"#;
        let err = RuleSet::parse(yaml).expect_err("field_names typo must be rejected");
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_regexp_typo() {
        let yaml = br#"
version: 1.0.0
rules:
  - name: Bad Rule
    matches:
      - field_name: eventSource
        regexp: "^kms\\.amazonaws\\.com$"
"#;
        let err = RuleSet::parse(yaml).expect_err("regexp typo must be rejected");
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_unsupported_major_version() {
        let yaml = br#"
version: 3.0.0
rules: []
"#;
        let err = RuleSet::parse(yaml).expect_err("major version 3 must be rejected");
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_uncompilable_regex() {
        let yaml = br#"
version: 1.0.0
rules:
  - name: Bad Rule
    matches:
      - field_name: eventSource
        regex: "("
"#;
        let err = RuleSet::parse(yaml).expect_err("unbalanced regex must be rejected");
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_oversized_regex() {
        // Deeply nested counted repetition blows past REGEX_SIZE_LIMIT
        // (1 MiB) while still being syntactically valid.
        let yaml = format!(
            "version: 1.0.0\nrules:\n  - name: Bad Rule\n    matches:\n      - field_name: eventSource\n        regex: \"{}\"\n",
            "a{100}{100}{100}"
        );
        let err = RuleSet::parse(yaml.as_bytes()).expect_err("oversized regex must be rejected");
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn a_field_path_deeper_than_any_record_is_rejected_in_both_schemas() {
        let doc = |version: &str, key: &str, op: &str, field: &str| {
            format!(
                "version: {version}\nrules:\n  - name: R\n    matches:\n      - {key}: \"{field}\"\n        {op}: x\n"
            )
        };
        let dots = |n: usize| vec!["a"; n].join(".");
        let subscripts = |n: usize| format!("a{}", "[0]".repeat(n - 1));
        for (version, key, op, field) in [
            (
                "1.0.0",
                "field_name",
                "regex",
                &dots as &dyn Fn(usize) -> String,
            ),
            ("2.0.0", "field", "equals", &dots),
            ("2.0.0", "field", "equals", &subscripts),
        ] {
            RuleSet::parse(doc(version, key, op, &field(128)).as_bytes()).expect("128 is allowed");
            let err = RuleSet::parse(doc(version, key, op, &field(129)).as_bytes())
                .expect_err("129 is too deep");
            assert!(err.to_string().contains("129 segments"), "{err}");
        }
    }

    #[test]
    fn rejects_duplicate_rule_name() {
        let yaml = br#"
version: 1.0.0
rules:
  - name: Same Name
    matches:
      - field_name: eventSource
        regex: "^kms\\.amazonaws\\.com$"
  - name: Same Name
    matches:
      - field_name: eventSource
        regex: "^ec2\\.amazonaws\\.com$"
"#;
        let err = RuleSet::parse(yaml).expect_err("duplicate rule name must be rejected");
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_empty_matches() {
        let yaml = br#"
version: 1.0.0
rules:
  - name: Vacuous Rule
    matches: []
"#;
        let err = RuleSet::parse(yaml).expect_err("empty matches list must be rejected");
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_empty_name() {
        let yaml = br#"
version: 1.0.0
rules:
  - name: ""
    matches:
      - field_name: eventSource
        regex: "^kms\\.amazonaws\\.com$"
"#;
        let err = RuleSet::parse(yaml).expect_err("empty rule name must be rejected");
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn parses_v2_operators() {
        let yaml = br#"
version: 2.0.0
rules:
  - name: Example
    matches:
      - field: eventName
        regex: "^Describe"
      - field: readOnly
        equals: "true"
      - field: userAgent
        any_of: ["aws-cli", "boto3"]
      - field: errorCode
        absent: true
      - field: resources[*].ARN
        regex: "^arn:aws:s3"
        negate: true
"#;
        let rs = RuleSet::parse(yaml).expect("v2 ruleset must parse");
        let m = &rs.rules[0].matches;
        assert_eq!(m.len(), 5);
        assert!(matches!(&m[0].op, MatchOp::Regex(r) if r == "^Describe"));
        assert!(matches!(&m[1].op, MatchOp::Equals(s) if s == "true"));
        assert!(matches!(&m[2].op, MatchOp::AnyOf(v) if v.len() == 2));
        assert!(matches!(&m[3].op, MatchOp::Absent(true)));
        assert!(m[4].negate, "negate must round-trip");
        assert_eq!(m[4].field, "resources[*].ARN");
    }

    #[test]
    fn v1_still_parses_and_lowers_to_regex_ops() {
        let yaml = br#"
version: 1.0.0
rules:
  - name: Example
    matches:
      - field_name: eventSource
        regex: "^kms\\.amazonaws\\.com$"
"#;
        let rs = RuleSet::parse(yaml).expect("v1 ruleset must still parse");
        assert_eq!(rs.rules[0].matches[0].field, "eventSource");
        assert!(matches!(&rs.rules[0].matches[0].op, MatchOp::Regex(_)));
        assert!(!rs.rules[0].matches[0].negate);
    }

    #[test]
    fn v2_rejects_zero_or_multiple_operators() {
        let none = br#"
version: 2.0.0
rules:
  - name: Example
    matches:
      - field: eventName
"#;
        let two = br#"
version: 2.0.0
rules:
  - name: Example
    matches:
      - field: eventName
        regex: "^A"
        equals: "B"
"#;
        for (label, yaml) in [("no operator", &none[..]), ("two operators", &two[..])] {
            assert!(
                RuleSet::parse(yaml).is_err(),
                "{label} must be rejected: exactly one operator is required"
            );
        }
    }

    #[test]
    fn v2_rejects_v1_field_name_key() {
        let yaml = br#"
version: 2.0.0
rules:
  - name: Example
    matches:
      - field_name: eventName
        regex: "^A"
"#;
        assert!(
            RuleSet::parse(yaml).is_err(),
            "v2 must not silently accept the v1 key name"
        );
    }

    #[test]
    fn rejects_major_version_3() {
        let yaml = br#"
version: 3.0.0
rules: []
"#;
        assert!(
            RuleSet::parse(yaml).is_err(),
            "major version 3 must be rejected"
        );
    }

    #[test]
    fn describes_the_event_source_and_event_name_conditions_for_diagnostics() {
        let v1 = br#"
version: 1.0.0
rules:
  - name: Has eventSource
    matches:
      - field_name: eventSource
        regex: "^kms\\.amazonaws\\.com$"
  - name: Has eventName only
    matches:
      - field_name: eventName
        regex: "^Describe"
  - name: Has neither
    matches:
      - field_name: userAgent
        regex: "^aws-cli"
  - name: Has both
    matches:
      - field_name: eventSource
        regex: "^kms\\.amazonaws\\.com$"
      - field_name: eventName
        regex: "^Describe"
"#;
        let rs = RuleSet::parse(v1).expect("must parse");
        // Display, not Debug: the CLI test asserts the raw pattern text appears
        // in the warning, and Debug would escape the backslashes.
        assert_eq!(
            rs.index_key_description(0).as_deref(),
            Some(r#"eventSource regex "^kms\.amazonaws\.com$""#)
        );
        assert_eq!(
            rs.index_key_description(1).as_deref(),
            Some(r#"eventName regex "^Describe""#),
            "a rule narrowed only by eventName must be described, not treated as \
             having no indexable condition"
        );
        assert_eq!(rs.index_key_description(2), None);
        assert_eq!(
            rs.index_key_description(3).as_deref(),
            Some(r#"eventSource regex "^kms\.amazonaws\.com$", eventName regex "^Describe""#)
        );

        let v2 = br#"
version: 2.0.0
rules:
  - name: Literal eventSource
    matches:
      - field: eventSource
        any_of: ["kms.amazonaws.com", "ec2.amazonaws.com"]
"#;
        let rs = RuleSet::parse(v2).expect("must parse");
        assert_eq!(
            rs.index_key_description(0).as_deref(),
            Some("eventSource any_of [\"kms.amazonaws.com\", \"ec2.amazonaws.com\"]")
        );
    }

    #[test]
    fn an_empty_regex_is_rejected_in_both_schemas() {
        for (version, field_key) in [("1.0.0", "field_name"), ("2.0.0", "field")] {
            let yaml = format!(
                "version: {version}\nrules:\n  - name: R\n    matches:\n      - {field_key}: eventName\n        regex: ''\n"
            );
            let err = RuleSet::parse(yaml.as_bytes()).unwrap_err().to_string();
            assert!(err.contains("empty regex"), "{version}: {err}");
        }
    }

    #[test]
    fn a_match_anything_regex_does_not_anchor_a_rule() {
        for (pattern, unanchored) in [
            (".*", true),
            (".+", true),
            ("^", true),
            ("Foo|", true),
            ("^$", false),
            ("^Describe.*$", false),
            ("^[A-Za-z0-9]+$", true),
            (r"\w+", true),
            ("^[ -~]+$", true),
            (".{9,}", true),
            (r"^\d{12}$", false),
            (r"^arn:aws:iam::\d{12}:role/.*$", false),
        ] {
            let yaml = format!(
                "version: 2.0.0\nrules:\n  - name: R\n    matches:\n      - field: eventName\n        regex: '{pattern}'\n"
            );
            let rs = RuleSet::parse(yaml.as_bytes()).unwrap();
            assert_eq!(rs.is_unanchored(0), unanchored, "{pattern}");
        }
    }

    #[test]
    fn a_rule_of_only_negated_or_absent_conditions_is_unanchored() {
        let rs = RuleSet::parse(
            br#"
version: 2.0.0
rules:
  - name: negated
    matches:
      - field: eventSource
        equals: kms.amazonaws.com
        negate: true
  - name: absent
    matches:
      - field: errorCode
        absent: true
  - name: anchored
    matches:
      - field: eventSource
        equals: kms.amazonaws.com
      - field: errorCode
        absent: true
"#,
        )
        .expect("must parse");
        assert!(rs.is_unanchored(0));
        assert!(rs.is_unanchored(1));
        assert!(!rs.is_unanchored(2));
    }

    #[test]
    fn describes_a_negated_index_field_and_prefers_the_plain_one() {
        let only_negated = br#"
version: 2.0.0
rules:
  - name: Negated only
    matches:
      - field: eventSource
        equals: "kms.amazonaws.com"
        negate: true
"#;
        let rs = RuleSet::parse(only_negated).expect("must parse");
        assert_eq!(
            rs.index_key_description(0).as_deref(),
            Some(r#"eventSource negated equals "kms.amazonaws.com""#)
        );

        let both = br#"
version: 2.0.0
rules:
  - name: Both
    matches:
      - field: eventSource
        equals: "ec2.amazonaws.com"
        negate: true
      - field: eventSource
        equals: "kms.amazonaws.com"
"#;
        let rs = RuleSet::parse(both).expect("must parse");
        assert_eq!(
            rs.index_key_description(0).as_deref(),
            Some(r#"eventSource equals "kms.amazonaws.com""#),
            "the non-negated condition is the one indexing uses"
        );
    }

    #[test]
    fn rejects_yaml_tags_that_would_be_ignored() {
        const V1: &str = r#"version: 1.0.0
rules:
  - name: Example
    matches:
      - field_name: eventName
        regex: "^Decrypt$"
"#;
        const V2: &str = r#"version: 2.0.0
rules:
  - name: Example
    matches:
      - field: eventName
        equals: "Decrypt"
"#;
        for (doc, from, to) in [
            (V1, "version: 1.0.0", "!disabled\nversion: 1.0.0"),
            (V1, "rules:", "rules: !disabled"),
            (V1, "- name: Example", "- !disabled\n    name: Example"),
            (V1, "regex: ", "regex: !not "),
            (V2, "matches:", "matches: !any"),
            (V2, "equals: ", "equals: !not "),
            (V2, "equals: ", "!not equals: "),
        ] {
            assert!(RuleSet::parse(doc.as_bytes()).is_ok());
            let tagged = doc.replace(from, to);
            assert_ne!(tagged, doc);
            let err = RuleSet::parse(tagged.as_bytes()).expect_err(&tagged);
            assert!(err.to_string().contains("YAML tag"), "{err}\n{tagged}");
        }
        for value in ["! Decrypt", "!!str Decrypt", "\"!Decrypt\""] {
            let doc = V2.replace("\"Decrypt\"", value);
            assert!(RuleSet::parse(doc.as_bytes()).is_ok(), "{doc}");
        }
    }

    #[test]
    fn reports_values_that_look_mistyped() {
        let doc = |op: &str| {
            format!(
                "version: 2.0.0\nrules:\n  - name: R\n    matches:\n      - field: a\n        {op}\n"
            )
        };
        for (op, count) in [
            ("equals: prod", 0),
            ("equals: my prod", 0),
            ("equals: \"prod \"", 1),
            ("equals: |\n          prod", 1),
            ("equals: \"prod\\u200b\"", 1),
            ("any_of: [a, \" b\", \"c\\n\"]", 2),
            ("regex: ^prod$", 0),
            ("regex: '^prod$| ^admin$'", 1),
            ("regex: >-\n          ^prod$|\n          ^admin$", 1),
            ("regex: '(^a$ )'", 1),
            ("regex: '^a$ |^b$'", 1),
            ("regex: '(?i) ^a$'", 1),
            ("regex: '( ^a)'", 1),
            ("regex: '(?i:^a$ )'", 1),
            ("regex: '(?m)^a$ '", 1),
            ("regex: '(?x) ^a$| ^b$'", 0),
            ("regex: '(?x: ^a$ | ^b$ )'", 0),
            ("regex: '(?x)(?-x) ^a'", 1),
            ("regex: '[|] ^'", 1),
            ("regex: '[$ )]'", 0),
            ("regex: '^a[|] b$'", 0),
            ("regex: '^a\\$ |b'", 0),
            ("regex: '^a$|\\ ^b'", 0),
            ("regex: '( |^)a'", 0),
            ("regex: '(^| )a($| )'", 0),
            ("regex: '^(a| b)$'", 0),
            ("regex: '(?m)a$\\n^b'", 0),
            ("regex: \"(?m)a$\\n^b\"", 0),
            ("regex: |-\n          ^a$|\n          ^b$", 0),
            ("regex: '^a ?$'", 0),
            ("regex: |\n          ^prod$", 1),
            ("regex: |-\n          ^prod$", 0),
            ("regex: |\n          (?x) ^prod$", 0),
            ("regex: |\n          (?ix)\n          ^prod$ # note", 0),
            ("regex: |\n          (?x: ^prod$ )", 1),
            ("regex: \"^prod$ \"", 1),
            ("regex: \"^prod$\\t\"", 1),
            ("regex: \" ^prod$\"", 1),
            ("regex: \"^pr\\u200bod$\"", 1),
            ("regex: '^a\\\\$ '", 1),
            ("regex: '^a\\$ '", 0),
            ("regex: '^a[$] '", 0),
            ("regex: 'a$|b '", 0),
            ("regex: '^prod '", 0),
            ("regex: '(?x) ^prod$ '", 0),
            ("regex: \"(?x)\\n\\t^prod$\"", 0),
            ("regex: '^pr\\x{200b}od$'", 0),
        ] {
            let rules = RuleSet::parse(doc(op).as_bytes()).expect(op);
            assert_eq!(rules.suspicious_values(0).len(), count, "{op}");
        }
    }

    #[test]
    fn a_leading_byte_order_mark_is_ignored() {
        let doc = b"\xEF\xBB\xBFversion: 1.0.0\nrules: []\n";
        assert!(RuleSet::parse(doc).is_ok());
    }

    #[test]
    fn rejects_invalid_field_path() {
        let yaml = br#"
version: 2.0.0
rules:
  - name: Example
    matches:
      - field: "resources[x].ARN"
        regex: "^A"
"#;
        assert!(
            RuleSet::parse(yaml).is_err(),
            "a malformed field path must be fatal at load, not a never-matching key"
        );
    }
}
