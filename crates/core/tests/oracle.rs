//! The agreement property: every evaluator must return the identical `Decision`
//! for every record. `evaluate_linear` is the oracle — no index, no projection,
//! so it cannot be wrong in the ways the optimised paths can. Over-exclusion by
//! the index is silent data loss. Needs the `testing` feature.
#![cfg(feature = "testing")]

use cloudtrail_rs_core::config::rules::{Match, MatchOp, Rule, RuleSet};
use cloudtrail_rs_core::filter::{Decision, Engine, LiteralValue};
use cloudtrail_rs_core::testing::corpus;
use serde_json::{Value, json};

const EXAMPLE_RULES: &[u8] = include_bytes!("fixtures/rules.example.yaml");

fn engine() -> Engine {
    Engine::new(RuleSet::parse(EXAMPLE_RULES).expect("example ruleset must parse"))
        .expect("engine must build")
}

/// Built once and shared: constructing an `Engine` per generated case is a
/// repeat compile of the same ruleset and dominates the runtime of
/// `raw_agrees_with_linear_on_generated_records`.
fn cached_engine() -> &'static Engine {
    static ENGINE: std::sync::OnceLock<Engine> = std::sync::OnceLock::new();
    ENGINE.get_or_init(engine)
}

#[test]
fn indexed_agrees_with_linear_on_corpus() {
    let engine = engine();
    let mut checked = 0usize;
    for record in corpus::records() {
        let value: Value =
            serde_json::from_str(record.json).expect("corpus record must be valid JSON");
        assert_eq!(
            engine.evaluate_linear(&value),
            engine.evaluate(&value),
            "indexed evaluator disagreed with the oracle on corpus record {:?}",
            record.name
        );
        checked += 1;
    }
    assert!(checked > 0, "corpus was empty: the property proved nothing");
}

/// The example ruleset is committed in two places and must not drift:
/// `examples/` is what users copy, `tests/fixtures/` is what the suite compiles.
#[test]
fn example_ruleset_copies_are_identical() {
    let shipped = include_str!("../../../examples/rules.example.yaml");
    let fixture = include_str!("fixtures/rules.example.yaml");
    assert_eq!(
        shipped, fixture,
        "examples/rules.example.yaml and crates/core/tests/fixtures/rules.example.yaml \
         have drifted; they must be byte-identical"
    );
}

/// Compiling the documented example makes it a live test input: it must parse,
/// build an engine, and agree three ways over the whole corpus.
#[test]
fn v2_reference_example_compiles_and_agrees_three_ways() {
    let text = include_str!("../../../examples/rules.v2.example.yaml");
    let engine =
        Engine::new(RuleSet::parse(text.as_bytes()).expect("v2 reference example must parse"))
            .expect("v2 reference example must build an engine");

    let mut checked = 0usize;
    for record in corpus::records() {
        let value: Value =
            serde_json::from_str(record.json).expect("corpus record must be valid JSON");
        let linear = engine.evaluate_linear(&value);
        assert_eq!(
            linear,
            engine.evaluate(&value),
            "indexed evaluator disagreed with the oracle on {:?}",
            record.name
        );
        assert_eq!(
            linear,
            engine
                .evaluate_raw(record.json)
                .expect("corpus record must parse via the projected path"),
            "projected evaluator disagreed with the oracle on {:?}",
            record.name
        );
        checked += 1;
    }
    assert!(checked > 0, "corpus was empty: the property proved nothing");
}

/// Without this, an operator could be dropped from the reference example and
/// the docs would quietly stop demonstrating it.
#[test]
fn v2_reference_example_uses_every_option() {
    let text = include_str!("../../../examples/rules.v2.example.yaml");
    for needle in [
        "version: 2.",  // v2 schema
        "meta:",        // optional metadata block
        "equals:",      // operator 1
        "any_of:",      // operator 2
        "regex:",       // operator 3
        "absent: true", // operator 4, both polarities
        "absent: false",
        "negate: true", // condition-level negation
        "[0].",         // fixed array subscript
        "[*].",         // wildcard array subscript
    ] {
        assert!(
            text.contains(needle),
            "v2 reference example no longer demonstrates {needle:?}"
        );
    }

    // Nested traversal deeper than one level -- the `a.b.c` path form.
    assert!(
        text.contains("userIdentity.sessionContext.sessionIssuer."),
        "v2 reference example no longer demonstrates a deep nested path"
    );
}

#[test]
fn example_ruleset_is_v2_and_uses_absent() {
    let shipped = include_str!("fixtures/rules.example.yaml");
    assert!(
        shipped.contains("version: 2."),
        "example ruleset must be migrated to schema v2"
    );
    assert!(
        shipped.contains("absent:"),
        "example ruleset must express the errorCode-absent condition (spec F1)"
    );
    RuleSet::parse(shipped.as_bytes()).expect("shipped example must parse");
}

/// Falsifiable: with the old `errorCode` regex this pair collapses to Keep/Drop
/// the wrong way round.
#[test]
fn shipped_describe_rule_keeps_denied_and_drops_successful() {
    let engine = engine();

    let successful = with(
        call(
            "ec2.amazonaws.com",
            "DescribeInstances",
            "inventory-scanner",
        ),
        "/userAgent",
        json!("aws-cli/2.15.0"),
    );
    let denied = with(successful.clone(), "/errorCode", json!("AccessDenied"));

    assert!(
        matches!(engine.evaluate(&successful), Decision::Drop { .. }),
        "a successful automated Describe is noise and must be dropped"
    );
    assert_eq!(
        engine.evaluate(&denied),
        Decision::Keep,
        "an AccessDenied automated Describe is a security signal and must be kept"
    );
}

fn with(mut record: Value, pointer: &str, value: Value) -> Value {
    let (parent, key) = pointer.rsplit_once('/').expect("pointer has a parent");
    record
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .expect("parent is an object")
        .insert(key.to_owned(), value);
    record
}

fn call(source: &str, name: &str, role: &str) -> Value {
    json!({
        "eventSource": source,
        "eventName": name,
        "readOnly": true,
        "userIdentity": {
            "type": "AssumedRole",
            "sessionContext": {"sessionIssuer": {
                "type": "Role",
                "userName": "app",
                "arn": format!("arn:aws:iam::123456789012:role/{role}"),
            }},
        },
    })
}

fn as_root(mut record: Value) -> Value {
    record["userIdentity"] = json!({"type": "Root"});
    record
}

/// `noise` must drop by the named rule, so a kept variant proves the guard and
/// not a rule that never fires.
fn assert_drops_noise_but_keeps_failures(rules: &str, cases: &[(&str, Value)]) -> Engine {
    let rule_set = RuleSet::parse(rules.as_bytes()).expect("example must parse");
    let names: Vec<String> = rule_set.rules.iter().map(|r| r.name.clone()).collect();
    let engine = Engine::new(rule_set).expect("example must build an engine");
    for (rule, noise) in cases {
        match engine.evaluate_linear(noise) {
            Decision::Drop { rule_idx } => assert_eq!(names[rule_idx], *rule),
            Decision::Keep => panic!("{rule:?} no longer drops its noise"),
        }
        let denied = with(noise.clone(), "/errorCode", json!("AccessDenied"));
        assert_eq!(
            engine.evaluate_linear(&denied),
            Decision::Keep,
            "{rule:?} drops a denied call"
        );
        if needs_a_role(rules, rule) {
            let other_role = with(
                noise.clone(),
                "/userIdentity/sessionContext/sessionIssuer/arn",
                json!("arn:aws:iam::123456789012:role/unlisted"),
            );
            assert_eq!(
                engine.evaluate_linear(&other_role),
                Decision::Keep,
                "{rule:?} drops the same call from an unlisted role"
            );
        }
    }
    engine
}

fn keeps_failed_calls(rule: &Rule) -> bool {
    rule.matches
        .iter()
        .any(|m| m.field == "errorCode" && matches!(m.op, MatchOp::Absent(true)) && !m.negate)
}

/// Root has no session issuer, so a rule that needs one cannot match it.
fn keeps_root(rule: &Rule) -> bool {
    let rejects_root = |m: &Match| match &m.op {
        MatchOp::Regex(p) => (p == "^AssumedRole$") && !m.negate,
        MatchOp::Equals(v) => (v == "Root") == m.negate,
        MatchOp::AnyOf(vs) => vs.iter().any(|v| v == "Root") == m.negate,
        MatchOp::Absent(_) => false,
    };
    rule.matches.iter().any(|m| {
        if m.field == "userIdentity.type" {
            rejects_root(m)
        } else if m
            .field
            .starts_with("userIdentity.sessionContext.sessionIssuer.")
        {
            match m.op {
                MatchOp::Absent(absent) => absent == m.negate,
                _ => !m.negate,
            }
        } else {
            false
        }
    })
}

const ISSUER_ARN: &str = "userIdentity.sessionContext.sessionIssuer.arn";

fn needs_a_role(rules: &str, name: &str) -> bool {
    let rules = RuleSet::parse(rules.as_bytes()).expect("must parse").rules;
    let rule = rules.iter().find(|r| r.name == name).expect("rule exists");
    rule.matches
        .iter()
        .any(|m| m.field == ISSUER_ARN && !m.negate && !matches!(m.op, MatchOp::Absent(_)))
}

/// The caller picks its user agent and session name, so neither can be the
/// only thing that separates noise from an attacker.
fn has_a_scope_the_caller_cannot_choose(rule: &Rule) -> bool {
    rule.matches.iter().any(|m| {
        let prefix = match m.field.as_str() {
            ISSUER_ARN | "requestParameters.roleArn" | "resources[0].ARN" => "arn:aws:",
            "userIdentity.invokedBy"
            | "sourceIPAddress"
            | "userIdentity.accountId"
            | "requestParameters.repositoryName" => "",
            _ => return false,
        };
        match &m.op {
            MatchOp::Regex(p) => !m.negate && p.starts_with(&format!("^{prefix}")),
            MatchOp::Equals(v) => !m.negate && v.starts_with(prefix),
            MatchOp::AnyOf(vs) => !m.negate && vs.iter().all(|v| v.starts_with(prefix)),
            MatchOp::Absent(absent) => m.field == "userIdentity.invokedBy" && *absent == m.negate,
        }
    })
}

fn assert_every_rule_keeps_evidence(rules: &str) -> usize {
    let rules = RuleSet::parse(rules.as_bytes()).expect("must parse").rules;
    for rule in &rules {
        assert!(
            keeps_failed_calls(rule),
            "{:?} would drop failed calls",
            rule.name
        );
        assert!(keeps_root(rule), "{:?} could drop root activity", rule.name);
        assert!(
            has_a_scope_the_caller_cannot_choose(rule),
            "{:?} matches on caller-chosen values alone",
            rule.name
        );
    }
    rules.len()
}

#[test]
fn every_example_rule_keeps_evidence() {
    assert_every_rule_keeps_evidence(include_str!("../../../examples/rules.v2.example.yaml"));
    assert_every_rule_keeps_evidence(include_str!("fixtures/rules.example.yaml"));
}

#[test]
fn every_v2_docs_rule_keeps_evidence() {
    for (docs, v1_rules) in [
        (include_str!("../../../docs/rules.md"), 1),
        (include_str!("../../../README.md"), 0),
    ] {
        let checked: usize = docs
            .split("```yaml\n")
            .skip(1)
            .filter_map(|rest| rest.split("```").next())
            .filter(|block| block.contains("- name:") && !block.contains("field_name:"))
            .map(|block| {
                if block.contains("version:") {
                    assert_every_rule_keeps_evidence(block)
                } else {
                    assert_every_rule_keeps_evidence(&format!("version: 2.0.0\nrules:\n{block}"))
                }
            })
            .sum();
        assert_eq!(checked, docs.matches("- name:").count() - v1_rules);
    }
}

#[test]
fn v2_example_keeps_security_evidence() {
    let s3 = "s3.amazonaws.com";
    let kms = "kms.amazonaws.com";
    let sts = "sts.amazonaws.com";
    let data_key = call(kms, "GenerateDataKey", "orders-api");
    let dynamodb = call("dynamodb.amazonaws.com", "GetItem", "orders-api");
    let invoke = call("lambda.amazonaws.com", "Invoke", "job-scheduler");
    let ecr = with(
        call("ecr.amazonaws.com", "BatchGetImage", "dev-app"),
        "/requestParameters",
        json!({"repositoryName": "base-images"}),
    );
    let artifact = with(
        call(s3, "PutObject", "ci"),
        "/resources",
        json!([{"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::build-artifacts-prod/k"}]),
    );
    let describe = call(
        "ec2.amazonaws.com",
        "DescribeInstances",
        "inventory-scanner",
    );
    let config = call("config.amazonaws.com", "PutEvaluations", "config-rules");
    let web_identity = with(
        call(sts, "AssumeRoleWithWebIdentity", "app"),
        "/requestParameters",
        json!({"roleArn": "arn:aws:iam::111122223333:role/ci"}),
    );
    let cases = [
        ("KMS data-key operations", data_key.clone()),
        (
            "Routine S3 object reads by internal tooling",
            call(s3, "GetObject", "internal-tooling"),
        ),
        (
            "SSM parameter reads by Lambda",
            call(
                "ssm.amazonaws.com",
                "GetParameter",
                "service-role/config-reader-app",
            ),
        ),
        (
            "Successful read-only describes from automation",
            describe.clone(),
        ),
        (
            "KMS decrypts made through an AWS service",
            with(
                call(kms, "Decrypt", "app"),
                "/userIdentity/invokedBy",
                json!(s3),
            ),
        ),
        ("DynamoDB reads outside the console", dynamodb.clone()),
        (
            "Lambda invokes by anything but root or IAM users",
            invoke.clone(),
        ),
        ("ECR image pulls from non-production roles", ecr.clone()),
        (
            "Config rule evaluations that carry a session",
            config.clone(),
        ),
        ("S3 writes to the known noisy bucket", artifact.clone()),
        (
            "Sandbox-account roles assumed by one role",
            with(
                call(sts, "AssumeRole", "app"),
                "/resources",
                json!([{"accountId": "111122223333"}]),
            ),
        ),
        (
            "Sandbox assume-role with no KMS resource involved",
            web_identity.clone(),
        ),
        (
            "Tag lookups",
            call(s3, "ListTagsForResource", "inventory-scanner"),
        ),
    ];
    let engine = assert_drops_noise_but_keeps_failures(
        include_str!("../../../examples/rules.v2.example.yaml"),
        &cases,
    );

    let login = |identity: &str, result: &str| {
        json!({
            "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin",
            "userIdentity": {"type": identity},
            "responseElements": {"ConsoleLogin": result},
        })
    };
    for (label, record) in [
        ("failed user sign-in", login("IAMUser", "Failure")),
        ("failed root sign-in", login("Root", "Failure")),
        ("root sign-in", login("Root", "Success")),
        ("root data key", as_root(data_key)),
        (
            "root log stream",
            as_root(call("logs.amazonaws.com", "CreateLogStream", "app")),
        ),
        (
            "root object delete",
            with(
                as_root(artifact.clone()),
                "/eventName",
                json!("DeleteObject"),
            ),
        ),
        (
            "write to a bucket with a similar name",
            with(
                artifact,
                "/resources/0/ARN",
                json!("arn:aws:s3:::build-artifacts-evil/k"),
            ),
        ),
        (
            "root tag lookup",
            as_root(call(s3, "ListTagsForResource", "app")),
        ),
        ("root S3 read", as_root(call(s3, "GetObject", "app"))),
        (
            "root decrypt through a service",
            with(
                as_root(call(kms, "Decrypt", "app")),
                "/userIdentity/invokedBy",
                json!(s3),
            ),
        ),
        (
            "decrypt through a service by another role",
            with(
                call(kms, "Decrypt", "admin"),
                "/userIdentity/invokedBy",
                json!(s3),
            ),
        ),
        (
            "root decrypt from EKS",
            with(
                as_root(call(kms, "Decrypt", "app")),
                "/sourceIPAddress",
                json!("eks.amazonaws.com"),
            ),
        ),
        (
            "root target health",
            with(
                as_root(call(
                    "elasticloadbalancing.amazonaws.com",
                    "DescribeTargetHealth",
                    "app",
                )),
                "/userAgent",
                json!("aws-sdk-go/1.44.0 (go1.19)"),
            ),
        ),
        ("root DynamoDB read", as_root(dynamodb)),
        ("root invoke", as_root(invoke)),
        (
            "pull of another repository",
            with(
                ecr.clone(),
                "/requestParameters/repositoryName",
                json!("payments"),
            ),
        ),
        (
            "production pull by a role with a path",
            with(
                ecr.clone(),
                "/userIdentity/sessionContext/sessionIssuer/arn",
                json!("arn:aws:iam::123456789012:role/app/prod-api"),
            ),
        ),
        ("root ECR pull", as_root(ecr)),
        ("root describe", as_root(describe)),
        (
            "Config rule change",
            with(config, "/eventName", json!("PutConfigRule")),
        ),
        (
            "assume-role into the sandbox by another role",
            with(
                call(sts, "AssumeRole", "admin"),
                "/resources",
                json!([{"accountId": "111122223333"}]),
            ),
        ),
        (
            "web identity for another sandbox role",
            with(
                web_identity.clone(),
                "/requestParameters/roleArn",
                json!("arn:aws:iam::111122223333:role/admin"),
            ),
        ),
        (
            "web identity outside the sandbox",
            with(
                web_identity,
                "/requestParameters/roleArn",
                json!("arn:aws:iam::123456789012:role/admin"),
            ),
        ),
    ] {
        assert_eq!(engine.evaluate_linear(&record), Decision::Keep, "{label}");
    }
}

#[test]
fn shipped_example_keeps_security_evidence() {
    let sts = "sts.amazonaws.com";
    let describe = with(
        call(
            "cloudtrail.amazonaws.com",
            "DescribeTrails",
            "inventory-scanner",
        ),
        "/userAgent",
        json!("aws-cli/2.15.0"),
    );
    let state = with(
        with(
            call("s3.amazonaws.com", "GetObject", "terraform-ci"),
            "/userAgent",
            json!("Terraform/1.9.2"),
        ),
        "/requestParameters",
        json!({"bucketName": "tfstate-prod-euw1", "key": "prod/terraform.tfstate"}),
    );
    let renewal = with(
        call(sts, "AssumeRole", "deploy-automation"),
        "/requestParameters",
        json!({
            "roleArn": "arn:aws:iam::123456789012:role/deploy-target",
            "roleSessionName": "botocore-session-1",
        }),
    );
    let datadog = "datadog-integration";
    let irsa = with(
        with(
            call(sts, "AssumeRoleWithWebIdentity", "app"),
            "/requestParameters",
            json!({"roleArn": "arn:aws:iam::123456789012:role/prod-eks-app-irsa-role"}),
        ),
        "/sourceIPAddress",
        json!("198.51.100.17"),
    );
    let cases = [
        (
            "Service Role STS Operations",
            call(sts, "AssumeRole", "aws-service-role/x.amazonaws.com/X"),
        ),
        ("IAM Session Renewals", renewal.clone()),
        (
            "DataDog Integration",
            call(
                "ec2.amazonaws.com",
                "DescribeInstances",
                "datadog-integration",
            ),
        ),
        (
            "DataDog Integration",
            call(
                "monitoring.amazonaws.com",
                "DescribeAlarms",
                "datadog-integration",
            ),
        ),
        (
            "DataDog Integration",
            call("monitoring.amazonaws.com", "GetMetricData", datadog),
        ),
        ("Terraform State Operations", state.clone()),
        ("Kubernetes Service Accounts", irsa.clone()),
        ("Automated Tool Describe Operations", describe.clone()),
        (
            "Lambda Internal Operations",
            with(
                call("lambda.amazonaws.com", "GetFunction20150331v2", "app"),
                "/userIdentity/invokedBy",
                json!("lambda.amazonaws.com"),
            ),
        ),
        (
            "Lambda CloudWatch Logs",
            call("logs.amazonaws.com", "PutLogEvents", "api-handler-role"),
        ),
        (
            "VPC Flow Logs",
            with(
                call("logs.amazonaws.com", "PutLogEvents", "vpc-flow-logs"),
                "/requestParameters",
                json!({"logGroupName": "/aws/vpc/flowlogs"}),
            ),
        ),
        (
            "EKS Describe Operations",
            call(
                "eks.amazonaws.com",
                "DescribeCluster",
                "aws-service-role/eks.amazonaws.com/AWSServiceRoleForAmazonEKS",
            ),
        ),
        (
            "DynamoDB Auto Scaling",
            call(
                "dynamodb.amazonaws.com",
                "UpdateTable",
                "aws-service-role/dynamodb.application-autoscaling.amazonaws.com/\
                 AWSServiceRoleForApplicationAutoScaling_DynamoDBTable",
            ),
        ),
        (
            "CodeBuild Operations",
            call(
                "codebuild.amazonaws.com",
                "BatchGetBuilds",
                "service-role/codebuild-ci",
            ),
        ),
        (
            "CodePipeline Executions",
            call(
                "codepipeline.amazonaws.com",
                "GetPipelineState",
                "deploy-automation",
            ),
        ),
        (
            "CloudFormation Drift Detection",
            call(
                "cloudformation.amazonaws.com",
                "DetectStackDrift",
                "deploy-automation",
            ),
        ),
    ];
    let engine =
        assert_drops_noise_but_keeps_failures(include_str!("fixtures/rules.example.yaml"), &cases);

    for (label, record) in [
        ("root describe", as_root(describe)),
        ("root state read", as_root(state.clone())),
        (
            "root describe through Config",
            with(
                as_root(call("ec2.amazonaws.com", "DescribeInstances", "app")),
                "/userIdentity/invokedBy",
                json!("config.amazonaws.com"),
            ),
        ),
        (
            "root flow log stream",
            with(
                as_root(call("logs.amazonaws.com", "CreateLogStream", "app")),
                "/requestParameters",
                json!({"logGroupName": "/aws/vpc/flowlogs"}),
            ),
        ),
        (
            "session for another role",
            with(
                renewal,
                "/requestParameters/roleArn",
                json!("arn:aws:iam::999999999999:role/admin"),
            ),
        ),
        (
            "Windows password read by DataDog",
            call("ec2.amazonaws.com", "GetPasswordData", datadog),
        ),
        (
            "log read by DataDog",
            call("logs.amazonaws.com", "GetLogEvents", datadog),
        ),
        (
            "state written to another bucket",
            with(
                state.clone(),
                "/requestParameters/bucketName",
                json!("other-bucket"),
            ),
        ),
        (
            "state read by a similarly named role",
            with(
                state.clone(),
                "/userIdentity/sessionContext/sessionIssuer/arn",
                json!("arn:aws:iam::123456789012:role/terraform-other"),
            ),
        ),
        (
            "state read by another role",
            with(
                state,
                "/userIdentity/sessionContext/sessionIssuer/arn",
                json!("arn:aws:iam::123456789012:role/admin"),
            ),
        ),
        (
            "service account role in another account",
            with(
                irsa.clone(),
                "/requestParameters/roleArn",
                json!("arn:aws:iam::999999999999:role/prod-eks-app-irsa-role"),
            ),
        ),
        (
            "service account token used from another address",
            with(irsa, "/sourceIPAddress", json!("203.0.113.9")),
        ),
    ] {
        assert_eq!(engine.evaluate_linear(&record), Decision::Keep, "{label}");
    }
}

#[test]
fn raw_agrees_with_linear_and_indexed_on_corpus() {
    let engine = engine();
    let mut checked = 0usize;
    for record in corpus::records() {
        let value: Value =
            serde_json::from_str(record.json).expect("corpus record must be valid JSON");
        let linear = engine.evaluate_linear(&value);
        let indexed = engine.evaluate(&value);
        let raw = engine
            .evaluate_raw(record.json)
            .expect("a corpus record parses, so projection must not error");
        assert_eq!(linear, indexed, "indexed diverged on {:?}", record.name);
        assert_eq!(linear, raw, "raw diverged on {:?}", record.name);
        checked += 1;
    }
    assert!(checked > 0, "corpus was empty: the property proved nothing");
}

/// The shape `testing::corpus` never constructs: an `eventSource`-unconstrained
/// rule firing under a bucket key another rule also owns.
#[test]
fn indexed_agrees_with_linear_when_an_any_event_source_rule_shares_anothers_bucket() {
    let engine = engine();
    let record = json!({
        "eventSource": "sts.amazonaws.com",
        "eventName": "AssumeRole",
        "requestParameters": {
            "roleArn": "arn:aws:iam::123456789012:role/deploy-target",
            "roleSessionName": "botocore-session-12345"
        },
        "userIdentity": {
            "type": "AssumedRole",
            "sessionContext": {"sessionIssuer": {
                "arn": "arn:aws:iam::123456789012:role/deploy-automation"
            }}
        }
    });
    let text = record.to_string();
    let linear = engine.evaluate_linear(&record);
    let indexed = engine.evaluate(&record);
    let raw = engine.evaluate_raw(&text).expect("record parses");
    assert!(
        matches!(linear, Decision::Drop { .. }),
        "record must exercise the unconstrained rule, or this test proves nothing"
    );
    assert_eq!(
        linear, indexed,
        "indexed diverged from the oracle on the shared-bucket record"
    );
    assert_eq!(
        linear, raw,
        "raw diverged from the oracle on the shared-bucket record"
    );
}

/// Projection must error exactly when a full parse errors, so the pipeline's
/// "unparseable record is KEPT" rule is unchanged.
#[test]
fn raw_errors_exactly_when_full_parse_errors() {
    let engine = engine();
    for bad in [
        r#"{"eventName":"A","x":{"a":[1,2,3,]}}"#,
        r#"{"eventName":"A","x":{a:1}}"#,
        r#"{"eventName":"A""#,
        r#"not json at all"#,
        r#""#,
        // A lone UTF-16 surrogate escape in a subtree no rule references.
        // `serde::de::IgnoredAny` skips a value's bytes without decoding string
        // escapes, so it accepts what a full `Value` parse rejects.
        r#"{"eventName":"A","x":"\uD800"}"#,
    ] {
        let full_ok = serde_json::from_str::<Value>(bad).is_ok();
        let raw_ok = engine.evaluate_raw(bad).is_ok();
        assert_eq!(full_ok, raw_ok, "disagreed on {bad:?}");
    }
}

#[test]
fn evaluate_raw_wildcard_handles_a_non_first_match() {
    let yaml = br#"
version: 2.0.0
rules:
  - name: Noisy bucket anywhere
    matches:
      - field: "resources[*].ARN"
        equals: "arn:aws:s3:::noisy-bucket"
"#;
    let engine = Engine::new(RuleSet::parse(yaml).expect("must parse")).expect("engine must build");
    let record = json!({
        "resources": [
            {"ARN": "arn:aws:s3:::quiet-bucket"},
            {"ARN": "arn:aws:s3:::noisy-bucket"}
        ]
    });
    assert_eq!(
        engine.evaluate_linear(&record),
        engine
            .evaluate_raw(&record.to_string())
            .expect("record parses"),
        "raw diverged from linear when the matching element was not first"
    );
}

#[test]
fn evaluate_raw_handles_index_and_wildcard_sharing_a_node() {
    let yaml = br#"
version: 2.0.0
rules:
  - name: Wildcard matches the shared element
    matches:
      - field: "resources[*].ARN"
        equals: "arn:aws:s3:::a"
  - name: Also touches the fixed subscript
    matches:
      - field: "resources[0].ARN"
        equals: "arn:aws:s3:::never-matches-this-value"
"#;
    let engine = Engine::new(RuleSet::parse(yaml).expect("must parse")).expect("engine must build");
    let record = json!({
        "resources": [
            {"ARN": "arn:aws:s3:::a"},
            {"ARN": "arn:aws:s3:::other"}
        ]
    });
    assert_eq!(
        engine.evaluate_linear(&record),
        engine
            .evaluate_raw(&record.to_string())
            .expect("record parses"),
        "raw diverged from linear when a fixed index and a wildcard shared an array node"
    );
}

#[test]
fn evaluate_raw_agrees_with_linear_on_every_wildcard_operator() {
    let operators = [
        "equals: hit",
        "any_of: [hit, other]",
        "regex: '^hi'",
        "absent: true",
        "absent: false",
    ];
    let records = [
        r#"{"eventName":"X"}"#,
        r#"{"eventName":"X","a":[]}"#,
        r#"{"eventName":"X","a":[{"k":"miss"},{"k":"hit"}]}"#,
        r#"{"eventName":"X","a":[{"k":"hit","k":"miss"}]}"#,
        r#"{"eventName":"X","a":[{"k":"hit"}],"a":[{"k":null}]}"#,
        r#"{"eventName":"X","a":{"k":"hit"}}"#,
        r#"{"eventName":"Y","a":[{"k":"hit"}]}"#,
    ];
    let many = format!(
        r#"{{"eventName":"X","a":[{}{{"k":"hit"}}]}}"#,
        r#"{"k":"miss"},"#.repeat(200)
    );
    let mut dropped = 0;
    for operator in operators {
        for negate in [false, true] {
            let yaml = format!(
                "version: 2.0.0\nrules:\n  - name: r\n    matches:\n      - field: 'a[*].k'\n        {operator}\n        negate: {negate}\n      - field: eventName\n        equals: X\n"
            );
            let engine = Engine::new(RuleSet::parse(yaml.as_bytes()).expect("must parse"))
                .expect("engine must build");
            for record in records.into_iter().chain([many.as_str()]) {
                let LiteralValue(value) = serde_json::from_str(record).expect("must parse");
                let want = engine.evaluate_linear(&value);
                let got = engine.evaluate_raw(record).expect("must parse");
                assert_eq!(got, want, "{operator} negate={negate} on {record}");
                dropped += usize::from(got != Decision::Keep);
            }
        }
    }
    assert_eq!(
        dropped, 35,
        "each operator and its negation split the seven X records"
    );
}

/// Each rule is reachable only by dodging the earlier ones. Missing-entirely,
/// `null`, object and array leaves are all exercised against
/// `equals`/`any_of`/`absent`, since `path.rs` yields nothing for all four and a
/// coercion bug would treat one as an empty-string match.
#[test]
fn evaluate_raw_agrees_with_linear_across_operators_and_value_shapes() {
    let yaml = br#"
version: 2.0.0
rules:
  - name: Equals eventName is Decrypt
    matches:
      - field: eventName
        equals: "Decrypt"
  - name: AnyOf eventSource kms or s3
    matches:
      - field: eventSource
        any_of: ["kms.amazonaws.com", "s3.amazonaws.com"]
  - name: Negated equals eventName is not ConsoleLogin
    matches:
      - field: eventName
        equals: "ConsoleLogin"
        negate: true
  - name: Negated any_of userIdentity type is not privileged
    matches:
      - field: userIdentity.type
        any_of: ["Root", "IAMUser"]
        negate: true
  - name: Resources first ARN is the critical bucket
    matches:
      - field: "resources[0].ARN"
        equals: "arn:aws:s3:::critical-bucket"
  - name: Response count equals one
    matches:
      - field: responseElements.count
        equals: "1"
  - name: ReadOnly is true
    matches:
      - field: readOnly
        equals: "true"
  - name: Latency equals a scientific-notation literal
    matches:
      - field: latency
        equals: "1.5e-7"
  - name: Ratio equals a trailing-zero float literal
    matches:
      - field: ratio
        equals: "1.0"
  - name: ErrorCode absent
    matches:
      - field: errorCode
        absent: true
  - name: ErrorCode present
    matches:
      - field: errorCode
        absent: false
"#;
    let rule_set = RuleSet::parse(yaml).expect("inline ruleset must parse");
    let rule_count = rule_set.rules.len();
    let engine = Engine::new(rule_set).expect("inline ruleset must compile");

    // Every record below shares this prefix unless noted: it dodges rules 0-3
    // so later cases can isolate rules 4-10 without an earlier broad rule
    // shadowing them.
    let neutral = || {
        json!({
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
            "userIdentity": {"type": "IAMUser"}
        })
    };
    fn with(mut base: Value, extra: Value) -> Value {
        base.as_object_mut()
            .expect("neutral base is an object")
            .extend(extra.as_object().expect("extra is an object").clone());
        base
    }

    let records: Vec<(&str, Value)> = vec![
        ("baseline: errorCode absent entirely", neutral()),
        (
            "equals fires: eventName literally Decrypt",
            json!({"eventName": "Decrypt", "eventSource": "other.amazonaws.com"}),
        ),
        (
            "any_of fires: eventSource is kms.amazonaws.com",
            json!({"eventName": "SomethingElse", "eventSource": "kms.amazonaws.com"}),
        ),
        (
            "negated equals fires: eventName missing entirely",
            json!({
                "eventSource": "signin.amazonaws.com",
                "userIdentity": {"type": "IAMUser"}
            }),
        ),
        (
            "negated equals fires: eventName is an object, not a scalar",
            json!({
                "eventName": {"nested": "x"},
                "eventSource": "signin.amazonaws.com",
                "userIdentity": {"type": "IAMUser"}
            }),
        ),
        (
            "negated equals fires: eventName is an array, not a scalar",
            json!({
                "eventName": ["a", "b"],
                "eventSource": "signin.amazonaws.com",
                "userIdentity": {"type": "IAMUser"}
            }),
        ),
        (
            "negated equals fires: eventName is null",
            json!({
                "eventName": null,
                "eventSource": "signin.amazonaws.com",
                "userIdentity": {"type": "IAMUser"}
            }),
        ),
        (
            "negated any_of fires: userIdentity.type is a non-member value",
            json!({
                "eventName": "ConsoleLogin",
                "eventSource": "signin.amazonaws.com",
                "userIdentity": {"type": "AssumedRole"}
            }),
        ),
        (
            "negated any_of fires: userIdentity missing entirely",
            json!({"eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com"}),
        ),
        (
            "negated any_of fires: userIdentity.type is null",
            json!({
                "eventName": "ConsoleLogin",
                "eventSource": "signin.amazonaws.com",
                "userIdentity": {"type": null}
            }),
        ),
        (
            "negated any_of fires: userIdentity is a scalar, not an object",
            json!({
                "eventName": "ConsoleLogin",
                "eventSource": "signin.amazonaws.com",
                "userIdentity": "AROAEXAMPLE"
            }),
        ),
        (
            "negated any_of does not fire: userIdentity.type is Root",
            with(neutral(), json!({"userIdentity": {"type": "Root"}})),
        ),
        (
            "fixed subscript equals fires: resources[0].ARN matches",
            with(
                neutral(),
                json!({"resources": [{"ARN": "arn:aws:s3:::critical-bucket"}]}),
            ),
        ),
        (
            "fixed subscript does not fire: resources is empty",
            with(neutral(), json!({"resources": []})),
        ),
        (
            "fixed subscript does not fire: element 0 has no ARN key",
            with(
                neutral(),
                json!({"resources": [{"type": "AWS::S3::Bucket"}]}),
            ),
        ),
        (
            "fixed subscript does not fire: resources is an object, not an array",
            with(
                neutral(),
                json!({"resources": {"ARN": "arn:aws:s3:::critical-bucket"}}),
            ),
        ),
        (
            "integer leaf equals fires: responseElements.count is 1",
            with(neutral(), json!({"responseElements": {"count": 1}})),
        ),
        (
            "integer leaf equals does not fire: responseElements.count is 2",
            with(neutral(), json!({"responseElements": {"count": 2}})),
        ),
        (
            "bool leaf equals fires: readOnly is true",
            with(neutral(), json!({"readOnly": true})),
        ),
        (
            "bool leaf equals does not fire: readOnly is false",
            with(neutral(), json!({"readOnly": false})),
        ),
        (
            "float leaf equals fires: latency is 1.5e-7 (T11's bug)",
            with(neutral(), json!({"latency": 1.5e-7})),
        ),
        (
            "float leaf equals fires: ratio is 1.0 (T11's bug)",
            with(neutral(), json!({"ratio": 1.0})),
        ),
        (
            "absent(false) fires: errorCode is present",
            with(neutral(), json!({"errorCode": "AccessDenied"})),
        ),
        (
            "absent(true) still fires: errorCode is null",
            with(neutral(), json!({"errorCode": null})),
        ),
        (
            "absent(true) still fires: errorCode is an empty object",
            with(neutral(), json!({"errorCode": {}})),
        ),
        (
            "absent(true) still fires: errorCode is an empty array",
            with(neutral(), json!({"errorCode": []})),
        ),
        (
            "absent(true) still fires: errorCode is a non-empty array",
            with(neutral(), json!({"errorCode": ["x"]})),
        ),
    ];

    let mut fired_rules = std::collections::HashSet::new();
    for (label, record) in &records {
        let text = record.to_string();
        let linear = engine.evaluate_linear(record);
        let indexed = engine.evaluate(record);
        let raw = engine
            .evaluate_raw(&text)
            .unwrap_or_else(|e| panic!("{label}: record must parse: {e}; record={record}"));
        assert_eq!(
            linear, indexed,
            "{label}: indexed diverged from the oracle; record={record}"
        );
        assert_eq!(
            linear, raw,
            "{label}: raw diverged from the oracle; record={record}"
        );
        if let Decision::Drop { rule_idx } = linear {
            fired_rules.insert(rule_idx);
        }
    }
    assert_eq!(
        fired_rules.len(),
        rule_count,
        "every rule must fire on at least one record, or this test is vacuously \
         comparing Keep to Keep for that rule; fired {fired_rules:?} of {rule_count} rules"
    );
}

proptest::proptest! {
    #[test]
    fn raw_agrees_with_linear_on_generated_records(
        event_source in proptest::option::of("[a-z]{1,8}\\.amazonaws\\.com"),
        event_name in proptest::option::of("[A-Za-z]{1,12}"),
        read_only in proptest::option::of(proptest::bool::ANY),
        error_code in proptest::option::of("[A-Za-z]{1,16}"),
    ) {
        let mut obj = serde_json::Map::new();
        if let Some(v) = event_source { obj.insert("eventSource".into(), v.into()); }
        if let Some(v) = event_name { obj.insert("eventName".into(), v.into()); }
        if let Some(v) = read_only { obj.insert("readOnly".into(), v.into()); }
        if let Some(v) = error_code { obj.insert("errorCode".into(), v.into()); }
        let value = Value::Object(obj);
        let text = value.to_string();

        let engine = cached_engine();
        proptest::prop_assert_eq!(
            engine.evaluate_linear(&value),
            engine.evaluate_raw(&text).expect("generated JSON parses")
        );
    }
}
