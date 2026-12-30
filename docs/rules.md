# Rules

The rules document lists exclusion rules. A CloudTrail record is **dropped** when it matches any rule; a rule matches when **all** of its `matches[]` conditions match. Records that survive filtering are written to the destination.

- [Evaluation model](#evaluation-model)
- [Schema](#schema)
- [Schema v2](#schema-v2)
- [How a record is evaluated](#how-a-record-is-evaluated)
- [The rule index and the `always` bucket](#the-rule-index-and-the-always-bucket)
- [Validating a ruleset](#validating-a-ruleset)

## Evaluation model

- **AND within a rule** — every condition in `matches[]` must match the record.
- **OR across rules** — if _any_ rule matches, the record is dropped.

So a rule is a conjunction of field/regex tests, and the ruleset is a disjunction of rules. Rules are exclusions: matching means "drop this noisy event".

## Schema

Modeled on [`examples/rules.example.yaml`](../examples/rules.example.yaml):

```yaml
version: 1.0.0 # semver — the rules schema version (see note below)

meta: # optional, informational only
  description: Example CloudTrail filtering rules for common AWS services
  author: security-team
  created_at: 2024-01-01
  updated_at: 2024-01-15
  tags: [production, security, cost-optimization]
  labels:
    environment: production
    team: security

rules:
  - name: EKS KMS Operations # unique, human-readable; used in metrics + CLI output
    matches: # AND — all conditions must match
      - field_name: eventName
        regex: "^(Decrypt|Encrypt|Sign|GenerateDataKey)$"
      - field_name: eventSource
        regex: "^kms\\.amazonaws\\.com$"
      - field_name: sourceIPAddress
        regex: "^eks\\.amazonaws\\.com$"
```

| Field                  | Meaning                                                                                                                                                                                       |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `version`              | Semver string identifying the rules schema (e.g. `1.0.0`). **This is semver — unlike the settings file's integer `version: 1`** (see [configuration.md](configuration.md#the-settings-file)). |
| `meta`                 | Optional free-form metadata (description, author, tags, labels). Not used for filtering.                                                                                                      |
| `rules[].name`         | Unique rule name. Must be unique — duplicate names are a validation error. Appears in `RuleDrops` metrics (dimension `Rule`) and in `test`/`filter` output.                                   |
| `rules[].matches[]`    | Non-empty list of conditions, AND-ed together. An empty `matches` is a validation error.                                                                                                      |
| `matches[].field_name` | Dotted path into the CloudTrail record (e.g. `userIdentity.sessionContext.sessionIssuer.arn`).                                                                                                |
| `matches[].regex`      | Rust-regex pattern the field's string value must match. Mind the [YAML quoting trap](configuration.md#the-yaml-quoting-trap).                                                                 |

> **v1 cannot keep failed calls.** It has no `absent` or `negate`, so the rule above also drops a denied `Decrypt`. Use [schema v2](#schema-v2) for new rules.

> **`version` is semver here (`1.0.0`), integer in settings (`1`).** The two files use the same key name for different schemes; do not copy one into the other.

## Schema v2

Version `2.x` replaces `field_name`/`regex` with `field` plus exactly one of four operators, and an optional `negate`. v1 documents (`version: 1.x`, `field_name`/`regex` only) keep evaluating unchanged: v1's `field_name` is a literal dotted key path, with no subscript or wildcard syntax — v2's `field` is what adds them. Migrating to v2 is optional, not forced.

```yaml
version: 2.0.0

rules:
  - name: Automated Tool Describe Operations
    matches:
      - field: eventName
        regex: "^Describe.*$"
      - field: readOnly
        equals: "true"
      - field: userIdentity.sessionContext.sessionIssuer.arn
        any_of:
          - arn:aws:iam::123456789012:role/inventory-scanner
          - arn:aws:iam::123456789012:role/deploy-automation
      - field: errorCode
        absent: true
      - field: resources[*].ARN
        equals: "arn:aws:s3:::noisy-bucket"
        negate: true
```

> **What `[*]` costs.** A record is read a second time when a rule with a `[*]` path, like `resources[*].ARN` above, is reached: the index selected the rule and its other conditions matched. Rules that share the path share that read. It tests all of them on each array element, even when the first one matches. Give such a rule an indexable `eventName` or `eventSource` condition and most records never pay for it.

| Field              | Meaning                                                                                                                                                                                                                                                                         |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `matches[].field`  | Dotted path, like v1's `field_name`, plus optional array subscripts: `resources[0].ARN` indexes one element, `resources[*].ARN` matches if _any_ element does. At most 128 segments, in both schema versions.                                                                   |
| `matches[].regex`  | Same as v1: a Rust-regex pattern the resolved value must match.                                                                                                                                                                                                                 |
| `matches[].equals` | The resolved value must equal this string exactly — no regex, no partial match.                                                                                                                                                                                                 |
| `matches[].any_of` | The resolved value must equal one of these strings. Must not be empty.                                                                                                                                                                                                          |
| `matches[].absent` | `true`: the field must resolve to nothing (missing, `null`, or a non-scalar). `false`: it must resolve to a scalar. The only way to express "this field was never set" — inexpressible in v1. A misspelled `field` also resolves to nothing, so with `true` it widens the drop. |
| `matches[].negate` | Optional, default `false`. Inverts this one condition before the rule ANDs it with the others. A missing field makes a negated condition **true**, so a misspelled `field` widens the drop. Add `absent: false` on the same field to require it.                                |

Exactly one of `regex` / `equals` / `any_of` / `absent` must be set per match; zero or more than one is a validation error at load, same tier as an uncompilable or empty regex or an empty `matches` list. So is a path segment that starts or ends with whitespace or has a control or invisible formatting character, such as a zero-width space. `validate` warns about the same in `equals` and `any_of` values, and about a `regex` with an invisible character, a final newline (`regex: |`), or whitespace before `^` or after `$`.

In both schema versions, a YAML tag that starts with a single `!`, such as `!disabled` or `!not`, on the document or in `rules` is an error: YAML parsers accept it, but it would have no effect. Other tag forms (`!!not`, `!<not>`) are ignored without an error. Quote text that starts with `!`. A file cut off between two rules is still valid YAML, so check the rule count that `validate` prints.

### A worked reference

[`examples/rules.v2.example.yaml`](../examples/rules.v2.example.yaml) is a complete, annotated ruleset that uses **every** v2 option on realistic CloudTrail noise — each operator, both `absent` polarities, `negate` combined with each operator, fixed and wildcard subscripts, deep nested paths, and the `always`-bucket and condition-ordering cases explained inline. It is compiled and checked by the test suite, so it cannot drift from the code.

```sh
cloudtrail-rs validate examples/rules.v2.example.yaml
```

Values are compared as scalars: a bool is matched as `true` or `false`, so `readOnly: true` is written `equals: "true"`. A number is matched in a normalized form, which can differ from the text in the log. Integers written with digits only, optionally after a minus sign, keep them from `-9223372036854775808` to `18446744073709551615`, except that `-0` becomes `-0.0`. Any other number becomes the text of the nearest 64-bit float: `1.50` becomes `1.5`, `1e2` and `1E2` become `100.0`, and `18446744073709551616` becomes `1.8446744073709552e+19`. Write the normalized form in the rule: with `negate: true`, another spelling makes the condition true and can drop the record. A path landing on an object, an array, `null`, or nothing resolves to nothing — which is what `absent: true` matches.

## How a record is evaluated

```mermaid
flowchart TD
    REC["CloudTrail record"] --> IDX{"Look up the record's<br/>eventSource and eventName<br/>in the rule index"}
    IDX -->|"rules permitted by<br/>both dimensions"| SUB["Candidate rules"]
    IDX --> ALW["+ every rule in the<br/>'always' bucket"]
    SUB --> EVAL
    ALW --> EVAL
    EVAL{"For each candidate rule:<br/>do ALL matches[] match?"}
    EVAL -->|"a rule fully matches"| DROP["DROP record<br/>(RuleDrops[rule]++)"]
    EVAL -->|"no rule matches"| KEEP["KEEP record"]
```

Only rules that _could_ apply to the record's `eventSource` and `eventName` are evaluated, plus the `always` bucket — the rest are skipped entirely. This is what keeps per-record cost low even with a large ruleset.

## The rule index and the `always` bucket

The index has two dimensions, `eventSource` and `eventName`. For each rule it extracts the literal values that rule restricts each field to, so filtering a record only checks the rules that could possibly apply to it. Constraining either field is enough; constraining both narrows further.

`equals` and `any_of` supply their literals directly. A `regex` supplies literals only when the pattern is an anchored alternation of plain strings (`^kms\.amazonaws\.com$` → one literal; `^(monitoring|logs|ec2)\.amazonaws\.com$` → three).

Extraction is **conservative**: a rule is only skipped when the index can prove it cannot fire. A rule constrained on neither field lands in a catch-all `always` bucket that is checked against _every_ record, defeating the optimization for that rule. These are the ways a condition fails to yield literals:

- a `regex` with inline flags (`(?i)`), character classes, quantifiers, nested groups, or no anchors,
- `absent` — it says the field has no value, which narrows nothing,
- `negate: true` on the condition — it says which values must _not_ appear, which excludes nothing,
- a condition on a nested path (`userIdentity.type`) rather than on `eventSource` or `eventName` itself.

```yaml
# Falls into `always`: no anchors, index extraction gives up.
- name: KMS operations, unanchored
  matches:
    - field: eventSource
      regex: "kms.amazonaws.com"
    - field: readOnly
      equals: "true"
    - field: userIdentity.sessionContext.sessionIssuer.arn
      equals: arn:aws:iam::123456789012:role/inventory-scanner
    - field: errorCode
      absent: true

# Indexed: a single anchored literal.
- name: KMS operations
  matches:
    - field: eventSource
      regex: "^kms\\.amazonaws\\.com$"
    - field: readOnly
      equals: "true"
    - field: userIdentity.sessionContext.sessionIssuer.arn
      equals: arn:aws:iam::123456789012:role/inventory-scanner
    - field: errorCode
      absent: true

# Also indexed: an anchored literal alternation.
- name: Monitoring services
  matches:
    - field: eventSource
      regex: "^(monitoring|logs|ec2)\\.amazonaws\\.com$"
    - field: readOnly
      equals: "true"
    - field: userIdentity.sessionContext.sessionIssuer.arn
      equals: arn:aws:iam::123456789012:role/inventory-scanner
    - field: errorCode
      absent: true

# Also indexed, on both dimensions, without a regex.
- name: KMS decrypts
  matches:
    - field: eventSource
      equals: kms.amazonaws.com
    - field: eventName
      any_of: ["Decrypt", "GenerateDataKey"]
    - field: userIdentity.sessionContext.sessionIssuer.arn
      equals: arn:aws:iam::123456789012:role/inventory-scanner
    - field: errorCode
      absent: true

# Indexed on eventName alone: no eventSource condition is fine.
- name: Tag lookups
  matches:
    - field: eventName
      equals: ListTagsForResource
    - field: userIdentity.sessionContext.sessionIssuer.arn
      equals: arn:aws:iam::123456789012:role/inventory-scanner
    - field: errorCode
      absent: true
```

Rules that constrain neither field (filtering purely on `userIdentity.*`, `userAgent`, etc.) are legitimate and will always land in `always` — the warning is informational there, not necessarily something to fix.

## Tuning a ruleset for speed

### First: a rule that matches means DROP

Every rule here is an **exclusion**. Matching means "this event is noise, discard it", and the ruleset is a disjunction — the first rule that fires ends the record. That asymmetry is what drives all the advice below:

- A **dropped** record short-circuits. Evaluation stops at the first rule that fires, and at the first condition within that rule that fails on the way there.
- A **kept** record is the expensive case. "Keep" means _no rule matched_, which can only be established by evaluating every candidate rule to completion.

So the records you pay most for are the ones you are keeping — the interesting ones you are not filtering. You cannot short-circuit them by writing better rules; you can only stop them from reaching rules in the first place, which is what the index does. That makes index coverage the primary lever, and everything else secondary.

One correctness caution before optimizing: a broader rule drops more, and a rule that over-matches silently destroys audit evidence. Verify with [`cloudtrail-rs test`](cli.md#test-rules-samplejsongz) against a real sample before shipping a rule written for speed.

Scope every rule to something the caller cannot choose: a role ARN (`userIdentity.sessionContext.sessionIssuer.arn`), a resource, or a value AWS sets (`userIdentity.invokedBy`, a service name in `sourceIPAddress`). `userAgent`, `requestParameters.roleSessionName` and the session name in `userIdentity.principalId` are free text: a rule that relies on them alone lets anyone hide by copying the value. `userIdentity.type: AssumedRole` is not a scope either, because stolen role credentials have it too.

Keep the evidence: end a rule with `errorCode` + `absent: true` so failed calls survive, restrict broad rules to `readOnly` calls, and do not match root. Never drop `ConsoleLogin`: a failed sign-in has no `errorCode`, only `responseElements.ConsoleLogin: Failure`, so the `errorCode` guard does not keep it.

### Order rules by how often they fire

Rules are evaluated in the order they appear in the file, first match wins. Put the rules that drop the most volume at the top: a record dropped by rule 1 never touches rules 2..N. Ordering the highest-volume noise first (typically KMS `Decrypt`, S3 reads, CloudWatch Logs `PutLogEvents`, `AssumeRole`) is free and costs nothing to get wrong.

This is the opposite of the guidance for conditions _within_ a rule, which are AND-ed — there you want the most selective first, so the rule fails fast. Rules are OR-ed, so you want the most likely to succeed first.

### The remaining four levers

**Prefer `equals` and `any_of` over an equivalent `regex`.** They are cheaper to evaluate and, more importantly, they always supply index literals. Regex literal extraction is deliberately conservative and gives up on many patterns that look harmless — most surprisingly, a **non-capturing** group:

```yaml
# Indexed.
regex: "^(Get|Put)Object$"

# NOT indexed — `(?` disables extraction, so this rule is checked
# against every record. Same language, silently slower.
regex: "^(?:Get|Put)Object$"

# Best: no regex engine involved at all.
any_of: ["GetObject", "PutObject"]
```

Whenever a pattern is really just a set of fixed strings, write it as `any_of`. That removes the extraction question entirely.

**Order the conditions within a rule cheapest-first.** Conditions are evaluated in the order you write them and short-circuit on the first failure. The compiler only reorders one case — it demotes regexes starting with `.*` or `^.*` to the end — so everything else keeps your authored order. Put the narrow `equals` before the expensive regex:

```yaml
matches:
  - field: eventSource # cheap, and highly selective
    equals: s3.amazonaws.com
  - field: userAgent # expensive; only reached when the above matched
    regex: "^aws-sdk-go/1\\.[0-9]+\\.[0-9]+.*$"
```

**An `always` rule costs its full condition list on every record.** That is the real price of falling out of the index: not a bit test, but regex execution and path resolution per record per unindexed rule. A handful is fine; dozens is the thing `--max-unindexed` exists to catch.

**Pair a `[*]` wildcard with an indexable condition.** Its record is read once more for each distinct `[*]` path a candidate rule reaches. Without an `eventName` or `eventSource` condition that is every record. Prefer a fixed subscript (`resources[0].ARN`) when the position is known. See [Schema v2](#schema-v2).

## Validating a ruleset

[`cloudtrail-rs validate <rules-uri>`](cli.md#validate-uri) compiles the ruleset, prints rule/pattern counts, and warns about every rule that landed in `always` — that warning is your lever to get the speedup back. It also warns about any rule whose conditions are all negated, `absent` or match-anything regexes (`.*`, `\w+`): such a rule matches, and drops, nearly every record. By default it exits non-zero only on an actual config error (bad YAML, invalid semver, unresolvable regex, duplicate rule name, empty `matches`), which is the minimum CI should gate on.

Pass `--max-unindexed <PERCENT>` to also fail when too large a fraction of the ruleset landed in `always`, so a ruleset that silently loses its index fails CI instead of quietly getting slower.

The percentage is **rounded up**, so the gate is never satisfied by rounding a real regression away. On a small ruleset this matters: 1 unindexed rule out of 3 reports 34%, which fails `--max-unindexed 33`.

Use [`cloudtrail-rs test <rules> <sample.json.gz>`](cli.md#test-rules-samplejsongz) against a real sample to confirm rules fire as intended before shipping.

---

See also: [Configuration](configuration.md) · [CLI](cli.md) · [Architecture](architecture.md)
