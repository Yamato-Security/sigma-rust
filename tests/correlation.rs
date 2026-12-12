use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sigma_rust::correlation::*;
use sigma_rust::{Rule, event_from_json, rule_from_yaml};

fn create_test_rule(title: &str) -> Rule {
    let yaml = format!(
        "title: {}\nlogsource:\n  category: test\n  product: test\ndetection:\n  selection:\n    field: value\n  condition: selection",
        title
    );
    rule_from_yaml(&yaml).unwrap()
}
#[test]
fn test_parse_timespan() {
    assert_eq!(
        CorrelationEngine::parse_timespan("30s").unwrap(),
        std::time::Duration::from_secs(30)
    );
    assert_eq!(
        CorrelationEngine::parse_timespan("5m").unwrap(),
        std::time::Duration::from_secs(300)
    );
    assert_eq!(
        CorrelationEngine::parse_timespan("1h").unwrap(),
        std::time::Duration::from_secs(3600)
    );
    assert_eq!(
        CorrelationEngine::parse_timespan("2d").unwrap(),
        std::time::Duration::from_secs(172800)
    );

    // Test invalid formats
    assert!(CorrelationEngine::parse_timespan("").is_err());
    assert!(CorrelationEngine::parse_timespan("5x").is_err());
    assert!(CorrelationEngine::parse_timespan("abc").is_err());
    assert!(CorrelationEngine::parse_timespan("5").is_err());
    for invalid in [
        "0s",
        "0m",
        "0h",
        "0d",
        "9223372036854775808s",
        "18446744073709551615d",
    ] {
        assert!(
            CorrelationEngine::parse_timespan(invalid).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn zero_timespan_returns_an_error_before_bucketing() {
    let a = create_test_rule("A");
    let mut rule = temporal_rule("temporal", &["A"]);
    rule.correlation.timespan = "0s".into();
    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(rule);
    let events = [client_event(&a, 0)];
    assert!(engine.process_events(&events).is_err());

    // Registering a base rule alone should not evaluate it for an unrelated batch.
    engine.add_base_rule("A".into(), a);
    let b = create_test_rule("B");
    assert!(
        engine
            .process_events(&[client_event(&b, 1)])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn test_correlation_condition_comprehensive() {
    // Test gte condition
    let condition = CorrelationCondition {
        gte: Some(10),
        ..Default::default()
    };
    assert!(condition.matches(10));
    assert!(condition.matches(15));
    assert!(!condition.matches(5));

    // Test lte condition
    let condition = CorrelationCondition {
        lte: Some(20),
        ..Default::default()
    };
    assert!(condition.matches(20));
    assert!(condition.matches(15));
    assert!(!condition.matches(25));

    // Test eq condition
    let condition = CorrelationCondition {
        eq: Some(10),
        ..Default::default()
    };
    assert!(condition.matches(10));
    assert!(!condition.matches(15));
    assert!(!condition.matches(5));

    // Test gt condition
    let condition = CorrelationCondition {
        gt: Some(5),
        ..Default::default()
    };
    assert!(condition.matches(10));
    assert!(!condition.matches(5));
    assert!(!condition.matches(3));

    // Test lt condition
    let condition = CorrelationCondition {
        lt: Some(10),
        ..Default::default()
    };
    assert!(condition.matches(5));
    assert!(!condition.matches(10));
    assert!(!condition.matches(15));

    // Test combined conditions
    let condition = CorrelationCondition {
        gte: Some(5),
        lte: Some(20),
        ..Default::default()
    };
    assert!(condition.matches(10));
    assert!(condition.matches(5));
    assert!(condition.matches(20));
    assert!(!condition.matches(3));
    assert!(!condition.matches(25));
}

/// The Sigma correlation spec spells the grouping key `group-by`, with a hyphen. Without
/// `#[serde(rename = "group-by")]` serde looked for `group_by`, found nothing and left the field
/// `None` — and because serde ignores unknown keys by default, the rule still parsed and the
/// caller had no way to notice. Every correlation rule in the wild (SigmaHQ's and Suzaku's alike)
/// writes the hyphenated form, so grouping was dropped and thresholds were evaluated across the
/// whole corpus instead of per user, per source IP or per event id.
#[test]
fn test_group_by_accepts_the_hyphenated_spec_key() {
    let hyphenated = r#"
title: Grouped
correlation:
  type: event_count
  rules:
    - base
  group-by:
    - user
    - src_ip
  timespan: 5m
  condition:
    gte: 3
"#;
    let rule = parse_correlation_rule_from_yaml(hyphenated).unwrap();
    assert!(
        rule.correlation.group_by.is_some(),
        "the spec key `group-by` must deserialize into `group_by`"
    );
    assert_eq!(
        rule.correlation.group_by.unwrap(),
        vec!["user".to_string(), "src_ip".to_string()]
    );

    // The snake_case spelling stays accepted via the alias, so nothing that parsed before breaks.
    let underscored = hyphenated.replace("group-by:", "group_by:");
    let rule = parse_correlation_rule_from_yaml(&underscored).unwrap();
    assert_eq!(
        rule.correlation.group_by.unwrap(),
        vec!["user".to_string(), "src_ip".to_string()]
    );

    // A rule that declares no grouping still yields `None` rather than an empty list.
    let ungrouped = r#"
title: Ungrouped
correlation:
  type: event_count
  rules:
    - base
  timespan: 5m
  condition:
    gte: 3
"#;
    let rule = parse_correlation_rule_from_yaml(ungrouped).unwrap();
    assert!(rule.correlation.group_by.is_none());
}

/// The Sigma correlation spec defines `aliases` as a two-level map — alias name, then
/// referenced-rule name, then the field carrying that alias in that rule's log source. The
/// `FieldAliases` wrapper was not `#[serde(transparent)]`, so serde demanded a redundant nested
/// `aliases:` key underneath `correlation.aliases`. Unlike the `group-by` bug this was a hard
/// parse failure: any spec-conformant rule using aliases was rejected outright.
#[test]
fn test_aliases_parse_in_the_spec_two_level_form() {
    let yaml = r#"
title: Aliased
correlation:
  type: event_count
  rules:
    - rule_a
    - rule_b
  group-by:
    - user
  timespan: 5m
  condition:
    gte: 2
  aliases:
    user:
      rule_a: TargetUserName
      rule_b: SubjectUserName
"#;
    let rule = parse_correlation_rule_from_yaml(yaml).unwrap();
    let aliases = rule.correlation.aliases.as_ref().expect("aliases parsed");
    let user = aliases.aliases.get("user").expect("`user` alias present");
    assert_eq!(user.get("rule_a"), Some(&"TargetUserName".to_string()));
    assert_eq!(user.get("rule_b"), Some(&"SubjectUserName".to_string()));
}

/// Aliases are only useful if the engine actually resolves them, so drive the parsed rule
/// through `process_events`: two base rules name the same user in differently-spelled fields,
/// and the alias has to collapse them into one group for the `gte: 2` threshold to trip.
#[test]
fn test_aliases_accept_the_legacy_nested_form_emitted_by_earlier_releases() {
    // Before the transparent representation, serializing a FieldAliases produced a redundant
    // nested `aliases:` key. Rules persisted in that shape must keep parsing.
    let yaml = r#"
title: Legacy Aliases
correlation:
    type: value_count
    rules:
        - rule_a
        - rule_b
    group-by:
        - user
    timespan: 1h
    condition:
        gte: 3
        field: user
    aliases:
        aliases:
            user:
                rule_a: TargetUserName
                rule_b: SubjectUserName
"#;
    let rule: SigmaCorrelationRule =
        yaml_serde::from_str(yaml).expect("legacy nested aliases form must parse");
    let aliases = rule.correlation.aliases.as_ref().expect("aliases present");
    assert_eq!(aliases.aliases["user"]["rule_a"], "TargetUserName");
    assert_eq!(aliases.aliases["user"]["rule_b"], "SubjectUserName");
    // The write path stays on the spec form regardless of which form was read.
    let out = yaml_serde::to_string(&rule).unwrap();
    assert!(
        out.contains("aliases:\n    user:") || out.contains("aliases:\n  user:"),
        "serialized: {out}"
    );
    assert!(!out.contains("aliases:\n    aliases:"), "serialized: {out}");
}

#[test]
fn test_aliases_resolve_fields_per_referenced_rule() {
    let yaml = r#"
title: Aliased
correlation:
  type: event_count
  rules:
    - rule_a
    - rule_b
  group-by:
    - user
  timespan: 5m
  condition:
    gte: 2
  aliases:
    user:
      rule_a: TargetUserName
      rule_b: SubjectUserName
"#;
    let rule = parse_correlation_rule_from_yaml(yaml).unwrap();

    let rule_a = create_test_rule("rule_a");
    let rule_b = create_test_rule("rule_b");

    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(rule);

    let base_time = DateTime::parse_from_rfc3339("2024-01-01T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    let events = vec![
        // alice, seen once under each rule's own spelling of the field
        TimestampedEvent {
            event: event_from_json(r#"{"TargetUserName": "alice"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule_a,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"SubjectUserName": "alice"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(30),
            rule: &rule_b,
        },
        // bob only shows up once, so he must not reach the threshold
        TimestampedEvent {
            event: event_from_json(r#"{"TargetUserName": "bob"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule_a,
        },
    ];

    let results = engine.process_events(&events).unwrap();
    let matched: Vec<_> = results.iter().filter(|r| r.matched).collect();
    assert_eq!(
        matched.len(),
        1,
        "only alice's two differently-named fields should collapse into one group"
    );
    assert_eq!(matched[0].count, 2);
    assert_eq!(matched[0].aggregation_key.group_values, vec!["alice"]);
}

/// The spec allows a bare scalar wherever a list of rule names is expected.
#[test]
fn test_rules_accepts_a_scalar() {
    let yaml = r#"
title: Single rule
correlation:
  type: event_count
  rules: single_rule
  group-by:
    - user
  timespan: 5m
  condition:
    gte: 3
"#;
    let rule = parse_correlation_rule_from_yaml(yaml).unwrap();
    assert_eq!(rule.correlation.rules, vec!["single_rule".to_string()]);

    // The sequence form keeps working.
    let as_seq = yaml.replace("rules: single_rule", "rules:\n    - single_rule");
    let rule = parse_correlation_rule_from_yaml(&as_seq).unwrap();
    assert_eq!(rule.correlation.rules, vec!["single_rule".to_string()]);
}

/// Likewise for `group-by`, whose most common real-world form is a single field name.
#[test]
fn test_group_by_accepts_a_scalar() {
    let yaml = r#"
title: Single group key
correlation:
  type: event_count
  rules:
    - base
  group-by: user
  timespan: 5m
  condition:
    gte: 3
"#;
    let rule = parse_correlation_rule_from_yaml(yaml).unwrap();
    assert_eq!(
        rule.correlation.group_by,
        Some(vec!["user".to_string()]),
        "a scalar `group-by` must become a one-element list"
    );

    // The snake_case alias takes a scalar too.
    let underscored = yaml.replace("group-by: user", "group_by: user");
    let rule = parse_correlation_rule_from_yaml(&underscored).unwrap();
    assert_eq!(rule.correlation.group_by, Some(vec!["user".to_string()]));
}

/// The `group-by` rename changed the *write* path as well as the read path: serializing a
/// correlation rule now emits the hyphenated spec key, where it used to emit `group_by`.
/// Aliases likewise serialize in the flat spec form, with no redundant nested `aliases:` key.
#[test]
fn test_serialization_round_trip_emits_the_spec_keys() {
    let yaml = r#"
title: Round trip
correlation:
  type: event_count
  rules:
    - rule_a
  group-by:
    - user
    - src_ip
  timespan: 5m
  condition:
    gte: 3
  aliases:
    user:
      rule_a: TargetUserName
"#;
    let rule = parse_correlation_rule_from_yaml(yaml).unwrap();
    let serialized = yaml_serde::to_string(&rule).unwrap();

    assert!(
        serialized.contains("group-by:"),
        "serialization must emit the spec key `group-by`, got:\n{serialized}"
    );
    assert!(
        !serialized.contains("group_by:"),
        "the old `group_by` spelling must no longer be written, got:\n{serialized}"
    );
    assert_eq!(
        serialized.matches("aliases:").count(),
        1,
        "aliases must serialize flat, without a redundant nested key, got:\n{serialized}"
    );

    let reparsed = parse_correlation_rule_from_yaml(&serialized).unwrap();
    assert_eq!(reparsed.correlation.group_by, rule.correlation.group_by);
    assert_eq!(reparsed.correlation.rules, rule.correlation.rules);
    assert_eq!(
        reparsed
            .correlation
            .aliases
            .as_ref()
            .unwrap()
            .aliases
            .get("user")
            .and_then(|m| m.get("rule_a")),
        Some(&"TargetUserName".to_string())
    );
}

#[test]
fn test_parse_correlation_rule() {
    let yaml = r#"
title: Multiple failed logons for a single user
status: test
correlation:
  type: event_count
  rules:
    - failed_logon
  group-by:
    - TargetUserName
    - TargetDomainName
  timespan: 5m
  condition:
    gte: 10
tags:
  - brute_force
  - attack.t1110
"#;

    let rule = parse_correlation_rule_from_yaml(yaml).unwrap();
    assert_eq!(rule.title, "Multiple failed logons for a single user");
    assert_eq!(
        rule.correlation.correlation_type,
        CorrelationType::EventCount
    );
    assert_eq!(rule.correlation.rules, vec!["failed_logon"]);
    assert_eq!(
        rule.correlation.group_by,
        Some(vec![
            "TargetUserName".to_string(),
            "TargetDomainName".to_string()
        ])
    );
    assert_eq!(rule.correlation.timespan, "5m");
    assert_eq!(rule.correlation.condition.unwrap().gte, Some(10));
}

#[test]
fn test_parse_value_count_correlation_rule() {
    let yaml = r#"
title: Enumeration of multiple high-privilege groups
status: stable
correlation:
  type: value_count
  rules:
    - privileged_group_enumeration
  group-by:
    - SubjectUserName
  timespan: 15m
  condition:
    gte: 4
    field: TargetUserName
level: high
"#;

    let rule = parse_correlation_rule_from_yaml(yaml).unwrap();
    assert_eq!(
        rule.correlation.correlation_type,
        CorrelationType::ValueCount
    );
    assert_eq!(
        rule.correlation.group_by,
        Some(vec!["SubjectUserName".to_string()])
    );
    assert_eq!(
        rule.correlation.condition.clone().unwrap().field,
        Some("TargetUserName".to_string())
    );
    assert_eq!(rule.correlation.condition.unwrap().gte, Some(4));
}

#[test]
fn test_parse_temporal_correlation_rule() {
    let yaml = r#"
title: CVE-2023-22518 Exploit Chain
description: Access to endpoint vulnerable to CVE-2023-22518 with suspicious process creation
status: experimental
correlation:
  type: temporal
  rules:
    - a902d249-9b9c-4dc4-8fd0-fbe528ef965c
    - 1ddaa9a4-eb0b-4398-a9fe-7b018f9e23db
  timespan: 10s
  condition:
    gte: 2
level: high
"#;

    let rule = parse_correlation_rule_from_yaml(yaml).unwrap();
    assert_eq!(rule.correlation.correlation_type, CorrelationType::Temporal);
    assert_eq!(rule.correlation.rules.len(), 2);
    assert_eq!(rule.correlation.timespan, "10s");
}

#[test]
fn parse_correlation_and_base_rules() {
    let yaml = r#"
title: Correlation Rule
correlation:
  type: temporal
  rules:
    - rule1
    - rule2
  timespan: 15m
  condition:
    eq: 2
---
name: rule1
title: Base Rule 1
logsource:
    category: test
    product: windows
detection:
  selection:
    field1: value1
  condition: selection
---
name: rule2
title: Base Rule 2
logsource:
    category: test
    product: windows
detection:
  selection:
    field2: value2
  condition: selection
"#;

    let (correlation_rules, base_rules) = parse_rules_from_yaml(yaml).unwrap();

    assert_eq!(correlation_rules.len(), 1);
    assert_eq!(base_rules.len(), 2);

    assert_eq!(correlation_rules[0].title, "Correlation Rule");

    assert_eq!(base_rules[0].0, "rule1");
    assert_eq!(base_rules[1].0, "rule2");
}

#[test]
fn test_event_count_correlation() {
    let mut engine = CorrelationEngine::new();

    let rule = SigmaCorrelationRule {
        title: "Test Rule".to_string(),
        correlation: CorrelationSection {
            correlation_type: CorrelationType::EventCount,
            rules: vec!["test_rule".to_string()],
            group_by: Some(vec!["user".to_string()]),
            timespan: "5m".to_string(),
            condition: Some(CorrelationCondition {
                gte: Some(3),
                ..Default::default()
            }),
            generate: None,
            aliases: None,
        },
        ..Default::default()
    };

    engine.add_correlation_rule(rule);

    let base_time = DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let rule: Rule = create_test_rule("test_rule");
    let events = vec![
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(30),
            rule: &rule,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(60),
            rule: &rule,
        },
    ];

    let results = engine.process_events(&events).unwrap();
    assert_eq!(results.len(), 1);
    assert!(results[0].matched);
    assert_eq!(results[0].count, 3);
}

#[test]
fn test_event_count_correlation_multiple_groups() {
    let mut engine = CorrelationEngine::new();

    let rule = SigmaCorrelationRule {
        title: "Test Rule".to_string(),
        correlation: CorrelationSection {
            correlation_type: CorrelationType::EventCount,
            rules: vec!["test_rule".to_string()],
            group_by: Some(vec!["user".to_string()]),
            timespan: "5m".to_string(),
            condition: Some(CorrelationCondition {
                gte: Some(2),
                ..Default::default()
            }),
            generate: None,
            aliases: None,
        },
        ..Default::default()
    };

    engine.add_correlation_rule(rule);

    let base_time = DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let rule: Rule = create_test_rule("test_rule");
    let events = vec![
        // Alice events (should match)
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(30),
            rule: &rule,
        },
        // Bob events (should match)
        TimestampedEvent {
            event: event_from_json(r#"{"user": "bob"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(60),
            rule: &rule,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "bob"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(90),
            rule: &rule,
        },
        // Charlie events (should not match - only 1 event)
        TimestampedEvent {
            event: event_from_json(r#"{"user": "charlie"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(120),
            rule: &rule,
        },
    ];

    let results = engine.process_events(&events).unwrap();
    assert_eq!(results.len(), 3); // One result per group

    let matched_results: Vec<_> = results.iter().filter(|r| r.matched).collect();
    assert_eq!(matched_results.len(), 2); // Alice and Bob should match

    for result in matched_results {
        assert_eq!(result.count, 2);
    }
}

#[test]
fn test_event_count_time_window() {
    let mut engine = CorrelationEngine::new();

    let rule = SigmaCorrelationRule {
        title: "Test Rule".to_string(),
        correlation: CorrelationSection {
            correlation_type: CorrelationType::EventCount,
            rules: vec!["test_rule".to_string()],
            group_by: Some(vec!["user".to_string()]),
            timespan: "5m".to_string(),
            condition: Some(CorrelationCondition {
                gte: Some(3),
                lte: None,
                eq: None,
                gt: None,
                lt: None,
                field: None,
            }),
            generate: None,
            aliases: None,
        },
        ..Default::default()
    };

    engine.add_correlation_rule(rule);
    let rule: Rule = create_test_rule("test_rule");
    let base_time = DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let events = vec![
        // Events within 5 minutes - should be grouped together
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::minutes(2),
            rule: &rule,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::minutes(4),
            rule: &rule,
        },
        // The gap from the previous event is longer than five minutes.
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::minutes(10),
            rule: &rule,
        },
    ];

    let results = engine.process_events(&events).unwrap();
    assert_eq!(results.len(), 2);

    let matched_results: Vec<_> = results.iter().filter(|r| r.matched).collect();
    assert_eq!(matched_results.len(), 1); // Only the first three events match.
    assert_eq!(matched_results[0].count, 3);
}

#[test]
fn test_value_count_correlation() {
    let mut engine = CorrelationEngine::new();

    let rule = SigmaCorrelationRule {
        title: "Test Value Count Rule".to_string(),
        correlation: CorrelationSection {
            correlation_type: CorrelationType::ValueCount,
            rules: vec!["test_rule".to_string()],
            group_by: Some(vec!["user".to_string()]),
            timespan: "15m".to_string(),
            condition: Some(CorrelationCondition {
                gte: Some(3),
                lte: None,
                eq: None,
                gt: None,
                lt: None,
                field: Some("target".to_string()),
            }),
            generate: None,
            aliases: None,
        },
        ..Default::default()
    };

    engine.add_correlation_rule(rule);

    let base_time = DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let rule: Rule = create_test_rule("test_rule");
    let events = vec![
        // Alice targeting different systems
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice", "target": "system1"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice", "target": "system2"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::minutes(5),
            rule: &rule,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice", "target": "system3"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::minutes(10),
            rule: &rule,
        },
        // Bob targeting only two systems
        TimestampedEvent {
            event: event_from_json(r#"{"user": "bob", "target": "system1"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "bob", "target": "system2"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::minutes(5),
            rule: &rule,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "bob", "target": "system2"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::minutes(10),
            rule: &rule,
        },
    ];

    let results = engine.process_events(&events).unwrap();
    assert_eq!(results.len(), 2); // One result per user

    let matched_results: Vec<_> = results.iter().filter(|r| r.matched).collect();
    assert_eq!(matched_results.len(), 1); // Only Alice should match (3 distinct targets)

    for result in &matched_results {
        if result
            .aggregation_key
            .group_values
            .contains(&"alice".to_string())
        {
            assert_eq!(result.count, 3);
        }
    }

    let unmatched_results: Vec<_> = results.iter().filter(|r| !r.matched).collect();
    for result in &unmatched_results {
        if result
            .aggregation_key
            .group_values
            .contains(&"bob".to_string())
        {
            assert_eq!(result.count, 2); // Bob only has 2 distinct targets
        }
    }
}

#[test]
fn test_temporal_correlation() {
    let mut engine = CorrelationEngine::new();

    let rule = SigmaCorrelationRule {
        title: "Temporal Sequence Test".to_string(),
        correlation: CorrelationSection {
            correlation_type: CorrelationType::Temporal,
            rules: vec!["rule_a".to_string(), "rule_b".to_string()],
            group_by: Some(vec!["user".to_string()]),
            timespan: "1m".to_string(),
            condition: Some(CorrelationCondition {
                gte: Some(2),
                ..Default::default()
            }),
            generate: None,
            aliases: None,
        },
        ..Default::default()
    };

    engine.add_correlation_rule(rule);

    let base_time = DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let rule_a: Rule = create_test_rule("rule_a");
    let rule_b: Rule = create_test_rule("rule_b");
    let events = vec![
        // Alice's valid sequence (within timespan)
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule_a,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(30),
            rule: &rule_b,
        },
        // Bob's valid sequence (within timespan)
        TimestampedEvent {
            event: event_from_json(r#"{"user": "bob"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(5),
            rule: &rule_a,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "bob"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(45),
            rule: &rule_b,
        },
        // Charlie's incomplete sequence (only rule_a)
        TimestampedEvent {
            event: event_from_json(r#"{"user": "charlie"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule_a,
        },
        // Dave's sequence outside of timespan
        TimestampedEvent {
            event: event_from_json(r#"{"user": "dave"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule_a,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "dave"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::minutes(2),
            rule: &rule_b,
        },
    ];

    let results = engine.process_events(&events).unwrap();

    // Processed events from 5 users
    assert_eq!(results.len(), 5);

    // Only two groups should match (alice, bob)
    let matched_results: Vec<_> = results.iter().filter(|r| r.matched).collect();
    assert_eq!(matched_results.len(), 2);

    // Verify results for alice and bob
    for result in &matched_results {
        // Each match should contain exactly 2 rules
        assert_eq!(result.count, 2);

        // Confirm that the group value is either alice or bob
        let group_value = &result.aggregation_key.group_values[0];
        assert!(group_value == "alice" || group_value == "bob");
    }
}

#[test]
fn test_ordered_temporal_correlation() {
    let mut engine = CorrelationEngine::new();

    let rule = SigmaCorrelationRule {
        title: "Ordered Temporal Sequence Test".to_string(),
        correlation: CorrelationSection {
            correlation_type: CorrelationType::TemporalOrdered,
            rules: vec![
                "rule_a".to_string(),
                "rule_b".to_string(),
                "rule_c".to_string(),
            ],
            group_by: Some(vec!["user".to_string()]),
            timespan: "1m".to_string(),
            condition: Some(CorrelationCondition {
                gte: Some(3),
                ..Default::default()
            }),
            generate: None,
            aliases: None,
        },
        ..Default::default()
    };

    engine.add_correlation_rule(rule);

    let base_time = DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    let rule_a: Rule = create_test_rule("rule_a");
    let rule_b: Rule = create_test_rule("rule_b");
    let rule_c: Rule = create_test_rule("rule_c");

    let events = vec![
        // Alice's valid sequence (correct order within timespan)
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule_a,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(15),
            rule: &rule_b,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "alice"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(30),
            rule: &rule_c,
        },
        // Bob's invalid sequence (incorrect order - b comes before a)
        TimestampedEvent {
            event: event_from_json(r#"{"user": "bob"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule_b,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "bob"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(20),
            rule: &rule_a,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "bob"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(40),
            rule: &rule_c,
        },
        // Charlie's incomplete sequence (missing rule_b)
        TimestampedEvent {
            event: event_from_json(r#"{"user": "charlie"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule_a,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "charlie"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(30),
            rule: &rule_c,
        },
        // Dave's valid sequence but outside of timespan
        TimestampedEvent {
            event: event_from_json(r#"{"user": "dave"}"#).unwrap(),
            timestamp: base_time,
            rule: &rule_a,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "dave"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::seconds(30),
            rule: &rule_b,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"user": "dave"}"#).unwrap(),
            timestamp: base_time + ChronoDuration::minutes(2),
            rule: &rule_c,
        },
    ];

    let results = engine.process_events(&events).unwrap();

    // Processed events from 5 users
    assert_eq!(results.len(), 5);

    // Only one group should match (alice)
    let matched_results: Vec<_> = results.iter().filter(|r| r.matched).collect();
    assert_eq!(matched_results.len(), 1);

    // Verify results for alice
    for result in &matched_results {
        // Each match should contain exactly 3 rules
        assert_eq!(result.count, 3);

        // Confirm that the group value is alice
        let group_value = &result.aggregation_key.group_values[0];
        assert_eq!(group_value, "alice");
    }
}

fn create_named_rule(title: &str, id: &str, name: &str) -> Rule {
    let yaml = format!(
        "title: {title}\nid: {id}\nname: {name}\nlogsource:\n  category: test\ndetection:\n  selection:\n    field: value\n  condition: selection"
    );
    rule_from_yaml(&yaml).unwrap()
}

fn temporal_rule(kind: &str, rules: &[&str]) -> SigmaCorrelationRule {
    let rules = rules
        .iter()
        .map(|r| format!("    - {r}\n"))
        .collect::<String>();
    parse_correlation_rule_from_yaml(&format!(
        "title: Staging then range\ncorrelation:\n  type: {kind}\n  rules:\n{rules}  group-by:\n    - c-ip\n  timespan: 5m\n"
    ))
    .unwrap()
}

fn at(seconds: i64) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-10T16:20:00Z")
        .unwrap()
        .with_timezone(&Utc)
        + ChronoDuration::seconds(seconds)
}

fn client_event(rule: &Rule, seconds: i64) -> TimestampedEvent<'_> {
    TimestampedEvent {
        event: event_from_json(r#"{"c-ip": "198.51.100.10"}"#).unwrap(),
        timestamp: at(seconds),
        rule,
    }
}

fn matched_counts(engine: &CorrelationEngine, events: &[TimestampedEvent]) -> Vec<u64> {
    let mut counts: Vec<_> = engine
        .process_events(events)
        .unwrap()
        .iter()
        .filter(|r| r.matched)
        .map(|r| r.count)
        .collect();
    counts.sort();
    counts
}

fn window_engine(kind: &str) -> CorrelationEngine {
    let mut rule = temporal_rule(kind, &["A", "B"]);
    rule.correlation.condition = Some(CorrelationCondition {
        gte: Some(2),
        field: (kind == "value_count").then(|| "path".into()),
        ..Default::default()
    });
    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(rule);
    engine
}

fn counting_engine(kind: &str, condition: CorrelationCondition) -> CorrelationEngine {
    let mut rule = temporal_rule(kind, &["A"]);
    rule.correlation.condition = Some(condition);
    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(rule);
    engine
}

/// A trailing window passes through 1, 2, 3, ... hits at the start of every burst. Conditions
/// are tested only on windows that the next one does not extend, so an upper bound sees the
/// whole burst instead of its first hits.
#[test]
fn upper_bounds_are_tested_on_the_whole_burst() {
    let a = create_test_rule("A");
    let burst = |n: i64| (0..n).map(|s| client_event(&a, s)).collect::<Vec<_>>();
    let condition = |lt, eq, gte, lte| CorrelationCondition {
        lt,
        eq,
        gte,
        lte,
        ..Default::default()
    };

    let lt3 = counting_engine("event_count", condition(Some(3), None, None, None));
    assert!(matched_counts(&lt3, &burst(5)).is_empty());
    assert_eq!(matched_counts(&lt3, &burst(1)), [1]);
    assert_eq!(matched_counts(&lt3, &burst(2)), [2]);

    let eq3 = counting_engine("event_count", condition(None, Some(3), None, None));
    assert!(matched_counts(&eq3, &burst(4)).is_empty());
    assert_eq!(matched_counts(&eq3, &burst(3)), [3]);

    let range = counting_engine("event_count", condition(None, None, Some(3), Some(5)));
    assert!(matched_counts(&range, &burst(10)).is_empty());
    assert_eq!(matched_counts(&range, &burst(4)), [4]);
    // One hit a minute keeps five hits in every five-minute window of a long run.
    let steady: Vec<_> = (0..12).map(|m| client_event(&a, m * 60)).collect();
    assert!(!matched_counts(&range, &steady).is_empty());

    let distinct_lt3 = counting_engine(
        "value_count",
        CorrelationCondition {
            lt: Some(3),
            field: Some("path".into()),
            ..Default::default()
        },
    );
    let mut paths = burst(4);
    for (event, path) in paths.iter_mut().zip(["/a", "/b", "/c", "/d"]) {
        event.event.insert("path", path);
    }
    assert!(matched_counts(&distinct_lt3, &paths).is_empty());
    assert_eq!(matched_counts(&distinct_lt3, &paths[..2]), [2]);
}

#[test]
fn sliding_windows_cross_clock_boundaries_for_all_correlations() {
    let a = create_test_rule("A");
    let b = create_test_rule("B");
    // Rotation delivered B first. The early A must expire by the time B arrives.
    let mut events = [
        client_event(&b, 300),
        client_event(&a, -1),
        client_event(&a, 299),
    ];
    for (event, path) in events.iter_mut().zip(["reply", "old", "request"]) {
        event.event.insert("path", path);
    }
    for kind in ["event_count", "value_count", "temporal", "temporal_ordered"] {
        let engine = window_engine(kind);
        let results = engine.process_events(&events).unwrap();
        let hits: Vec<_> = results.iter().filter(|r| r.matched).collect();
        assert_eq!(hits.len(), 1, "{kind}");
        assert_eq!(hits[0].count, 2);
        assert_eq!(hits[0].aggregation_key.time_bucket, at(299));
        assert_eq!(
            hits[0]
                .events
                .iter()
                .map(|e| e.timestamp)
                .collect::<Vec<_>>(),
            [at(299), at(300)]
        );
    }
}

#[test]
fn window_expiry_observes_fractional_time_and_group_identity() {
    let a = create_test_rule("A");
    let b = create_test_rule("B");
    for kind in ["event_count", "value_count", "temporal", "temporal_ordered"] {
        let engine = window_engine(kind);
        let mut events = [client_event(&a, 299), client_event(&b, 599)];
        events[0].event.insert("path", "/a");
        events[1].event.insert("path", "/b");
        assert!(matched_counts(&engine, &events).is_empty(), "{kind}");
        events[0].timestamp += ChronoDuration::nanoseconds(1);
        assert_eq!(matched_counts(&engine, &events), [2], "{kind}");
        events[1].event.insert("c-ip", "198.51.100.99");
        assert!(matched_counts(&engine, &events).is_empty(), "{kind}");
    }
}

#[test]
fn moving_counts_evict_values_only_after_their_last_occurrence() {
    let a = create_test_rule("A");
    let mut events = Vec::new();
    for (s, v) in [(0, "x"), (295, "x"), (301, "y"), (599, "y"), (601, "z")] {
        let mut event = client_event(&a, s);
        event.event.insert("path", v);
        events.push(event);
    }
    let engine = window_engine("value_count");
    let results = engine.process_events(&events).unwrap();
    let hits: Vec<Vec<_>> = results
        .iter()
        .filter(|r| r.matched)
        .map(|r| {
            assert_eq!(r.count, 2);
            r.events.iter().map(|e| e.timestamp).collect()
        })
        .collect();
    assert_eq!(hits, [[at(295), at(301)], [at(599), at(601)]]);
}

#[test]
fn missing_values_do_not_shift_expiry_and_equal_rendered_values_count_once() {
    let a = create_test_rule("A");
    let engine = window_engine("value_count");
    let mut events = [0, 150, 250, 300, 550].map(|t| client_event(&a, t));
    events[0].event.insert("path", 42);
    // The event at 150 has no counted field. The second 42 keeps the value active.
    events[2].event.insert("path", "42");
    events[3].event.insert("path", "another");
    events[4].event.insert("path", None::<i32>);
    let results = engine.process_events(&events).unwrap();
    let hits: Vec<_> = results.iter().filter(|r| r.matched).collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].count, 2);
    assert_eq!(
        hits[0]
            .events
            .iter()
            .map(|e| e.timestamp)
            .collect::<Vec<_>>(),
        [at(150), at(250), at(300)]
    );
}

#[test]
fn overlapping_windows_keep_all_evidence_without_chaining_time_spans() {
    let a = create_test_rule("A");
    let b = create_test_rule("B");
    let events = [
        client_event(&a, 0),
        client_event(&b, 240),
        client_event(&a, 480),
    ];
    for kind in ["event_count", "temporal"] {
        let engine = window_engine(kind);
        let results = engine.process_events(&events).unwrap();
        let hits: Vec<Vec<_>> = results
            .iter()
            .filter(|r| r.matched)
            .map(|r| r.events.iter().map(|e| e.timestamp).collect())
            .collect();
        assert_eq!(hits, [[at(0), at(240)], [at(240), at(480)]], "{kind}");
    }
}

#[test]
fn ordered_sliding_windows_keep_only_complete_sequences() {
    let a = create_test_rule("A");
    let b = create_test_rule("B");
    let c = create_test_rule("C");
    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(temporal_rule("temporal_ordered", &["A", "B", "C"]));
    let events = [
        client_event(&a, 1),
        client_event(&b, 290),
        client_event(&a, 299),
        client_event(&c, 301),
        client_event(&b, 302),
        client_event(&c, 307),
        client_event(&a, 308),
    ];
    let results = engine.process_events(&events).unwrap();
    let kept: Vec<_> = results
        .iter()
        .filter(|r| r.matched)
        .flat_map(|r| &r.events)
        .map(|e| e.timestamp)
        .collect();
    assert_eq!(kept, [at(299), at(302), at(307)]);
}

#[test]
fn a_new_prefix_cannot_report_an_old_sequence_again() {
    let a = create_test_rule("A");
    let b = create_test_rule("B");
    let events = [
        client_event(&a, 0),
        client_event(&a, 200),
        client_event(&b, 250),
        client_event(&a, 301),
    ];
    let engine = window_engine("temporal_ordered");
    let results = engine.process_events(&events).unwrap();
    assert_eq!(results.len(), 1);
    assert!(results[0].matched);
    assert_eq!(results[0].events.len(), 3);
}

#[test]
fn ordered_windows_agree_with_exhaustive_three_step_search() {
    // Enumerate every six-hit stream over three rules. Check the exact
    // evidence against a direct search for triples, including repeated steps.
    let names = ["A", "B", "C"];
    let rules = names.map(create_test_rule);
    let times = [0, 80, 298, 300, 379, 598];
    for target in [[0, 1, 2], [0, 1, 0]] {
        let mut engine = CorrelationEngine::new();
        engine.add_correlation_rule(temporal_rule("temporal_ordered", &target.map(|i| names[i])));
        for mut code in 0..3usize.pow(6) {
            let labels = times.map(|_| {
                let index = code % 3;
                code /= 3;
                index
            });
            let events: Vec<_> = labels
                .iter()
                .zip(times)
                .map(|(&i, t)| client_event(&rules[i], t))
                .collect();
            let mut expected = [false; 6];
            for i in 0..6 {
                for j in i + 1..6 {
                    for k in j + 1..6 {
                        if times[k] - times[i] < 300 && [labels[i], labels[j], labels[k]] == target
                        {
                            for hit in [i, j, k] {
                                expected[hit] = true;
                            }
                        }
                    }
                }
            }
            let mut actual = [false; 6];
            for result in engine
                .process_events(&events)
                .unwrap()
                .into_iter()
                .filter(|r| r.matched)
            {
                let before = actual;
                for hit in result.events {
                    actual[events.iter().position(|e| std::ptr::eq(e, hit)).unwrap()] = true;
                }
                assert_ne!(
                    actual, before,
                    "redundant match for {target:?} in {labels:?}"
                );
            }
            assert_eq!(actual, expected, "{target:?} in {labels:?}");
        }
    }
}

#[test]
fn a_busy_group_does_not_materialize_every_overlapping_window() {
    let rule = create_test_rule("A");
    let mut event = client_event(&rule, 0);
    let events: Vec<_> = (0..10_000)
        .map(|_| {
            event.timestamp += ChronoDuration::milliseconds(100);
            event.clone()
        })
        .collect();
    let engine = window_engine("event_count");
    let results = engine.process_events(&events).unwrap();
    assert!(results.iter().all(|r| r.matched && r.count <= 3000));
    let total: usize = results.iter().map(|r| r.events.len()).sum();
    assert!(total <= 2 * events.len());
    let covered: std::collections::HashSet<_> = results
        .iter()
        .flat_map(|r| r.events.iter().map(|e| e.timestamp))
        .collect();
    assert_eq!(covered.len(), events.len());
}

#[test]
fn tied_timestamps_are_a_single_count_observation_and_keep_input_order() {
    let a = create_test_rule("A");
    let b = create_test_rule("B");
    let mut counts = CorrelationEngine::new();
    let mut rule = temporal_rule("event_count", &["A", "B"]);
    rule.correlation.condition = Some(CorrelationCondition {
        eq: Some(1),
        ..Default::default()
    });
    counts.add_correlation_rule(rule);
    let mut events = [client_event(&b, 300), client_event(&a, 300)];
    assert!(matched_counts(&counts, &events).is_empty());
    let ordered = window_engine("temporal_ordered");
    assert!(matched_counts(&ordered, &events).is_empty());
    events.reverse();
    assert_eq!(matched_counts(&ordered, &events), [2]);
}

/// The specification refers to base rules by `name` or `id`. Earlier releases matched only the
/// title, so a spec-conformant correlation never fired. Titles still work.
#[test]
fn test_rules_are_referenced_by_name_id_or_title() {
    let staging = create_named_rule(
        "Short-name staging",
        "4c9a1f70-2e83-4b16-9d5a-7f0c3a8e1b62",
        "short_name_staging",
    );
    let range = create_named_rule(
        "Partial content",
        "400eee67-cd0f-490c-bcc3-7fd1aadd0cad",
        "partial_content",
    );
    let events = vec![
        TimestampedEvent {
            event: event_from_json(r#"{"c-ip": "198.51.100.10"}"#).unwrap(),
            timestamp: at(0),
            rule: &staging,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"c-ip": "198.51.100.10"}"#).unwrap(),
            timestamp: at(2),
            rule: &range,
        },
    ];
    for references in [
        ["short_name_staging", "partial_content"],
        [
            "4c9a1f70-2e83-4b16-9d5a-7f0c3a8e1b62",
            "400eee67-cd0f-490c-bcc3-7fd1aadd0cad",
        ],
        ["Short-name staging", "Partial content"],
        ["short_name_staging", "Partial content"],
    ] {
        for kind in ["temporal", "temporal_ordered"] {
            let mut engine = CorrelationEngine::new();
            engine.add_correlation_rule(temporal_rule(kind, &references));
            assert_eq!(
                matched_counts(&engine, &events),
                vec![2],
                "{kind} referencing {references:?}"
            );
        }
    }
}

#[test]
fn a_display_title_cannot_impersonate_another_rules_name() {
    // Two failures cannot satisfy "signin, failed_signin", even if the rule named
    // signin produced no events. Also check the unordered case with both present.
    let mut engine = CorrelationEngine::new();
    engine.add_base_rule(
        "signin".into(),
        create_named_rule("Successful sign-in", "id-a", "signin"),
    );
    engine.add_base_rule(
        "failed_signin".into(),
        create_named_rule("signin", "id-b", "failed_signin"),
    );
    for kind in ["temporal", "temporal_ordered"] {
        engine.add_correlation_rule(temporal_rule(kind, &["signin", "failed_signin"]));
    }
    let a = &engine.base_rules["signin"];
    let b = &engine.base_rules["failed_signin"];
    assert!(matched_counts(&engine, &[client_event(b, 0), client_event(b, 1)]).is_empty());
    assert_eq!(
        matched_counts(&engine, &[client_event(a, 0), client_event(b, 1)]),
        [2, 2]
    );
}

#[test]
fn an_explicit_id_wins_without_hits_and_across_parsed_copies() {
    let id = "11111111-1111-4111-8111-111111111111";
    let mut engine = CorrelationEngine::new();
    engine.add_base_rule("signin".into(), create_named_rule("Sign-in", id, "signin"));
    engine.add_correlation_rule(temporal_rule("event_count", &[id]));

    let same_title = create_named_rule(id, "id-b", "unrelated");
    assert!(
        engine
            .process_events(&[client_event(&same_title, 0)])
            .unwrap()
            .is_empty()
    );

    let copy = create_named_rule("Sign-in", id, "signin");
    let events = [client_event(&same_title, 0), client_event(&copy, 1)];
    assert_eq!(matched_counts(&engine, &events), [1]);
}

#[test]
fn overlapping_titles_do_not_inflate_counts_or_steal_aliases() {
    let success = create_named_rule("Successful sign-in", "id-a", "signin");
    let failure = create_named_rule("signin", "id-b", "failed_signin");
    let mut engine = CorrelationEngine::new();
    for yaml in [
        "rules: signin\n  condition: {gte: 2}",
        "rules: [id-a, id-b]\n  aliases: {c-ip: {signin: source}}\n  condition: {gte: 2}",
    ] {
        engine.add_correlation_rule(parse_correlation_rule_from_yaml(&format!(
            "title: Test\ncorrelation:\n  type: event_count\n  timespan: 5m\n  group-by: c-ip\n  {yaml}"
        )).unwrap());
    }
    let mut a = client_event(&success, 0);
    a.event.insert("c-ip", "192.0.2.1");
    a.event.insert("source", "198.51.100.10");
    let b = client_event(&failure, 1);
    let events = [a, b];
    let results = engine.process_events(&events).unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].count, 1);
    assert_eq!(results[0].aggregation_key.group_values, ["192.0.2.1"]);
    assert_eq!(results[1].count, 2);
    assert_eq!(results[1].aggregation_key.group_values, ["198.51.100.10"]);
}

#[test]
fn a_legacy_title_sequence_can_still_distinguish_both_rules() {
    let a = create_named_rule("Granted", "id-a", "successful");
    let b = create_named_rule("Denied", "id-b", "Granted");
    let mut engine = CorrelationEngine::new();
    for kind in ["temporal", "temporal_ordered"] {
        engine.add_correlation_rule(temporal_rule(kind, &["Granted", "Denied"]));
    }
    assert!(matched_counts(&engine, &[client_event(&b, 0), client_event(&b, 1)]).is_empty());
    assert_eq!(
        matched_counts(&engine, &[client_event(&a, 0), client_event(&b, 1)]),
        [2, 2]
    );
}

#[test]
fn a_title_collision_does_not_change_unrelated_name_or_id_steps() {
    let a = create_named_rule("Granted", "id-a", "successful");
    let b = create_named_rule("Denied", "id-b", "Granted");
    let c = create_named_rule("Logged off", "id-c", "exit");
    let unrelated = create_named_rule("exit", "id-d", "other");
    let mut engine = CorrelationEngine::new();
    engine.add_base_rule("exit".into(), c);
    for final_step in ["exit", "id-c"] {
        engine.add_correlation_rule(temporal_rule(
            "temporal_ordered",
            &["Granted", "Denied", final_step],
        ));
    }
    let mut events = [
        client_event(&a, 0),
        client_event(&b, 1),
        client_event(&unrelated, 2),
    ];
    assert!(matched_counts(&engine, &events).is_empty());
    events[2] = client_event(&engine.base_rules["exit"], 2);
    assert_eq!(matched_counts(&engine, &events), [3, 3]);
}

#[test]
fn a_legacy_title_alias_only_applies_to_its_own_step() {
    let a = create_named_rule("Granted", "id-a", "successful");
    let b = create_named_rule("Denied", "id-b", "Granted");
    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(
        parse_correlation_rule_from_yaml(
            r#"
title: Title aliases
correlation:
  type: temporal_ordered
  rules: [Granted, Denied]
  group-by: c-ip
  aliases:
    c-ip:
      Granted: source
  timespan: 5m
"#,
        )
        .unwrap(),
    );
    let mut events = [client_event(&a, 0), client_event(&b, 1)];
    events[0].event = event_from_json(r#"{"source":"198.51.100.10"}"#).unwrap();
    assert_eq!(matched_counts(&engine, &events), [2]);
}

#[test]
fn explicit_null_is_missing_but_an_empty_string_is_a_value() {
    let a = create_test_rule("A");
    let b = create_test_rule("B");
    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(temporal_rule("temporal", &["A", "B"]));
    let mut events = [client_event(&a, 0), client_event(&b, 1)];
    for event in &mut events {
        event.event = event_from_json(r#"{"c-ip":null}"#).unwrap();
    }
    assert!(engine.process_events(&events).unwrap().is_empty());
    for event in &mut events {
        event.event.insert("c-ip", "");
    }
    assert_eq!(matched_counts(&engine, &events), [2]);
}

#[test]
fn null_values_do_not_contribute_to_value_count() {
    let a = create_test_rule("A");
    let mut engine = CorrelationEngine::new();
    let mut rule = temporal_rule("value_count", &["A"]);
    rule.correlation.condition = Some(CorrelationCondition {
        field: Some("user".into()),
        gte: Some(2),
        ..Default::default()
    });
    engine.add_correlation_rule(rule);
    let mut events = [client_event(&a, 0), client_event(&a, 1)];
    events[0].event.insert("user", None);
    events[1].event.insert("user", "alice");
    let results = engine.process_events(&events).unwrap();
    assert_eq!(results[0].count, 1);
    assert!(!results[0].matched);
}

/// An event without a group-by field belongs to no group. It used to fail the whole run with
/// "Field ... not found in event", so one incomplete log line hid every correlation.
#[test]
fn test_events_without_a_group_by_field_are_left_out() {
    let staging = create_test_rule("Short-name staging");
    let range = create_test_rule("Partial content");
    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(temporal_rule(
        "temporal",
        &["Short-name staging", "Partial content"],
    ));
    let events = vec![
        TimestampedEvent {
            event: event_from_json(r#"{"cs-uri-stem": "/WEB~1.CON"}"#).unwrap(),
            timestamp: at(0),
            rule: &staging,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"c-ip": "198.51.100.10"}"#).unwrap(),
            timestamp: at(1),
            rule: &staging,
        },
        TimestampedEvent {
            event: event_from_json(r#"{"c-ip": "198.51.100.10"}"#).unwrap(),
            timestamp: at(2),
            rule: &range,
        },
    ];
    assert_eq!(matched_counts(&engine, &events), vec![2]);

    // With no event left in a group, nothing fires and nothing fails.
    assert!(matched_counts(&engine, &events[..1]).is_empty());
}

/// `temporal_ordered` needs the referenced rules in the listed order. Earlier releases also
/// rejected a bucket whenever a rule matched again after a later one, so a repeated attempt
/// (A, B, A) never fired.
#[test]
fn test_temporal_ordered_finds_the_order_among_other_events() {
    let a = create_test_rule("A");
    let b = create_test_rule("B");
    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(temporal_rule("temporal_ordered", &["A", "B"]));

    for (sequence, fires) in [
        (vec![(&a, 0), (&b, 1)], true),
        (vec![(&a, 0), (&b, 1), (&a, 2)], true),
        (vec![(&b, 0), (&a, 1), (&a, 2), (&b, 3)], true),
        (vec![(&b, 0), (&a, 1)], false),
        (vec![(&a, 0), (&a, 1)], false),
    ] {
        let events: Vec<_> = sequence
            .into_iter()
            .map(|(r, s)| client_event(r, s))
            .collect();
        let fired = !matched_counts(&engine, &events).is_empty();
        assert_eq!(
            fired,
            fires,
            "{:?}",
            events.iter().map(|e| &e.rule.title).collect::<Vec<_>>()
        );
    }

    // The unordered type still ignores the order.
    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(temporal_rule("temporal", &["A", "B"]));
    assert_eq!(
        matched_counts(&engine, &[client_event(&b, 0), client_event(&a, 1)]),
        vec![2]
    );
}

#[test]
fn ordered_results_only_include_members_of_complete_sequences() {
    let a = create_test_rule("A");
    let b = create_test_rule("B");
    let c = create_test_rule("C");
    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(temporal_rule("temporal_ordered", &["A", "B", "C"]));
    // The leading B, the C before any valid B, and the trailing A are unrelated.
    // Both of the consecutive Bs can participate. Keep the second full sequence too.
    let mut events: Vec<_> = [&b, &a, &c, &b, &b, &c, &a, &b, &c, &a]
        .into_iter()
        .enumerate()
        .map(|(i, rule)| client_event(rule, i as i64))
        .collect();
    events.reverse();
    let results = engine.process_events(&events).unwrap();
    assert!(results[0].matched);
    assert_eq!(results[0].count, 3);
    let times: Vec<_> = results[0].events.iter().map(|e| e.timestamp).collect();
    assert_eq!(times, [1, 3, 4, 5, 6, 7, 8].map(at));
}

#[test]
fn ordered_repeated_steps_need_separate_events() {
    let a = create_test_rule("A");
    let b = create_test_rule("B");
    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(temporal_rule("temporal_ordered", &["A", "B", "A"]));
    let events = [
        client_event(&a, 0),
        client_event(&b, 1),
        client_event(&a, 2),
        client_event(&b, 3),
    ];
    assert!(matched_counts(&engine, &events[..2]).is_empty());
    let results = engine.process_events(&events).unwrap();
    assert!(results[0].matched);
    assert_eq!(results[0].events.len(), 3);
    assert_eq!(results[0].events.last().unwrap().timestamp, at(2));
}

/// Aliases are keyed by the same references as `rules`, so they resolve by name or id too.
#[test]
fn test_aliases_resolve_by_rule_id() {
    let logon = create_named_rule("Logon", "11111111-1111-4111-8111-111111111111", "logon");
    let yaml = r#"
title: Aliased by id
correlation:
  type: event_count
  rules:
    - 11111111-1111-4111-8111-111111111111
  group-by:
    - user
  timespan: 5m
  condition:
    gte: 2
  aliases:
    user:
      11111111-1111-4111-8111-111111111111: TargetUserName
"#;
    let mut engine = CorrelationEngine::new();
    engine.add_correlation_rule(parse_correlation_rule_from_yaml(yaml).unwrap());
    let events: Vec<_> = (0..2)
        .map(|s| TimestampedEvent {
            event: event_from_json(r#"{"TargetUserName": "alice"}"#).unwrap(),
            timestamp: at(s),
            rule: &logon,
        })
        .collect();
    assert_eq!(matched_counts(&engine, &events), vec![2]);
}
