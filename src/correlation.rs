use crate::{Event, Rule, rule_from_yaml};
use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc};
use rayon::iter::IntoParallelRefIterator;
use rayon::iter::ParallelIterator;
use serde::de::{SeqAccess, Visitor, value::SeqAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

/// Sigma Correlation Rule types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationType {
    #[default]
    EventCount,
    ValueCount,
    Temporal,
    TemporalOrdered,
}

/// Condition for correlation matching
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CorrelationCondition {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gte: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lte: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>, // Used for value_count type
}

impl CorrelationCondition {
    pub fn matches(&self, value: u64) -> bool {
        self.gte.is_none_or(|gte| value >= gte)
            && self.lte.is_none_or(|lte| value <= lte)
            && self.eq.is_none_or(|eq| value == eq)
            && self.gt.is_none_or(|gt| value > gt)
            && self.lt.is_none_or(|lt| value < lt)
    }
}

/// Field aliases for mapping different field names across log sources.
///
/// The Sigma correlation spec defines the `aliases` key as a two-level map — alias name to a
/// map of referenced-rule name to the field that carries that alias in the rule's log source:
///
/// ```yaml
/// aliases:
///   user:
///     rule_a: TargetUserName
///     rule_b: SubjectUserName
/// ```
///
/// Serialization is `#[serde(transparent)]`, so the spec form is what gets written. Deserialization
/// accepts that spec form and, for compatibility, the nested `aliases: { aliases: { ... } }` form
/// that earlier releases both required on input and emitted on output. The inner `aliases` field
/// is kept so `resolve_field_alias` and any downstream reader keep working unchanged.
#[derive(Debug, Clone, Serialize, Default)]
#[serde(transparent)]
pub struct FieldAliases {
    pub aliases: HashMap<String, HashMap<String, String>>,
}

impl<'de> Deserialize<'de> for FieldAliases {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        /// The legacy form needs a map two levels deep under an `aliases` key, so a spec-form
        /// alias that happens to be named `aliases` (whose value is only one level deep) still
        /// falls through to the flat representation.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Legacy {
                aliases: HashMap<String, HashMap<String, String>>,
            },
            Flat(HashMap<String, HashMap<String, String>>),
        }

        let aliases = match Repr::deserialize(deserializer)? {
            Repr::Legacy { aliases } | Repr::Flat(aliases) => aliases,
        };
        Ok(FieldAliases { aliases })
    }
}

/// Visitor accepting either a single string or a sequence of strings, yielding `Vec<String>`.
///
/// The Sigma correlation spec allows a scalar wherever a list of names is expected, so
/// `rules: single_rule` and `group-by: user` are as valid as their one-element list forms.
struct StringOrSeq;

impl<'de> Visitor<'de> for StringOrSeq {
    type Value = Vec<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a string or a sequence of strings")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(vec![value.to_string()])
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        Deserialize::deserialize(SeqAccessDeserializer::new(seq))
    }
}

/// Deserialize a `Vec<String>` from either a scalar string or a sequence of strings.
fn string_or_seq<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(StringOrSeq)
}

/// Deserialize an `Option<Vec<String>>` from either a scalar string or a sequence of strings.
fn optional_string_or_seq<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptStringOrSeq;

    impl<'de> Visitor<'de> for OptStringOrSeq {
        type Value = Option<Vec<String>>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("null, a string, or a sequence of strings")
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(None)
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(None)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_any(StringOrSeq).map(Some)
        }
    }

    deserializer.deserialize_option(OptStringOrSeq)
}

/// Correlation section of a Sigma rule
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CorrelationSection {
    #[serde(rename = "type")]
    pub correlation_type: CorrelationType,
    /// The spec allows a bare scalar here (`rules: single_rule`) as shorthand for a
    /// one-element list; both forms deserialize into this vector.
    #[serde(deserialize_with = "string_or_seq")]
    pub rules: Vec<String>,
    /// The Sigma correlation spec spells this key `group-by`. Without the rename serde looked
    /// for `group_by`, found nothing, and silently left this `None` — every shipped correlation
    /// rule then had its grouping dropped and its threshold evaluated across the whole corpus
    /// instead of per user / per source IP. `group_by` is kept as an alias so any rule written
    /// against the old behaviour still parses. Note the *write* path changed with the rename:
    /// serializing a `CorrelationSection` now emits `group-by`, not `group_by`.
    ///
    /// As with `rules`, a bare scalar (`group-by: user`) is accepted as a one-element list.
    #[serde(rename = "group-by", alias = "group_by")]
    #[serde(default, deserialize_with = "optional_string_or_seq")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_by: Option<Vec<String>>,
    pub timespan: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<CorrelationCondition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generate: Option<bool>, // Whether to retain base rule in output
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aliases: Option<FieldAliases>,
}

/// A complete Sigma Correlation Rule
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SigmaCorrelationRule {
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub references: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub falsepositives: Option<Vec<String>>,
    pub correlation: CorrelationSection,
}

/// Event with timestamp for correlation processing
#[derive(Debug, Clone)]
pub struct TimestampedEvent<'a> {
    pub event: Event,
    pub timestamp: DateTime<Utc>,
    pub rule: &'a Rule,
}

/// Aggregation bucket for grouping events
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AggregationKey {
    pub time_bucket: DateTime<Utc>,
    pub group_values: Vec<String>,
}

/// Result of correlation processing
pub struct CorrelationResult<'a> {
    pub rule: &'a SigmaCorrelationRule,
    pub matched: bool,
    pub events: Vec<&'a TimestampedEvent<'a>>,
    pub aggregation_key: AggregationKey,
    pub count: u64,
}

/// Correlation Engine for processing Sigma correlation rules
pub struct CorrelationEngine {
    rules: Vec<SigmaCorrelationRule>,
    pub base_rules: HashMap<String, Rule>,
}

/// Result type for parsing rules from YAML
pub type ParseRulesResult = Result<(Vec<SigmaCorrelationRule>, Vec<(String, Rule)>)>;

impl Default for CorrelationEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl CorrelationEngine {
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            base_rules: HashMap::new(),
        }
    }
    /// Add a correlation rule to the engine
    pub fn add_correlation_rule(&mut self, rule: SigmaCorrelationRule) {
        self.rules.push(rule);
    }

    /// Add a base Sigma rule that can be referenced by correlation rules
    pub fn add_base_rule(&mut self, name: String, rule: Rule) {
        self.base_rules.insert(name, rule);
    }

    /// Parse timespan string to Duration
    pub fn parse_timespan(timespan: &str) -> Result<Duration> {
        let timespan = timespan.trim();
        if timespan.is_empty() {
            return Err(anyhow!("Empty timespan"));
        }

        let (value_str, unit) = if let Some(pos) = timespan.find(|c: char| c.is_alphabetic()) {
            (&timespan[..pos], &timespan[pos..])
        } else {
            return Err(anyhow!("Invalid timespan format: {}", timespan));
        };

        let value: u64 = value_str
            .parse()
            .map_err(|_| anyhow!("Invalid timespan value: {}", value_str))?;

        let duration = match unit {
            "s" => Duration::from_secs(value),
            "m" => Duration::from_secs(value * 60),
            "h" => Duration::from_secs(value * 3600),
            "d" => Duration::from_secs(value * 86400),
            _ => return Err(anyhow!("Unknown timespan unit: {}", unit)),
        };

        Ok(duration)
    }

    /// Create time buckets based on timespan
    #[inline]
    fn create_time_bucket(timestamp: DateTime<Utc>, timespan: Duration) -> DateTime<Utc> {
        let bucket_size_secs = timespan.as_secs() as i64;
        let timestamp_secs = timestamp.timestamp();
        let bucket_timestamp = (timestamp_secs / bucket_size_secs) * bucket_size_secs;
        DateTime::from_timestamp(bucket_timestamp, 0).unwrap_or(timestamp)
    }

    /// The keys that can refer to a base rule in a correlation's `rules` list and `aliases` map:
    /// the `name` and `id` the specification uses, then the title that earlier releases matched.
    fn rule_keys(rule: &Rule) -> impl Iterator<Item = &str> {
        [
            rule.name.as_deref(),
            rule.id.as_deref(),
            Some(rule.title.as_str()),
        ]
        .into_iter()
        .flatten()
    }

    /// Whether `reference`, an entry of a correlation's `rules` list, refers to `rule`.
    fn refers_to(reference: &str, rule: &Rule) -> bool {
        Self::rule_keys(rule).any(|key| key == reference)
    }

    /// The position of the first entry of `references` that refers to `rule`.
    fn reference_index(references: &[String], rule: &Rule) -> Option<usize> {
        references.iter().position(|r| Self::refers_to(r, rule))
    }

    /// Resolve field aliases for a given field in the context of a rule
    fn resolve_field_alias(field: &str, aliases: Option<&FieldAliases>, rule: &Rule) -> String {
        aliases
            .and_then(|aliases| aliases.aliases.get(field))
            .and_then(|per_rule| Self::rule_keys(rule).find_map(|key| per_rule.get(key)))
            .cloned()
            .unwrap_or_else(|| field.to_string())
    }

    /// Extract group-by values from an event, or `None` when the event lacks one of the fields.
    /// Such an event belongs to no group, so it is left out, as Splunk's `stats ... by` leaves out
    /// events without a value for a `by` field.
    fn extract_group_values(
        event: &Event,
        group_by: &[String],
        aliases: Option<&FieldAliases>,
        rule: &Rule,
    ) -> Option<Vec<String>> {
        group_by
            .iter()
            .map(|field| {
                let actual_field = Self::resolve_field_alias(field, aliases, rule);
                event
                    .get(actual_field.as_str())
                    .map(|v| v.value_to_string())
            })
            .collect()
    }

    /// Extract distinct values for value_count correlation
    fn extract_field_values(
        events: &[&TimestampedEvent],
        field: &str,
        aliases: Option<&FieldAliases>,
    ) -> std::collections::HashSet<String> {
        let mut values = std::collections::HashSet::new();
        for event in events {
            let actual_field = Self::resolve_field_alias(field, aliases, event.rule);
            if let Some(value) = event.event.get(&actual_field) {
                values.insert(value.value_to_string());
            };
        }

        values
    }

    /// Helper method to group events into buckets based on timespan and grouping fields
    fn group_events_into_buckets<'a>(
        &self,
        rule: &SigmaCorrelationRule,
        events: &[&'a TimestampedEvent],
    ) -> Result<HashMap<AggregationKey, Vec<&'a TimestampedEvent<'a>>>> {
        let timespan = Self::parse_timespan(&rule.correlation.timespan)?;
        let mut buckets: HashMap<AggregationKey, Vec<&TimestampedEvent>> = HashMap::new();

        // Group events into time buckets
        for event in events {
            let time_bucket = Self::create_time_bucket(event.timestamp, timespan);
            let group_values = match &rule.correlation.group_by {
                Some(group_by) => match Self::extract_group_values(
                    &event.event,
                    group_by,
                    rule.correlation.aliases.as_ref(),
                    event.rule,
                ) {
                    Some(values) => values,
                    None => continue,
                },
                None => vec![],
            };

            let key = AggregationKey {
                time_bucket,
                group_values,
            };

            buckets.entry(key).or_default().push(*event);
        }

        Ok(buckets)
    }

    /// Process event_count correlation
    fn process_event_count<'a>(
        &'a self,
        rule: &'a SigmaCorrelationRule,
        events: &[&'a TimestampedEvent],
    ) -> Result<Vec<CorrelationResult<'a>>> {
        let buckets = self.group_events_into_buckets(rule, events)?;
        // Check conditions for each bucket
        let mut results = Vec::new();
        for (key, bucket_events) in buckets {
            let count = bucket_events.len() as u64;
            let matched = rule
                .correlation
                .condition
                .as_ref()
                .is_none_or(|condition| condition.matches(count));

            results.push(CorrelationResult {
                rule,
                matched,
                events: bucket_events,
                aggregation_key: key,
                count,
            });
        }

        Ok(results)
    }

    /// Process value_count correlation
    fn process_value_count<'a>(
        &'a self,
        rule: &'a SigmaCorrelationRule,
        events: &Vec<&'a TimestampedEvent>,
    ) -> Result<Vec<CorrelationResult<'a>>> {
        let condition = rule.correlation.condition.as_ref();
        let field = condition.and_then(|c| c.field.as_ref()).ok_or_else(|| {
            anyhow!("value_count correlation requires 'field' parameter in condition")
        })?;

        let buckets = self.group_events_into_buckets(rule, events)?;

        // Check conditions for each bucket
        let mut results = Vec::new();
        for (key, bucket_events) in buckets {
            let distinct_values = Self::extract_field_values(
                &bucket_events,
                field,
                rule.correlation.aliases.as_ref(),
            );

            let count = distinct_values.len() as u64;
            let matched = condition.is_none_or(|condition| condition.matches(count));

            results.push(CorrelationResult {
                rule,
                matched,
                events: bucket_events,
                aggregation_key: key,
                count,
            });
        }

        Ok(results)
    }

    /// How many entries of the correlation's `rules` list the events match.
    fn distinct_references(rule: &SigmaCorrelationRule, events: &[&TimestampedEvent]) -> u64 {
        events
            .iter()
            .filter_map(|event| Self::reference_index(&rule.correlation.rules, event.rule))
            .collect::<std::collections::HashSet<_>>()
            .len() as u64
    }

    /// Process temporal correlation
    fn process_temporal<'a>(
        &'a self,
        rule: &'a SigmaCorrelationRule,
        events: &Vec<&'a TimestampedEvent>,
    ) -> Result<Vec<CorrelationResult<'a>>> {
        let buckets = self.group_events_into_buckets(rule, events)?;

        // Check conditions for each bucket
        let mut results = Vec::new();
        for (key, bucket_events) in buckets {
            let distinct_rule_count = Self::distinct_references(rule, &bucket_events);
            let expected_rule_count = rule.correlation.rules.len() as u64;

            // Every referenced rule must match at least once in the bucket.
            let matched = distinct_rule_count >= expected_rule_count;
            results.push(CorrelationResult {
                rule,
                matched,
                events: bucket_events,
                aggregation_key: key,
                count: distinct_rule_count,
            });
        }

        Ok(results)
    }

    /// Process ordered temporal correlation
    fn process_ordered_temporal<'a>(
        &self,
        rule: &'a SigmaCorrelationRule,
        events: &Vec<&'a TimestampedEvent>,
    ) -> Result<Vec<CorrelationResult<'a>>> {
        let buckets = self.group_events_into_buckets(rule, events)?;

        // Check conditions for each bucket
        let mut results = Vec::new();
        for (key, mut bucket_events) in buckets {
            // Sort events by timestamp
            bucket_events.sort_by_key(|a| a.timestamp);

            // The referenced rules must match in the listed order. Other events may come before,
            // between and after them, so a sequence that repeats in the bucket still matches.
            let references = &rule.correlation.rules;
            let mut next = 0;
            for event in &bucket_events {
                if next < references.len() && Self::refers_to(&references[next], event.rule) {
                    next += 1;
                }
            }

            let distinct_rule_count = Self::distinct_references(rule, &bucket_events);
            let matched = next == references.len();
            results.push(CorrelationResult {
                rule,
                matched,
                events: bucket_events,
                aggregation_key: key,
                count: distinct_rule_count,
            });
        }

        Ok(results)
    }

    /// Process events against correlation rules
    pub fn process_events<'a>(
        &'a self,
        events: &'a [TimestampedEvent],
    ) -> Result<Vec<CorrelationResult<'a>>> {
        // Parallelize the processing of each rule
        let all_results: Result<Vec<Vec<CorrelationResult<'a>>>> = self
            .rules
            .par_iter()
            .map(|rule| {
                // Filter events that match the referenced rules
                let matching_events: Vec<&TimestampedEvent> = events
                    .iter()
                    .filter(|event| {
                        Self::reference_index(&rule.correlation.rules, event.rule).is_some()
                    })
                    .collect();

                if matching_events.is_empty() {
                    return Ok(Vec::new());
                }

                let results = match rule.correlation.correlation_type {
                    CorrelationType::EventCount => {
                        self.process_event_count(rule, &matching_events)?
                    }
                    CorrelationType::ValueCount => {
                        self.process_value_count(rule, &matching_events)?
                    }
                    CorrelationType::Temporal => self.process_temporal(rule, &matching_events)?,
                    CorrelationType::TemporalOrdered => {
                        self.process_ordered_temporal(rule, &matching_events)?
                    }
                };

                Ok(results)
            })
            .collect();

        // Flatten the results
        let flattened_results: Vec<CorrelationResult<'a>> =
            all_results?.into_iter().flatten().collect();

        Ok(flattened_results)
    }
}

/// Parse a correlation rule from YAML
pub fn parse_correlation_rule_from_yaml(yaml: &str) -> Result<SigmaCorrelationRule> {
    yaml_serde::from_str(yaml).map_err(|e| anyhow!("Failed to parse correlation rule: {}", e))
}

/// Parse multiple rules from YAML (separated by ---)
pub fn parse_rules_from_yaml(yaml: &str) -> ParseRulesResult {
    let documents: Vec<&str> = yaml.split("---").collect();
    let mut correlation_rules = Vec::new();
    let mut base_rules = Vec::new();

    for doc in documents {
        let doc = doc.trim();
        if doc.is_empty() {
            continue;
        }
        // Try to parse as correlation rule first
        if let Ok(correlation_rule) = parse_correlation_rule_from_yaml(doc) {
            correlation_rules.push(correlation_rule);
        } else {
            // Try to parse as regular Sigma rule
            if let Ok(rule) = rule_from_yaml(doc) {
                // Extract rule name from YAML metadata
                if let Ok(yaml_value) = yaml_serde::from_str::<yaml_serde::Value>(doc) {
                    let rule_name = yaml_value
                        .get("name")
                        .or_else(|| yaml_value.get("id"))
                        .or_else(|| yaml_value.get("title"))
                        .and_then(|v| v.as_str());
                    if let Some(name) = rule_name {
                        base_rules.push((name.to_string(), rule));
                    }
                }
            }
        }
    }

    Ok((correlation_rules, base_rules))
}
