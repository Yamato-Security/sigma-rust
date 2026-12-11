use crate::basevalue::BaseValue;
use crate::event::EventValue;
use crate::{Event, Rule, rule_from_yaml};
use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc};
use rayon::iter::IntoParallelRefIterator;
use rayon::iter::ParallelIterator;
use serde::de::{SeqAccess, Visitor, value::SeqAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, HashSet};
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
/// is kept for downstream readers.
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
    /// For an ordered match, all events participating in at least one complete sequence.
    /// Other results contain the full group, including diagnostic groups that did not match.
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

/// Keep the namespaces separate: a rule whose only identifier is its title can share
/// that spelling with another rule's name or id.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum RuleKey<'a> {
    Id(&'a str),
    Name(&'a str),
    Title(&'a str),
}

impl<'a> RuleKey<'a> {
    fn of(rule: &'a Rule) -> Self {
        if let Some(id) = &rule.id {
            Self::Id(id)
        } else if let Some(name) = &rule.name {
            Self::Name(name)
        } else {
            Self::Title(&rule.title)
        }
    }
}

// A spelling with two different owners in the same namespace is ambiguous.
type Owners<'a> = HashMap<&'a str, Option<RuleKey<'a>>>;
type Bindings<'a> = HashMap<RuleKey<'a>, &'a str>;

#[derive(Default)]
struct RuleIndex<'a> {
    ids: HashSet<&'a str>,
    names: Owners<'a>,
    titles: Owners<'a>,
}

impl<'a> RuleIndex<'a> {
    fn new(rules: impl Iterator<Item = &'a Rule>) -> Self {
        let mut index = Self::default();
        // Register the metadata once for each borrowed rule, even across many hits.
        // Binding itself uses the logical key, so separately parsed copies still match.
        let mut seen = HashSet::new();
        for rule in rules {
            if !seen.insert(std::ptr::from_ref(rule)) {
                continue;
            }
            let key = RuleKey::of(rule);
            if let Some(id) = &rule.id {
                index.ids.insert(id);
            }
            if let Some(name) = &rule.name {
                Self::record(&mut index.names, name, key);
            }
            Self::record(&mut index.titles, &rule.title, key);
        }
        index
    }

    fn record(owners: &mut Owners<'a>, label: &'a str, key: RuleKey<'a>) {
        let owner = owners.entry(label).or_insert(Some(key));
        if *owner != Some(key) {
            *owner = None;
        }
    }

    fn resolve(&self, label: &str) -> Option<RuleKey<'a>> {
        if let Some(id) = self.ids.get(label) {
            return Some(RuleKey::Id(id));
        }
        self.names
            .get(label)
            .or_else(|| self.titles.get(label))
            .copied()
            .flatten()
    }

    /// Each rule can fill only one distinct reference. Bind IDs and names first,
    /// then handle legacy references that can only be titles.
    fn bind(&self, references: &'a [String]) -> Bindings<'a> {
        let mut bound = HashMap::new();
        let mut titles = Vec::new();
        for reference in references {
            let label = reference.as_str();
            if let Some(id) = self.ids.get(label) {
                bound.insert(RuleKey::Id(id), label);
            } else if let Some(owner) = self.names.get(label) {
                if let Some(key) = owner {
                    bound.entry(*key).or_insert(label);
                }
            } else {
                titles.push(label);
            }
        }
        // A rule named A with title B would otherwise swallow both steps of a
        // legacy [A, B] sequence. Move A to its unique title owner in this case
        // only. Never reinterpret an explicit ID or an unrelated name.
        while let Some(label) = titles.pop() {
            let Some(&Some(key)) = self.titles.get(label) else {
                continue;
            };
            if let Some(&previous) = bound.get(&key) {
                if previous == label
                    || self.ids.contains(previous)
                    || !matches!(self.titles.get(previous), Some(Some(other)) if *other != key)
                {
                    continue;
                }
                titles.push(previous);
            }
            bound.insert(key, label);
        }
        bound
    }

    /// An alias may use a different identifier for the same rule. Never take a
    /// field mapping from a title owned by another rule's name or id.
    fn field_value(
        &self,
        event: &TimestampedEvent,
        field: &str,
        section: &CorrelationSection,
        bindings: &Bindings,
    ) -> Option<String> {
        let alias = section.aliases.as_ref().and_then(|a| a.aliases.get(field));
        let actual = alias.and_then(|fields| {
            let rule = event.rule;
            let owner = RuleKey::of(rule);
            let label = bindings[&owner];
            fields.get(label).or_else(|| {
                [
                    rule.id.as_deref(),
                    rule.name.as_deref(),
                    Some(rule.title.as_str()),
                ]
                .into_iter()
                .flatten()
                .find_map(|key| {
                    let field = fields.get(key)?;
                    // An alias keyed by another step belongs only to that step.
                    if section.rules.iter().any(|reference| reference == key) {
                        return None;
                    }
                    (self.resolve(key) == Some(owner)).then_some(field)
                })
            })
        });
        match event.event.get(actual.map_or(field, String::as_str))? {
            EventValue::Value(BaseValue::Null) => None,
            value => Some(value.value_to_string()),
        }
    }
}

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

        let multiplier = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86400,
            _ => return Err(anyhow!("Unknown timespan unit: {}", unit)),
        };
        // Bucket arithmetic uses signed Unix seconds.
        let seconds = value
            .checked_mul(multiplier)
            .filter(|&s| s > 0 && s <= i64::MAX as u64)
            .ok_or_else(|| {
                anyhow!(
                    "Timespan must be between 1 and {} seconds: {timespan}",
                    i64::MAX
                )
            })?;
        Ok(Duration::from_secs(seconds))
    }

    /// Create time buckets based on timespan
    #[inline]
    fn create_time_bucket(timestamp: DateTime<Utc>, timespan: Duration) -> DateTime<Utc> {
        let bucket_size_secs = timespan.as_secs() as i64;
        let timestamp_secs = timestamp.timestamp();
        let bucket_timestamp = (timestamp_secs / bucket_size_secs) * bucket_size_secs;
        DateTime::from_timestamp(bucket_timestamp, 0).unwrap_or(timestamp)
    }

    /// Retain the union of all complete subsequences. For each step, a forward scan
    /// finds its earliest possible position, and a backward scan finds its latest.
    /// A matching event in that interval has both a valid prefix and a valid suffix.
    fn retain_ordered_members(
        events: &mut Vec<&TimestampedEvent>,
        references: &[String],
        bindings: &Bindings,
    ) -> bool {
        events.sort_by_key(|event| event.timestamp);
        if references.len() == 1 {
            return true;
        }
        let mut bounds = Vec::new();
        for (i, event) in events.iter().enumerate() {
            if bindings[&RuleKey::of(event.rule)] == references[bounds.len()] {
                bounds.push((i, i));
                if bounds.len() == references.len() {
                    break;
                }
            }
        }
        if bounds.len() != references.len() {
            return false;
        }

        let mut remaining = references.len();
        for (i, event) in events.iter().enumerate().rev() {
            if bindings[&RuleKey::of(event.rule)] == references[remaining - 1] {
                remaining -= 1;
                bounds[remaining].1 = i;
                if remaining == 0 {
                    break;
                }
            }
        }

        let mut index = 0;
        events.retain(|event| {
            let label = bindings[&RuleKey::of(event.rule)];
            let keep = references
                .iter()
                .zip(&bounds)
                .any(|(step, &(first, last))| first <= index && index <= last && step == label);
            index += 1;
            keep
        });
        true
    }

    fn evaluate<'a>(
        rule: &'a SigmaCorrelationRule,
        events: &'a [TimestampedEvent<'a>],
        index: &RuleIndex<'a>,
    ) -> Result<Vec<CorrelationResult<'a>>> {
        let section = &rule.correlation;
        let bindings = index.bind(&section.rules);
        if bindings.is_empty() {
            return Ok(Vec::new());
        }
        let mut hits = Self::rule_runs(events)
            .filter(|run| bindings.contains_key(&RuleKey::of(run[0].rule)))
            .flatten()
            .peekable();
        if hits.peek().is_none() {
            return Ok(Vec::new());
        }
        let timespan = Self::parse_timespan(&section.timespan)?;
        let mut buckets = HashMap::<AggregationKey, Vec<&TimestampedEvent>>::new();
        let group_by = section.group_by.as_deref().unwrap_or_default();
        for event in hits {
            let Some(group_values) = group_by
                .iter()
                .map(|field| index.field_value(event, field, section, &bindings))
                .collect::<Option<Vec<_>>>()
            else {
                // A missing or null group key provides no evidence of a shared identity.
                continue;
            };
            let key = AggregationKey {
                time_bucket: Self::create_time_bucket(event.timestamp, timespan),
                group_values,
            };
            buckets.entry(key).or_default().push(event);
        }

        let mut results = Vec::with_capacity(buckets.len());
        for (aggregation_key, mut events) in buckets {
            let condition = section.condition.as_ref();
            let (matched, count) = match section.correlation_type {
                CorrelationType::EventCount => {
                    let count = events.len() as u64;
                    (condition.is_none_or(|c| c.matches(count)), count)
                }
                CorrelationType::ValueCount => {
                    let field = condition.and_then(|c| c.field.as_ref()).ok_or_else(|| {
                        anyhow!("value_count correlation requires 'field' parameter in condition")
                    })?;
                    let count = events
                        .iter()
                        .filter_map(|event| index.field_value(event, field, section, &bindings))
                        .collect::<HashSet<_>>()
                        .len() as u64;
                    (condition.is_none_or(|c| c.matches(count)), count)
                }
                CorrelationType::Temporal | CorrelationType::TemporalOrdered => {
                    // Bound the set by the number of rules, even for a very busy bucket.
                    let mut seen = HashSet::new();
                    for event in &events {
                        seen.insert(RuleKey::of(event.rule));
                        if seen.len() == bindings.len() {
                            break;
                        }
                    }
                    let count = seen.len();
                    let matched = if section.correlation_type == CorrelationType::TemporalOrdered {
                        Self::retain_ordered_members(&mut events, &section.rules, &bindings)
                    } else {
                        count == section.rules.len()
                    };
                    (matched, count as u64)
                }
            };
            results.push(CorrelationResult {
                rule,
                matched,
                events,
                aggregation_key,
                count,
            });
        }
        Ok(results)
    }

    // A run of hits borrowing the same rule needs only one index lookup.
    fn rule_runs<'a>(
        events: &'a [TimestampedEvent<'a>],
    ) -> impl Iterator<Item = &'a [TimestampedEvent<'a>]> {
        events.chunk_by(|a, b| std::ptr::eq(a.rule, b.rule))
    }

    /// Process events against correlation rules. Register all base rules first to
    /// disambiguate references even when one of those rules has no hits in this batch.
    pub fn process_events<'a>(
        &'a self,
        events: &'a [TimestampedEvent],
    ) -> Result<Vec<CorrelationResult<'a>>> {
        if self.rules.is_empty() || events.is_empty() {
            return Ok(Vec::new());
        }
        let hits = Self::rule_runs(events).map(|run| run[0].rule);
        let index = RuleIndex::new(self.base_rules.values().chain(hits));
        let results: Result<Vec<_>> = self
            .rules
            .par_iter()
            .map(|rule| Self::evaluate(rule, events, &index))
            .collect();
        Ok(results?.into_iter().flatten().collect())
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
