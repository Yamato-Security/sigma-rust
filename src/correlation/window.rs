//! Sliding windows within one group of chronologically sorted rule hits.
use super::{Bindings, CorrelationSection, CorrelationType, RuleIndex, RuleKey, TimestampedEvent};
use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc};
use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
    ops::Range,
    time::Duration,
};

type Hit<'a> = &'a TimestampedEvent<'a>;

pub(super) fn within(first: DateTime<Utc>, last: DateTime<Utc>, span: Duration) -> bool {
    // Compare the elapsed time, not truncated epoch timestamps. The rule's
    // duration is an integral number of seconds and may exceed chrono's range.
    last.signed_duration_since(first).num_seconds() < span.as_secs() as i64
}

/// Evaluate (t - span, t] once per distinct event time. An exact-count rule
/// must not fire partway through a batch of simultaneous hits.
fn ranges<'a>(events: &'a [Hit<'a>], span: Duration) -> impl Iterator<Item = Range<usize>> + 'a {
    let mut start = 0;
    let mut end = 0;
    events
        .chunk_by(|a, b| a.timestamp == b.timestamp)
        .map(move |batch| {
            end += batch.len();
            while !within(events[start].timestamp, batch[0].timestamp, span) {
                start += 1;
            }
            start..end
        })
}

pub(super) struct Window {
    pub range: Range<usize>,
    pub count: u64,
    pub matched: bool,
}

/// Select a compact set of windows for a nonempty run of related hits.
/// All four correlation types use the same timestamp and expiry rules.
pub(super) fn select(
    events: &[Hit],
    span: Duration,
    section: &CorrelationSection,
    index: &RuleIndex,
    bindings: &Bindings,
) -> Result<Vec<Window>> {
    let condition = section.condition.as_ref();
    let matches = |count| condition.is_none_or(|c| c.matches(count));
    match section.correlation_type {
        CorrelationType::EventCount => Ok(counted(events, span, |r| r.len() as u64, matches)),
        CorrelationType::ValueCount => {
            let field = condition.and_then(|c| c.field.as_ref()).ok_or_else(|| {
                anyhow!("value_count correlation requires 'field' parameter in condition")
            })?;
            let values = events
                .iter()
                .map(|e| index.field_value(e, field, section, bindings));
            Ok(counted(events, span, distinct(values), matches))
        }
        CorrelationType::Temporal | CorrelationType::TemporalOrdered => {
            if section.rules.len() == 1 {
                return Ok(counted(events, span, |_| 1, |_| true));
            }
            if section.correlation_type == CorrelationType::Temporal {
                let keys = events.iter().map(|e| Some(RuleKey::of(e.rule)));
                return Ok(counted(events, span, distinct(keys), |n| {
                    n as usize == section.rules.len()
                }));
            }
            let labels: Vec<_> = events
                .iter()
                .map(|e| bindings[&RuleKey::of(e.rule)])
                .collect();
            let windows = ordered(events, span, &labels, &section.rules);
            if !windows.is_empty() {
                return Ok(windows);
            }
            // A run without a complete sequence still reports diagnostic counts.
            Ok(counted(
                events,
                span,
                distinct(labels.into_iter().map(Some)),
                |_| false,
            ))
        }
    }
}

/// Keep real, bounded windows covering every qualifying hit. Copying every
/// overlapping window would require quadratic output for a busy group.
/// Until the first uncovered member would expire, keep the latest candidate.
#[derive(Default)]
struct Cover {
    first_uncovered: usize,
    pending: Option<(usize, Window)>,
}

impl Cover {
    fn offer(&mut self, members: Range<usize>, window: Window, out: &mut Vec<Window>) {
        if members.start > self.first_uncovered {
            self.flush(out);
            self.first_uncovered = self.first_uncovered.max(members.start);
        }
        if members.end > self.first_uncovered {
            self.pending = Some((members.end, window));
        }
    }

    fn flush(&mut self, out: &mut Vec<Window>) {
        if let Some((end, window)) = self.pending.take() {
            self.first_uncovered = end;
            out.push(window);
        }
    }
}

/// Every occurrence enters and leaves the active set once. A value expires
/// only when its last occurrence leaves the window. Retain field values
/// for the active window only, even when a run spans an entire log.
fn distinct<T: Hash + Eq + Clone>(
    mut values: impl Iterator<Item = Option<T>>,
) -> impl FnMut(&Range<usize>) -> u64 {
    let mut active = VecDeque::<Option<T>>::new();
    let mut counts = HashMap::<T, usize>::new();
    let mut previous = 0..0;
    move |range| {
        for key in active.drain(..range.start - previous.start).flatten() {
            let n = counts.get_mut(&key).expect("expiring an active value");
            *n -= 1;
            if *n == 0 {
                counts.remove(&key);
            }
        }
        for item in values.by_ref().take(range.end - previous.end) {
            if let Some(key) = &item {
                *counts.entry(key.clone()).or_default() += 1;
            }
            active.push_back(item);
        }
        previous = range.clone();
        counts.len() as u64
    }
}

fn counted(
    events: &[Hit],
    span: Duration,
    mut count: impl FnMut(&Range<usize>) -> u64,
    matches: impl Fn(u64) -> bool,
) -> Vec<Window> {
    let mut out = Vec::new();
    let mut cover = Cover::default();
    let mut found = false;
    let mut ranges = ranges(events, span).peekable();
    while let Some(range) = ranges.next() {
        let count = count(&range);
        // A window that the next one extends with later hits is only the start of a
        // burst. Testing it would let an upper bound such as `lt` or `eq` match the
        // first hits of a burst that ends up larger. Lower bounds lose nothing,
        // because the extended window has at least as many hits.
        if ranges.peek().is_some_and(|next| next.start == range.start) {
            continue;
        }
        let matched = matches(count);
        if matched && !found {
            // Keep diagnostic results only for runs without any matches.
            out.clear();
            cover = Cover::default();
            found = true;
        }
        if matched == found {
            cover.offer(
                range.clone(),
                Window {
                    range,
                    count,
                    matched,
                },
                &mut out,
            );
        }
    }
    cover.flush(&mut out);
    out
}

struct Step<'a> {
    positions: &'a [usize],
    first: usize,
    end: usize,
    cover: Cover,
}

/// Select windows that preserve all complete sequences. A range covering
/// every raw hit can still drop a middle step if its prefix or suffix falls
/// outside the selected range. Cover the eligible occurrences of each step
/// separately. Each cursor only advances, including for repeated rule names.
fn ordered(events: &[Hit], span: Duration, labels: &[&str], references: &[String]) -> Vec<Window> {
    let Some(last) = references.last() else {
        return Vec::new();
    };
    if references.len() > events.len() {
        return Vec::new();
    }
    let mut positions = HashMap::<&str, Vec<usize>>::new();
    for (i, label) in labels.iter().enumerate() {
        positions.entry(label).or_default().push(i);
    }
    let mut steps = Vec::with_capacity(references.len());
    for reference in references {
        let Some(indices) = positions.get(reference.as_str()) else {
            return Vec::new();
        };
        steps.push(Step {
            positions: indices,
            first: 0,
            end: 0,
            cover: Cover::default(),
        });
    }
    let mut selected = Vec::new();
    let mut previous_end = 0;
    'windows: for range in ranges(events, span) {
        let batch = &labels[previous_end..range.end];
        previous_end = range.end;
        // Only a new final step can complete another sequence. A trailing
        // prefix alone must not re-report a subset of an earlier match.
        if !batch.contains(&last.as_str()) {
            continue;
        }
        let mut next = range.start;
        for step in &mut steps {
            while step.positions.get(step.first).is_some_and(|&i| i < next) {
                step.first += 1;
            }
            let Some(&i) = step.positions.get(step.first) else {
                break 'windows;
            };
            if i >= range.end {
                continue 'windows;
            }
            next = i + 1;
        }
        // A complete prefix exists. Walk backwards through the required
        // steps to find the latest usable occurrence of each.
        let mut before = range.end;
        for step in steps.iter_mut().rev() {
            while step.positions.get(step.end).is_some_and(|&i| i < before) {
                step.end += 1;
            }
            before = step.positions[step.end - 1];
            step.cover.offer(
                step.first..step.end,
                Window {
                    range: range.clone(),
                    count: positions.len() as u64,
                    matched: true,
                },
                &mut selected,
            );
        }
    }
    for mut step in steps {
        step.cover.flush(&mut selected);
    }
    selected.sort_unstable_by_key(|w| (w.range.start, w.range.end));
    selected.dedup_by(|a, b| a.range == b.range);
    selected
}
