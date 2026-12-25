# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
(as a `0.x` crate, breaking changes bump the minor version).

## [Unreleased]

## [0.7.5] - 2026-12-25

### Changed

- Speed up literal comparisons and tokenize keywords once per rule. Exact and
  prefix comparisons check only the relevant bytes. Eligible lists of ASCII
  `contains` values or wildcard keywords share a compact matcher that searches
  once for any match. In a synthetic IIS benchmark, the 51 rules used by
  Kumade and Juntei matched about nine times faster. Match results are
  unchanged. (#21)
- Bumped dependencies to their latest releases: `aho-corasick` 1.1.4 → 1.1.5,
  `thiserror` 2.0.21 → 2.0.24, and the dev-dependency `walkdir` 3.1.0 → 3.1.1.
  (#22)

## [0.7.4] - 2026-12-12

### Fixed

- Use a sliding time window for `event_count`, `value_count`, `temporal` and
  `temporal_ordered`. Hits a second apart can now correlate across a clock
  boundary. Events expire at exactly one timespan. Counts include simultaneous
  hits together, and ordered matches preserve input order on ties. (#19)
- Test upper and exact count limits on the full burst. For example, four
  rapid hits no longer trigger an `eq: 3` alert on the first three. (#19)

### Changed

- Return a compact set of matching windows that preserves all participating
  evidence. `AggregationKey::time_bucket` now records the earliest input
  timestamp in the selected window. (#19)

## [0.7.3] - 2026-12-12

### Changed

- Bumped dependencies to their latest releases: `regex` 1.13.1 → 1.13.2,
  `serde` 1.0.229 → 1.0.230, `serde_json` 1.0.151 → 1.0.157,
  `thiserror` 2.0.20 → 2.0.21, `chrono` 0.4.45 → 0.4.46,
  `anyhow` 1.0.104 → 1.0.105, and the dev-dependency `walkdir` 2.5.0 → 3.1.0.

### Added

- **Regular expression sub-modifiers `i`, `m`, and `s`.** Use `field|re|i` for
  case-insensitive matching, `field|re|m` for per-line `^`/`$` anchors, and
  `field|re|s` to let `.` match newlines. Flags can be combined and work with
  value lists, `all`, and `neq`. They must follow `re`; invalid usage reports
  `ParserError::RegexFlagWithoutRe`. Plain `re` keeps its existing defaults,
  and inline regex flags remain supported.

- **The `neq` field modifier** from the
  [Sigma specification v2.1.0](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md).
  `neq` negates the whole comparison of a field, so it composes with any other
  modifier — `Channel|neq`, `CommandLine|contains|neq`, `Image|endswith|neq`,
  `IpAddress|cidr|neq`, `EventID|gt|neq`, `Image|fieldref|neq`, ... — and lets a
  rule express an exclusion inside a selection instead of a separate
  `not filter` selection. With a list of values the field must differ from
  **all** of them (the negation of the OR), with `|all` it must fail at least one
  of them (the negation of the AND), and a missing field (or a missing
  `fieldref` target) counts as different, so it matches — the same semantics as
  pySigma's `SigmaNegateModifier` and Hayabusa. Repeating `neq` is idempotent,
  and `exists` stays standalone (`exists|neq` is rejected; negate it by flipping
  the boolean instead). Rules using `neq` were previously rejected with
  `Unknown field modifier 'neq'`.

### Fixed

- **`fieldref` value lists short-circuited on a missing reference.** With
  `field|fieldref: [a, b]`, a referenced field absent from the event made the
  whole comparison `false` immediately instead of just not matching that one
  reference, so the result depended on the position of the missing field in
  the list (`[missing, equal]` never matched, `[equal, missing]` did). A missing
  or non-scalar reference is now simply a non-match for that reference: the
  remaining references are still tried (OR), `|all` still fails as before, and
  `|neq` inverts a stable result.

- **Correlation rules referred to base rules only by title.** The engine now
  resolves `rules` and `aliases` by base rule ID or name and supports legacy
  titles. A title overlapping another rule's name can no longer cause one
  rule to satisfy two distinct steps.

- **One event without a `group-by` field failed the whole correlation run.**
  `process_events` returned `Field '...' not found in event` for every rule,
  hiding all results. Missing and null group keys now skip only the affected
  event. Null values also no longer increase `value_count`.

- **`temporal_ordered` rejected repeated sequences.** A bucket failed whenever
  a referenced rule matched again after a later one, so `A, B, A` never fired.
  Ordered results now include all events that participate in a complete
  sequence. Unrelated hits can no longer shift the last matching timestamp.

- **A zero or overflowing correlation timespan could panic.** The engine
  returns an error for durations outside the positive range of signed
  64-bit seconds.

## [0.7.2] - 2026-09-18

### Changed

- Bumped dependencies to their latest releases: `base64` 0.22.1 → 0.23.1,
  `serde` 1.0.228 → 1.0.229, `serde_json` 1.0.150 → 1.0.151,
  `yaml_serde` 0.10.4 → 0.10.7, `thiserror` 2.0.18 → 2.0.20,
  `anyhow` 1.0.103 → 1.0.104.

### Fixed

- **Correlation `group-by` was silently ignored.** The Sigma correlation spec
  spells the grouping key `group-by`, but `CorrelationSection::group_by` carried
  no `#[serde(rename)]`, so serde looked for `group_by`, found nothing and — since
  unknown keys are ignored by default — left the field `None` without an error.
  Every correlation rule written to spec lost its grouping: thresholds were
  evaluated across the whole event corpus instead of per user, per source IP or
  per event id, which both suppressed real matches and produced false ones. The
  hyphenated key now deserializes correctly and `group_by` is kept as an alias so
  rules written against the old behaviour still parse. Note this also changes the
  *write* path: serializing a `CorrelationSection` now emits `group-by` rather
  than `group_by`.
- **Correlation `aliases` failed to parse in its spec form.** `FieldAliases`
  required a redundant nested `aliases:` key underneath `correlation.aliases`,
  so the spec's two-level `aliases: {<alias>: {<rule>: <field>}}` mapping was
  rejected outright — a hard parse failure, not a silent drop. `FieldAliases` now
  serializes as `#[serde(transparent)]` and deserializes from either the spec
  mapping or the legacy nested form that earlier releases emitted;
  `resolve_field_alias` behaviour is unchanged.
- **Scalars are now accepted where the spec allows them.** `rules: single_rule`
  and `group-by: user` deserialize into one-element vectors, matching the spec's
  allowance of a bare scalar in place of a single-item list. Sequence forms are
  unaffected.

## [0.7.1] - 2026-07-18

### Added

- **Sigma correlation rules.** New public API for evaluating Sigma correlation
  rules over a stream of timestamped events: `CorrelationEngine`,
  `SigmaCorrelationRule`, `TimestampedEvent`, `parse_rules_from_yaml`, and
  `correlation_rule_from_yaml`. Supports `event_count`, `value_count`,
  `temporal`, and `temporal_ordered` correlation types.

### Changed

- Reconciled the correlation feature onto the `yaml_serde` backend (see 0.7.0):
  the correlation work had been developed against `serde_yml` 0.0.13, whose
  `noyalib` backend has no `u64` representation (corrupting large unsigned values
  into lossy floats) and a YAML 1.2 core-schema that broke a Sigma rule. On
  `yaml_serde` (YAML 1.1, correct `u64`) all 3,040 SigmaHQ rules parse.

## [0.7.0] - 2026-07-18

Maintenance release: toolchain and dependency upgrades and a YAML-backend
replacement. Contains breaking changes.

### Changed — breaking

- **Migrated to Rust edition 2024** (MSRV raised from 1.81 to 1.86).
- **Replaced the deprecated `serde_yml` with `yaml_serde`** — the actively
  maintained fork of `serde_yaml`, published by the official
  [YAML organization](https://github.com/yaml/yaml-serde), a drop-in with correct
  `u64` handling. The public YAML type changes accordingly: `Rule.custom_fields`
  is now `HashMap<String, yaml_serde::Value>` and `rule_from_yaml` returns
  `Result<Rule, yaml_serde::Error>`.
- Bumped `thiserror` from 1 to 2.

### Changed

- Bumped the remaining dependencies to their latest versions (`strum` 0.26 →
  0.28, `criterion` 0.5 → 0.8, and refreshed `base64`, `cidr`, `regex`, `serde`,
  `serde_json`, `walkdir`).
- CI: the Codecov upload is now best-effort so a missing token no longer fails
  the build.

## Earlier releases

Releases before `0.7.0` predate this changelog. See the
[GitHub releases](https://github.com/Yamato-Security/sigma-rust/releases) and
[commit history](https://github.com/Yamato-Security/sigma-rust/commits/main).

- `0.6.0` — 2025-05-08 · `0.5.1` / `0.5.0` — 2025-01-26 · `0.4.1` — 2025-01-17 ·
  `0.4.0` — 2025-01-16 · `0.3.0` — 2024-11-28 · `0.2.1` — 2024-11-01 ·
  `0.2.0` — 2024-10-31

[Unreleased]: https://github.com/Yamato-Security/sigma-rust/compare/v0.7.5...HEAD
[0.7.5]: https://github.com/Yamato-Security/sigma-rust/releases/tag/v0.7.5
[0.7.4]: https://github.com/Yamato-Security/sigma-rust/releases/tag/v0.7.4
[0.7.3]: https://github.com/Yamato-Security/sigma-rust/releases/tag/v0.7.3
[0.7.2]: https://github.com/Yamato-Security/sigma-rust/releases/tag/v0.7.2
[0.7.1]: https://github.com/Yamato-Security/sigma-rust/releases/tag/v0.7.1
[0.7.0]: https://github.com/Yamato-Security/sigma-rust/releases/tag/v0.7.0
