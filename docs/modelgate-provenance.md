# ModelGate → AethelGard: data contract, provenance and canonical form

Applies to `aethelgard modelgate-diff` with bridge schema `1.3` and canonicalization
`aethelgard-modelgate-canonical/1`. Everything here is offline: reports are untrusted JSON,
nothing is executed or deserialized.

**Status: LOCAL_RELEASE_CANDIDATE (2026-12-08)** — ModelGate branch
`agent/claude/phase17-modelgate-rc` + AethelGard branch `agent/claude/phase17-modelgate-rc`.
Local only: not pushed, not tagged, not released. Open item before any release: cross-check the
schema validation with a reference validator (needs owner approval to install `jsonschema`).

## 1. Accepted inputs

| Input | Accepted | Notes |
|---|---|---|
| ModelGate JSON, `schema_version` 1.0 | yes | published as `schema/report-1.0.schema.json` in ModelGate; copy in `tests/fixtures/schemas/` |
| ModelGate SARIF 2.1.0 | yes | `tool.driver.name` must be `modelgate`; exact severity read from `results[].properties.severity` when present |
| CycloneDX 1.6 SBOM | optional | inventory and metadata-gap counts only |
| unknown extra fields | ignored | do not enter any digest |

## 2. Missing metadata is never a complete analysis

| Situation | Result |
|---|---|
| no `analysis.scan_coverage` (ModelGate before per-file coverage, or SARIF without `runs[0].properties.scan_coverage`) | `scan_coverage.state = "absent"`, `complete = false`, reason `scan_coverage_absent`; every missing finding becomes `unverifiable_coverage_gap` |
| coverage block with wrong types or contradictions (non-boolean `complete`, `complete=true` with unverified reasons or a `failed` artifact, negative/boolean counters, analysed > discovered, unknown status, duplicate path, `status_counts` or `unsupported_artifacts` disagreeing with `artifacts`) | `state = "invalid"`, `complete = false`, reasons `scan_coverage_invalid:<problem>`; the block is not used to accept any absence, not even for an artifact claimed `full` |
| JSON report without non-empty `repo.id` | rejected |
| SARIF without `repo_id` | id taken from ModelGate's canonical `https://huggingface.co/<id>` URL if present; otherwise `identity_known = false` and `modelgate-diff` refuses unless `--allow-repo-mismatch` (then warning `missing_repo_identity`, review required) |
| missing revision | `unknown`, warning `missing_revision_metadata`, review required |
| scanner version differs and no rule catalogs | missing findings unverifiable (`scanner_version_changed_rule_definitions_unknown`) |
| rule definition changed or removed (from `--baseline-rules/--current-rules`) | missing findings of that rule unverifiable (`rule_definition_changed` / `rule_removed`) |

A finding missing from the current scan is **never** "resolved". It is either `absent` with a
basis (`file_rescanned_fully`, `file_removed_from_repository`,
`repository_rescanned_complete_scope`) and `remediation_verified=false`, or
`unverifiable_coverage_gap`.

### Migration of old delta files (bridge schema ≤ 1.1)

`migrate_legacy_delta()` turns every legacy `resolved_findings` entry into
`unverifiable_coverage_gap` with reason `legacy_resolved_basis_unknown`,
`remediation_verified=false`, SARIF `baselineState: absent`, sets `review_required=true` and
records `migrated_from_schema_version`. The old basis cannot be re-checked, so it is not turned
into an accepted absence. The function is idempotent.

## 3. Provenance: six separate facts

Each snapshot carries `provenance`; each delta carries `provenance.baseline` and
`provenance.current` plus `semantic_change`.

| Field | Meaning | Changes on a pure rescan? |
|---|---|---|
| `report_file_sha256` | SHA-256 of the input file bytes exactly as read | yes |
| `findings_digest` | semantic digest of what was found (below) | no |
| `coverage_digest` | digest of the normalized coverage block (below) | no |
| `scan_time` | `analysis.generated_at` (JSON) / `invocations[0].endTimeUtc` (SARIF); `null` if absent | yes |
| `producer` | `{name, version}` of the scanner | only on scanner change |
| `revision_identity` | `{repo_id, repo_type, revision, pinned_revision}` | no |

The delta also keeps its own clock, `audit_generated_at` (UTC, seconds), which is **excluded**
from `canonical_sha256`: identical inputs give an identical hash, and each audit still records
when it ran.

Same revision, different report file:

* digests equal → warning `rescan_without_semantic_change` (informational);
* a digest differs → warning `same_revision_different_analysis`, review required.

## 4. Canonical representation (`aethelgard-modelgate-canonical/1`)

All digests are SHA-256 over UTF-8 bytes of
`json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`
(compact, keys sorted, non-ASCII escaped as `\uXXXX`, no trailing newline).

* **findings digest**: the value is the list of `[rule_id, severity, file, line]` for every
  finding (severity lower-case, `file` "" and `line` 0 when absent), sorted, duplicates kept.
  Messages, evidence excerpts, titles, references, scan time and the input format do not enter
  it, so the JSON and the SARIF output of the same scan give the same digest.
* **coverage digest**: the value is the normalized `scan_coverage` object as stored in the
  snapshot (`present`, `state`, `complete`, `unverified_reasons`, counters, and when available
  `artifact_status`, `status_counts`, `rule_families`, `unsupported_artifacts`).
* **snapshot `canonical_sha256`**: the snapshot object without `canonical_sha256`.
* **delta `canonical_sha256`**: the delta object without `canonical_sha256` and
  `audit_generated_at` (`delta_canonical_sha256()` recomputes it).

Changing any of these rules requires a new canonicalization id.

## 5. Standards conformance

`tests/test_modelgate_contract.py` validates real ModelGate output (JSON, SARIF, CycloneDX) and
the delta SARIF against the vendored OASIS SARIF 2.1.0 schema, the CycloneDX 1.6 schema (with
its SPDX and JSF sub-schemas) and the ModelGate report schema, using
`aethelgard.jsonschema_lite` (dependency-free draft-07 checker; fails on unsupported keywords;
`format` not asserted). It is not a reference validator: a `jsonschema` cross-check is pending
owner approval to install the package.

* `baselineState` appears only in the delta SARIF (a comparison happened), on every result;
  a single ModelGate scan never carries it.
* Custom data lives only in `properties` bags (`runs[].properties`,
  `invocations[].properties`, `results[].properties`); the schema's
  `additionalProperties: false` is checked.

## 6. CLI output formats and CI exit codes (`aethelgard modelgate-diff`)

Output formats (`--format`):

* `json` — machine-readable delta audit (`ai_supply_chain_delta_audit`, schema `1.3`).
* `markdown` — human pre-review report including New, Escalated, Downgraded, Renamed, Unverifiable, Absent, Unchanged, What This Audit Could Not Verify, Provenance, and per-artifact coverage.
* `sarif` — SARIF 2.1.0 log with `baselineState` (`new` / `unchanged` / `updated` / `absent`).
* `summary` — one-page executive management summary (also available as a sidecar via `--management-summary <path>`).

CI exit codes (non-colliding with AethelGard global exit codes `0..11` in `aethelgard.errors`):

| Exit code | Constant | Meaning |
|---:|---|---|
| `0` | — | No gate triggered (valid complete coverage, no findings requiring review). **Not a safety guarantee**: without `--strict-coverage`, unsupported and header-only files can still be uninspected |
| `1` | `EXIT_INTERNAL_ERROR` | Technical / internal error (unexpected exception or output write failure) |
| `2` | (`argparse`) | Invalid CLI usage (missing required flags or invalid option values) |
| `5` | `EXIT_C_SCRM_ERROR` | Invalid inputs (malformed JSON/SARIF/SBOM, oversized report, missing/mismatched `repo.id`) |
| `12` | `EXIT_MODELGATE_REVIEW_REQUIRED` | Findings requiring review (new or escalated findings, severity/`trust_remote_code` regression, or same-revision semantic drift) |
| `13` | `EXIT_MODELGATE_INCOMPLETE` | Incomplete or unverifiable analysis (incomplete/absent/invalid coverage, unverifiable findings, or missing repo/revision identity; with `--strict-coverage` also missing per-rule coverage evidence) |

Precedence: errors (`1`/`2`/`5`) > findings requiring review (`12`) > incomplete/unverifiable (`13`) > no gate (`0`).
The exit code shows only the highest gate. All active gates stay listed in the output
(`Active Gate States`): a run with new findings **and** incomplete coverage exits `12`, and it
lists both `review_required_findings` and `incomplete_or_unverifiable_coverage`.

### Strict coverage (opt-in)

`--strict-coverage` checks the current report's per-rule coverage
(`analysis.scan_coverage.rule_families`) and adds a `strict_coverage` block to the delta. The block
is covered by `canonical_sha256`. Without the flag, the output is unchanged. The current report gets
exactly one of six states:

| State | Meaning | Satisfies strict mode |
|---|---|---|
| `complete_in_scope` | every required family ran fully on its in-scope files | yes |
| `sufficient_for_rule` | required families covered as far as their rules need (e.g. `header_inspected` weights for the header rules) | yes |
| `partial` | a required family covered only in part, or `complete: false` | no → `13` |
| `unsupported_relevant` | files of a format with a load-time code risk (pickle, Keras/HDF5, NumPy, GGML) were not inspected | no → `13` |
| `no_evidence` | coverage block, `rule_families` or a required family missing, `not_checked` with files in scope, `failed` or `unknown` | no → `13` |
| `invalid_report` | coverage block malformed or self-contradictory | no → `13` |

Default required families: `trust_config`, `auto_map_resolution`, `python_patterns`,
`chat_templates`, `weight_headers`, `archive_containers`, `model_weights`. A family with
`not_checked` and `in_scope: 0` is `not_applicable`. A default family the report does not emit
(older ModelGate) is listed as `not_reported` and does not fail. `--require-coverage FAMILY`
(repeatable) replaces the default set, implies strict mode, and makes a missing family fail.
`model_card` (mention count by design) and `revision_pin` (only with `--pin`) are not required by
default. Strict `satisfied: true` means the evidence is present; it is not a safety guarantee.

Fail-closed rules (Phase 25):

- If the report emits none of the required families (only unknown or informational ones such
  as `model_card`), the state is `no_evidence` (reason `required_families_absent`). Unknown
  families next to reported required ones are listed as informational and do not fail.
- A family that claims `full` or `header_inspected` while `checked` differs from `in_scope` is
  `invalid_report` (reason `invalid:rule_family_status_contradicts_counts:<family>`).
- `weight_headers` is cross-checked against the per-artifact list: its `in_scope` must equal the
  number of `.safetensors`/`.gguf`/`.onnx` artifacts, and a satisfying status needs every one of
  them `full` or `header_inspected` (reason `invalid:rule_family_contradicts_artifacts:...`).
- A family listed twice is `invalid_report`.
- A `--require-coverage` value that names no reported family (typo, wrong case, empty) fails
  with `no_evidence`.

Duplicate finding identities (same rule, file and line) are compared with the most severe entry
on each side, so the order of entries in a report cannot hide an escalation. The warning
`duplicate_finding_identities_present` stays in the delta.

## 7. Limits

Static, read-only pre-review. A valid schema does not prove that a scan ran or was untampered;
the digests detect change, they do not authenticate the producer (no signature). Serialized
model weights are not inspected. Not a certification, not legal advice.
