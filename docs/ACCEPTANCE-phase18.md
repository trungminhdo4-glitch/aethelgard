# Phase 18 — independent acceptance of ModelGate + AethelGard (modelgate-diff)

Date 2026-12-09. Internal, AI-assisted acceptance by a separate agent session; **not** an external audit.
Status after this phase: **LOCAL_RELEASE_CANDIDATE** (unchanged), with three defect classes fixed. Not
`INDEPENDENTLY_VALIDATED_LOCAL_CANDIDATE`: no human outside reviewer ran it, and `pip install -e .` from a clean
interpreter was not exercised (needs package downloads, owner gate). No release.

## A. Schema validation against established validators

`scripts/schema_differential.py` compares `aethelgard.jsonschema_lite` with **Ajv 8.20.0** (draft-07 mode, `strict:false`,
formats off) and **python-jsonschema 4.26.0** (`Draft7Validator`, `referencing` registry). Both references were already
present on the machine; nothing was installed. They are passed as arguments, not dependencies.

| Family | cases | all three agree | lite valid / refs invalid (fail-open) | notes |
|---|---:|---:|---:|---|
| F producer fixtures (ModelGate JSON, SARIF, CycloneDX) | 13 | 9 | 0 | all 13 valid in lite and jsonschema; Ajv cannot compile the official OASIS SARIF 2.1.0 schema with the `u` flag (pattern `^[a-zA-Z]{2}\|^[a-zA-Z]{2}-[a-zA-Z]{2}]?$` contains a stray `]`) |
| M mutations of the real reports (drop/add key, retype leaf, numeric/boolean edges) | 2,500 | **2,500** | 0 | — |
| K keyword micro-cases | 25 | 16 → 19 after fix | **3 → 0 after fix** | see below |

Fixed fail-open defects (lite accepted, both references rejected): `uniqueItems` treated `1` and `1.0` as distinct;
`enum`/`const` compared nested `true` and `1` as equal. Fix: deep JSON equality (`_json_equal`), regression tests in
`tests/test_jsonschema_lite_equality.py`. The defects did not affect the committed fixtures.

Documented deviations that remain: `pattern` uses Python `re` (as python-jsonschema does; Ajv uses ECMA-262 — they
disagree on `$` before a trailing newline and on Unicode `\d`/`\w`); Ajv applies keywords next to `$ref`, draft-07 says to
ignore them (lite and jsonschema follow the spec); `dependencies`/`contains` raise `UnsupportedSchemaKeyword` (fail closed;
not used by the vendored schemas).

**Is the own validator needed long-term?** Recommendation: keep `jsonschema_lite` only as the offline fallback and make
python-jsonschema an *optional* test extra (`[schema]`) used in CI when available. It is the smallest change that gives a
standard-conformant reference without making it a runtime dependency. This needs an owner decision (package install).

## B. Minified vendored schemas and the SafeGit line limit

The four upstream schemas are stored minified so the commit fit the 900-line staged limit. Assessment: the stored JSON
value is identical to upstream and both hashes are documented, so nothing was hidden; but the minification exists **only**
to pass the guard, and it makes verification harder (a reviewer must re-minify before comparing with the upstream SHA-256).
That is a workaround of the guard's letter, not of its purpose (reviewable diffs) — vendored third-party data is not
reviewed line by line in either form. No guard rule was changed. Owner decision prepared (see final report): either
(1) a one-time owner-approved override commit storing the upstream files byte-identical (precedent: agent-capability-lab
`b0abe2f`), or (2) keep minified files and the documented re-minify check.

## C. Realistic input faults (`scripts/modelgate_fault_matrix.py`)

| Fault | before (phase 17) | after |
|---|---|---|
| truncated report / wrong repo id / non-static mode | error | error |
| missing coverage block | absent finding → unverifiable | unchanged |
| unknown scanner version, rule definition change, duplicate finding | warning | unchanged |
| repo.id contradicts repo.url | **silent** | warning `*_input_inconsistent:repo_url_id_mismatch` |
| `complete=true` but files skipped / auto_map unverified | **trusted: missing finding reported "absent"** | coverage invalid → missing finding "unverifiable" |
| invalid `generated_at` | **silent** | warning `scan_time_invalid` |
| current scan older than baseline (swapped inputs?) | **silent** | warning `current_scan_older_than_baseline` |
| summary counts contradict findings | **silent** | warning `summary_counts_mismatch` |
| same report re-serialized | delta differs only in raw-file hash (by design: provenance of exact bytes); findings/coverage digests identical | unchanged |

Tests: `tests/test_modelgate_input_consistency.py`. Full suite 569 passed, 2 skipped (opt-in network / Go quickstart).
On real producer output (quickstart run) the new checks raise no warning.

**Digest ≠ authenticity.** The report-file SHA-256 and the findings/coverage digests identify *what* was compared; they do
not show who produced a report or that a scan ran. The delta's disclaimer says so; signed provenance (e.g. Sigstore /
in-toto attestations over the report) would be needed for authenticity and is out of scope.

## D. Product position (sources checked 2026-12-09)

- Scanners of model files: Protect AI ModelScan (pickle, H5, SavedModel), picklescan (used by Hugging Face for pickle
  uploads), Hugging Face × Protect AI Guardian scanning on the Hub. JFrog reported that > 96 % of picklescan "unsafe" flags on
  HF models were false positives.
- Signing / provenance: OpenSSF `model-signing` (sigstore/model-transparency, v1.0 announced 2025-04-04).
- Inventories: CycloneDX 1.6 (ML-BOM), SPDX.

Differentiation that the code supports (and no more): ModelGate statically reads **remote-code paths** (`trust_remote_code`,
`auto_map`, Python patterns) of a Hugging Face revision without loading weights, and AethelGard compares **two revisions**
with an explicit coverage contract — a missing finding is never reported as fixed unless the file was re-scanned fully, and
"what could not be verified" is always listed. Weight-file deserialization scanning (ModelScan/picklescan territory) and
signature verification (model-signing) are complementary and not provided. No claim of better detection than any tool above.

## E. New-user quickstart

Fresh clones of both repositories into an empty directory; `examples/modelgate-ab-demo/run_demo.py` with Go 1.27.4:
exit 0, all artefacts, schema checks and the rescan check passed; repeated with the patched source: identical warnings on
real output. No private workspace paths in docs/examples (grep). Deviation: dependencies came from an existing virtualenv
instead of `pip install -e .`.
