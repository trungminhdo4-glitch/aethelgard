# ModelGate → AethelGard: offline A/B model-update audit (demo)

Two local revisions of a harmless demo model repository are served on `127.0.0.1` by ModelGate's
`examples/fixture-server` (GET only). The real `modelgate check` CLI scans both revisions; AethelGard's
`modelgate-diff` compares the reports and writes a technical delta (JSON, SARIF 2.1.0, Markdown) and a short
management summary.

Nothing in `fixtures/` is executed or deserialized: the `.py` files are read as text, `model.safetensors` and
`pytorch_model.bin` are plain-text placeholders (the `.bin` is **not** a pickle; it only shows how an unsupported
format is reported).

## Quickstart

Prerequisites: Go (to build ModelGate), this repository's Python environment, a ModelGate checkout that contains
`examples/fixture-server` and per-artifact coverage.

```
python examples/modelgate-ab-demo/run_demo.py --modelgate-repo <path-to-modelgate> --out <output-dir>
```

Outputs in `<output-dir>`:

| Path | Content |
|---|---|
| `reports/rev-a.json`, `rev-b.json` | ModelGate JSON reports incl. `analysis.scan_coverage` (per artifact, per rule family) |
| `reports/rev-*.sarif` | ModelGate SARIF; `runs[0].properties.scan_coverage` carries the same coverage |
| `reports/rev-*.cdx.json` | CycloneDX SBOMs written by ModelGate |
| `reports/rules.json` | `modelgate rules --format json` (rule definitions used to judge absences) |
| `audit/delta.json` | AethelGard delta (machine-readable, canonical sha256) |
| `audit/delta.sarif` | SARIF 2.1.0 with `baselineState` new / unchanged / updated / absent |
| `audit/delta.md` | technical review report |
| `audit/management-summary.md` | one-page decision summary |
| `MANIFEST.json` | commits, exit codes, sha256 of every output |

## What the demo shows

- Revision B adds a `subprocess.run(...)` pattern (new **critical** finding) and enables `trust_remote_code` in
  `config.json` (new finding); revision A's network pattern disappears.
- The disappeared finding is listed as **absent** with basis `file_rescanned_fully` and `remediation_verified=false`.
  AethelGard never reports a missing finding as fixed: after a scanner or rule-definition change, or when the file was
  not fully scanned, it is `unverifiable_coverage_gap` instead.
- Coverage is per artifact: `modeling_demo.py` and `config.json` are `full`, `README.md` is `partial` (only
  `trust_remote_code` mentions are counted), `utils_extra.py` is `not_checked` (not referenced by `auto_map`), the two
  weight placeholders are `unsupported`. One incomplete artifact does not make the other results unverifiable.
- ModelGate exits 1 for revision B (`fail-on=high`); that is the expected gate result, not a demo failure.
- `delta.json`'s canonical sha256 is deterministic for identical input reports. A fresh demo run gives a different
  hash because each ModelGate report carries `generated_at` and the delta records the input report hashes.

## Limits

Static, read-only pre-review. Not a certification, not legal advice, not proof that a model is safe. Scanner reports
are untrusted inputs; a valid schema does not prove that a scan ran. Serialized model weights are not inspected.
