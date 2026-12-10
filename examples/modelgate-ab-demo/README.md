# Quickstart: audit a model update with ModelGate + AethelGard (offline)

You have two revisions of a model repository and want to know, before you switch: what got
riskier, what disappeared, and what nobody could check. This demo does that end-to-end with two
**harmless local fixture revisions** — no Hugging Face account, no internet, no model code run.

## 1. Prerequisites

* Go ≥ 1.27 (builds ModelGate and its GET-only fixture server)
* Python ≥ 3.11 with this repository installed (`pip install -e .` in a virtualenv)
* a ModelGate checkout that contains `examples/fixture-server` and `schema/` (phase 17 or later)

## 2. Run it

```
python examples/modelgate-ab-demo/run_demo.py --modelgate-repo <path-to-modelgate> --out <output-dir>
```

The script:

1. builds `modelgate` and the fixture server, which serves `fixtures/rev-a` and `fixtures/rev-b`
   on `127.0.0.1` (it fails if anything sends a non-GET request);
2. scans both revisions (JSON + CycloneDX SBOM, and SARIF), scans revision A a second time, and
   stores `modelgate rules --format json`;
3. runs `python -m aethelgard.cli modelgate-diff` (JSON, Markdown, SARIF, plus once from the SARIF inputs);
4. checks that the rescan changed the report file but **not** the analysis
   (`audit/rescan-check.json`), and validates every artefact against the official schemas
   (SARIF 2.1.0, CycloneDX 1.6, ModelGate report 1.0) — it stops if either check fails;
5. writes a one-page management summary and `MANIFEST.json` (commits, exit codes, SHA-256 of
   every output, schema results).

ModelGate exits `1` for revision B (a finding at or above `fail-on=high`). That is the expected
gate result, not a failure of the demo.

## 3. Read the result

Start with `audit/delta.md`:

| Section | What it tells you |
|---|---|
| header | revisions, scanner versions, whether manual review is required |
| New / Escalated / Downgraded / Renamed / Unchanged Findings | full 7-state delta (here: a new **critical** `subprocess` pattern, `trust_remote_code` newly enabled, plus downgraded, renamed, and unchanged findings) |
| Absent in Current Scan | findings the scanner no longer reports, each with its basis — **not** proof of a fix (`remediation_verified=false`) |
| Unverifiable | missing findings that could not be judged (scanner/rule change, file not fully scanned, coverage unknown) |
| **What This Audit Could Not Verify** | always present: partial / not checked / unsupported files, rule families not fully applied, missing or contradictory coverage metadata |
| Provenance | per side: repository@revision, producer, scan time, report file hash, findings digest, coverage digest |

`audit/management-summary.md` is produced directly by `aethelgard modelgate-diff --format summary` (or `--management-summary <path>` alongside another format). Machine consumers use
`audit/delta.json` or `audit/delta.sarif` (`baselineState` new / unchanged / updated / absent;
all custom data in `properties`).

CI exit codes of `aethelgard modelgate-diff`: `0` no gate triggered (not a safety guarantee), `12` findings requiring review, `13` incomplete/unverifiable analysis, `5` invalid input, `2` CLI usage error, `1` technical/internal error. In this demo, `rev-a -> rev-b` exits `12` (expected) and the unchanged rescan check exits `0`. With `--strict-coverage` the rescan still exits `0` (state `sufficient_for_rule`: the Safetensors header was inspected, its payload was not), and `rev-a -> rev-b` still exits `12` but reports the strict state `unsupported_relevant` for `pytorch_model.bin`; see `docs/modelgate-provenance.md`.

What you should see in this demo:

* `modeling_demo.py` and `config.json` are `full`; `README.md` is `partial` (only
  `trust_remote_code` mentions are counted); `utils_extra.py` is `not_checked` (not referenced by
  `auto_map`); `model.safetensors` and `pytorch_model.bin` are `unsupported` — ModelGate does not
  open weight files. The `.bin` here is a text placeholder, not a pickle.
* revision A's network pattern is **absent** with basis `file_rescanned_fully`.
* the rescan of A: different report file hash and scan time, identical findings and coverage
  digests → warning `rescan_without_semantic_change`.

## 4. Use it on your own reports

```
modelgate check <org>/<model> --revision <old-sha> --format json --out old.json --sbom old.cdx.json
modelgate check <org>/<model> --revision <new-sha> --format json --out new.json --sbom new.cdx.json
modelgate rules --format json > rules.json
python -m aethelgard.cli modelgate-diff --baseline old.json --current new.json \
  --baseline-sbom old.cdx.json --current-sbom new.cdx.json \
  --baseline-rules rules.json --current-rules rules.json --format markdown --out delta.md
```

Pass the rules output of the scanner version that produced each report; without it, a scanner
version change makes every missing finding unverifiable. Older ModelGate reports without
coverage metadata are accepted, but then nothing can be shown absent — see
[`docs/modelgate-provenance.md`](../../docs/modelgate-provenance.md) for the full data contract,
the digests and their canonical form.

## Limits

Static, read-only pre-review of repository code and configuration. Not a certification, not
legal advice, not a statement that a model is safe. Scanner reports are untrusted input; a valid
schema does not prove that a scan ran, and the digests detect change but do not authenticate the
producer. Serialized model weights are not inspected.
