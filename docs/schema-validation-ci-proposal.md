# Reference-Based JSON Schema Validation — Authorization-Gated CI Proposal

- **Status:** Proposal (authorization-gated; no packages installed, `pkg-gate` untouched)
- **Date:** 2026-12-10
- **Scope:** AethelGard schema conformance verification for ModelGate report 1.0, SARIF 2.1.0, and CycloneDX 1.6 fixtures/outputs

## 1. Local Validator Inventory (Verified on Operator Host)

| Environment / Runtime | Package / Validator | Status | Notes |
|---|---|---|---|
| AethelGard `.venv` (Python 3.12.10) | `jsonschema` | **Not installed** | `importlib.util.find_spec("jsonschema") is None` |
| AethelGard `.venv` (Python 3.12.10) | `referencing` | **Not installed** | Transitive dependency of `jsonschema>=4.18` |
| AethelGard `.venv` (Python 3.12.10) | `fastjsonschema` | **Not installed** | `find_spec` is `None` |
| System Python (Python 3.12) | `jsonschema` / `referencing` / `fastjsonschema` | **Not installed** | All `False` |
| Node.js (IDE bundle) | `ajv`, `ajv-formats` | **Present only in IDE bundle** | Resolved only inside `Antigravity IDE\resources\app\node_modules`; **not** a repository dependency and not available in standard GitHub Actions Python runners |
| Built-in AethelGard runtime | `aethelgard.jsonschema_lite` | **Installed (in-repo)** | Zero-dependency draft-07 subset; fail-closed on unsupported keywords (`UnsupportedSchemaKeyword`), not a certified draft-07 validator |

## 2. Why an Authorization-Gated CI Reference Validator Is Needed

`aethelgard.jsonschema_lite` intentionally remains a zero-dependency runtime/offline fallback, and its mutation matrix (`tests/test_schema_mutation_matrices.py`) tests 71 cases across ModelGate 1.0, SARIF 2.1.0, and CycloneDX 1.6. However, `jsonschema_lite` is explicitly **not** a certified draft-07 validator (known differences include Python `re` vs ECMA-262 regex semantics, unasserted `format`, and unimplemented keywords such as `dependencies`, `contains`, `multipleOf`, `contentEncoding`, and `contentMediaType`).

Running `scripts/schema_differential.py --ref-python <python>` in CI against an established Python draft-07 reference validator (`jsonschema`) catches regressions in `jsonschema_lite` and schema drift in vendored schemas automatically on every PR.

## 3. Authorization-Gated Rollout Plan (No Unapproved Installs)

### Gate 1 — Package-Gate Allowlist Approval (Owner Action Required)
Before modifying `pyproject.toml` or `.github/workflows/ci.yml`, obtain explicit owner approval to add the following test/CI-only packages to `school/pkg-gate/allowlist.jsonl`:
- `jsonschema>=4.23,<5.0` (MIT)
- Transitive dependencies pinned/verified at approval time: `referencing`, `jsonschema-specifications`, `rpds-py`, `attrs`

### Gate 2 — Optional Extra in `pyproject.toml` (Post-Approval)
Keep core runtime `[project.dependencies]` unchanged (zero new runtime dependencies). Add a dedicated optional extra:

```toml
[project.optional-dependencies]
schema-conformance = [
  "jsonschema>=4.23,<5.0",
]
```

And optionally include `jsonschema>=4.23,<5.0` in the `dev` / `all` extras once approved.

### Gate 3 — CI Conformance Job in `.github/workflows/ci.yml` (Post-Approval)
Add a non-mocked differential check step to `.github/workflows/ci.yml` after `pytest`:

```yaml
      - name: Reference JSON Schema differential check
        run: |
          python scripts/schema_differential.py --ref-python "$(which python)" --out schema-diff-report.json
```

Fail the CI step if any fixture (`F`) or mutation (`M`) case disagrees between `aethelgard.jsonschema_lite` and `jsonschema.Draft7Validator` (while allowing documented, explicit `K`-family scope limits such as ECMA-262 regex edge cases).

## 4. Rollback / Fallback
If `jsonschema` is unavailable in an air-gapped or offline environment, `pytest` continues to run the full 71-case mutation suite against `aethelgard.jsonschema_lite` with zero external dependencies.
