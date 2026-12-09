# Schema Validation Test Matrices & Validator Comparison

Date: 2026-12-09. Independent structural mutation matrices validating the three official
draft-07 schemas vendored under `tests/fixtures/schemas/`:

1. **ModelGate JSON 1.0** (`modelgate-report-1.0.schema.json`)
2. **OASIS SARIF 2.1.0** (`sarif-schema-2.1.0.json`)
3. **CycloneDX 1.6** (`bom-1.6.schema.json`, with sibling refs `spdx.schema.json` and `jsf-0.82.schema.json`)

Test suite: [`tests/test_schema_mutation_matrices.py`](../tests/test_schema_mutation_matrices.py).
Each matrix starts from a minimal, hand-constructed canonical document independent of producer
output and exercises six structural violation classes:

* `missing_required`
* `wrong_type`
* `invalid_enum_or_const`
* `extra_disallowed_property` (`additionalProperties: false` boundaries)
* `malformed_pattern_or_bound` (regex patterns, `minLength`, `minimum`)
* `nested_structure_violation` (arrays vs objects, nested required fields, `$ref` sub-schemas)

## Cross-Validator Results

Validators compared (zero packages installed; existing local interpreters/modules used):

* **`aethelgard.jsonschema_lite`** — dependency-free offline draft-07 subset (fail-closed on unsupported keywords, `format` not asserted)
* **`python-jsonschema` 4.26.0** (`Draft7Validator` + `referencing` 0.37.0, `format` not asserted)
* **`Ajv` 8.20.0** (`strict: false`, `validateFormats: false`, tested with `unicodeRegExp: true` and `unicodeRegExp: false`)

| Schema Matrix | Total Cases (Base + Mutations) | `jsonschema_lite` | `python-jsonschema` 4.26.0 | `Ajv` 8.20.0 (`unicodeRegExp: true`) | `Ajv` 8.20.0 (`unicodeRegExp: false`) | Disagreements (`lite` / `jsonschema` / `Ajv no-u`) |
|---|---:|---:|---:|---:|---:|---:|
| ModelGate JSON 1.0 | 24 (1 + 23) | 24 / 24 | 24 / 24 | 24 / 24 | 24 / 24 | 0 |
| OASIS SARIF 2.1.0 | 24 (1 + 23) | 24 / 24 | 24 / 24 | 0 / 24 (compile error) | 24 / 24 | 0 |
| CycloneDX 1.6 | 23 (1 + 22) | 23 / 23 | 23 / 23 | 23 / 23 | 23 / 23 | 0 |
| **Total** | **71 (3 + 68)** | **71 / 71** | **71 / 71** | **47 / 71 (24 compile errors)** | **71 / 71** | **0** |

## Ajv Regex Incompatibility (OASIS SARIF 2.1.0)

The official OASIS SARIF 2.1.0 schema contains an upstream regex typo on the `language`
property:

```text
^[a-zA-Z]{2}|^[a-zA-Z]{2}-[a-zA-Z]{2}]?$
```

Notice the unmatched closing bracket `]` before `?$`:

* **Ajv 8.20.0 with default `unicodeRegExp: true`** compiles patterns with the ECMA-262 `/u`
  flag, which forbids unescaped lone `]` outside a character class. Compilation fails with
  `Invalid regular expression: ...: Lone quantifier brackets`, rejecting the entire SARIF 2.1.0
  schema before any instance is checked.
* **Ajv 8.20.0 with `unicodeRegExp: false`** (ECMA-262 Annex B non-Unicode mode),
  **`python-jsonschema` 4.26.0**, and **`aethelgard.jsonschema_lite`** (both using Python `re`)
  treat an unmatched `]` as a literal character, so the schema compiles and all 24 SARIF matrix
  cases pass with 100% agreement.

## Validator Differences Summary

| Dimension | `jsonschema_lite` | `python-jsonschema` 4.26.0 | `Ajv` 8.20.0 |
|---|---|---|---|
| Regex dialect | Python `re` | Python `re` | ECMA-262 (`unicodeRegExp: true` default) |
| Trailing `\n` with `$` | Matches (`re.search` `$` matches before trailing `\n`) | Matches (same Python `re`) | Rejects (`$` is end-of-string only) |
| Unicode `\d` / `\w` | Matches Unicode digits/letters | Matches Unicode digits/letters | ASCII only |
| `$ref` sibling keywords (draft-07) | Ignored per draft-07 spec | Ignored per draft-07 spec | Evaluates siblings alongside `$ref` |
| Unsupported draft-07 keywords (`dependencies`, `contains`) | Raises `UnsupportedSchemaKeyword` (fail-closed; unused by vendored schemas) | Supported | Supported |
| Runtime dependencies | None (stdlib only; kept for offline/zero-dependency compatibility) | External package (`jsonschema` + `referencing`) | Node.js + `ajv` |
