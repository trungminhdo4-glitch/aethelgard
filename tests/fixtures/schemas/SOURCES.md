# Vendored JSON Schemas (data only, used by tests and the ModelGate quickstart)

Fetched 2026-12-08 as plain JSON files. The four upstream schemas are stored **minified**
(`json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n"`, key order kept): same JSON
value as upstream, fewer lines in the diff. Reproduce: download the URL, minify as above, compare
SHA-256.

| File | Source | Upstream SHA-256 (as downloaded) | Stored SHA-256 (minified) | Licence |
|---|---|---|---|---|
| `sarif-schema-2.1.0.json` | https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json (OASIS SARIF 2.1.0 OS) | `ad6db49878699b091f3eeb765b6e29e92a34bad4da88664d000c923b549c3a25` | `f82085a0770fa234220a03a78cd66aef9e4609267e78de5e7a96a6d933b84f9b` | OASIS IPR policy (published standard schema) |
| `bom-1.6.schema.json` | https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/bom-1.6.schema.json | `3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93` | `a45bb932df5a0469dd9e50534bbf755cb62e562187d2ade54a6d2156885e7810` | Apache-2.0 |
| `spdx.schema.json` | https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/spdx.schema.json | `baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e` | `4538b2231bd5196c9c6de17ffc5d8e17423b2533bd73704ac1bd8ae960407a6b` | Apache-2.0 |
| `jsf-0.82.schema.json` | https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/jsf-0.82.schema.json | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` | `a8a19aefb25c8b868326e44fe40d1923d5b5c72c1975f31dd1e4d11b08732105` | Apache-2.0 |
| `modelgate-report-1.0.schema.json` | ModelGate `schema/report-1.0.schema.json`, branch `agent/claude/p23-integration` (commit fe609e6, adds `header_inspected`), byte-identical | `08a4f8dc488ee6c2c2add6c2134a9a37c6dbf634bd31fd983c0aaf5dec13ec11` | same | Apache-2.0 (ModelGate) |

Validation uses `aethelgard.jsonschema_lite` (own draft-07 checker for the keywords these schemas
use; fails closed on unsupported keywords; `format` not asserted). A reference validator
(`jsonschema`) is not installed; installing it needs owner approval (pkg-gate: ALLOW, 2026-12-08).
