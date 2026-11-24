# Known Limitations

- The benchmark contains ten project-created lab records. It includes no vendored
  third-party public document and no independently observed operational evidence.
- All twenty expected cases are `provisional_internal_reference`; no NIS-2 or
  ISO 27001 professional has approved them.
- PDF sources emit 1-based page numbers (`locator_basis="pdf_page_text"`), preserving
  page indices across empty pages, and `page_accuracy` is measured whenever expected
  cases declare `expected_page`. The committed ten-source v1 dataset contains no PDF
  source (`expected_page = null`), and CSV/XLSX table-cell coordinates are not emitted.
- PDF text follows the content-stream order reported by `pypdf`; there is no layout or
  column analysis. Columns drawn line by line interleave, which can break keyword
  phrases. Table cells are flattened into space-separated lines without coordinates.
- Public-evidence matching is page-local: a phrase split by a page break is not
  matched on either page (the joined-text document-ingest path still matches it).
  Whitespace-only pages are emitted by the page stream but produce no findings.
- PDFs without a text layer (for example scans) yield no text and there is no OCR;
  public-evidence rejects such a source as empty. These behaviours are
  pinned by `tests/test_pdf_layout_extraction.py` (checked with pypdf 6.14.2 and 7.1.0).
- The deterministic keyword rules are narrow. Long, noisy, multilingual, repeated,
  or adversarially phrased documents need a broader expert-labelled benchmark.
- Multiple findings for the same source/control pair are rejected during benchmark
  evaluation rather than aggregated.
- CLI roles and actors are trusted local assertions, not authentication. Actor
  separation prevents accidental same-identity workflow reuse, not a malicious
  local user with repository access.
- Hash chains detect accidental or unsophisticated tampering but are not signed or
  externally timestamped.
- Offline mode means the workflow has no network client; it does not configure an OS
  firewall or defend against a compromised Python interpreter.
- The dependency SBOM and license inventory are snapshots. No live vulnerability
  database scan was authorized or executed in this run.
- No external legal, privacy, licensing, security, penetration, or compliance
opinion exists. The software must not be represented as certified or audit-ready.
