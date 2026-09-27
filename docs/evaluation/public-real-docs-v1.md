# Public real-document evaluation v1 (2026-09-27)

Research question: how well does the frozen AethelGard core work on public
real security/NIS-2 documents that were not written for AethelGard?

## Corpus (12 analysis documents, ~620 pages)

BSI 200-1 (EN), BSI 200-2 (EN), BSI 100-4 BCM (EN), BSI ORP.4 (DE),
BSI OPS.1.1.3 (DE), NIST SP 800-61r3, NIST SP 800-34r1, CISA supply-chain,
NIST CSF 2.0, ENISA NIS2 implementation guidance 2025, ENISA Threat
Landscape 2024 (negative), OWASP Top 10:2021 (negative-adjacent).

Provenance (URLs, SHA-256, licenses): `benchmarks/public-real-docs-v1/manifest.json`.
No third-party bytes are committed; documents live in the git-ignored
`reports/public-real-docs/analysis/` directory.
EUR-Lex was bot-walled (empty responses); the NIS2 directive was replaced by
the ENISA implementation guidance (documented in the manifest).
Attribution: NIST (US public domain), OWASP (CC-BY 3.0), BSI/ENISA (local
evaluation use only, no redistribution).

## Ground truth

`benchmarks/public-real-docs-v1/expected/real_docs_golden_labels.json`
(same schema as the synthetic golden labels). Manual targeted review
(headings + keyword-in-context) BEFORE the first baseline run; 26 expected
category occurrences, 2 negative docs, gap cases for mentioned-without-
substance categories. Reviewer: maintainer (non-blind to keyword design,
blind to tool outputs). External review: PENDING.

Frozen 2026-09-27 (see `reports/public-real-docs-v1/freeze.json`):
manifest/labels/catalog/triage.py hashes + HEAD `ddf8fa0`. No post-freeze
label changes.

## Baseline (system unmodified, HEAD `ddf8fa0`)

```powershell
python -m aethelgard.cli triage --input reports/public-real-docs/analysis --out reports/public-real-docs-v1 --audit
python -m aethelgard.cli eval --fixtures reports/public-real-docs/analysis --labels benchmarks/public-real-docs-v1/expected/real_docs_golden_labels.json --out reports/public-real-docs-v1 --audit
```

Triage 33 s, eval 31 s. 12/12 parsed, 0 failures.

## Results

- Status `NOT_PILOT_READY`; 3/12 documents passed.
- TP 6, FP 0, FN 20 → precision 1.00, recall 0.23, F1 0.375.
- 1933 evidence items: 1910 warning, 8 medium, 7 weak, 8 strong.
  All 8 strong items come from the ENISA guidance "EXAMPLES OF EVIDENCE"
  sections (score exactly 0.7, topical and bounded citations).
- Zero false positives, including both negative docs (correctly silent).
- Page accuracy: `not_measured` (no page field in any of 1933 items).
- Span overlap (manual): 6/6 TP citations overlap real evidence regions,
  with the caveat above.
- Control mapping: matrix sound by construction; empirically thin
  (6 observed mappings, all plausible, none wrong).

## Root cause (measured, not speculated)

Signal counts over 1933 items: `missing_review_date` 1802,
`missing_owner` 1659. Real standards state processes without per-paragraph
owner/review-date markers, so the strong bar (score >= 0.7 + >= 3 concrete
features, calibrated on synthetic fixtures that embed such markers) almost
never clears. Topic detection works (no garbage promotion); promotion does
not transfer. Secondary: German compounds match no English keyword
(OPS.1.1.3 patch doc invisible; word-boundary matching verified in
`locate_keyword_positions`, so no `mfa`-in-`Umfang` overmatch exists);
keyword narrowness (`compliance monitoring`, `independent review` unwired).

## Decision

No code fix in this wave. Lowering the bar would be tuned to this dataset
and would break the adversarial design (marketing/template rejection relies
on the same signals). Finding recorded as calibration gap, not parser bug.

## Limitations

12 docs; ENISA-guidance keyword fit; maintainer-labeled;
EN+2×DE only; PDF-only (+1 md); no holdout yet (`future_holdout_required`);
no reviewer-time measurement; single frozen HEAD.

## Claim verdicts (this corpus)

1. Finds relevant evidence: PARTIALLY_SUPPORTED (precision 1.0, recall 0.23).
2. Citations useful for pre-review: PARTIALLY_SUPPORTED (bounded/topical,
   no pages; reviewer must sift 1910 warnings).
3. Control mapping reliable: PARTIALLY_SUPPORTED (sound matrix, thin evidence).
4. Local-first privacy boundary: SUPPORTED (architectural; 19 MB processed
   offline, zero network).
5. Reduces reviewer effort: NOT_MEASURED.
