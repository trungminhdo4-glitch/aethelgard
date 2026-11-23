# PDF pilot fixture (generated, not versioned)

`restore_test_recipe.json` is the readable source of the three-page restore-test PDF
used by the PDF pilot benchmark. No PDF file is committed.

At test time `tests/test_pdf_pilot_generated.py`:

1. renders the recipe pages with `tests/pdf_fixture_writer.py` (hand-written,
   dependency-free, ASCII-only PDF 1.4, no timestamps or IDs, so the bytes are
   identical on every run; the SHA-256 is pinned in the test),
2. copies `benchmarks/public-evidence-v1` into a temporary directory, swaps the
   `lab-restore-test` source to the generated PDF and writes its real SHA-256 into
   `manifest.json` and `licenses/source_register.csv`,
3. applies the case overlay (PEV-004 on page 1, new PEV-PDF-RECOVERY on page 3,
   21 cases in total) and runs the offline benchmark.

Expected results: positive run `passed=true`, `page_accuracy=2/2`; the negative
control (PEV-PDF-RECOVERY claims blank page 2, same PDF bytes) gives
`passed=false`, `page_accuracy=1/2`.

Page 2 is intentionally blank. All text is project-created synthetic lab content;
it is a provisional internal reference, not production or expert-validated evidence.
