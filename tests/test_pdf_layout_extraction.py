"""PDF extraction behaviour on synthetic layouts: tables, columns, page breaks, Unicode.

The PDFs are generated at test time by ``tests/pdf_layout_writer.py``. These tests
pin the source/page mapping and quote-hash behaviour documented in
``docs/known-limitations.md`` against the installed ``pypdf`` version, including
the documented limitations (content-stream reading order, page-local matching).
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path
from typing import cast

import pytest

from aethelgard.document_ingest import (
    detect_topics_for_text,
    parse_pdf_document,
    parse_pdf_document_pages,
    run_document_ingest,
)
from aethelgard.public_evidence import (
    PublicEvidenceError,
    analyze_public_evidence_dataset,
    validate_source_locator,
)
from tests.pdf_fixture_writer import build_text_pdf
from tests.pdf_layout_writer import PdfLayoutError, TextRun, build_layout_pdf, column
from tests.test_pdf_pilot_generated import _context, _recipe, _update_source, build_pilot_dataset

UNICODE_LINE = "Größe ≥ 10 GB € ✓ 日本語 🔒"

# Page 1: two columns; page 2 blank; page 3 whitespace only; page 4 table;
# pages 5/6: one sentence split mid-phrase by a page break.
LAYOUT: tuple[Sequence[TextRun], ...] = (
    column(72, 720, ["Restore test completed and tested.", "Primary site record approved."])
    + column(320, 720, ["Owner: IT-Betrieb", UNICODE_LINE]),
    (),
    ((72, 720, "   "),),
    (
        (72, 720, "Control"),
        (200, 720, "Owner"),
        (330, 720, "Evidence"),
        (72, 700, "Restore test"),
        (200, 700, "IT Ops"),
        (330, 700, "tested, record approved ✓"),
    ),
    column(72, 720, ["The operations team performs a restore"]),
    column(72, 720, ["test each quarter and keeps the logs."]),
)


def _pages(tmp_path: Path, layout: Sequence[Sequence[TextRun]]) -> dict[int, str]:
    pdf_path = tmp_path / "layout.pdf"
    pdf_path.write_bytes(build_layout_pdf(layout))
    return dict(parse_pdf_document_pages(pdf_path))


def test_layout_pdf_is_deterministic() -> None:
    assert build_layout_pdf(LAYOUT) == build_layout_pdf(list(LAYOUT))
    assert build_layout_pdf(LAYOUT).startswith(b"%PDF-1.4\n")


def test_blank_pages_keep_physical_page_numbers(tmp_path: Path) -> None:
    pages = _pages(tmp_path, LAYOUT)
    # Page 2 has no text and is skipped; page 3 is whitespace only (emitted as-is).
    assert sorted(pages) == [1, 3, 4, 5, 6]
    assert pages[3].strip() == ""
    assert "Primary site record" in pages[1]
    assert "Control Owner Evidence" in pages[4]


def test_table_rows_and_columns_follow_content_stream_order(tmp_path: Path) -> None:
    pages = _pages(tmp_path, LAYOUT)
    assert pages[4].splitlines() == [
        "Control Owner Evidence",
        "Restore test IT Ops tested, record approved ✓",
    ]
    # Column blocks drawn one after another stay contiguous.
    assert pages[1].splitlines() == [
        "Restore test completed and tested.",
        "Primary site record approved.",
        "Owner: IT-Betrieb",
        UNICODE_LINE,
    ]


def test_unicode_round_trips_including_non_bmp(tmp_path: Path) -> None:
    pages = _pages(tmp_path, LAYOUT)
    assert UNICODE_LINE in pages[1]
    assert "\U0001f512" in pages[1]


def test_interleaved_columns_break_phrases_known_limitation(tmp_path: Path) -> None:
    # Lines of two columns drawn row by row: pypdf has no column analysis, so the
    # phrase "restore test" is interrupted by the neighbouring column.
    layout = [
        [
            (72, 720, "We run a quarterly restore"),
            (320, 720, "Unrelated marketing text"),
            (72, 706, "test of all systems."),
            (320, 706, "about our products."),
        ]
    ]
    pages = _pages(tmp_path, layout)
    assert pages[1].splitlines()[0] == "We run a quarterly restore Unrelated marketing text"
    assert "restore_test" not in detect_topics_for_text(pages[1])


def test_phrase_split_by_page_break_is_page_local(tmp_path: Path) -> None:
    pdf_path = tmp_path / "split.pdf"
    pdf_path.write_bytes(build_layout_pdf(LAYOUT[4:]))
    pages = dict(parse_pdf_document_pages(pdf_path))
    # Page-unit matching (public-evidence) sees neither half as a restore test ...
    assert all("restore_test" not in detect_topics_for_text(text) for text in pages.values())
    # ... while the joined-text triage path still detects it.
    assert "restore_test" in detect_topics_for_text(parse_pdf_document(pdf_path))


def test_ligature_code_points_still_match_aliases_and_negative_terms(tmp_path: Path) -> None:
    source = tmp_path / "docs"
    source.mkdir()
    text = (
        "Zugriﬀskontrolle: access review and least privilege documented, approved, "
        "reviewed by owner. Exceptions not deﬁned."
    )
    (source / "ligatures.pdf").write_bytes(build_layout_pdf([[(40, 720, text)]]))
    extracted = parse_pdf_document(source / "ligatures.pdf")
    assert "ﬀ" in extracted
    assert "ﬁ" in extracted

    report = run_document_ingest(source)
    evidence = cast(
        list[dict[str, object]], cast(dict[str, object], report["evidence_map"])["evidence"]
    )
    assert len(evidence) == 1
    assert "zugriffskontrolle" in cast(Sequence[str], evidence[0]["matched_terms"])
    assert "negative_terms=not defined" in str(evidence[0]["reason"])
    assert evidence[0]["status"] == "needs_review"


def test_public_evidence_findings_map_to_pages_with_utf8_quote_hashes(tmp_path: Path) -> None:
    recipe = _recipe()
    dataset = tmp_path / "dataset"
    build_pilot_dataset(dataset, recipe, negative=False)
    pdf_bytes = build_layout_pdf(LAYOUT)
    pdf_path = dataset / cast(str, recipe["pdf_local_path"])
    pdf_path.write_bytes(pdf_bytes)
    _update_source(
        dataset, cast(str, recipe["source_id"]), {"sha256": hashlib.sha256(pdf_bytes).hexdigest()}
    )

    analysis = analyze_public_evidence_dataset(dataset, _context())
    findings = [
        item
        for item in cast(list[dict[str, object]], analysis["findings"])
        if item.get("source_id") == recipe["source_id"]
    ]
    assert sorted({cast(int, item["page"]) for item in findings}) == [1, 4]

    page_texts = {page: " ".join(text.split()) for page, text in parse_pdf_document_pages(pdf_path)}
    for finding in findings:
        page = cast(int, finding["page"])
        quote = str(finding["normalized_quote"])
        assert finding["locator_basis"] == "pdf_page_text"
        assert finding["quote_sha256"] == hashlib.sha256(quote.encode("utf-8")).hexdigest()
        validate_source_locator(finding, page_texts[page], "pdf", actual_page=page)
        with pytest.raises(PublicEvidenceError, match="unverified page"):
            validate_source_locator(finding, page_texts[page], "pdf", actual_page=page + 1)
    assert any(UNICODE_LINE in str(item["normalized_quote"]) for item in findings)


def test_pdf_without_text_layer_yields_no_pages_and_is_rejected(tmp_path: Path) -> None:
    recipe = _recipe()
    dataset = tmp_path / "dataset"
    build_pilot_dataset(dataset, recipe, negative=False)
    pdf_bytes = build_text_pdf(["", ""])
    pdf_path = dataset / cast(str, recipe["pdf_local_path"])
    pdf_path.write_bytes(pdf_bytes)
    _update_source(
        dataset, cast(str, recipe["source_id"]), {"sha256": hashlib.sha256(pdf_bytes).hexdigest()}
    )

    assert parse_pdf_document_pages(pdf_path) == ()
    with pytest.raises(PublicEvidenceError, match="parsed benchmark source is empty"):
        analyze_public_evidence_dataset(dataset, _context())


@pytest.mark.parametrize(
    ("layout", "message"),
    (
        ([], "at least one page"),
        ([[(72, 720, "")]], "empty or oversized"),
        ([[(72, 720, "x" * 501)]], "empty or oversized"),
        ([[(700, 720, "off page")]], "outside the media box"),
        ([[]], "distinct characters"),
        ([[(72, 720, "x")]] * 51, "too many pages"),
    ),
)
def test_layout_writer_rejects_malformed_input(
    layout: Sequence[Sequence[TextRun]], message: str
) -> None:
    with pytest.raises(PdfLayoutError, match=message):
        build_layout_pdf(layout)
