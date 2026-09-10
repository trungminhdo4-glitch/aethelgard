"""Tests for local document ingest and deterministic evidence mapping."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import cast
from unittest import mock

from aethelgard.document_ingest import (
    DOCUMENT_INVENTORY_NAME,
    EVIDENCE_MAP_NAME,
    MAX_TEXT_CHARS,
    detect_document_type,
    run_document_ingest,
)


def _read_json(path: Path) -> dict[str, object]:
    return cast(dict[str, object], json.loads(path.read_text(encoding="utf-8")))


def _write_docx(path: Path, text: str) -> None:
    xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body><w:p><w:r><w:t>%s</w:t></w:r></w:p></w:body></w:document>" % text
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("word/document.xml", xml)


def test_document_ingest_parses_txt_md_csv_json_and_docx(tmp_path: Path) -> None:
    input_dir = tmp_path / "docs"
    out_dir = tmp_path / "out"
    input_dir.mkdir()
    (input_dir / "access.md").write_text(
        "Access control is documented. MFA is reviewed quarterly by the owner.",
        encoding="utf-8",
    )
    (input_dir / "backup.txt").write_text(
        "Backup restore test records are reviewed monthly by the continuity owner.",
        encoding="utf-8",
    )
    (input_dir / "supplier.csv").write_text(
        "topic,detail\nsupplier security,annual supplier review evidence\n",
        encoding="utf-8",
    )
    (input_dir / "sbom.json").write_text(
        json.dumps({"control": "sbom", "detail": "CycloneDX bill of materials reviewed"}),
        encoding="utf-8",
    )
    _write_docx(input_dir / "incident.docx", "Incident response timeline reviewed by owner.")

    report = run_document_ingest(input_dir, out_dir)

    inventory = cast(dict[str, object], report["inventory"])
    evidence_map = cast(dict[str, object], report["evidence_map"])
    documents = cast(list[dict[str, object]], inventory["documents"])
    evidence = cast(list[dict[str, object]], evidence_map["evidence"])

    assert (out_dir / DOCUMENT_INVENTORY_NAME).is_file()
    assert (out_dir / EVIDENCE_MAP_NAME).is_file()
    assert inventory["document_count"] == 5
    assert all(document["status"] == "parsed" for document in documents)
    assert {document["source_type"] for document in documents} == {
        "csv",
        "docx",
        "json",
        "markdown",
        "text",
    }
    mapped_controls = [cast(list[str], item["mapped_controls"]) for item in evidence]
    assert any("mfa" in controls for controls in mapped_controls)
    assert any("restore_test" in controls for controls in mapped_controls)
    assert any("supplier_management" in controls for controls in mapped_controls)
    assert any("sbom" in controls for controls in mapped_controls)


def test_document_ingest_marks_unsupported_and_image_without_crashing(tmp_path: Path) -> None:
    input_dir = tmp_path / "docs"
    input_dir.mkdir()
    (input_dir / "diagram.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (input_dir / "archive.bin").write_bytes(b"\x00\x01")

    report = run_document_ingest(input_dir)
    inventory = cast(dict[str, object], report["inventory"])
    documents = cast(list[dict[str, object]], inventory["documents"])
    by_name = {str(document["source_path"]): document for document in documents}

    assert by_name["diagram.png"]["status"] == "ocr_required"
    assert by_name["archive.bin"]["status"] == "unsupported"
    assert cast(dict[str, int], inventory["status_counts"])["ocr_required"] == 1
    assert cast(dict[str, int], inventory["status_counts"])["unsupported"] == 1


def test_document_ingest_ids_are_stable_for_same_input(tmp_path: Path) -> None:
    input_dir = tmp_path / "docs"
    input_dir.mkdir()
    (input_dir / "risk.md").write_text(
        "Risk assessment process is documented and reviewed quarterly by the owner.",
        encoding="utf-8",
    )

    first = run_document_ingest(input_dir)
    second = run_document_ingest(input_dir)
    first_evidence = cast(
        list[dict[str, object]],
        cast(dict[str, object], first["evidence_map"])["evidence"],
    )
    second_evidence = cast(
        list[dict[str, object]],
        cast(dict[str, object], second["evidence_map"])["evidence"],
    )

    assert detect_document_type(input_dir / "risk.md") == "markdown"
    assert [item["evidence_id"] for item in first_evidence] == [
        item["evidence_id"] for item in second_evidence
    ]


def test_document_ingest_marks_truncated_documents(tmp_path: Path) -> None:
    input_dir = tmp_path / "docs"
    input_dir.mkdir()
    oversized = "access control is documented and reviewed quarterly by the owner. "
    oversized *= (MAX_TEXT_CHARS // len(oversized)) + 10
    (input_dir / "big.txt").write_text(oversized, encoding="utf-8")

    report = run_document_ingest(input_dir)
    inventory = cast(dict[str, object], report["inventory"])
    documents = cast(list[dict[str, object]], inventory["documents"])
    summaries = cast(list[dict[str, object]], report["summaries"])

    assert len(documents) == 1
    document = documents[0]
    assert document["status"] == "parsed"
    assert document["truncated"] is True
    assert document["original_chars"] == len(oversized)
    assert len(oversized) > MAX_TEXT_CHARS
    assert summaries[0]["truncated"] is True
    assert summaries[0]["original_chars"] == len(oversized)


def test_document_ingest_marks_small_documents_not_truncated(tmp_path: Path) -> None:
    input_dir = tmp_path / "docs"
    input_dir.mkdir()
    content = "Access control is documented and reviewed quarterly by the owner."
    (input_dir / "small.txt").write_text(content, encoding="utf-8")

    report = run_document_ingest(input_dir)
    inventory = cast(dict[str, object], report["inventory"])
    documents = cast(list[dict[str, object]], inventory["documents"])

    assert len(documents) == 1
    assert documents[0]["truncated"] is False
    assert documents[0]["original_chars"] == len(content)


def _write_csv_with_total_lines(path: Path, total_lines: int) -> None:
    lines = ["topic,detail"]
    lines.extend(f"filler_{index},no security content {index}" for index in range(1, total_lines))
    path.write_text("\n".join(lines), encoding="utf-8")


def test_document_ingest_marks_truncated_csv_beyond_row_cap(tmp_path: Path) -> None:
    input_dir = tmp_path / "docs"
    input_dir.mkdir()
    export = input_dir / "export.csv"
    _write_csv_with_total_lines(export, total_lines=320)

    report = run_document_ingest(input_dir)
    inventory = cast(dict[str, object], report["inventory"])
    documents = cast(list[dict[str, object]], inventory["documents"])
    summaries = cast(list[dict[str, object]], report["summaries"])

    assert documents[0]["status"] == "parsed"
    assert documents[0]["truncated"] is True
    assert summaries[0]["truncated"] is True


def test_document_ingest_marks_small_csv_not_truncated(tmp_path: Path) -> None:
    input_dir = tmp_path / "docs"
    input_dir.mkdir()
    export = input_dir / "export.csv"
    _write_csv_with_total_lines(export, total_lines=5)

    report = run_document_ingest(input_dir)
    inventory = cast(dict[str, object], report["inventory"])
    documents = cast(list[dict[str, object]], inventory["documents"])

    assert documents[0]["status"] == "parsed"
    assert documents[0]["truncated"] is False


def test_document_ingest_csv_row_cap_boundary_is_exact(tmp_path: Path) -> None:
    input_dir = tmp_path / "docs"
    input_dir.mkdir()

    at_cap = input_dir / "at_cap.csv"
    _write_csv_with_total_lines(at_cap, total_lines=300)
    at_cap_report = run_document_ingest(at_cap)
    at_cap_documents = cast(
        list[dict[str, object]],
        cast(dict[str, object], at_cap_report["inventory"])["documents"],
    )
    assert at_cap_documents[0]["truncated"] is False

    over_cap = input_dir / "over_cap.csv"
    _write_csv_with_total_lines(over_cap, total_lines=301)
    over_cap_report = run_document_ingest(over_cap)
    over_cap_documents = cast(
        list[dict[str, object]],
        cast(dict[str, object], over_cap_report["inventory"])["documents"],
    )
    assert over_cap_documents[0]["truncated"] is True


def test_document_ingest_json_scalar_boundary_is_exact(tmp_path: Path) -> None:
    input_dir = tmp_path / "docs"
    input_dir.mkdir()

    at_cap = input_dir / "at_cap.json"
    at_cap.write_text(json.dumps([f"value {index}" for index in range(500)]), encoding="utf-8")
    at_cap_report = run_document_ingest(at_cap)
    at_cap_documents = cast(
        list[dict[str, object]],
        cast(dict[str, object], at_cap_report["inventory"])["documents"],
    )
    assert at_cap_documents[0]["truncated"] is False

    over_cap = input_dir / "over_cap.json"
    over_cap.write_text(json.dumps([f"value {index}" for index in range(501)]), encoding="utf-8")
    over_cap_report = run_document_ingest(over_cap)
    over_cap_documents = cast(
        list[dict[str, object]],
        cast(dict[str, object], over_cap_report["inventory"])["documents"],
    )
    summaries = cast(list[dict[str, object]], over_cap_report["summaries"])
    assert over_cap_documents[0]["truncated"] is True
    assert summaries[0]["truncated"] is True


_PAGE_TEXT = "Access control is documented and reviewed quarterly by the owner."


def _make_pdf_reader_mock(page_count: int) -> mock.MagicMock:
    reader = mock.MagicMock()
    reader.is_encrypted = False
    pages = []
    for _ in range(page_count):
        page = mock.MagicMock()
        page.extract_text.return_value = _PAGE_TEXT
        pages.append(page)
    reader.pages = pages
    return reader


def _run_pdf_ingest(tmp_path: Path, page_count: int, page_cap: int) -> dict[str, object]:
    input_dir = tmp_path / "docs"
    input_dir.mkdir()
    (input_dir / "policy.pdf").write_bytes(b"%PDF-1.4 fake-idle-bytes")
    fake_pypdf = mock.MagicMock()
    fake_pypdf.PdfReader.return_value = _make_pdf_reader_mock(page_count)
    with (
        mock.patch("aethelgard.mvp1.pdf_handler._get_pypdf", return_value=fake_pypdf),
        mock.patch("aethelgard.mvp1.pdf_handler.MAX_PDF_PAGES", page_cap),
    ):
        return run_document_ingest(input_dir)


def test_document_ingest_flags_pdf_page_cap_as_truncated(tmp_path: Path) -> None:
    report = _run_pdf_ingest(tmp_path, page_count=3, page_cap=2)
    documents = cast(
        list[dict[str, object]],
        cast(dict[str, object], report["inventory"])["documents"],
    )
    summaries = cast(list[dict[str, object]], report["summaries"])

    assert len(documents) == 1
    assert documents[0]["status"] == "parsed"
    assert documents[0]["truncated"] is True
    assert summaries[0]["truncated"] is True


def test_document_ingest_pdf_within_page_cap_not_truncated(tmp_path: Path) -> None:
    report = _run_pdf_ingest(tmp_path, page_count=3, page_cap=10)
    documents = cast(
        list[dict[str, object]],
        cast(dict[str, object], report["inventory"])["documents"],
    )

    assert len(documents) == 1
    assert documents[0]["status"] == "parsed"
    assert documents[0]["truncated"] is False


def _inventory_documents(report: dict[str, object]) -> list[dict[str, object]]:
    return cast(
        list[dict[str, object]],
        cast(dict[str, object], report["inventory"])["documents"],
    )


def test_corrupt_json_yields_parse_error_not_crash(tmp_path: Path) -> None:
    input_dir = tmp_path / "docs"
    input_dir.mkdir()
    (input_dir / "a.txt").write_text("Access control is documented.", encoding="utf-8")
    (input_dir / "b.json").write_text("{ not json", encoding="utf-8")

    report = run_document_ingest(input_dir)
    by_name = {str(doc["source_path"]): doc for doc in _inventory_documents(report)}

    assert by_name["a.txt"]["status"] == "parsed"
    assert by_name["b.json"]["status"] == "parse_error"


def test_csv_long_cell_sets_truncated(tmp_path: Path) -> None:
    input_dir = tmp_path / "docs"
    input_dir.mkdir()
    (input_dir / "long.csv").write_text("h1,h2\n%s,y\n" % ("x" * 300), encoding="utf-8")
    (input_dir / "exact.csv").write_text("h1\ny\n", encoding="utf-8")

    report = run_document_ingest(input_dir)
    by_name = {str(doc["source_path"]): doc for doc in _inventory_documents(report)}

    assert by_name["long.csv"]["status"] == "parsed"
    assert by_name["long.csv"]["truncated"] is True
    assert by_name["exact.csv"]["truncated"] is False


def test_json_long_scalar_sets_truncated(tmp_path: Path) -> None:
    input_dir = tmp_path / "docs"
    input_dir.mkdir()
    (input_dir / "long.json").write_text(json.dumps({"k": "x" * 300}), encoding="utf-8")

    report = run_document_ingest(input_dir)
    documents = _inventory_documents(report)

    assert len(documents) == 1
    assert documents[0]["status"] == "parsed"
    assert documents[0]["truncated"] is True
