"""Regression tests for ModelGate SBOM gap reporting and bounded document/SBOM ingestion."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any, cast

import pytest

import aethelgard.document_ingest as document_ingest_mod
import aethelgard.sbom as sbom_mod
from aethelgard.document_ingest import (
    MAX_CSV_ROWS,
    MAX_TEXT_CHARS,
    DocumentIngestError,
    parse_docx_document,
    parse_json_csv_if_applicable,
    parse_xlsx_document,
)
from aethelgard.modelgate_ingest import (
    diff_modelgate_snapshots,
    ingest_modelgate_snapshot,
)
from aethelgard.sbom import SbomError, build_sbom_inventory

GOLDEN_DIR = Path(__file__).resolve().parent / "fixtures" / "modelgate_golden"


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _minimal_modelgate_report(revision: str) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "tool": {"name": "modelgate", "version": "0.2.0", "mode": "static-read-only"},
        "repo": {"id": "org/model-sbom-test", "type": "model", "revision": revision},
        "analysis": {
            "analyzed_files": ["modeling.py"],
            "scan_coverage": {
                "complete": True,
                "unverified_reasons": [],
                "python_files_analyzed": 1,
                "python_files_skipped": 0,
                "auto_map_unverified": 0,
            },
        },
        "trust_remote_code": {"config_flag": False, "auto_map_count": 0, "card_mentions": 0},
        "findings": [],
        "summary": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "worst": "none",
            "exit_code": 0,
        },
    }


def test_modelgate_snapshot_preserves_cyclonedx_metadata_gaps() -> None:
    """ModelGate SBOM summary suppresses file-artifact purl/license noise while keeping fidelity."""
    snapshot = ingest_modelgate_snapshot(
        GOLDEN_DIR / "baseline_rev_a.json",
        sbom_path=GOLDEN_DIR / "baseline_rev_a.cdx.json",
    )
    sbom_summary = cast(dict[str, Any], snapshot["sbom"])
    assert sbom_summary["component_count"] == 3
    assert sbom_summary["component_classification"] == {"file": 3, "model": 0, "package": 0}
    assert sbom_summary["metadata_gap_count"] == 0
    assert sbom_summary["metadata_gap_types"] == []
    assert sbom_summary["suppressed_file_noise_count"] == 6
    assert sbom_summary["subject_component"]["name"] == "org/demo-model"
    assert sbom_summary["vulnerability_count"] == 1


def test_modelgate_diff_reports_nonzero_sbom_metadata_gap_delta(tmp_path: Path) -> None:
    """Delta audit must reflect newly introduced SBOM metadata gaps between revisions."""
    base_report = _write_json(tmp_path / "base.json", _minimal_modelgate_report("rev-1"))
    curr_report = _write_json(tmp_path / "curr.json", _minimal_modelgate_report("rev-2"))

    base_sbom = _write_json(
        tmp_path / "base.cdx.json",
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "name": "weights.safetensors",
                    "version": "1.0.0",
                    "purl": "pkg:generic/weights@1.0.0",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                    "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
                }
            ],
        },
    )
    curr_sbom = _write_json(
        tmp_path / "curr.cdx.json",
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "name": "weights.safetensors",
                    "version": "1.0.1",
                    "purl": "pkg:generic/weights@1.0.1",
                }
            ],
        },
    )

    base_snap = ingest_modelgate_snapshot(base_report, sbom_path=base_sbom)
    curr_snap = ingest_modelgate_snapshot(curr_report, sbom_path=curr_sbom)
    delta = diff_modelgate_snapshots(base_snap, curr_snap)

    assert base_snap["sbom"]["metadata_gap_count"] == 0
    assert curr_snap["sbom"]["metadata_gap_count"] == 2
    assert curr_snap["sbom"]["metadata_gap_types"] == ["missing_checksum", "missing_license"]
    assert delta["sbom_delta"] == {
        "component_count_delta": 0,
        "metadata_gap_delta": 2,
    }


def test_sbom_reader_rejects_invalid_utf8_as_sbom_error(tmp_path: Path) -> None:
    bad_utf8 = tmp_path / "corrupt.cdx.json"
    bad_utf8.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(SbomError, match="invalid SBOM UTF-8"):
        build_sbom_inventory(bad_utf8)


def test_sbom_reader_rejects_oversized_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    oversized = _write_json(
        tmp_path / "big.cdx.json",
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"name": "pkg-a", "version": "1.0.0"}],
        },
    )
    monkeypatch.setattr(sbom_mod, "MAX_SBOM_FILE_BYTES", 32)
    with pytest.raises(SbomError, match="SBOM exceeds size limit"):
        build_sbom_inventory(oversized)


def test_parse_docx_rejects_oversized_member_before_full_decompression(tmp_path: Path) -> None:
    bomb = tmp_path / "bomb.docx"
    payload = "<w:document><w:t>" + ("A" * (MAX_TEXT_CHARS + 2048)) + "</w:t></w:document>"
    with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("word/document.xml", payload)
    # Compressed archive is tiny while decompressed XML exceeds MAX_TEXT_CHARS.
    assert bomb.stat().st_size < 50_000
    with pytest.raises(DocumentIngestError, match=r"docx document\.xml exceeds text size limit"):
        parse_docx_document(bomb)


def test_parse_xlsx_rejects_oversized_shared_strings_and_worksheet(tmp_path: Path) -> None:
    sst_bomb = tmp_path / "sst_bomb.xlsx"
    big_sst = "<sst>" + ("A" * (MAX_TEXT_CHARS + 2048)) + "</sst>"
    with zipfile.ZipFile(sst_bomb, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("xl/sharedStrings.xml", big_sst)
        archive.writestr("xl/worksheets/sheet1.xml", "<worksheet><sheetData/></worksheet>")
    with pytest.raises(
        DocumentIngestError, match=r"xlsx sharedStrings\.xml exceeds text size limit"
    ):
        parse_xlsx_document(sst_bomb)

    sheet_bomb = tmp_path / "sheet_bomb.xlsx"
    big_sheet = "<worksheet>" + ("B" * (MAX_TEXT_CHARS + 2048)) + "</worksheet>"
    with zipfile.ZipFile(sheet_bomb, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("xl/worksheets/sheet1.xml", big_sheet)
    with pytest.raises(DocumentIngestError, match="xlsx worksheet exceeds text size limit"):
        parse_xlsx_document(sheet_bomb)


def test_parse_xlsx_rejects_cumulative_multi_sheet_xml_bomb(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workbook = tmp_path / "multi_sheet.xlsx"
    sheet_xml = (
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData><row r='1'><c r='A1' t='inlineStr'><is><t>ok</t></is></c></row></sheetData>"
        "</worksheet>"
    )
    with zipfile.ZipFile(workbook, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for idx in range(1, 6):
            archive.writestr(f"xl/worksheets/sheet{idx}.xml", sheet_xml)
    monkeypatch.setattr(document_ingest_mod, "MAX_XLSX_TOTAL_XML_BYTES", len(sheet_xml) * 2)
    with pytest.raises(DocumentIngestError, match="xlsx workbook XML exceeds total size limit"):
        parse_xlsx_document(workbook)


def test_parse_csv_enforces_secret_filename_guard(tmp_path: Path) -> None:
    secret_csv = tmp_path / "credentials.csv"
    secret_csv.write_text("user,pass\nalice,secret\n", encoding="utf-8")
    with pytest.raises(DocumentIngestError, match="forbidden secret-like document source path"):
        parse_json_csv_if_applicable(secret_csv)


def test_parse_csv_stops_reading_after_max_rows(tmp_path: Path) -> None:
    csv_path = tmp_path / "many_rows.csv"
    lines = [f"row-{idx},value-{idx}" for idx in range(1, MAX_CSV_ROWS + 50)]
    csv_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    text = parse_json_csv_if_applicable(csv_path)
    parsed_lines = text.splitlines()
    assert len(parsed_lines) == MAX_CSV_ROWS
    assert parsed_lines[0] == "row-1 | value-1"
    assert parsed_lines[-1] == f"row-{MAX_CSV_ROWS} | value-{MAX_CSV_ROWS}"
