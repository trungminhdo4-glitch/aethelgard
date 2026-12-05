"""Tests for deterministic NIS-2 triage delta reporting (triage-diff)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aethelgard.cli import main
from aethelgard.nis2_controls import COVERAGE_MISSING, COVERAGE_REVIEW, COVERAGE_STRONG
from aethelgard.triage_diff import (
    DIFF_JSON_NAME,
    DIFF_MD_NAME,
    compare_triage_reports,
    render_triage_diff_markdown,
    run_triage_diff,
)


def _sample_report(
    run_id: str,
    statuses: dict[str, tuple[str, int]],
    categories: dict[str, int],
    document_count: int = 2,
    evidence_count: int = 4,
) -> dict[str, Any]:
    controls = [
        {
            "control_id": cid,
            "article_reference": f"Article 21(2)({cid[-1]})",
            "title": f"Control {cid}",
            "status": status,
            "evidence_count": ev_count,
        }
        for cid, (status, ev_count) in statuses.items()
    ]
    return {
        "run_id": run_id,
        "document_count": document_count,
        "evidence_count": evidence_count,
        "categories": categories,
        "control_coverage": {"controls": controls},
    }


def test_compare_triage_reports_tracks_improvements_and_regressions() -> None:
    base = _sample_report(
        "triage-base",
        {
            "nis2_art_21_2_a": (COVERAGE_MISSING, 0),
            "nis2_art_21_2_b": (COVERAGE_STRONG, 3),
            "nis2_art_21_2_c": (COVERAGE_REVIEW, 1),
        },
        {"incident_reporting": 3, "business_continuity": 1},
        document_count=2,
        evidence_count=4,
    )
    current = _sample_report(
        "triage-curr",
        {
            "nis2_art_21_2_a": (COVERAGE_STRONG, 2),
            "nis2_art_21_2_b": (COVERAGE_REVIEW, 1),
            "nis2_art_21_2_c": (COVERAGE_REVIEW, 1),
        },
        {"risk_management": 2, "incident_reporting": 1, "business_continuity": 1},
        document_count=3,
        evidence_count=4,
    )

    diff = compare_triage_reports(base, current)
    summary = diff["summary"]
    assert summary["improved_count"] == 1
    assert summary["regressed_count"] == 1
    assert summary["unchanged_count"] == 1
    assert summary["has_regressions"] is True
    assert summary["document_count_delta"] == 1
    assert summary["evidence_count_delta"] == 0
    assert diff["improved"][0]["control_id"] == "nis2_art_21_2_a"
    assert diff["regressed"][0]["control_id"] == "nis2_art_21_2_b"
    assert diff["categories_delta"] == {"incident_reporting": -2, "risk_management": 2}

    md = render_triage_diff_markdown(diff)
    assert "Regressed Controls" in md
    assert "nis2_art_21_2_b" in md
    assert "nis2_art_21_2_a" in md


def test_cli_triage_diff_writes_outputs_and_enforces_fail_on_regression(tmp_path: Path) -> None:
    base_file = tmp_path / "base.json"
    curr_file = tmp_path / "curr.json"
    out_dir = tmp_path / "delta"

    base_file.write_text(
        json.dumps(
            _sample_report(
                "r1",
                {"nis2_art_21_2_a": (COVERAGE_STRONG, 2)},
                {"risk_management": 2},
            )
        ),
        encoding="utf-8",
    )
    curr_file.write_text(
        json.dumps(
            _sample_report(
                "r2",
                {"nis2_art_21_2_a": (COVERAGE_MISSING, 0)},
                {},
            )
        ),
        encoding="utf-8",
    )

    rc_allow = main(
        [
            "triage-diff",
            "--base",
            str(base_file),
            "--current",
            str(curr_file),
            "--out",
            str(out_dir),
        ]
    )
    assert rc_allow == 0
    assert (out_dir / DIFF_JSON_NAME).exists()
    assert (out_dir / DIFF_MD_NAME).exists()

    rc_fail = main(
        [
            "triage-diff",
            "--base",
            str(base_file),
            "--current",
            str(curr_file),
            "--fail-on-regression",
        ]
    )
    assert rc_fail == 1


def test_run_triage_diff_rejects_malformed_report(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"run_id": "x"}', encoding="utf-8")
    with pytest.raises(ValueError, match="control_coverage"):
        run_triage_diff(bad, bad)
