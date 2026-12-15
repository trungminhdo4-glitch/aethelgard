"""Phase-18/22: internal contradictions and stale scans are surfaced and gate CI properly."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from aethelgard.cli import (
    C_SCRM_ERROR_EXIT_CODE,
    MODELGATE_INCOMPLETE_EXIT_CODE,
    MODELGATE_REVIEW_REQUIRED_EXIT_CODE,
)
from aethelgard.cli import (
    main as cli_main,
)
from aethelgard.modelgate_ingest import (
    _parse_scan_time,
    classify_modelgate_diff_exit_code,
    diff_modelgate_snapshots,
    ingest_modelgate_snapshot,
    render_delta_management_summary,
    render_delta_markdown,
)

FIX = Path(__file__).parent / "fixtures" / "modelgate_p17"


def _delta(
    tmp_path: Path,
    mutate: Callable[[dict[str, Any]], None],
    *,
    base_name: str = "rev-a.json",
    curr_name: str = "rev-b.json",
) -> dict[str, Any]:
    cur: dict[str, Any] = json.loads((FIX / curr_name).read_text(encoding="utf-8"))
    mutate(cur)
    p = tmp_path / "cur.json"
    p.write_text(json.dumps(cur), encoding="utf-8")
    return diff_modelgate_snapshots(
        ingest_modelgate_snapshot(FIX / base_name),
        ingest_modelgate_snapshot(p),
    )


def _clean_pair(tmp_path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Two clean, complete, chronologically ordered reports with identical findings."""
    base: dict[str, Any] = json.loads((FIX / "rev-a.json").read_text(encoding="utf-8"))
    curr: dict[str, Any] = copy.deepcopy(base)
    base["analysis"]["generated_at"] = "2026-12-08T10:00:00Z"
    curr["analysis"]["generated_at"] = "2026-12-08T11:00:00Z"
    curr["repo"]["revision"] = "rev-a-rescan-clean"
    return base, curr


def _run_pair(
    tmp_path: Path,
    base: dict[str, Any],
    curr: dict[str, Any],
) -> tuple[Path, Path, dict[str, Any]]:
    bp = tmp_path / "base.json"
    cp = tmp_path / "curr.json"
    bp.write_text(json.dumps(base), encoding="utf-8")
    cp.write_text(json.dumps(curr), encoding="utf-8")
    delta = diff_modelgate_snapshots(
        ingest_modelgate_snapshot(bp),
        ingest_modelgate_snapshot(cp),
    )
    return bp, cp, delta


def test_control_has_no_consistency_warnings(tmp_path: Path) -> None:
    d = _delta(tmp_path, lambda _c: None)
    assert not [w for w in d["warnings"] if "inconsistent" in w or "older" in w]


@pytest.mark.parametrize(
    ("mutate", "warning"),
    [
        (
            lambda c: c["repo"].__setitem__("url", "https://huggingface.co/other/model"),
            "current_input_inconsistent:repo_url_id_mismatch",
        ),
        (
            lambda c: c["analysis"].__setitem__("generated_at", "not-a-timestamp"),
            "current_input_inconsistent:scan_time_invalid",
        ),
        (
            lambda c: c["analysis"].__setitem__("generated_at", "2020-01-01T00:00:00Z"),
            "current_scan_older_than_baseline",
        ),
        (
            lambda c: c["summary"].__setitem__("critical", 0),
            "current_input_inconsistent:summary_counts_mismatch",
        ),
        (
            lambda c: c["summary"].__setitem__("worst", "none"),
            "current_input_inconsistent:summary_worst_mismatch",
        ),
    ],
)
def test_contradictions_are_warned(
    tmp_path: Path,
    mutate: Callable[[dict[str, Any]], None],
    warning: str,
) -> None:
    d = _delta(tmp_path, mutate)
    assert warning in d["warnings"]
    assert d["review_required"] is True


@pytest.mark.parametrize(
    ("mutate", "expected_warning"),
    [
        (
            lambda c: c["repo"].__setitem__("url", "https://huggingface.co/other/model"),
            "current_input_inconsistent:repo_url_id_mismatch",
        ),
        (
            lambda c: c["summary"].__setitem__("critical", 99),
            "current_input_inconsistent:summary_counts_mismatch",
        ),
        (
            lambda c: c["analysis"].__setitem__("generated_at", "not-a-timestamp"),
            "current_input_inconsistent:scan_time_invalid",
        ),
        (
            lambda c: c["summary"].__setitem__("worst", "none"),
            "current_input_inconsistent:summary_worst_mismatch",
        ),
        (
            lambda c: c["summary"].__setitem__("worst", "critical"),
            "current_input_inconsistent:summary_worst_mismatch",
        ),
    ],
)
def test_invalid_input_contradictions_exit_invalid_input_not_zero(
    tmp_path: Path,
    mutate: Callable[[dict[str, Any]], None],
    expected_warning: str,
) -> None:
    """Contradictory input reports must exit 5 (invalid input), never 0 or 13."""
    base, curr = _clean_pair(tmp_path)
    mutate(curr)
    bp, cp, delta = _run_pair(tmp_path, base, curr)
    assert expected_warning in delta["warnings"]
    assert delta["review_required"] is True
    assert classify_modelgate_diff_exit_code(delta) == C_SCRM_ERROR_EXIT_CODE
    rc = cli_main(["modelgate-diff", "--baseline", str(bp), "--current", str(cp)])
    assert rc == C_SCRM_ERROR_EXIT_CODE


def test_baseline_input_contradiction_also_exits_invalid_input(tmp_path: Path) -> None:
    base, curr = _clean_pair(tmp_path)
    base["summary"]["worst"] = "low"
    bp, cp, delta = _run_pair(tmp_path, base, curr)
    assert "baseline_input_inconsistent:summary_worst_mismatch" in delta["warnings"]
    assert delta["review_required"] is True
    assert classify_modelgate_diff_exit_code(delta) == C_SCRM_ERROR_EXIT_CODE
    rc = cli_main(["modelgate-diff", "--baseline", str(bp), "--current", str(cp)])
    assert rc == C_SCRM_ERROR_EXIT_CODE


def test_stale_current_scan_exits_incomplete_not_zero_or_invalid_input(
    tmp_path: Path,
) -> None:
    """Current scan older than baseline is unverifiable (13), not clean (0) or invalid (5)."""
    base, curr = _clean_pair(tmp_path)
    curr["analysis"]["generated_at"] = "2026-12-08T09:00:00Z"
    bp, cp, delta = _run_pair(tmp_path, base, curr)
    assert "current_scan_older_than_baseline" in delta["warnings"]
    assert delta["review_required"] is True
    assert classify_modelgate_diff_exit_code(delta) == MODELGATE_INCOMPLETE_EXIT_CODE
    rc = cli_main(["modelgate-diff", "--baseline", str(bp), "--current", str(cp)])
    assert rc == MODELGATE_INCOMPLETE_EXIT_CODE


def test_benign_rescan_warning_stays_clean_exit_zero(tmp_path: Path) -> None:
    """Informational rescan warnings must not be lumped with invalid-input or incomplete exits."""
    base, curr = _clean_pair(tmp_path)
    curr["repo"]["revision"] = base["repo"]["revision"]
    bp, cp, delta = _run_pair(tmp_path, base, curr)
    assert "rescan_without_semantic_change" in delta["warnings"]
    assert delta["review_required"] is False
    assert classify_modelgate_diff_exit_code(delta) == 0
    rc = cli_main(["modelgate-diff", "--baseline", str(bp), "--current", str(cp)])
    assert rc == 0


def test_both_review_needed_and_incomplete_coverage_appear_in_report_and_summary(
    tmp_path: Path,
) -> None:
    """When concrete findings AND incomplete coverage occur together, both appear clearly."""
    base: dict[str, Any] = json.loads((FIX / "rev-a.json").read_text(encoding="utf-8"))
    curr: dict[str, Any] = json.loads((FIX / "rev-b.json").read_text(encoding="utf-8"))
    curr["analysis"]["scan_coverage"]["complete"] = False
    curr["analysis"]["scan_coverage"]["unverified_reasons"] = ["file_limit_reached"]
    _bp, _cp, delta = _run_pair(tmp_path, base, curr)

    assert classify_modelgate_diff_exit_code(delta) == MODELGATE_REVIEW_REQUIRED_EXIT_CODE
    md = render_delta_markdown(delta)
    summary = render_delta_management_summary(delta)

    assert "`review_required_findings`" in md
    assert "`incomplete_or_unverifiable_coverage`" in md
    assert "Current Scan Coverage Complete:** `False`" in md

    assert "new/escalated findings or regressions detected" in summary
    assert "scan coverage or verification is incomplete" in summary
    assert "`review_required_findings`" in summary
    assert "`incomplete_or_unverifiable_coverage`" in summary


def test_complete_with_skipped_files_is_not_complete(tmp_path: Path) -> None:
    def mutate(c: dict[str, Any]) -> None:
        c["analysis"]["scan_coverage"]["complete"] = True
        c["analysis"]["scan_coverage"]["python_files_skipped"] = 2

    d = _delta(tmp_path, mutate)
    assert d["current_scan_coverage"]["complete"] is False
    assert d["absent_findings"] == []  # missing finding not reported absent under bad coverage
    assert len(d["unverifiable_findings"]) == 1


def test_scan_time_parser() -> None:
    # 7 fraction digits, as emitted by ModelGate
    assert _parse_scan_time("2026-12-08T18:50:50.7330765Z") is not None
    assert _parse_scan_time("2026-12-08T18:50:50+01:00") is not None
    for bad in ("2026-13-08T00:00:00Z", "2026-12-08 18:50:50", "", None, 5):
        assert _parse_scan_time(bad) is None
