"""Phase 24: opt-in strict coverage mode for ``aethelgard modelgate-diff``.

Default behaviour must stay byte-identical; ``--strict-coverage`` adds exit 13 when the
required per-rule coverage evidence is missing, without hiding findings (exit 12) or
contradictory input (exit 5).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from aethelgard.cli import main as cli_main
from aethelgard.modelgate_ingest import (
    classify_modelgate_diff_exit_code,
    delta_canonical_sha256,
    diff_modelgate_snapshots,
    ingest_modelgate_snapshot,
    render_delta_management_summary,
    render_delta_markdown,
)
from aethelgard.modelgate_strict import (
    DEFAULT_REQUIRED_FAMILIES,
    STRICT_STATES,
    evaluate_strict_coverage,
)

FIX = Path(__file__).parent / "fixtures" / "modelgate_p17"


def _family(name: str, status: str, in_scope: int, checked: int) -> dict[str, Any]:
    return {
        "family": name,
        "rule_ids": ["MG-X-001"],
        "status": status,
        "reason": "test",
        "in_scope": in_scope,
        "checked": checked,
    }


def _report(
    families: list[dict[str, Any]],
    artifacts: list[dict[str, Any]],
    *,
    complete: bool = True,
    reasons: list[str] | None = None,
) -> dict[str, Any]:
    """A clean rev-a report with a replaced coverage block (counters kept consistent)."""
    rep: dict[str, Any] = json.loads((FIX / "rev-a.json").read_text(encoding="utf-8"))
    cov = rep["analysis"]["scan_coverage"]
    counts: dict[str, int] = {}
    for a in artifacts:
        counts[a["status"]] = counts.get(a["status"], 0) + 1
    cov["artifacts"] = artifacts
    cov["rule_families"] = families
    cov["status_counts"] = counts
    cov["unsupported_artifacts"] = counts.get("unsupported", 0)
    cov["complete"] = complete
    cov["unverified_reasons"] = reasons or []
    return rep


def _art(path: str, status: str) -> dict[str, Any]:
    return {"path": path, "status": status, "reason": "test"}


FULL_FAMS = [
    _family("python_patterns", "full", 1, 1),
    _family("trust_config", "full", 1, 1),
    _family("auto_map_resolution", "full", 1, 1),
    _family("model_card", "partial", 1, 1),
    _family("revision_pin", "not_checked", 0, 0),
    _family("model_weights", "not_checked", 0, 0),
]
FULL_ARTS = [_art("config.json", "full"), _art("modeling.py", "full"), _art("README.md", "partial")]


_COUNTER = [0]


def _strict(rep: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    from aethelgard.modelgate_ingest import _normalize_coverage, load_modelgate_report

    _COUNTER[0] += 1
    path = _TMPDIR[0] / f"report-{_COUNTER[0]}.json"
    path.write_text(json.dumps(rep), encoding="utf-8")
    raw = load_modelgate_report(path)
    cov = _normalize_coverage(raw["analysis"], [])
    return evaluate_strict_coverage(raw, cov, required)


_TMPDIR: list[Path] = []


@pytest.fixture(autouse=True)
def _tmpdir(tmp_path: Path) -> None:
    _TMPDIR[:] = [tmp_path]


def test_states_are_the_six_phase24_states() -> None:
    assert STRICT_STATES == (
        "complete_in_scope",
        "sufficient_for_rule",
        "partial",
        "unsupported_relevant",
        "no_evidence",
        "invalid_report",
    )


@pytest.mark.parametrize(
    ("families", "artifacts", "complete", "want_state", "want_ok"),
    [
        # 1 complete in scope: every required family full (model_card/revision_pin not required)
        (FULL_FAMS, FULL_ARTS, True, "complete_in_scope", True),
        # 2 sufficient for rule: weight headers only header-inspected
        (
            [*FULL_FAMS, _family("weight_headers", "header_inspected", 1, 1)],
            [*FULL_ARTS, _art("model.safetensors", "header_inspected")],
            True,
            "sufficient_for_rule",
            True,
        ),
        # 3 partial: a required family only partly covered
        (
            [*FULL_FAMS, _family("chat_templates", "partial", 2, 1)],
            [*FULL_ARTS, _art("a.jinja", "full"), _art("b.jinja", "not_checked")],
            False,
            "partial",
            False,
        ),
        # 4 unsupported relevant: pickle weights present, complete=true
        (
            [*FULL_FAMS[:-1], _family("model_weights", "unsupported", 1, 0)],
            [*FULL_ARTS, _art("pytorch_model.bin", "unsupported")],
            True,
            "unsupported_relevant",
            False,
        ),
        # 5 no evidence: chat template sources present but none inspected
        (
            [*FULL_FAMS, _family("chat_templates", "not_checked", 1, 0)],
            [*FULL_ARTS, _art("t.jinja", "not_checked")],
            True,
            "no_evidence",
            False,
        ),
    ],
)
def test_strict_state_matrix(
    families: list[dict[str, Any]],
    artifacts: list[dict[str, Any]],
    complete: bool,
    want_state: str,
    want_ok: bool,
) -> None:
    reasons = [] if complete else ["auto_map_target_not_analyzed"]
    res = _strict(_report(families, artifacts, complete=complete, reasons=reasons))
    assert res["state"] == want_state, res
    assert res["satisfied"] is want_ok
    assert "not a safety guarantee" in res["note"]


def test_invalid_report_is_its_own_state() -> None:
    # complete=true with a failed artifact is a contradiction -> coverage invalid
    rep = _report(FULL_FAMS, [*FULL_ARTS, _art("x.gguf", "failed")], complete=True)
    res = _strict(rep)
    assert res["state"] == "invalid_report"
    assert res["satisfied"] is False


def test_missing_coverage_block_is_no_evidence() -> None:
    rep = _report(FULL_FAMS, FULL_ARTS)
    del rep["analysis"]["scan_coverage"]
    assert _strict(rep)["state"] == "no_evidence"


def test_unknown_family_with_zero_scope_is_not_waved_through() -> None:
    fams = [f for f in FULL_FAMS if f["family"] != "python_patterns"]
    fams.append(_family("python_patterns", "unknown", 0, 0))
    res = _strict(_report(fams, FULL_ARTS, complete=False, reasons=["file_limit_reached"]))
    assert res["families"]["python_patterns"]["state"] == "no_evidence"
    assert res["satisfied"] is False


def test_not_applicable_families_are_listed_not_required() -> None:
    res = _strict(_report(FULL_FAMS, FULL_ARTS))
    assert res["families"]["model_weights"]["state"] == "not_applicable"
    assert res["required_source"] == "default"
    assert set(res["required_families"]) == set(DEFAULT_REQUIRED_FAMILIES)


def test_explicitly_required_missing_family_is_no_evidence() -> None:
    res = _strict(_report(FULL_FAMS, FULL_ARTS), required=["archive_containers"])
    assert res["families"]["archive_containers"]["state"] == "no_evidence"
    assert res["state"] == "no_evidence"
    assert res["required_source"] == "explicit"


def test_bad_in_scope_type_makes_report_invalid() -> None:
    fams = copy.deepcopy(FULL_FAMS)
    fams[0]["in_scope"] = "one"
    assert _strict(_report(fams, FULL_ARTS))["state"] == "invalid_report"


# ---- CLI / exit-code interplay -------------------------------------------------------------


def _pair(tmp_path: Path, curr: dict[str, Any]) -> tuple[Path, Path]:
    base: dict[str, Any] = json.loads((FIX / "rev-a.json").read_text(encoding="utf-8"))
    base["analysis"]["generated_at"] = "2026-12-08T10:00:00Z"
    curr["analysis"]["generated_at"] = "2026-12-08T11:00:00Z"
    bp, cp = tmp_path / "base.json", tmp_path / "curr.json"
    bp.write_text(json.dumps(base), encoding="utf-8")
    cp.write_text(json.dumps(curr), encoding="utf-8")
    return bp, cp


def _rescan(tmp_path: Path) -> tuple[Path, Path]:
    curr: dict[str, Any] = json.loads((FIX / "rev-a.json").read_text(encoding="utf-8"))
    curr["repo"]["revision"] = "rev-a-rescan"
    return _pair(tmp_path, curr)


def test_default_unchanged_unsupported_complete_exits_zero(tmp_path: Path) -> None:
    """P23 open question, documented: default mode keeps exit 0 for complete=true + unsupported."""
    bp, cp = _rescan(tmp_path)
    out = tmp_path / "d.json"
    rc = cli_main(
        ["modelgate-diff", "--baseline", str(bp), "--current", str(cp), "--out", str(out)]
    )
    assert rc == 0
    delta = json.loads(out.read_text(encoding="utf-8"))
    assert "strict_coverage" not in delta


def test_default_output_identical_to_library(tmp_path: Path) -> None:
    bp, cp = _rescan(tmp_path)
    out = tmp_path / "d.json"
    cli_main(["modelgate-diff", "--baseline", str(bp), "--current", str(cp), "--out", str(out)])
    lib = diff_modelgate_snapshots(ingest_modelgate_snapshot(bp), ingest_modelgate_snapshot(cp))
    cli = json.loads(out.read_text(encoding="utf-8"))
    assert cli["canonical_sha256"] == lib["canonical_sha256"]


def test_strict_unsupported_complete_exits_13(tmp_path: Path) -> None:
    bp, cp = _rescan(tmp_path)
    out = tmp_path / "d.json"
    rc = cli_main(
        [
            "modelgate-diff",
            "--baseline",
            str(bp),
            "--current",
            str(cp),
            "--out",
            str(out),
            "--strict-coverage",
        ]
    )
    assert rc == 13
    delta = json.loads(out.read_text(encoding="utf-8"))
    assert delta["strict_coverage"]["state"] == "unsupported_relevant"
    assert delta["canonical_sha256"] == delta_canonical_sha256(delta)


def test_require_coverage_implies_strict(tmp_path: Path) -> None:
    bp, cp = _rescan(tmp_path)
    out = tmp_path / "d.json"
    rc = cli_main(
        [
            "modelgate-diff",
            "--baseline",
            str(bp),
            "--current",
            str(cp),
            "--out",
            str(out),
            "--require-coverage",
            "trust_config",
        ]
    )
    assert rc == 0
    delta = json.loads(out.read_text(encoding="utf-8"))
    assert delta["strict_coverage"]["required_families"] == ["trust_config"]
    assert delta["strict_coverage"]["state"] == "complete_in_scope"


def test_findings_and_incomplete_coverage_stay_visible_together(tmp_path: Path) -> None:
    """rev-a -> rev-b has new findings (12); strict still reports the coverage state."""
    curr: dict[str, Any] = json.loads((FIX / "rev-b.json").read_text(encoding="utf-8"))
    bp, cp = _pair(tmp_path, curr)
    out = tmp_path / "d.json"
    rc = cli_main(
        [
            "modelgate-diff",
            "--baseline",
            str(bp),
            "--current",
            str(cp),
            "--out",
            str(out),
            "--strict-coverage",
        ]
    )
    delta = json.loads(out.read_text(encoding="utf-8"))
    assert rc == 12
    assert delta["new_findings"]
    assert delta["strict_coverage"]["satisfied"] is False
    md = render_delta_markdown(delta)
    assert "review_required_findings" in md
    assert "incomplete_or_unverifiable_coverage" in md
    assert "## Strict Coverage (opt-in)" in md
    summary = render_delta_management_summary(delta)
    assert "Strict coverage" in summary


def test_contradictory_input_wins_over_strict(tmp_path: Path) -> None:
    curr: dict[str, Any] = json.loads((FIX / "rev-a.json").read_text(encoding="utf-8"))
    curr["repo"]["revision"] = "rev-a-rescan"
    curr["summary"]["critical"] = 7
    bp, cp = _pair(tmp_path, curr)
    rc = cli_main(
        [
            "modelgate-diff",
            "--baseline",
            str(bp),
            "--current",
            str(cp),
            "--out",
            str(tmp_path / "d.json"),
            "--strict-coverage",
        ]
    )
    assert rc == 5


def test_exit_zero_is_never_worded_as_safe(tmp_path: Path) -> None:
    bp, cp = _rescan(tmp_path)
    delta = diff_modelgate_snapshots(ingest_modelgate_snapshot(bp), ingest_modelgate_snapshot(cp))
    assert classify_modelgate_diff_exit_code(delta) == 0
    for text in (render_delta_markdown(delta), render_delta_management_summary(delta)):
        assert "`clean`" not in text
        assert "not a safety guarantee" in text
