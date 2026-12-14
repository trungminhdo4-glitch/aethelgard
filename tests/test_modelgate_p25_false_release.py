"""Phase 25: inputs that must never end in exit 0 / strict "satisfied".

Each case is a report shape that is legal JSON but carries less evidence than it claims:
unknown rule families only, a family that claims ``full`` with fewer checked than in scope,
artifacts that contradict a satisfied family, and duplicate finding identities that hide a
severity escalation.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from aethelgard.cli import main as cli_main
from aethelgard.modelgate_ingest import (
    _normalize_coverage,
    classify_modelgate_diff_exit_code,
    diff_modelgate_snapshots,
    ingest_modelgate_snapshot,
    load_modelgate_report,
)
from aethelgard.modelgate_strict import evaluate_strict_coverage

FIX = Path(__file__).parent / "fixtures" / "modelgate_p17"


def _fam(name: str, status: str, in_scope: int, checked: int) -> dict[str, Any]:
    return {
        "family": name,
        "rule_ids": ["MG-X-001"],
        "status": status,
        "reason": "test",
        "in_scope": in_scope,
        "checked": checked,
    }


def _art(path: str, status: str) -> dict[str, Any]:
    return {"path": path, "status": status, "reason": "test"}


def _report(families: list[dict[str, Any]], artifacts: list[dict[str, Any]]) -> dict[str, Any]:
    rep: dict[str, Any] = json.loads((FIX / "rev-a.json").read_text(encoding="utf-8"))
    cov = rep["analysis"]["scan_coverage"]
    counts: dict[str, int] = {}
    for a in artifacts:
        counts[a["status"]] = counts.get(a["status"], 0) + 1
    cov.update(
        artifacts=artifacts,
        rule_families=families,
        status_counts=counts,
        unsupported_artifacts=counts.get("unsupported", 0),
        complete=True,
        unverified_reasons=[],
    )
    return rep


def _strict(
    tmp_path: Path, rep: dict[str, Any], required: list[str] | None = None
) -> dict[str, Any]:
    path = tmp_path / "r.json"
    path.write_text(json.dumps(rep), encoding="utf-8")
    raw = load_modelgate_report(path)
    cov = _normalize_coverage(raw["analysis"], [])
    assert cov["state"] == "valid", cov  # the cases below are valid coverage blocks
    return evaluate_strict_coverage(raw, cov, required)


BASE_ARTS = [_art("config.json", "full"), _art("modeling.py", "full"), _art("README.md", "partial")]


# ---- (a) unknown / missing rule families -------------------------------------------------


def test_only_unknown_family_is_not_satisfied(tmp_path: Path) -> None:
    """No required family reported at all: before P25 this was complete_in_scope."""
    res = _strict(tmp_path, _report([_fam("future_family", "full", 3, 3)], BASE_ARTS))
    assert res["satisfied"] is False
    assert res["state"] == "no_evidence"
    assert "required_families_absent" in res["reasons"]
    assert res["families"]["future_family"]["required"] is False


def test_only_informational_families_is_not_satisfied(tmp_path: Path) -> None:
    fams = [_fam("model_card", "partial", 1, 1), _fam("revision_pin", "full", 1, 1)]
    res = _strict(tmp_path, _report(fams, BASE_ARTS))
    assert res["satisfied"] is False
    assert res["state"] == "no_evidence"


def test_unknown_family_next_to_full_required_is_informational(tmp_path: Path) -> None:
    """Forward compatibility: a newer family does not break strict, it is listed only."""
    fams = [
        _fam("trust_config", "full", 1, 1),
        _fam("python_patterns", "full", 1, 1),
        _fam("future_family", "failed", 2, 0),
    ]
    res = _strict(tmp_path, _report(fams, BASE_ARTS))
    assert res["families"]["future_family"]["required"] is False
    assert res["satisfied"] is True


# ---- (b) contradictory family counters ---------------------------------------------------


@pytest.mark.parametrize(
    ("status", "in_scope", "checked"),
    [("full", 3, 1), ("full", 2, 0), ("header_inspected", 2, 1)],
)
def test_satisfying_status_with_unchecked_files_is_invalid(
    tmp_path: Path, status: str, in_scope: int, checked: int
) -> None:
    fams = [_fam("trust_config", "full", 1, 1), _fam("weight_headers", status, in_scope, checked)]
    res = _strict(tmp_path, _report(fams, BASE_ARTS))
    assert res["state"] == "invalid_report", res
    assert "invalid:rule_family_status_contradicts_counts:weight_headers" in res["reasons"]


def test_duplicate_family_is_invalid(tmp_path: Path) -> None:
    fams = [
        _fam("trust_config", "full", 1, 1),
        _fam("weight_headers", "failed", 1, 0),
        _fam("weight_headers", "full", 1, 1),
    ]
    res = _strict(tmp_path, _report(fams, BASE_ARTS))
    assert res["state"] == "invalid_report"
    assert "invalid:rule_family_duplicate:weight_headers" in res["reasons"]


# ---- (c) artifacts contradicting a satisfied family ---------------------------------------


def test_weight_artifact_not_inspected_contradicts_satisfied_family(tmp_path: Path) -> None:
    fams = [_fam("trust_config", "full", 1, 1), _fam("weight_headers", "full", 1, 1)]
    arts = [*BASE_ARTS, _art("model.safetensors", "not_checked")]
    res = _strict(tmp_path, _report(fams, arts), required=["weight_headers"])
    assert res["state"] == "invalid_report", res
    assert "invalid:rule_family_contradicts_artifacts:weight_headers" in res["reasons"]


def test_weight_family_count_must_match_weight_artifacts(tmp_path: Path) -> None:
    fams = [_fam("trust_config", "full", 1, 1), _fam("weight_headers", "full", 1, 1)]
    arts = [
        *BASE_ARTS,
        _art("a.safetensors", "header_inspected"),
        _art("b.gguf", "header_inspected"),
    ]
    res = _strict(tmp_path, _report(fams, arts), required=["weight_headers"])
    assert res["state"] == "invalid_report", res


def test_consistent_weight_family_still_satisfies(tmp_path: Path) -> None:
    fams = [_fam("trust_config", "full", 1, 1), _fam("weight_headers", "header_inspected", 2, 2)]
    arts = [*BASE_ARTS, _art("a.safetensors", "header_inspected"), _art("b.GGUF", "full")]
    res = _strict(tmp_path, _report(fams, arts), required=["weight_headers"])
    assert res["state"] == "sufficient_for_rule", res
    assert res["satisfied"] is True


# ---- (d) duplicate finding identities ----------------------------------------------------


def _with_findings(findings: list[dict[str, Any]], revision: str) -> dict[str, Any]:
    rep: dict[str, Any] = json.loads((FIX / "rev-a.json").read_text(encoding="utf-8"))
    rep["findings"] = findings
    counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for f in findings:
        counts[f["severity"]] += 1
    worst = next((s for s in ("critical", "high", "medium", "low", "info") if counts[s]), "none")
    rep["summary"].update(counts, worst=worst)
    rep["repo"]["revision"] = revision
    return rep


def _finding(rule: str, sev: str, file: str, line: int) -> dict[str, Any]:
    return {
        "rule": rule,
        "severity": sev,
        "title": rule,
        "message": rule,
        "file": file,
        "line": line,
    }


def test_duplicate_identity_cannot_hide_an_escalation(tmp_path: Path) -> None:
    """Baseline X low; current X critical and X low (same identity). Worst stays critical on
    both sides through Y, so only the per-identity comparison can see the escalation."""
    y = _finding("MG-EXEC-001", "critical", "other.py", 3)
    base = _with_findings([_finding("MG-NET-002", "low", "modeling_demo.py", 8), y], "rev-1")
    curr = _with_findings(
        [
            _finding("MG-NET-002", "critical", "modeling_demo.py", 8),
            _finding("MG-NET-002", "low", "modeling_demo.py", 8),
            copy.deepcopy(y),
        ],
        "rev-2",
    )
    base["analysis"]["generated_at"] = "2026-12-08T10:00:00Z"
    curr["analysis"]["generated_at"] = "2026-12-08T11:00:00Z"
    bp, cp = tmp_path / "b.json", tmp_path / "c.json"
    bp.write_text(json.dumps(base), encoding="utf-8")
    cp.write_text(json.dumps(curr), encoding="utf-8")
    delta = diff_modelgate_snapshots(ingest_modelgate_snapshot(bp), ingest_modelgate_snapshot(cp))
    assert "duplicate_finding_identities_present" in delta["warnings"]
    assert [f["rule_id"] for f in delta["escalated_findings"]] == ["MG-NET-002"]
    assert delta["escalated_findings"][0]["severity"] == "critical"
    assert classify_modelgate_diff_exit_code(delta) == 12
    rc = cli_main(
        [
            "modelgate-diff",
            "--baseline",
            str(bp),
            "--current",
            str(cp),
            "--out",
            str(tmp_path / "d.json"),
        ]
    )
    assert rc == 12


def test_duplicate_identity_order_does_not_matter(tmp_path: Path) -> None:
    hi = _finding("MG-NET-002", "critical", "modeling_demo.py", 8)
    lo = _finding("MG-NET-002", "low", "modeling_demo.py", 8)
    y = _finding("MG-EXEC-001", "critical", "other.py", 3)
    base = _with_findings([copy.deepcopy(lo), y], "rev-1")
    results = []
    for order in ([hi, lo], [lo, hi]):
        curr = _with_findings([*copy.deepcopy(order), copy.deepcopy(y)], "rev-2")
        base["analysis"]["generated_at"] = "2026-12-08T10:00:00Z"
        curr["analysis"]["generated_at"] = "2026-12-08T11:00:00Z"
        bp, cp = tmp_path / "b.json", tmp_path / "c.json"
        bp.write_text(json.dumps(base), encoding="utf-8")
        cp.write_text(json.dumps(curr), encoding="utf-8")
        delta = diff_modelgate_snapshots(
            ingest_modelgate_snapshot(bp), ingest_modelgate_snapshot(cp)
        )
        results.append(classify_modelgate_diff_exit_code(delta))
    assert results == [12, 12]
