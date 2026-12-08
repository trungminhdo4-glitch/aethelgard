"""Tests for ModelGate JSON/SARIF + CycloneDX 1.6 ingestion, delta semantics, and CLI."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from aethelgard.cli import main as cli_main
from aethelgard.modelgate_ingest import (
    ModelGateIngestError,
    diff_modelgate_snapshots,
    ingest_modelgate_snapshot,
    render_delta_markdown,
)

GOLDEN_DIR = Path(__file__).resolve().parent / "fixtures" / "modelgate_golden"


def _write_json(path: Path, payload: dict) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _make_report(
    *,
    repo_id: str = "org/model-x",
    revision: str = "rev-1",
    tool_version: str = "0.2.0",
    findings: list[dict] | None = None,
    scan_complete: bool = True,
    unverified_reasons: list[str] | None = None,
) -> dict:
    f_list = findings or []
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in f_list:
        sev = str(f.get("severity", "info")).lower()
        if sev in counts:
            counts[sev] += 1
    worst = "none"
    for s in ("critical", "high", "medium", "low", "info"):
        if counts[s] > 0:
            worst = s
            break
    return {
        "schema_version": "1.0",
        "tool": {"name": "modelgate", "version": tool_version, "mode": "static-read-only"},
        "repo": {"id": repo_id, "type": "model", "revision": revision},
        "analysis": {
            "analyzed_files": ["modeling.py"],
            "scan_coverage": {
                "complete": scan_complete,
                "unverified_reasons": unverified_reasons or ([] if scan_complete else ["auto_map_target_missing"]),
                "python_files_analyzed": 1,
                "python_files_skipped": 0 if scan_complete else 1,
                "auto_map_unverified": 0 if scan_complete else 1,
            },
        },
        "trust_remote_code": {"config_flag": False, "auto_map_count": 1, "card_mentions": 0},
        "findings": f_list,
        "summary": {**counts, "worst": worst, "exit_code": 1 if counts["critical"] + counts["high"] > 0 else 0},
    }


def test_real_producer_golden_fixtures_manifest_and_cli_diff(tmp_path: Path) -> None:
    manifest = json.loads((GOLDEN_DIR / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["producer"] == "modelgate"
    assert len(manifest["producer_commit_sha"]) == 40

    # Verify every golden fixture SHA-256 matches MANIFEST.json
    for group in ("baseline_rev_a", "current_rev_b"):
        for fname, expected_sha in manifest["fixtures"][group].items():
            actual_sha = hashlib.sha256((GOLDEN_DIR / fname).read_bytes()).hexdigest()
            assert actual_sha == expected_sha, f"Golden fixture hash mismatch for {fname}"

    out_json = tmp_path / "delta.json"
    out_md = tmp_path / "delta.md"

    rc = cli_main([
        "modelgate-diff",
        "--baseline", str(GOLDEN_DIR / "baseline_rev_a.json"),
        "--current", str(GOLDEN_DIR / "current_rev_b.json"),
        "--baseline-sbom", str(GOLDEN_DIR / "baseline_rev_a.cdx.json"),
        "--current-sbom", str(GOLDEN_DIR / "current_rev_b.cdx.json"),
        "--format", "json",
        "--out", str(out_json),
    ])
    assert rc == 0
    delta = json.loads(out_json.read_text(encoding="utf-8"))
    assert delta["model_repo_id"] == "org/demo-model"
    assert delta["revision_changed"] is True
    assert delta["severity_regression"] is True
    assert delta["current_worst"] == "critical"
    assert delta["current_scan_coverage"]["complete"] is False
    assert any(f["rule_id"] == "MG-CMD-002" and f["delta_state"] == "new" for f in delta["new_findings"])
    assert any("current_scan_coverage_incomplete" in w for w in delta["warnings"])
    assert delta["internal_control_mappings"][0]["kind"] == "project_internal_catalog_id"

    rc_md = cli_main([
        "modelgate-diff",
        "--baseline", str(GOLDEN_DIR / "baseline_rev_a.json"),
        "--current", str(GOLDEN_DIR / "current_rev_b.json"),
        "--format", "markdown",
        "--out", str(out_md),
    ])
    assert rc_md == 0
    md = out_md.read_text(encoding="utf-8")
    assert "MG-CMD-002" in md
    assert "project-internal IDs; not a compliance certification" in md


def test_real_producer_sarif_golden_fixtures_diff(tmp_path: Path) -> None:
    out_json = tmp_path / "sarif_delta.json"
    rc = cli_main([
        "modelgate-diff",
        "--baseline", str(GOLDEN_DIR / "baseline_rev_a.sarif.json"),
        "--current", str(GOLDEN_DIR / "current_rev_b.sarif.json"),
        "--format", "json",
        "--out", str(out_json),
    ])
    assert rc == 0
    delta = json.loads(out_json.read_text(encoding="utf-8"))
    assert any(f["rule_id"] == "MG-CMD-002" for f in delta["new_findings"])


def test_seven_state_delta_semantics_and_coverage_gap(tmp_path: Path) -> None:
    base_p = _write_json(
        tmp_path / "base.json",
        _make_report(
            revision="rev-a",
            tool_version="0.1.0",
            findings=[
                {"rule": "MG-SAME", "severity": "low", "file": "a.py", "line": 1, "message": "same"},
                {"rule": "MG-ESC", "severity": "medium", "file": "a.py", "line": 2, "message": "esc"},
                {"rule": "MG-DOWN", "severity": "high", "file": "a.py", "line": 3, "message": "down"},
                {"rule": "MG-OLDNAME", "severity": "medium", "file": "a.py", "line": 4, "message": "renamed"},
                {"rule": "MG-GONE", "severity": "high", "file": "b.py", "line": 10, "message": "absent"},
            ],
            scan_complete=True,
        ),
    )
    curr_complete_p = _write_json(
        tmp_path / "curr_complete.json",
        _make_report(
            revision="rev-b",
            tool_version="0.2.0",
            findings=[
                {"rule": "MG-SAME", "severity": "low", "file": "a.py", "line": 1, "message": "same"},
                {"rule": "MG-ESC", "severity": "critical", "file": "a.py", "line": 2, "message": "esc"},
                {"rule": "MG-DOWN", "severity": "low", "file": "a.py", "line": 3, "message": "down"},
                {"rule": "MG-NEWNAME", "severity": "medium", "file": "a.py", "line": 4, "message": "renamed"},
                {"rule": "MG-NEW", "severity": "high", "file": "c.py", "line": 5, "message": "new"},
            ],
            scan_complete=True,
        ),
    )
    curr_incomplete_p = _write_json(
        tmp_path / "curr_incomplete.json",
        _make_report(
            revision="rev-b",
            tool_version="0.2.0",
            findings=[
                {"rule": "MG-SAME", "severity": "low", "file": "a.py", "line": 1, "message": "same"},
            ],
            scan_complete=False,
            unverified_reasons=["file_limit_reached"],
        ),
    )

    s_base = ingest_modelgate_snapshot(base_p)
    s_comp = ingest_modelgate_snapshot(curr_complete_p)
    d_comp = diff_modelgate_snapshots(s_base, s_comp)

    assert d_comp["unchanged_finding_count"] == 1
    assert [f["rule_id"] for f in d_comp["escalated_findings"]] == ["MG-ESC"]
    assert [f["rule_id"] for f in d_comp["downgraded_findings"]] == ["MG-DOWN"]
    assert [f["rule_id"] for f in d_comp["renamed_findings"]] == ["MG-NEWNAME"]
    assert d_comp["renamed_findings"][0]["previous_rule_id"] == "MG-OLDNAME"
    assert [f["rule_id"] for f in d_comp["new_findings"]] == ["MG-NEW"]
    assert [f["rule_id"] for f in d_comp["resolved_findings"]] == ["MG-GONE"]
    assert d_comp["unverifiable_findings"] == []
    assert any("scanner_version_changed:0.1.0->0.2.0" == w for w in d_comp["warnings"])

    # Incomplete scan must NOT mark absent findings as resolved!
    s_inc = ingest_modelgate_snapshot(curr_incomplete_p)
    d_inc = diff_modelgate_snapshots(s_base, s_inc)
    assert d_inc["resolved_findings"] == []
    assert len(d_inc["unverifiable_findings"]) == 4
    assert all(f["delta_state"] == "unverifiable_coverage_gap" for f in d_inc["unverifiable_findings"])
    md_inc = render_delta_markdown(d_inc)
    assert "Unverifiable Due to Incomplete Coverage" in md_inc


def test_repo_mismatch_fails_closed_by_default(tmp_path: Path) -> None:
    p1 = _write_json(tmp_path / "r1.json", _make_report(repo_id="org/model-a"))
    p2 = _write_json(tmp_path / "r2.json", _make_report(repo_id="org/model-b"))
    with pytest.raises(ModelGateIngestError, match="identity mismatch"):
        diff_modelgate_snapshots(ingest_modelgate_snapshot(p1), ingest_modelgate_snapshot(p2))
    rc = cli_main(["modelgate-diff", "--baseline", str(p1), "--current", str(p2)])
    assert rc != 0
