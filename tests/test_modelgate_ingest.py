"""Tests for ModelGate JSON/SARIF + CycloneDX 1.6 ingestion, delta semantics, and CLI."""

from __future__ import annotations

import hashlib
import json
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
from aethelgard.errors import EXIT_INTERNAL_ERROR
from aethelgard.modelgate_ingest import (
    ModelGateIngestError,
    classify_modelgate_diff_exit_code,
    coverage_state,
    diff_modelgate_snapshots,
    ingest_modelgate_snapshot,
    load_rule_catalog,
    render_delta_management_summary,
    render_delta_markdown,
)

GOLDEN_DIR = Path(__file__).resolve().parent / "fixtures" / "modelgate_golden"


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _make_report(
    *,
    repo_id: str = "org/model-x",
    revision: str = "rev-1",
    tool_version: str = "0.2.0",
    findings: list[dict[str, Any]] | None = None,
    scan_complete: bool = True,
    unverified_reasons: list[str] | None = None,
) -> dict[str, Any]:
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
                "unverified_reasons": unverified_reasons
                or ([] if scan_complete else ["auto_map_target_missing"]),
                "python_files_analyzed": 1,
                "python_files_skipped": 0 if scan_complete else 1,
                "auto_map_unverified": 0 if scan_complete else 1,
            },
        },
        "trust_remote_code": {"config_flag": False, "auto_map_count": 1, "card_mentions": 0},
        "findings": f_list,
        "summary": {
            **counts,
            "worst": worst,
            "exit_code": 1 if counts["critical"] + counts["high"] > 0 else 0,
        },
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

    rc = cli_main(
        [
            "modelgate-diff",
            "--baseline",
            str(GOLDEN_DIR / "baseline_rev_a.json"),
            "--current",
            str(GOLDEN_DIR / "current_rev_b.json"),
            "--baseline-sbom",
            str(GOLDEN_DIR / "baseline_rev_a.cdx.json"),
            "--current-sbom",
            str(GOLDEN_DIR / "current_rev_b.cdx.json"),
            "--format",
            "json",
            "--out",
            str(out_json),
        ]
    )
    assert rc == MODELGATE_REVIEW_REQUIRED_EXIT_CODE
    delta = json.loads(out_json.read_text(encoding="utf-8"))
    assert delta["model_repo_id"] == "org/demo-model"
    assert delta["revision_changed"] is True
    assert delta["severity_regression"] is True
    assert delta["current_worst"] == "critical"
    assert delta["current_scan_coverage"]["complete"] is False
    assert any(
        f["rule_id"] == "MG-CMD-002" and f["delta_state"] == "new" for f in delta["new_findings"]
    )
    assert any("current_scan_coverage_incomplete" in w for w in delta["warnings"])
    assert delta["internal_control_mappings"][0]["kind"] == "project_internal_catalog_id"

    rc_md = cli_main(
        [
            "modelgate-diff",
            "--baseline",
            str(GOLDEN_DIR / "baseline_rev_a.json"),
            "--current",
            str(GOLDEN_DIR / "current_rev_b.json"),
            "--format",
            "markdown",
            "--out",
            str(out_md),
        ]
    )
    assert rc_md == MODELGATE_REVIEW_REQUIRED_EXIT_CODE
    md = out_md.read_text(encoding="utf-8")
    assert "MG-CMD-002" in md
    assert "project-internal IDs; not a compliance certification" in md


def test_real_producer_sarif_golden_fixtures_diff(tmp_path: Path) -> None:
    out_json = tmp_path / "sarif_delta.json"
    rc = cli_main(
        [
            "modelgate-diff",
            "--baseline",
            str(GOLDEN_DIR / "baseline_rev_a.sarif.json"),
            "--current",
            str(GOLDEN_DIR / "current_rev_b.sarif.json"),
            "--format",
            "json",
            "--out",
            str(out_json),
        ]
    )
    assert rc == MODELGATE_REVIEW_REQUIRED_EXIT_CODE
    delta = json.loads(out_json.read_text(encoding="utf-8"))
    assert any(f["rule_id"] == "MG-CMD-002" for f in delta["new_findings"])


def test_seven_state_delta_semantics_and_coverage_gap(tmp_path: Path) -> None:
    base_p = _write_json(
        tmp_path / "base.json",
        _make_report(
            revision="rev-a",
            tool_version="0.1.0",
            findings=[
                {
                    "rule": "MG-SAME",
                    "severity": "low",
                    "file": "a.py",
                    "line": 1,
                    "message": "same",
                },
                {
                    "rule": "MG-ESC",
                    "severity": "medium",
                    "file": "a.py",
                    "line": 2,
                    "message": "esc",
                },
                {
                    "rule": "MG-DOWN",
                    "severity": "high",
                    "file": "a.py",
                    "line": 3,
                    "message": "down",
                },
                {
                    "rule": "MG-OLDNAME",
                    "severity": "medium",
                    "file": "a.py",
                    "line": 4,
                    "message": "renamed",
                },
                {
                    "rule": "MG-GONE",
                    "severity": "high",
                    "file": "b.py",
                    "line": 10,
                    "message": "absent",
                },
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
                {
                    "rule": "MG-SAME",
                    "severity": "low",
                    "file": "a.py",
                    "line": 1,
                    "message": "same",
                },
                {
                    "rule": "MG-ESC",
                    "severity": "critical",
                    "file": "a.py",
                    "line": 2,
                    "message": "esc",
                },
                {
                    "rule": "MG-DOWN",
                    "severity": "low",
                    "file": "a.py",
                    "line": 3,
                    "message": "down",
                },
                {
                    "rule": "MG-NEWNAME",
                    "severity": "medium",
                    "file": "a.py",
                    "line": 4,
                    "message": "renamed",
                },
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
                {
                    "rule": "MG-SAME",
                    "severity": "low",
                    "file": "a.py",
                    "line": 1,
                    "message": "same",
                },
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
    # Scanner 0.1.0 -> 0.2.0 without rule catalogs: a missing finding cannot be attributed to a fix.
    assert d_comp["absent_findings"] == []
    assert [f["rule_id"] for f in d_comp["unverifiable_findings"]] == ["MG-GONE"]
    assert d_comp["unverifiable_findings"][0]["unverifiable_reasons"] == [
        "scanner_version_changed_rule_definitions_unknown"
    ]
    assert any(w == "scanner_version_changed:0.1.0->0.2.0" for w in d_comp["warnings"])

    # Incomplete scan must NOT mark absent findings as resolved!
    s_inc = ingest_modelgate_snapshot(curr_incomplete_p)
    d_inc = diff_modelgate_snapshots(s_base, s_inc)
    assert d_inc["absent_findings"] == []
    assert len(d_inc["unverifiable_findings"]) == 4
    assert all(
        f["delta_state"] == "unverifiable_coverage_gap" for f in d_inc["unverifiable_findings"]
    )
    md_inc = render_delta_markdown(d_inc)
    assert "Unverifiable Due to Incomplete Coverage" in md_inc


def test_repo_mismatch_fails_closed_by_default(tmp_path: Path) -> None:
    p1 = _write_json(tmp_path / "r1.json", _make_report(repo_id="org/model-a"))
    p2 = _write_json(tmp_path / "r2.json", _make_report(repo_id="org/model-b"))
    with pytest.raises(ModelGateIngestError, match="identity mismatch"):
        diff_modelgate_snapshots(ingest_modelgate_snapshot(p1), ingest_modelgate_snapshot(p2))
    rc = cli_main(["modelgate-diff", "--baseline", str(p1), "--current", str(p2)])
    assert rc != 0


def _with_artifacts(report: dict[str, Any], artifacts: dict[str, str]) -> dict[str, Any]:
    cov = report["analysis"]["scan_coverage"]
    cov["artifacts"] = [
        {"path": p, "status": s, "reason": "test"} for p, s in sorted(artifacts.items())
    ]
    cov["status_counts"] = {s: list(artifacts.values()).count(s) for s in set(artifacts.values())}
    cov["unsupported_artifacts"] = list(artifacts.values()).count("unsupported")
    return report


def test_absence_is_judged_per_artifact_and_never_resolved(tmp_path: Path) -> None:
    base = _make_report(
        revision="rev-a",
        findings=[
            {"rule": "MG-A", "severity": "high", "file": "a.py", "line": 3, "message": "a"},
            {"rule": "MG-B", "severity": "high", "file": "b.py", "line": 4, "message": "b"},
            {"rule": "MG-C", "severity": "medium", "file": "c.py", "line": 5, "message": "c"},
        ],
    )
    # Current: a.py re-scanned fully, b.py present but skipped (LFS), c.py removed;
    # overall scope incomplete.
    curr = _with_artifacts(
        _make_report(
            revision="rev-b", scan_complete=False, unverified_reasons=["lfs_or_size_skipped"]
        ),
        {"a.py": "full", "b.py": "not_checked", "model.bin": "unsupported"},
    )
    d = diff_modelgate_snapshots(
        ingest_modelgate_snapshot(_write_json(tmp_path / "b.json", base)),
        ingest_modelgate_snapshot(_write_json(tmp_path / "c.json", curr)),
    )
    absent = {f["rule_id"]: f for f in d["absent_findings"]}
    assert absent["MG-A"]["absence_basis"] == "file_rescanned_fully"
    assert absent["MG-C"]["absence_basis"] == "file_removed_from_repository"
    assert all(f["remediation_verified"] is False for f in d["absent_findings"])
    # An incomplete artifact (b.py) does not make a.py's absence unverifiable, and vice versa.
    assert [(f["rule_id"], f["unverifiable_reasons"]) for f in d["unverifiable_findings"]] == [
        ("MG-B", ["artifact_not_checked"])
    ]
    assert "resolved_findings" not in d
    md = render_delta_markdown(d)
    assert "not independent proof of remediation" in md
    assert "`model.bin`: unsupported" in md


def test_rule_catalogs_decide_attribution_after_scanner_change(tmp_path: Path) -> None:
    base = _make_report(
        tool_version="0.1.0",
        findings=[
            {"rule": "MG-KEEP", "severity": "high", "file": "a.py", "line": 1, "message": "k"},
            {"rule": "MG-EDIT", "severity": "high", "file": "a.py", "line": 2, "message": "e"},
        ],
    )
    curr = _make_report(tool_version="0.2.0", revision="rev-2")
    keep = {"id": "MG-KEEP", "title": "k", "severity": "high"}
    rules_old = [keep, {"id": "MG-EDIT", "title": "e", "severity": "high"}]
    rules_new = [keep, {"id": "MG-EDIT", "title": "e", "severity": "low"}]
    p_old = tmp_path / "r-old.json"
    p_new = tmp_path / "r-new.json"
    p_old.write_text(json.dumps(rules_old), encoding="utf-8")
    p_new.write_text(json.dumps(rules_new), encoding="utf-8")
    d = diff_modelgate_snapshots(
        ingest_modelgate_snapshot(_write_json(tmp_path / "b.json", base)),
        ingest_modelgate_snapshot(_write_json(tmp_path / "c.json", curr)),
        baseline_rules=load_rule_catalog(p_old),
        current_rules=load_rule_catalog(p_new),
    )
    assert [f["rule_id"] for f in d["absent_findings"]] == ["MG-KEEP"]
    assert d["absent_findings"][0]["absence_basis"] == "repository_rescanned_complete_scope"
    assert [(f["rule_id"], f["unverifiable_reasons"]) for f in d["unverifiable_findings"]] == [
        ("MG-EDIT", ["rule_definition_changed"])
    ]
    assert d["rule_definition_changes"] == {"MG-EDIT": "definition_changed"}
    assert any(w.startswith("rule_definitions_changed:") for w in d["warnings"])
    with pytest.raises(ModelGateIngestError):
        bad = tmp_path / "bad.json"
        bad.write_text(json.dumps({"id": "x"}), encoding="utf-8")
        load_rule_catalog(bad)


def test_sarif_delta_export_uses_standard_baseline_states(tmp_path: Path) -> None:
    base = _make_report(
        findings=[
            {"rule": "MG-SAME", "severity": "low", "file": "a.py", "line": 1, "message": "same"},
            {"rule": "MG-UP", "severity": "low", "file": "a.py", "line": 2, "message": "up"},
            {"rule": "MG-GONE", "severity": "high", "file": "a.py", "line": 9, "message": "gone"},
        ]
    )
    curr = _make_report(
        revision="rev-2",
        findings=[
            {"rule": "MG-SAME", "severity": "low", "file": "a.py", "line": 1, "message": "same"},
            {"rule": "MG-UP", "severity": "high", "file": "a.py", "line": 2, "message": "up"},
            {"rule": "MG-NEW", "severity": "critical", "file": "b.py", "line": 7, "message": "new"},
        ],
    )
    bp, cp = _write_json(tmp_path / "b.json", base), _write_json(tmp_path / "c.json", curr)
    out = tmp_path / "delta.sarif"
    rc = cli_main(
        [
            "modelgate-diff",
            *("--baseline", str(bp), "--current", str(cp)),
            *("--format", "sarif", "--out", str(out)),
        ]
    )
    assert rc == MODELGATE_REVIEW_REQUIRED_EXIT_CODE
    log = json.loads(out.read_text(encoding="utf-8"))
    assert log["version"] == "2.1.0"
    states = {r["ruleId"]: r for r in log["runs"][0]["results"]}
    assert states["MG-SAME"]["baselineState"] == "unchanged"
    assert states["MG-UP"]["baselineState"] == "updated"
    assert states["MG-NEW"]["baselineState"] == "new" and states["MG-NEW"]["level"] == "error"
    gone = states["MG-GONE"]
    assert gone["baselineState"] == "absent"
    assert gone["kind"] == "informational"
    assert gone["level"] == "none"
    assert gone["properties"]["remediation_verified"] is False
    assert gone["properties"]["absence_basis"] == "repository_rescanned_complete_scope"
    seen = {r["baselineState"] for r in log["runs"][0]["results"]}
    assert seen <= {"new", "unchanged", "updated", "absent"}


def test_markdown_renders_downgraded_renamed_and_unchanged_findings(tmp_path: Path) -> None:
    base_p = _write_json(
        tmp_path / "base.json",
        _make_report(
            revision="rev-a",
            findings=[
                {
                    "rule": "MG-SAME",
                    "severity": "low",
                    "file": "a.py",
                    "line": 1,
                    "message": "still here",
                },
                {
                    "rule": "MG-DOWN",
                    "severity": "high",
                    "file": "a.py",
                    "line": 3,
                    "message": "lowered",
                },
                {
                    "rule": "MG-OLDNAME",
                    "severity": "medium",
                    "file": "a.py",
                    "line": 4,
                    "message": "renamed rule",
                },
            ],
            scan_complete=True,
        ),
    )
    curr_p = _write_json(
        tmp_path / "curr.json",
        _make_report(
            revision="rev-b",
            findings=[
                {
                    "rule": "MG-SAME",
                    "severity": "low",
                    "file": "a.py",
                    "line": 1,
                    "message": "still here",
                },
                {
                    "rule": "MG-DOWN",
                    "severity": "low",
                    "file": "a.py",
                    "line": 3,
                    "message": "lowered",
                },
                {
                    "rule": "MG-NEWNAME",
                    "severity": "medium",
                    "file": "a.py",
                    "line": 4,
                    "message": "renamed rule",
                },
            ],
            scan_complete=True,
        ),
    )
    delta = diff_modelgate_snapshots(
        ingest_modelgate_snapshot(base_p), ingest_modelgate_snapshot(curr_p)
    )
    md = render_delta_markdown(delta)
    assert "## Downgraded Findings (1)" in md
    assert "`MG-DOWN`" in md and "`high` -> `low`" in md
    assert "## Renamed Findings (1)" in md
    assert "`MG-OLDNAME` -> `MG-NEWNAME`" in md
    assert "## Unchanged Findings (1)" in md
    assert "`MG-SAME`" in md and "still here" in md

    # Count-only fallback when unchanged_findings list is omitted
    compact = dict(delta)
    compact["unchanged_findings"] = []
    compact["unchanged_finding_count"] = 3
    md_compact = render_delta_markdown(compact)
    assert "## Unchanged Findings (3)" in md_compact
    assert "3 finding(s) unchanged from baseline." in md_compact


def test_cli_management_summary_format_and_sidecar(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bp = _write_json(tmp_path / "b.json", _make_report(revision="rev-a", findings=[]))
    cp = _write_json(
        tmp_path / "c.json",
        _make_report(
            revision="rev-b",
            findings=[
                {
                    "rule": "MG-CMD-002",
                    "severity": "critical",
                    "file": "m.py",
                    "line": 9,
                    "message": "subproc",
                }
            ],
        ),
    )
    # 1. --format summary to stdout
    rc = cli_main(
        ["modelgate-diff", "--baseline", str(bp), "--current", str(cp), "--format", "summary"]
    )
    assert rc == MODELGATE_REVIEW_REQUIRED_EXIT_CODE
    out = capsys.readouterr().out
    assert "# Management summary — model update `org/model-x`" in out
    assert "Manual review required" in out
    assert "MG-CMD-002 critical in m.py" in out
    assert f"CI exit status: `{MODELGATE_REVIEW_REQUIRED_EXIT_CODE}`" in out

    # 2. --format json + --management-summary sidecar file
    out_json = tmp_path / "delta.json"
    out_sum = tmp_path / "summary.md"
    rc2 = cli_main(
        [
            "modelgate-diff",
            "--baseline",
            str(bp),
            "--current",
            str(cp),
            "--format",
            "json",
            "--out",
            str(out_json),
            "--management-summary",
            str(out_sum),
        ]
    )
    assert rc2 == MODELGATE_REVIEW_REQUIRED_EXIT_CODE
    assert json.loads(out_json.read_text(encoding="utf-8"))["review_required"] is True
    summary_text = out_sum.read_text(encoding="utf-8")
    assert "Manual review required" in summary_text
    assert "## How much was inspected" in summary_text

    # 3. Optional scanner_exit_codes section in API helper
    delta = json.loads(out_json.read_text(encoding="utf-8"))
    with_codes = render_delta_management_summary(delta, scanner_exit_codes={"rev-b.json": 1})
    assert "## Scanner exit codes (fail-on=high)" in with_codes
    assert "- rev-b.json: 1" in with_codes


def test_cli_exit_codes_all_five_categories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean_base = _write_json(
        tmp_path / "clean_base.json",
        _make_report(
            revision="rev-1",
            findings=[
                {"rule": "MG-LOW", "severity": "low", "file": "a.py", "line": 1, "message": "ok"}
            ],
            scan_complete=True,
        ),
    )
    clean_curr = _write_json(
        tmp_path / "clean_curr.json",
        _make_report(
            revision="rev-2",
            findings=[
                {"rule": "MG-LOW", "severity": "low", "file": "a.py", "line": 1, "message": "ok"}
            ],
            scan_complete=True,
        ),
    )
    # 1. Clean / successful analysis -> 0
    assert (
        cli_main(
            [
                "modelgate-diff",
                "--baseline",
                str(clean_base),
                "--current",
                str(clean_curr),
                "--out",
                str(tmp_path / "clean.json"),
            ]
        )
        == 0
    )

    # 2. Findings requiring review -> 12
    review_curr = _write_json(
        tmp_path / "review_curr.json",
        _make_report(
            revision="rev-2",
            findings=[
                {"rule": "MG-LOW", "severity": "low", "file": "a.py", "line": 1, "message": "ok"},
                {"rule": "MG-NEW", "severity": "high", "file": "a.py", "line": 2, "message": "new"},
            ],
            scan_complete=True,
        ),
    )
    assert (
        cli_main(
            [
                "modelgate-diff",
                "--baseline",
                str(clean_base),
                "--current",
                str(review_curr),
                "--out",
                str(tmp_path / "rev.json"),
            ]
        )
        == MODELGATE_REVIEW_REQUIRED_EXIT_CODE
    )

    # 3. Incomplete or unverifiable analysis -> 13
    incomplete_curr = _write_json(
        tmp_path / "incomplete_curr.json",
        _make_report(
            revision="rev-2",
            findings=[
                {"rule": "MG-LOW", "severity": "low", "file": "a.py", "line": 1, "message": "ok"}
            ],
            scan_complete=False,
            unverified_reasons=["file_limit_reached"],
        ),
    )
    assert (
        cli_main(
            [
                "modelgate-diff",
                "--baseline",
                str(clean_base),
                "--current",
                str(incomplete_curr),
                "--out",
                str(tmp_path / "inc.json"),
            ]
        )
        == MODELGATE_INCOMPLETE_EXIT_CODE
    )

    # Precedence: concrete new finding + incomplete coverage -> 12 (findings requiring review)
    both_curr = _write_json(
        tmp_path / "both_curr.json",
        _make_report(
            revision="rev-2",
            findings=[
                {
                    "rule": "MG-NEW",
                    "severity": "critical",
                    "file": "a.py",
                    "line": 5,
                    "message": "new",
                }
            ],
            scan_complete=False,
            unverified_reasons=["file_limit_reached"],
        ),
    )
    both_delta = diff_modelgate_snapshots(
        ingest_modelgate_snapshot(clean_base), ingest_modelgate_snapshot(both_curr)
    )
    assert classify_modelgate_diff_exit_code(both_delta) == MODELGATE_REVIEW_REQUIRED_EXIT_CODE

    # 4a. Invalid input file -> 5 (EXIT_C_SCRM_ERROR)
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    assert (
        cli_main(["modelgate-diff", "--baseline", str(bad_json), "--current", str(clean_curr)])
        == C_SCRM_ERROR_EXIT_CODE
    )

    # 4b. Invalid CLI usage -> argparse SystemExit(2)
    with pytest.raises(SystemExit) as exc_info:
        cli_main(["modelgate-diff", "--baseline", str(clean_base), "--format", "bogus"])
    assert exc_info.value.code == 2

    # 5. Technical / internal error -> 1 (EXIT_INTERNAL_ERROR)
    def _boom(*_args: object, **_kwargs: object) -> dict[str, Any]:
        raise RuntimeError("simulated internal failure")

    monkeypatch.setattr("aethelgard.cli.diff_modelgate_snapshots", _boom)
    assert (
        cli_main(["modelgate-diff", "--baseline", str(clean_base), "--current", str(clean_curr)])
        == EXIT_INTERNAL_ERROR
    )


def test_header_inspected_is_valid_coverage_but_never_resolves_absence(tmp_path: Path) -> None:
    # ModelGate report 1.0 adds "header_inspected": the weight header was read,
    # tensor payload bytes were not. It must parse as valid coverage, and a
    # finding that disappears from such a file stays unverifiable.
    base = _make_report(
        revision="rev-a",
        findings=[
            {"rule": "MG-ST-001", "severity": "high", "file": "model.safetensors", "line": 0,
             "message": "w"},
            {"rule": "MG-A", "severity": "high", "file": "a.py", "line": 3, "message": "a"},
        ],
    )
    curr = _with_artifacts(
        _make_report(revision="rev-b"),
        {"a.py": "full", "model.safetensors": "header_inspected"},
    )
    snap = ingest_modelgate_snapshot(_write_json(tmp_path / "c.json", curr))
    cov = snap["scan_coverage"]
    assert coverage_state(cov) == "valid", cov.get("unverified_reasons")
    assert cov["artifact_status"]["model.safetensors"] == "header_inspected"
    d = diff_modelgate_snapshots(
        ingest_modelgate_snapshot(_write_json(tmp_path / "b.json", base)), snap
    )
    assert [f["rule_id"] for f in d["absent_findings"]] == ["MG-A"]
    assert [(f["rule_id"], f["unverifiable_reasons"]) for f in d["unverifiable_findings"]] == [
        ("MG-ST-001", ["artifact_header_inspected"])
    ]
