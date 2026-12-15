"""Phase 17: ModelGate -> AethelGard data contract, standards conformance and provenance.

A: backward compatibility (no coverage, global coverage, per-file/rule-family coverage, missing
   repo id, scanner/rule changes, unknown fields, invalid/contradictory coverage, legacy
   "resolved" migration). Missing metadata is never read as a complete analysis.
B: generated artefacts against the vendored official schemas (SARIF 2.1.0, CycloneDX 1.6,
   ModelGate report 1.0) with the dependency-free draft-07 checker.
C: report file hash vs semantic findings digest vs coverage digest; audit timestamps.
"""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import pytest

from aethelgard.cli import MODELGATE_REVIEW_REQUIRED_EXIT_CODE
from aethelgard.cli import main as cli_main
from aethelgard.jsonschema_lite import (
    SchemaSet,
    UnsupportedSchemaKeyword,
    cyclonedx_16_schema,
    modelgate_report_schema,
    sarif_schema,
)
from aethelgard.modelgate_ingest import (
    CANONICALIZATION_ID,
    LEGACY_RESOLVED_REASON,
    ModelGateIngestError,
    delta_canonical_sha256,
    diff_modelgate_snapshots,
    ingest_modelgate_snapshot,
    load_rule_catalog,
    migrate_legacy_delta,
    render_delta_markdown,
    render_delta_sarif,
)

FIX = Path(__file__).resolve().parent / "fixtures"
P15 = FIX / "modelgate_golden"  # producer 0a48525: global coverage only
P17 = FIX / "modelgate_p17"  # producer phase17: per-artifact + rule-family coverage
T0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)


def _load(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def _write(tmp: Path, name: str, payload: dict[str, Any]) -> Path:
    p = tmp / name
    p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return p


def _snap(tmp: Path, name: str, payload: dict[str, Any]) -> dict[str, Any]:
    return ingest_modelgate_snapshot(_write(tmp, name, payload))


def _finding(rule: str, sev: str, file: str, line: int) -> dict[str, Any]:
    return {
        "rule": rule,
        "severity": sev,
        "title": rule,
        "message": rule,
        "file": file,
        "line": line,
        "remediation": "review",
    }


def _report(
    findings: list[dict[str, Any]],
    *,
    revision: str = "r1",
    coverage: Any = "complete",
    tool_version: str = "1.0.0",
    generated_at: str = "2026-12-08T10:00:00Z",
) -> dict[str, Any]:
    counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("info", "low", "medium", "high", "critical")
    }
    worst = next((s for s in ("critical", "high", "medium", "low", "info") if counts[s]), "none")
    analysis: dict[str, Any] = {"generated_at": generated_at, "analyzed_files": ["modeling.py"]}
    if coverage == "complete":
        analysis["scan_coverage"] = {
            "complete": True,
            "unverified_reasons": [],
            "python_files_analyzed": 1,
            "python_files_discovered": 1,
        }
    elif coverage is not None:
        analysis["scan_coverage"] = coverage
    return {
        "schema_version": "1.0",
        "tool": {
            "name": "modelgate",
            "version": tool_version,
            "homepage": "h",
            "license": "Apache-2.0",
            "mode": "static-read-only",
        },
        "repo": {
            "id": "org/m",
            "type": "model",
            "url": "https://huggingface.co/org/m",
            "revision": revision,
        },
        "analysis": analysis,
        "trust_remote_code": {
            "config_flag": False,
            "auto_map_count": 0,
            "card_mentions": 0,
            "dataset_scripts": False,
        },
        "findings": findings,
        "summary": {
            **counts,
            "worst": worst,
            "fail_on": "high",
            "exit_code": 1 if counts["high"] + counts["critical"] else 0,
        },
    }


GONE = _finding("MG-NET-001", "high", "modeling.py", 7)
KEEP = _finding("MG-TRUST-001", "medium", "config.json", 0)


# --------------------------------------------------------------------------- A: compatibility


def test_report_without_coverage_is_never_complete(tmp_path: Path) -> None:
    base = _snap(tmp_path, "b.json", _report([GONE, KEEP], coverage="complete"))
    curr = _snap(tmp_path, "c.json", _report([KEEP], revision="r2", coverage=None))
    assert curr["scan_coverage"]["state"] == "absent"
    assert curr["scan_coverage"]["complete"] is False
    assert "scan_coverage_absent" in curr["scan_coverage"]["unverified_reasons"]
    d = diff_modelgate_snapshots(base, curr, generated_at=T0)
    assert d["absent_findings"] == []
    assert [(f["rule_id"], f["unverifiable_reasons"]) for f in d["unverifiable_findings"]] == [
        ("MG-NET-001", ["scan_coverage_absent"])
    ]
    assert d["review_required"] is True
    assert "current_scan_coverage_absent" in d["warnings"]
    md = render_delta_markdown(d)
    assert "Coverage metadata absent" in md and "UNKNOWN" in md


def test_legacy_p15_global_coverage_reports(tmp_path: Path) -> None:
    base = ingest_modelgate_snapshot(P15 / "baseline_rev_a.json")
    curr = ingest_modelgate_snapshot(P15 / "current_rev_b.json")
    assert curr["scan_coverage"]["state"] == "valid"
    assert "artifact_status" not in curr["scan_coverage"]  # global block only
    d = diff_modelgate_snapshots(base, curr, generated_at=T0)
    assert d["current_scan_coverage"]["complete"] is False
    assert d["review_required"] is True


def test_legacy_p15_sarif_without_repo_id_uses_canonical_repository_url() -> None:
    snap = ingest_modelgate_snapshot(P15 / "current_rev_b.sarif.json")
    assert snap["model_repo"]["id"] == "org/demo-model"
    assert snap["model_repo"]["identity_known"] is True
    # p15 SARIF has no scan_coverage block: unknown, not complete
    assert snap["scan_coverage"]["state"] == "absent" and snap["scan_coverage"]["complete"] is False


def test_p17_per_artifact_and_rule_family_coverage() -> None:
    manifest = _load(P17 / "MANIFEST.json")
    for name, sha in manifest["files"].items():
        assert hashlib.sha256((P17 / name).read_bytes()).hexdigest() == sha, name
    base = ingest_modelgate_snapshot(P17 / "rev-a.json", P17 / "rev-a.cdx.json")
    curr = ingest_modelgate_snapshot(P17 / "rev-b.json", P17 / "rev-b.cdx.json")
    cov = curr["scan_coverage"]
    assert cov["state"] == "valid"
    assert cov["artifact_status"]["modeling_demo.py"] == "full"
    assert cov["artifact_status"]["pytorch_model.bin"] == "unsupported"
    assert cov["rule_families"]["model_weights"] == "unsupported"
    rules = load_rule_catalog(P17 / "rules.json")
    d = diff_modelgate_snapshots(
        base, curr, baseline_rules=rules, current_rules=rules, generated_at=T0
    )
    assert {f["absence_basis"] for f in d["absent_findings"]} == {"file_rescanned_fully"}
    assert all(f["remediation_verified"] is False for f in d["absent_findings"])
    assert any(f["severity"] == "critical" for f in d["new_findings"])


def test_missing_repo_id_in_json_is_rejected(tmp_path: Path) -> None:
    for repo in ({"type": "model", "revision": "r"}, {"id": "", "revision": "r"}, {"id": None}):
        rep = _report([KEEP])
        rep["repo"] = repo
        with pytest.raises(ModelGateIngestError, match=r"repo\.id"):
            ingest_modelgate_snapshot(_write(tmp_path, "x.json", rep))


def test_sarif_without_any_repo_identity_cannot_be_compared_silently(tmp_path: Path) -> None:
    sarif = _load(P17 / "rev-a.sarif")
    run = sarif["runs"][0]
    run["properties"].pop("repo_id")
    for inv in run["invocations"]:
        inv["properties"].pop("repo_id", None)
        inv["properties"].pop("repository", None)
    snap = ingest_modelgate_snapshot(_write(tmp_path, "a.sarif", sarif))
    assert snap["model_repo"]["identity_known"] is False
    other = ingest_modelgate_snapshot(P17 / "rev-b.sarif")
    with pytest.raises(ModelGateIngestError, match="identity missing"):
        diff_modelgate_snapshots(snap, other)
    d = diff_modelgate_snapshots(snap, other, allow_repo_mismatch=True, generated_at=T0)
    assert "missing_repo_identity" in d["warnings"] and d["review_required"] is True


def test_differing_scanner_versions_without_rule_catalogs(tmp_path: Path) -> None:
    base = _snap(tmp_path, "b.json", _report([GONE, KEEP], tool_version="1.0.0"))
    curr = _snap(tmp_path, "c.json", _report([KEEP], revision="r2", tool_version="1.1.0"))
    d = diff_modelgate_snapshots(base, curr, generated_at=T0)
    assert "scanner_version_changed:1.0.0->1.1.0" in d["warnings"]
    assert d["unverifiable_findings"][0]["unverifiable_reasons"] == [
        "scanner_version_changed_rule_definitions_unknown"
    ]
    assert d["absent_findings"] == []


def test_differing_rule_catalogs_make_absence_unverifiable(tmp_path: Path) -> None:
    rules = cast(list[dict[str, Any]], json.loads((P17 / "rules.json").read_text(encoding="utf-8")))
    changed = copy.deepcopy(rules)
    for r in changed:
        if r["id"] == "MG-NET-001":
            r["severity"] = "critical" if r.get("severity") != "critical" else "high"
    rb, rc = tmp_path / "rb.json", tmp_path / "rc.json"
    rb.write_text(json.dumps(rules), encoding="utf-8")
    rc.write_text(json.dumps(changed), encoding="utf-8")
    base = _snap(tmp_path, "b.json", _report([GONE, KEEP], tool_version="1.0.0"))
    curr = _snap(tmp_path, "c.json", _report([KEEP], revision="r2", tool_version="1.1.0"))
    d = diff_modelgate_snapshots(
        base,
        curr,
        baseline_rules=load_rule_catalog(rb),
        current_rules=load_rule_catalog(rc),
        generated_at=T0,
    )
    assert d["unverifiable_findings"][0]["unverifiable_reasons"] == ["rule_definition_changed"]


def test_unknown_extra_fields_are_tolerated_and_do_not_change_digests(tmp_path: Path) -> None:
    plain = _report([GONE, KEEP])
    extra = copy.deepcopy(plain)
    extra["future_top_level"] = {"x": 1}
    extra["findings"][0]["confidence"] = 0.9
    extra["analysis"]["scan_coverage"]["future_counter"] = 3
    extra["tool"]["build"] = "abc"
    a = _snap(tmp_path, "a.json", plain)
    b = _snap(tmp_path, "b.json", extra)
    assert b["scan_coverage"]["state"] == "valid"
    assert a["provenance"]["findings_digest"] == b["provenance"]["findings_digest"]
    assert a["provenance"]["coverage_digest"] == b["provenance"]["coverage_digest"]
    assert a["source_report_sha256"] != b["source_report_sha256"]


_FULL_ARTIFACTS = [{"path": "modeling.py", "status": "full", "reason": "r"}]
INVALID_COVERAGE = {
    "complete_as_string": {"complete": "false", "unverified_reasons": []},
    "complete_missing": {"unverified_reasons": []},
    "complete_with_reasons": {"complete": True, "unverified_reasons": ["auto_map_target_missing"]},
    "negative_counter": {"complete": True, "python_files_analyzed": -1},
    "bool_counter": {"complete": True, "python_files_skipped": True},
    "analyzed_exceeds_discovered": {
        "complete": True,
        "python_files_analyzed": 3,
        "python_files_discovered": 1,
    },
    "not_an_object": ["complete", True],
    "unknown_artifact_status": {
        "complete": True,
        "artifacts": [{"path": "modeling.py", "status": "safe"}],
    },
    "duplicate_artifact": {
        "complete": True,
        "artifacts": _FULL_ARTIFACTS * 2,
        "status_counts": {"full": 2},
    },
    "counts_disagree": {
        "complete": True,
        "artifacts": _FULL_ARTIFACTS,
        "status_counts": {"full": 2},
    },
    "complete_with_failed_artifact": {
        "complete": True,
        "artifacts": [{"path": "x.py", "status": "failed"}],
    },
    "artifacts_not_list": {"complete": True, "artifacts": {"modeling.py": "full"}},
    "unsupported_count_disagrees": {
        "complete": True,
        "artifacts": _FULL_ARTIFACTS,
        "unsupported_artifacts": 2,
    },
}


@pytest.mark.parametrize("case", sorted(INVALID_COVERAGE))
def test_invalid_or_contradictory_coverage_fails_closed(tmp_path: Path, case: str) -> None:
    base = _snap(tmp_path, "b.json", _report([GONE, KEEP]))
    curr = _snap(
        tmp_path, "c.json", _report([KEEP], revision="r2", coverage=INVALID_COVERAGE[case])
    )
    cov = curr["scan_coverage"]
    assert cov["state"] == "invalid", cov
    assert cov["complete"] is False
    assert any(r.startswith("scan_coverage_invalid:") for r in cov["unverified_reasons"])
    d = diff_modelgate_snapshots(base, curr, generated_at=T0)
    # Even an artifact claimed "full" cannot support an absence when the block contradicts itself.
    assert d["absent_findings"] == []
    assert d["unverifiable_findings"][0]["unverifiable_reasons"] == ["scan_coverage_invalid"]
    assert d["review_required"] is True


def test_valid_complete_coverage_still_supports_absence(tmp_path: Path) -> None:
    base = _snap(tmp_path, "b.json", _report([GONE, KEEP]))
    curr = _snap(tmp_path, "c.json", _report([KEEP], revision="r2"))
    d = diff_modelgate_snapshots(base, curr, generated_at=T0)
    assert [f["absence_basis"] for f in d["absent_findings"]] == [
        "repository_rescanned_complete_scope"
    ]
    assert d["absent_findings"][0]["remediation_verified"] is False


def _legacy_delta() -> dict[str, Any]:
    gone = {
        "identity": "MG-NET-001|modeling.py:7",
        "fingerprint": "MG-NET-001|high|modeling.py:7",
        "rule_id": "MG-NET-001",
        "severity": "high",
        "file": "modeling.py",
        "line": 7,
        "message": "m",
    }
    return {
        "schema_version": "1.1",
        "artifact_type": "ai_supply_chain_delta_audit",
        "disclaimer": "d",
        "model_repo_id": "org/m",
        "baseline_revision": "r1",
        "current_revision": "r2",
        "baseline_worst": "high",
        "current_worst": "none",
        "severity_regression": False,
        "trust_remote_code_regression": False,
        "review_required": False,
        "warnings": [],
        "new_findings": [],
        "unverifiable_findings": [],
        "unchanged_finding_count": 0,
        "mapped_controls": [],
        "current_scan_coverage": {"complete": True},
        "resolved_findings": [
            {**gone, "delta_state": "resolved", "sarif_baseline_state": "absent"}
        ],
        "canonical_sha256": "legacy",
    }


def test_legacy_resolved_state_migrates_to_unverifiable_absence() -> None:
    m = migrate_legacy_delta(_legacy_delta())
    assert "resolved_findings" not in m
    assert '"delta_state": "resolved"' not in json.dumps(m)
    (f,) = m["unverifiable_findings"]
    assert f["delta_state"] == "unverifiable_coverage_gap"
    assert f["unverifiable_reasons"] == [LEGACY_RESOLVED_REASON]
    assert f["remediation_verified"] is False
    assert m["review_required"] is True
    assert m["schema_version"] == "1.3" and m["migrated_from_schema_version"] == "1.1"
    assert m["canonical_sha256"] == delta_canonical_sha256(m)
    sarif = json.loads(render_delta_sarif(m))
    (res,) = sarif["runs"][0]["results"]
    assert res["baselineState"] == "absent" and res["properties"]["remediation_verified"] is False
    assert sarif_schema().validate(sarif) == []
    assert migrate_legacy_delta(m) == m  # idempotent


def test_modelgate_pin_delta_resolved_findings_are_not_surfaced(tmp_path: Path) -> None:
    rep = _report([KEEP])
    rep["delta"] = {"pinned_revision": "r0", "current_revision": "r1", "resolved_findings": [GONE]}
    snap = _snap(tmp_path, "p.json", rep)
    assert "resolved" not in json.dumps(snap)


# --------------------------------------------------------------------------- B: standards

ARTEFACTS = [
    ("modelgate_golden/baseline_rev_a.json", "mg"),
    ("modelgate_golden/current_rev_b.json", "mg"),
    ("modelgate_golden/baseline_rev_a.sarif.json", "sarif"),
    ("modelgate_golden/current_rev_b.sarif.json", "sarif"),
    ("modelgate_golden/baseline_rev_a.cdx.json", "cdx"),
    ("modelgate_golden/current_rev_b.cdx.json", "cdx"),
    ("modelgate_p17/rev-a.json", "mg"),
    ("modelgate_p17/rev-b.json", "mg"),
    ("modelgate_p17/rev-a.rescan.json", "mg"),
    ("modelgate_p17/rev-a.sarif", "sarif"),
    ("modelgate_p17/rev-b.sarif", "sarif"),
    ("modelgate_p17/rev-a.cdx.json", "cdx"),
    ("modelgate_p17/rev-b.cdx.json", "cdx"),
]
_SCHEMAS = {"mg": modelgate_report_schema, "sarif": sarif_schema, "cdx": cyclonedx_16_schema}


@pytest.mark.parametrize(("rel", "kind"), ARTEFACTS)
def test_producer_artefacts_validate_against_official_schemas(rel: str, kind: str) -> None:
    assert _SCHEMAS[kind]().validate(_load(FIX / rel)) == []


def test_single_scan_sarif_has_no_baseline_state_and_custom_data_only_in_properties() -> None:
    for rel in ("modelgate_p17/rev-b.sarif", "modelgate_golden/current_rev_b.sarif.json"):
        blob = (FIX / rel).read_text(encoding="utf-8")
        assert "baselineState" not in blob
    run = _load(P17 / "rev-b.sarif")["runs"][0]
    assert "scan_coverage" in run["properties"]
    assert all(set(r["properties"]) == {"severity"} for r in run["results"])


def test_delta_sarif_validates_and_every_result_carries_baseline_state(tmp_path: Path) -> None:
    out = tmp_path / "delta.sarif"
    rc = cli_main(
        [
            "modelgate-diff",
            "--baseline",
            str(P17 / "rev-a.json"),
            "--current",
            str(P17 / "rev-b.json"),
            "--baseline-rules",
            str(P17 / "rules.json"),
            "--current-rules",
            str(P17 / "rules.json"),
            "--format",
            "sarif",
            "--out",
            str(out),
        ]
    )
    assert rc == MODELGATE_REVIEW_REQUIRED_EXIT_CODE
    log = _load(out)
    assert sarif_schema().validate(log) == []
    results = log["runs"][0]["results"]
    assert results and all(
        r["baselineState"] in {"new", "unchanged", "updated", "absent"} for r in results
    )
    assert {r["baselineState"] for r in results} >= {"new", "absent"}
    assert "provenance" in log["runs"][0]["properties"]


@pytest.mark.parametrize(
    ("kind", "mutate", "expect"),
    [
        (
            "sarif",
            lambda d: d["runs"][0]["results"][0].__setitem__("level", "fatal"),
            "not in enum",
        ),
        (
            "sarif",
            lambda d: d["runs"][0]["results"][0].__setitem__("severity", "critical"),
            "undeclared property 'severity'",
        ),
        ("sarif", lambda d: d.pop("version"), "missing required property 'version'"),
        ("cdx", lambda d: d.__setitem__("specVersion", 1.6), "expected type"),
        ("cdx", lambda d: d.pop("bomFormat"), "missing required property 'bomFormat'"),
        (
            "mg",
            lambda d: d["analysis"]["scan_coverage"]["artifacts"][0].__setitem__("status", "safe"),
            "not in enum",
        ),
    ],
)
def test_schema_checker_detects_violations(kind: str, mutate: Any, expect: str) -> None:
    doc = _load(P17 / {"sarif": "rev-b.sarif", "cdx": "rev-b.cdx.json", "mg": "rev-b.json"}[kind])
    mutate(doc)
    errs = _SCHEMAS[kind]().validate(doc)
    assert any(expect in e for e in errs), errs


def test_schema_checker_fails_closed_on_unknown_keywords(tmp_path: Path) -> None:
    p = _write(tmp_path, "s.json", {"type": "object", "unevaluatedProperties": False})
    with pytest.raises(UnsupportedSchemaKeyword):
        SchemaSet(p).validate({})


# --------------------------------------------------------------------------- C: provenance


def test_snapshot_provenance_fields_are_separate() -> None:
    snap = ingest_modelgate_snapshot(P17 / "rev-b.json")
    prov = snap["provenance"]
    assert prov["canonicalization"] == CANONICALIZATION_ID
    assert (
        prov["report_file_sha256"] == hashlib.sha256((P17 / "rev-b.json").read_bytes()).hexdigest()
    )
    assert prov["scan_time"] == _load(P17 / "rev-b.json")["analysis"]["generated_at"]
    assert prov["producer"]["name"] == "modelgate"
    assert prov["revision_identity"] == {
        "repo_id": "demo/model",
        "repo_type": "model",
        "revision": "b" * 40,
        "pinned_revision": "",
    }
    assert len({prov["report_file_sha256"], prov["findings_digest"], prov["coverage_digest"]}) == 3


def test_real_rescan_keeps_semantic_digests() -> None:
    a = ingest_modelgate_snapshot(P17 / "rev-a.json")
    again = ingest_modelgate_snapshot(P17 / "rev-a.rescan.json")
    assert a["provenance"]["report_file_sha256"] != again["provenance"]["report_file_sha256"]
    assert a["provenance"]["scan_time"] != again["provenance"]["scan_time"]
    assert a["provenance"]["findings_digest"] == again["provenance"]["findings_digest"]
    assert a["provenance"]["coverage_digest"] == again["provenance"]["coverage_digest"]
    d = diff_modelgate_snapshots(a, again, generated_at=T0)
    assert d["semantic_change"] == {
        "report_file_changed": True,
        "findings_digest_changed": False,
        "coverage_digest_changed": False,
    }
    assert "rescan_without_semantic_change" in d["warnings"]


def test_json_and_sarif_of_one_scan_share_semantic_digests() -> None:
    j = ingest_modelgate_snapshot(P17 / "rev-b.json")
    s = ingest_modelgate_snapshot(P17 / "rev-b.sarif")
    assert j["provenance"]["findings_digest"] == s["provenance"]["findings_digest"]
    assert j["provenance"]["coverage_digest"] == s["provenance"]["coverage_digest"]
    # two separate ModelGate runs: each records its own scan time
    assert j["provenance"]["scan_time"] and s["provenance"]["scan_time"]
    assert j["provenance"]["report_file_sha256"] != s["provenance"]["report_file_sha256"]


@pytest.mark.parametrize(
    "change",
    ["severity", "new_finding", "moved_line", "coverage"],
)
def test_real_analysis_change_changes_semantic_digest(tmp_path: Path, change: str) -> None:
    rep = _report([GONE, KEEP])
    other = copy.deepcopy(rep)
    other["analysis"]["generated_at"] = "2026-12-08T11:00:00Z"
    if change == "severity":
        other["findings"][0]["severity"] = "critical"
    elif change == "new_finding":
        other["findings"].append(_finding("MG-CMD-002", "critical", "modeling.py", 9))
    elif change == "moved_line":
        other["findings"][0]["line"] = 8
    else:
        other["analysis"]["scan_coverage"] = {
            "complete": False,
            "unverified_reasons": ["lfs_or_size_skipped"],
        }
    a, b = _snap(tmp_path, "a.json", rep), _snap(tmp_path, "b.json", other)
    key = "coverage_digest" if change == "coverage" else "findings_digest"
    assert a["provenance"][key] != b["provenance"][key]
    d = diff_modelgate_snapshots(a, b, generated_at=T0)
    assert "same_revision_different_analysis" in d["warnings"]
    assert d["review_required"] is True


def test_audit_timestamp_is_recorded_but_not_hashed(tmp_path: Path) -> None:
    a = _snap(tmp_path, "a.json", _report([GONE, KEEP]))
    b = _snap(tmp_path, "b.json", _report([KEEP], revision="r2"))
    d1 = diff_modelgate_snapshots(a, b, generated_at=T0)
    d2 = diff_modelgate_snapshots(a, b, generated_at=datetime(2027, 1, 1, tzinfo=UTC))
    assert d1["audit_generated_at"] == "2026-12-08T12:00:00Z"
    assert d2["audit_generated_at"] == "2027-01-01T00:00:00Z"
    assert d1["canonical_sha256"] == d2["canonical_sha256"] == delta_canonical_sha256(d1)
    d3 = diff_modelgate_snapshots(a, b)
    assert d3["audit_generated_at"].endswith("Z")
    md = render_delta_markdown(d1)
    assert "2026-12-08T12:00:00Z" in md and "Provenance" in md
