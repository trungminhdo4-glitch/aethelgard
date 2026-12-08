"""Tests for offline ModelGate -> AethelGard AI supply-chain ingestion and delta audit."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aethelgard.modelgate_ingest import (
    ModelGateIngestError,
    diff_modelgate_snapshots,
    ingest_modelgate_snapshot,
    render_delta_markdown,
)


def _write_json(path: Path, payload: dict) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _synthetic_modelgate_report(
    *,
    revision: str,
    trust_required: bool = False,
    findings: list[dict] | None = None,
    worst: str = "none",
    exit_code: int = 0,
) -> dict:
    findings = findings or []
    counts = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
    for f in findings:
        sev = f["severity"].lower()
        if sev in counts:
            counts[sev] += 1
    return {
        "schema_version": "1.0",
        "tool": {
            "name": "modelgate",
            "version": "0.1.0",
            "homepage": "https://github.com/trungminhdo4-glitch/modelgate",
            "license": "Apache-2.0",
            "mode": "static-read-only",
        },
        "repo": {
            "id": "synthetic-org/demo-classifier",
            "type": "model",
            "url": "https://huggingface.co/synthetic-org/demo-classifier",
            "revision": revision,
        },
        "analysis": {
            "generated_at": "2026-12-08T12:00:00Z",
            "analyzed_files": ["config.json", "modeling_demo.py"],
        },
        "trust_remote_code": {
            "required": trust_required,
            "documented": False,
        },
        "findings": findings,
        "summary": {
            **counts,
            "worst": worst,
            "fail_on": "high",
            "exit_code": exit_code,
        },
    }


def _synthetic_modelgate_sbom(*, revision: str, extra_components: int = 0) -> dict:
    components = [
        {
            "bom-ref": "file/config.json",
            "type": "file",
            "name": "config.json",
            "version": revision,
            "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        }
    ]
    for i in range(extra_components):
        components.append(
            {
                "bom-ref": f"file/helper_{i}.py",
                "type": "file",
                "name": f"helper_{i}.py",
                "version": revision,
                "hashes": [{"alg": "SHA-256", "content": f"{i}" * 64}],
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:00000000-0000-4000-8000-{revision[:12].ljust(12, '0')}",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-08T12:00:00Z",
            "component": {
                "bom-ref": f"model/synthetic-org/demo-classifier@{revision}",
                "type": "machine-learning-model",
                "name": "synthetic-org/demo-classifier",
                "version": revision,
            },
        },
        "components": components,
    }


def test_clean_baseline_vs_drifted_synthetic_model_package(tmp_path: Path) -> None:
    r1 = _write_json(tmp_path / "v1_report.json", _synthetic_modelgate_report(revision="111111111111"))
    s1 = _write_json(tmp_path / "v1_sbom.json", _synthetic_modelgate_sbom(revision="111111111111", extra_components=0))

    r2 = _write_json(
        tmp_path / "v2_report.json",
        _synthetic_modelgate_report(
            revision="222222222222",
            trust_required=True,
            findings=[
                {
                    "rule_id": "MG-DESER-001",
                    "severity": "high",
                    "file": "modeling_demo.py",
                    "line": 42,
                    "message": "Unsafe deserialization call pattern (joblib.load) detected statically",
                },
                {
                    "rule_id": "MG-EXEC-001",
                    "severity": "critical",
                    "file": "modeling_demo.py",
                    "line": 58,
                    "message": "Subprocess invocation pattern detected statically",
                },
            ],
            worst="critical",
            exit_code=1,
        ),
    )
    s2 = _write_json(tmp_path / "v2_sbom.json", _synthetic_modelgate_sbom(revision="222222222222", extra_components=1))

    snap1 = ingest_modelgate_snapshot(r1, s1)
    snap2 = ingest_modelgate_snapshot(r2, s2)
    delta = diff_modelgate_snapshots(snap1, snap2)

    assert snap1["severity_summary"]["worst"] == "none"
    assert snap1["findings"] == []
    assert snap1["sbom"]["component_count"] == 1
    assert snap1["sbom"]["sbom_sha256"]

    assert snap2["severity_summary"]["worst"] == "critical"
    assert len(snap2["findings"]) == 2
    assert snap2["findings"][0]["rule_id"] == "MG-EXEC-001"  # sorted critical before high
    assert snap2["sbom"]["component_count"] == 2

    assert delta["revision_changed"] is True
    assert delta["severity_regression"] is True
    assert delta["trust_remote_code_regression"] is True
    assert delta["review_required"] is True
    assert len(delta["new_findings"]) == 2
    assert delta["resolved_findings"] == []
    assert delta["sbom_delta"]["component_count_delta"] == 1

    md = render_delta_markdown(delta)
    assert "MG-EXEC-001" in md
    assert "MG-DESER-001" in md
    assert "not a complete security proof" in md

    # Determinism check
    delta_repeat = diff_modelgate_snapshots(ingest_modelgate_snapshot(r1, s1), ingest_modelgate_snapshot(r2, s2))
    assert delta["canonical_sha256"] == delta_repeat["canonical_sha256"]


def test_rejects_non_readonly_or_wrong_tool_report(tmp_path: Path) -> None:
    bad = _synthetic_modelgate_report(revision="333333333333")
    bad["tool"]["mode"] = "executing-runtime"
    p = _write_json(tmp_path / "bad.json", bad)
    with pytest.raises(ModelGateIngestError, match="static-read-only"):
        ingest_modelgate_snapshot(p)


def test_clean_to_clean_delta_requires_no_review(tmp_path: Path) -> None:
    r1 = _write_json(tmp_path / "c1.json", _synthetic_modelgate_report(revision="aaaa11111111"))
    r2 = _write_json(tmp_path / "c2.json", _synthetic_modelgate_report(revision="aaaa22222222"))
    delta = diff_modelgate_snapshots(ingest_modelgate_snapshot(r1), ingest_modelgate_snapshot(r2))
    assert delta["revision_changed"] is True
    assert delta["severity_regression"] is False
    assert delta["review_required"] is False
    assert delta["new_findings"] == []
