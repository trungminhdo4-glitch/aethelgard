"""P64 negative, ambiguous, and boundary tests for AethelGard ModelGate/CycloneDX ingestion."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aethelgard.modelgate_ingest import (
    ModelGateIngestError,
    ingest_modelgate_snapshot,
)
from aethelgard.sbom import SbomError, build_sbom_inventory, read_bounded_sbom_json


def _write_json(path: Path, payload: Any) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _minimal_report(findings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "tool": {"name": "modelgate", "version": "0.2.0", "mode": "static-read-only"},
        "repo": {"id": "org/ambiguous-model", "type": "model", "revision": "rev-p64"},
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
        "findings": findings or [],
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


def test_negative_rejects_rmm_sentinel_schema_as_modelgate_report(tmp_path: Path) -> None:
    """Confirm fail-closed schema boundary: RMM-Sentinel JSON is rejected as ModelGate."""
    rmm_payload = {
        "schema": "rmm-sentinel-report/1",
        "host": "WORKSTATION-01",
        "inventory": [],
        "signals": [],
    }
    p = _write_json(tmp_path / "rmm.json", rmm_payload)
    with pytest.raises(ModelGateIngestError):
        ingest_modelgate_snapshot(p)


def test_negative_rejects_malformed_json_sbom(tmp_path: Path) -> None:
    p = tmp_path / "broken.cdx.json"
    p.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(SbomError):
        read_bounded_sbom_json(p)


def test_ambiguous_cyclonedx_missing_metadata_component_and_unknown_type(tmp_path: Path) -> None:
    """Incomplete CycloneDX without metadata.component parses safely."""
    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {"type": "file", "name": "weights.safetensors"},
            {"type": "library", "name": "helper-lib", "version": "1.2.3"},
        ],
    }
    p = _write_json(tmp_path / "ambiguous.cdx.json", cdx)
    out = tmp_path / "inv.json"
    inv = build_sbom_inventory(p, out)
    assert inv["component_count"] == 2
    components = inv["components"]
    assert isinstance(components, (list, tuple))
    assert len(components) == 2


def test_ambiguous_deeply_nested_cyclonedx_fails_closed(tmp_path: Path) -> None:
    """Deeply nested CycloneDX components (>8 levels) fail closed with SbomError."""
    node: dict[str, Any] = {"type": "library", "name": "leaf", "version": "1.0.0"}
    for i in range(40):
        node = {"type": "library", "name": f"layer-{i}", "version": "1.0.0", "components": [node]}
    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [node],
    }
    p = _write_json(tmp_path / "deep.cdx.json", cdx)
    report_p = _write_json(tmp_path / "report.json", _minimal_report())
    with pytest.raises(SbomError):
        ingest_modelgate_snapshot(report_p, sbom_path=p)
