"""Regression tests: nested CycloneDX components must not be dropped silently."""

from __future__ import annotations

import json
from pathlib import Path
from typing import cast

import pytest

from aethelgard import sbom
from aethelgard.sbom import (
    MAX_COMPONENT_NESTING_DEPTH,
    SbomError,
    build_sbom_findings_report,
    build_sbom_inventory,
)


def _write_nested_fixture(path: Path) -> None:
    _write_document(
        path,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "name": "parent-lib",
                    "version": "2.0.0",
                    "purl": "pkg:pypi/parent-lib@2.0.0",
                    "licenses": [{"license": {"id": "MIT"}}],
                    "hashes": [{"alg": "SHA-256", "content": "b" * 64}],
                    "components": [
                        {
                            "name": "nested-lib",
                            "version": "",
                        }
                    ],
                }
            ],
        },
    )


def _write_document(path: Path, payload: dict[str, object]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def test_nested_components_are_included_in_inventory(tmp_path: Path) -> None:
    sbom_path = tmp_path / "nested.json"
    _write_nested_fixture(sbom_path)

    inventory = build_sbom_inventory(sbom_path)

    components = cast(list[dict[str, object]], inventory["components"])
    names = sorted(str(component["name"]) for component in components)
    assert names == ["nested-lib", "parent-lib"]
    assert inventory["component_count"] == 2


def test_nested_components_produce_metadata_gap_findings(tmp_path: Path) -> None:
    sbom_path = tmp_path / "nested.json"
    _write_nested_fixture(sbom_path)

    report = build_sbom_findings_report(sbom_path)

    findings = cast(list[dict[str, object]], report["findings"])
    finding_types = sorted(
        str(finding["finding_type"])
        for finding in findings
        if str(finding["component_name"]) == "nested-lib"
    )
    assert finding_types == [
        "missing_checksum",
        "missing_license",
        "missing_version",
        "unknown_package_id",
    ]


def test_nesting_deeper_than_limit_is_rejected(tmp_path: Path) -> None:
    node: dict[str, object] = {"name": "leaf-lib", "version": "1.0"}
    for depth in range(MAX_COMPONENT_NESTING_DEPTH + 1):
        node = {"name": "level-%d" % depth, "version": "1.0", "components": [node]}
    sbom_path = tmp_path / "too_deep.json"
    _write_document(
        sbom_path,
        {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [node]},
    )

    with pytest.raises(SbomError, match="nesting depth"):
        build_sbom_inventory(sbom_path)


def test_component_limit_stops_before_reading_excess_children(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sbom, "MAX_COMPONENTS", 2)
    path = tmp_path / "components.json"
    components = [{"name": "parent", "components": [{"name": "child"}]}]
    document: dict[str, object] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": components,
    }
    _write_document(path, document)
    assert build_sbom_inventory(path)["component_count"] == 2

    components.append({"name": "excess", "components": "invalid"})
    _write_document(path, document)
    with pytest.raises(SbomError, match="components exceed maximum count"):
        build_sbom_inventory(path)
