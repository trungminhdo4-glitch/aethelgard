"""Tests for deterministic release-to-release CycloneDX SBOM diffing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest

from aethelgard.cli import C_SCRM_ERROR_EXIT_CODE, main
from aethelgard.sbom import SbomError
from aethelgard.sbom_diff import (
    SBOM_DIFF_DISCLAIMER,
    SBOM_DIFF_JSON_NAME,
    SBOM_DIFF_MD_NAME,
    SBOM_DIFF_SCHEMA,
    compare_sbom_inventories,
    render_sbom_diff_markdown,
    run_sbom_diff,
)
from aethelgard.triage import REPORT_JSON_NAME
from aethelgard.triage_diff import DIFF_JSON_NAME, DIFF_MD_NAME


def _cyclonedx_payload(components: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "name": "AethelGard Synthetic Service",
                "type": "application",
                "version": "1.0.0",
            }
        },
        "components": components,
    }


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def _sample_v1_cyclonedx() -> dict[str, Any]:
    return _cyclonedx_payload(
        [
            {
                "bom-ref": "comp-core",
                "name": "core-lib",
                "version": "1.0.0",
                "purl": "pkg:pypi/core-lib@1.0.0",
                "licenses": [{"license": {"id": "MIT"}}],
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": "1" * 64,
                    }
                ],
            },
            {
                "bom-ref": "comp-scoped",
                "name": "@acme/ui-kit",
                "version": "2.1.0",
                "purl": "pkg:npm/@acme/ui-kit@2.1.0",
                "licenses": [
                    {"license": {"id": "Apache-2.0"}},
                    {"license": {"id": "MIT"}},
                ],
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": "2" * 64,
                    }
                ],
            },
            {
                "bom-ref": "comp-legacy",
                "name": "legacy-xml",
                "version": "0.9.0",
                "purl": "pkg:generic/legacy-xml@0.9.0",
                "licenses": [{"license": {"id": "BSD-3-Clause"}}],
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": "3" * 64,
                    }
                ],
            },
            {
                "bom-ref": "comp-gaps",
                "name": "telemetry-agent",
                "version": "3.0.0",
                "purl": "pkg:generic/telemetry-agent@3.0.0",
                "licenses": [{"license": {"id": "MIT"}}],
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": "4" * 64,
                    }
                ],
            },
        ]
    )


def _sample_v2_cyclonedx() -> dict[str, Any]:
    return _cyclonedx_payload(
        [
            # Unchanged component
            {
                "bom-ref": "comp-core",
                "name": "core-lib",
                "version": "1.0.0",
                "purl": "pkg:pypi/core-lib@1.0.0",
                "licenses": [{"license": {"id": "MIT"}}],
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": "1" * 64,
                    }
                ],
            },
            # Version upgraded + MIT license removed
            {
                "bom-ref": "comp-scoped",
                "name": "@acme/ui-kit",
                "version": "2.2.0",
                "purl": "pkg:npm/@acme/ui-kit@2.2.0",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": "5" * 64,
                    }
                ],
            },
            # PURL and version dropped on existing component (reconciled by name -> new gaps!)
            {
                "bom-ref": "comp-gaps",
                "name": "telemetry-agent",
                "licenses": [{"license": {"id": "MIT"}}],
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": "4" * 64,
                    }
                ],
            },
            # Newly added component missing license and checksum
            {
                "bom-ref": "comp-new",
                "name": "crypto-helper",
                "version": "0.4.1",
                "purl": "pkg:pypi/crypto-helper@0.4.1",
            },
        ]
    )


def test_run_sbom_diff_reports_changes_and_metadata_gap_deltas(tmp_path: Path) -> None:
    base_file = _write_json(tmp_path / "sbom_v1.json", _sample_v1_cyclonedx())
    curr_file = _write_json(tmp_path / "sbom_v2.json", _sample_v2_cyclonedx())
    out_dir = tmp_path / "diff_out"

    diff = run_sbom_diff(base_file, curr_file, out_dir)
    assert diff["schema"] == SBOM_DIFF_SCHEMA
    assert diff["disclaimer"] == SBOM_DIFF_DISCLAIMER

    summary = cast(dict[str, Any], diff["summary"])
    assert summary["base_component_count"] == 4
    assert summary["current_component_count"] == 4
    assert summary["component_count_delta"] == 0
    assert summary["added_count"] == 1
    assert summary["removed_count"] == 1
    assert summary["version_changed_count"] == 2  # @acme/ui-kit + telemetry-agent (3.0.0 -> "")
    assert summary["license_changed_count"] == 1
    assert summary["unchanged_count"] == 1
    assert summary["removed_license_count"] == 1
    assert summary["has_removed_licenses"] is True
    assert summary["has_new_gaps"] is True

    added = cast(list[dict[str, Any]], diff["added"])
    assert len(added) == 1
    assert added[0]["name"] == "crypto-helper"
    assert added[0]["version"] == "0.4.1"
    assert added[0]["purl"] == "pkg:pypi/crypto-helper@0.4.1"

    removed = cast(list[dict[str, Any]], diff["removed"])
    assert len(removed) == 1
    assert removed[0]["name"] == "legacy-xml"

    version_changed = cast(list[dict[str, Any]], diff["version_changed"])
    vc_by_name = {item["name"]: item for item in version_changed}
    assert vc_by_name["@acme/ui-kit"]["base_version"] == "2.1.0"
    assert vc_by_name["@acme/ui-kit"]["current_version"] == "2.2.0"
    assert vc_by_name["telemetry-agent"]["base_version"] == "3.0.0"
    assert vc_by_name["telemetry-agent"]["current_version"] == ""

    license_changed = cast(list[dict[str, Any]], diff["license_changed"])
    assert len(license_changed) == 1
    assert license_changed[0]["name"] == "@acme/ui-kit"
    assert license_changed[0]["base_licenses"] == ["Apache-2.0", "MIT"]
    assert license_changed[0]["current_licenses"] == ["Apache-2.0"]
    assert license_changed[0]["removed_licenses"] == ["MIT"]

    metadata_gaps = cast(dict[str, Any], diff["metadata_gaps"])
    new_gaps = cast(list[dict[str, str]], metadata_gaps["new_gaps"])
    gap_pairs = {(g["component_name"], g["gap_type"], g["source"]) for g in new_gaps}
    assert ("telemetry-agent", "missing_version", "existing_component") in gap_pairs
    assert ("telemetry-agent", "unknown_package_id", "existing_component") in gap_pairs
    assert ("crypto-helper", "missing_license", "added_component") in gap_pairs
    assert ("crypto-helper", "missing_checksum", "added_component") in gap_pairs

    json_path = out_dir / SBOM_DIFF_JSON_NAME
    md_path = out_dir / SBOM_DIFF_MD_NAME
    assert json_path.exists()
    assert md_path.exists()

    md_text = md_path.read_text(encoding="utf-8")
    assert "not a certification" in md_text
    assert "crypto-helper" in md_text
    assert "legacy-xml" in md_text
    assert "@acme/ui-kit" in md_text
    assert "telemetry-agent" in md_text

    # Determinism check: second run produces identical JSON and Markdown
    diff_again = run_sbom_diff(base_file, curr_file)
    assert json.dumps(diff, sort_keys=True) == json.dumps(diff_again, sort_keys=True)
    assert render_sbom_diff_markdown(diff) == md_text


def test_cli_sbom_diff_flags_and_stdout_mode(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_file = _write_json(tmp_path / "base.json", _sample_v1_cyclonedx())
    curr_file = _write_json(tmp_path / "curr.json", _sample_v2_cyclonedx())

    # Without --out: prints deterministic JSON to stdout and returns 0 when no fail flags set
    rc_stdout = main(["sbom", "diff", "--base", str(base_file), "--current", str(curr_file)])
    assert rc_stdout == 0
    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert parsed["schema"] == SBOM_DIFF_SCHEMA
    assert parsed["summary"]["has_removed_licenses"] is True

    # --fail-on-removed-license triggers exit code 1
    rc_lic = main(
        [
            "sbom",
            "diff",
            "--base",
            str(base_file),
            "--current",
            str(curr_file),
            "--fail-on-removed-license",
        ]
    )
    assert rc_lic == 1

    # --fail-on-new-gaps triggers exit code 1
    rc_gaps = main(
        [
            "sbom",
            "diff",
            "--base",
            str(base_file),
            "--current",
            str(curr_file),
            "--fail-on-new-gaps",
        ]
    )
    assert rc_gaps == 1

    # Identical SBOMs pass both gates with exit code 0
    rc_clean = main(
        [
            "sbom",
            "diff",
            "--base",
            str(base_file),
            "--current",
            str(base_file),
            "--fail-on-removed-license",
            "--fail-on-new-gaps",
        ]
    )
    assert rc_clean == 0


def test_sbom_diff_rejects_spdx_and_malformed_inputs(tmp_path: Path) -> None:
    spdx_file = _write_json(
        tmp_path / "spdx.json",
        {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT"},
    )
    valid_file = _write_json(tmp_path / "valid.json", _sample_v1_cyclonedx())

    with pytest.raises(SbomError, match="SPDX"):
        run_sbom_diff(spdx_file, valid_file)

    rc = main(["sbom", "diff", "--base", str(spdx_file), "--current", str(valid_file)])
    assert rc == C_SCRM_ERROR_EXIT_CODE


def test_compare_sbom_inventories_resolves_gaps_and_tracks_duplicates() -> None:
    base_inv: dict[str, object] = {
        "inventory_id": "inv-base",
        "source_label": "v1.json",
        "sbom_sha256": "a" * 64,
        "components": [
            {
                "component_id": "SBOM-C-1",
                "name": "pkg-a",
                "version": "",
                "purl": "",
                "licenses": [],
                "hashes": [],
            },
        ],
    }
    curr_inv: dict[str, object] = {
        "inventory_id": "inv-curr",
        "source_label": "v2.json",
        "sbom_sha256": "b" * 64,
        "components": [
            {
                "component_id": "SBOM-C-2",
                "name": "pkg-a",
                "version": "1.2.3",
                "purl": "pkg:pypi/pkg-a@1.2.3",
                "licenses": ["MIT"],
                "hashes": [{"alg": "SHA-256", "content": "9" * 64}],
            },
            {
                "component_id": "SBOM-C-3",
                "name": "dup-lib",
                "version": "1.0.0",
                "purl": "pkg:pypi/dup-lib@1.0.0",
                "licenses": ["MIT"],
                "hashes": [{"alg": "SHA-256", "content": "8" * 64}],
            },
            {
                "component_id": "SBOM-C-4",
                "name": "dup-lib",
                "version": "1.0.0",
                "purl": "pkg:pypi/dup-lib@1.0.0",
                "licenses": ["MIT"],
                "hashes": [{"alg": "SHA-256", "content": "8" * 64}],
            },
        ],
    }

    diff = compare_sbom_inventories(base_inv, curr_inv)
    gaps = cast(dict[str, Any], diff["metadata_gaps"])
    resolved_types = {g["gap_type"] for g in gaps["resolved_gaps"]}
    assert resolved_types == {
        "missing_checksum",
        "missing_license",
        "missing_version",
        "unknown_package_id",
    }
    new_types = {g["gap_type"] for g in gaps["new_gaps"]}
    assert new_types == {"duplicate_component"}
    assert gaps["counts"]["duplicate_component"]["delta"] == 2


def test_e2e_sbom_ingest_to_sbom_diff_and_triage_diff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end demo: sbom ingest -> sbom diff + triage -> triage-diff on synthetic fixtures."""
    monkeypatch.chdir(tmp_path)

    # 1. Create synthetic CycloneDX v1 & v2 SBOMs
    raw_v1 = _write_json(tmp_path / "inputs" / "release_v1.cdx.json", _sample_v1_cyclonedx())
    raw_v2 = _write_json(tmp_path / "inputs" / "release_v2.cdx.json", _sample_v2_cyclonedx())

    # 2. Run `aethelgard sbom ingest` on both releases
    inv_v1 = tmp_path / "out" / "inv_v1.json"
    inv_v2 = tmp_path / "out" / "inv_v2.json"
    assert main(["sbom", "ingest", "--input", str(raw_v1), "--out", str(inv_v1)]) == 0
    assert main(["sbom", "ingest", "--input", str(raw_v2), "--out", str(inv_v2)]) == 0
    assert inv_v1.exists() and inv_v2.exists()

    # 3. Run `aethelgard sbom diff` on the ingested inventories
    sbom_diff_dir = tmp_path / "out" / "sbom-delta"
    rc_sbom = main(
        [
            "sbom",
            "diff",
            "--base",
            str(inv_v1),
            "--current",
            str(inv_v2),
            "--out",
            str(sbom_diff_dir),
        ]
    )
    assert rc_sbom == 0
    sbom_diff_data = json.loads((sbom_diff_dir / SBOM_DIFF_JSON_NAME).read_text(encoding="utf-8"))
    sbom_diff_md = (sbom_diff_dir / SBOM_DIFF_MD_NAME).read_text(encoding="utf-8")
    assert sbom_diff_data["summary"]["added_count"] == 1
    assert sbom_diff_data["summary"]["removed_count"] == 1
    assert sbom_diff_data["summary"]["has_removed_licenses"] is True
    assert sbom_diff_data["summary"]["has_new_gaps"] is True
    assert "not a certification" in sbom_diff_md

    # 4. Run `aethelgard triage` on synthetic v1 & v2 policy docs, then `aethelgard triage-diff`
    docs_v1 = tmp_path / "docs_v1"
    docs_v2 = tmp_path / "docs_v2"
    docs_v1.mkdir()
    docs_v2.mkdir()
    (docs_v1 / "policy_v1.md").write_text(
        "# Security Policy v1\n\n"
        "Incident reporting: CSIRT notification is performed within 24 hours of a significant "
        "incident, reviewed quarterly by the CISO.\n",
        encoding="utf-8",
    )
    (docs_v2 / "policy_v2.md").write_text(
        "# Security Policy v2\n\n"
        "Incident reporting: CSIRT notification is performed within 24 hours of a significant "
        "incident, reviewed quarterly by the CISO.\n\n"
        "Business continuity: Daily encrypted backups are restored and tested quarterly under "
        "our disaster recovery runbook (RTO 4 hours, RPO 1 hour).\n\n"
        "Access control: Multi-factor authentication (MFA) and least-privilege RBAC are "
        "enforced for all administrative accounts with quarterly access reviews.\n",
        encoding="utf-8",
    )

    triage_v1_dir = tmp_path / "out" / "triage_v1"
    triage_v2_dir = tmp_path / "out" / "triage_v2"
    main(["triage", "--input", str(docs_v1), "--out", str(triage_v1_dir)])
    main(["triage", "--input", str(docs_v2), "--out", str(triage_v2_dir)])
    assert (triage_v1_dir / REPORT_JSON_NAME).exists()
    assert (triage_v2_dir / REPORT_JSON_NAME).exists()

    triage_diff_dir = tmp_path / "out" / "triage-delta"
    rc_triage_diff = main(
        [
            "triage-diff",
            "--base",
            str(triage_v1_dir / REPORT_JSON_NAME),
            "--current",
            str(triage_v2_dir / REPORT_JSON_NAME),
            "--out",
            str(triage_diff_dir),
            "--fail-on-regression",
        ]
    )
    assert rc_triage_diff == 0
    triage_diff_data = json.loads((triage_diff_dir / DIFF_JSON_NAME).read_text(encoding="utf-8"))
    assert triage_diff_data["summary"]["has_regressions"] is False
    assert triage_diff_data["summary"]["improved_count"] >= 1
    assert (triage_diff_dir / DIFF_MD_NAME).exists()


def _named(name: str, version: str, purl: str) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "name": name,
        "version": version,
        "licenses": [{"license": {"id": "MIT"}}],
        "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
    }
    if purl:
        entry["purl"] = purl
    return entry


def test_sbom_diff_same_name_different_ecosystem_is_not_a_version_change(
    tmp_path: Path,
) -> None:
    """npm 'debug' replaced by pypi 'debug' is a package swap, not a downgrade."""
    base_file = _write_json(
        tmp_path / "base.json",
        _cyclonedx_payload([_named("debug", "4.3.4", "pkg:npm/debug@4.3.4")]),
    )
    curr_file = _write_json(
        tmp_path / "curr.json",
        _cyclonedx_payload([_named("debug", "0.1.0", "pkg:pypi/debug@0.1.0")]),
    )

    diff = run_sbom_diff(base_file, curr_file)
    summary = cast(dict[str, Any], diff["summary"])
    assert summary["version_changed_count"] == 0
    assert summary["removed_count"] == 1
    assert summary["added_count"] == 1
    assert cast(list[dict[str, Any]], diff["removed"])[0]["purl"] == "pkg:npm/debug@4.3.4"
    assert cast(list[dict[str, Any]], diff["added"])[0]["purl"] == "pkg:pypi/debug@0.1.0"


def test_sbom_diff_still_pairs_by_name_when_purl_is_dropped_or_added(
    tmp_path: Path,
) -> None:
    base_file = _write_json(
        tmp_path / "base.json",
        _cyclonedx_payload(
            [
                _named("lost-purl", "1.0.0", "pkg:npm/lost-purl@1.0.0"),
                _named("gained-purl", "2.0.0", ""),
            ]
        ),
    )
    curr_file = _write_json(
        tmp_path / "curr.json",
        _cyclonedx_payload(
            [
                _named("lost-purl", "1.1.0", ""),
                _named("gained-purl", "2.1.0", "pkg:npm/gained-purl@2.1.0"),
            ]
        ),
    )

    diff = run_sbom_diff(base_file, curr_file)
    summary = cast(dict[str, Any], diff["summary"])
    assert summary["removed_count"] == 0
    assert summary["added_count"] == 0
    changed = {
        item["name"]: (item["base_version"], item["current_version"])
        for item in cast(list[dict[str, Any]], diff["version_changed"])
    }
    assert changed == {"gained-purl": ("2.0.0", "2.1.0"), "lost-purl": ("1.0.0", "1.1.0")}


def test_sbom_diff_is_independent_of_component_order(tmp_path: Path) -> None:
    comps_base = [
        _named("debug", "4.3.4", "pkg:npm/debug@4.3.4"),
        _named("left", "1.0.0", "pkg:npm/left@1.0.0"),
    ]
    comps_curr = [
        _named("debug", "0.1.0", "pkg:pypi/debug@0.1.0"),
        _named("left", "1.0.1", "pkg:npm/left@1.0.1"),
    ]
    a = run_sbom_diff(
        _write_json(tmp_path / "a_base.json", _cyclonedx_payload(comps_base)),
        _write_json(tmp_path / "a_curr.json", _cyclonedx_payload(comps_curr)),
    )
    b = run_sbom_diff(
        _write_json(tmp_path / "b_base.json", _cyclonedx_payload(list(reversed(comps_base)))),
        _write_json(tmp_path / "b_curr.json", _cyclonedx_payload(list(reversed(comps_curr)))),
    )
    for key in ("added", "removed", "version_changed", "license_changed", "metadata_gaps"):
        assert json.dumps(a[key], sort_keys=True) == json.dumps(b[key], sort_keys=True), key
    for diff in (a, b):
        changed = cast(list[dict[str, Any]], diff["version_changed"])
        assert [item["name"] for item in changed] == ["left"]
