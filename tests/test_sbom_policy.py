from __future__ import annotations

import json
import time
from pathlib import Path
from typing import cast

import pytest

from aethelgard.sbom import SBOM_INVENTORY_TYPE, SBOM_SCHEMA_VERSION, SbomError
from aethelgard.sbom_diff import compare_sbom_inventories
from aethelgard.sbom_policy import (
    SBOM_POLICY_SCHEMA,
    SbomDiffPolicy,
    evaluate_sbom_diff_policy,
    load_sbom_policy,
    render_sbom_policy_markdown,
)


def _inv(label: str, components: list[dict[str, object]]) -> dict[str, object]:
    return {
        "schema_version": SBOM_SCHEMA_VERSION,
        "inventory_type": SBOM_INVENTORY_TYPE,
        "inventory_id": f"inv-{label}",
        "source_label": label,
        "sbom_sha256": "0" * 64,
        "component_count": len(components),
        "components": components,
    }


def _comp(
    cid: str,
    name: str,
    version: str,
    purl: str,
    licenses: list[str] | None = None,
    sha256: str = "a" * 64,
) -> dict[str, object]:
    return {
        "component_id": cid,
        "name": name,
        "version": version,
        "purl": purl,
        "licenses": licenses if licenses is not None else ["MIT"],
        "hashes": [{"alg": "SHA-256", "content": sha256}] if sha256 else [],
    }


def test_policy_allows_clean_upgrade() -> None:
    base = _inv("base", [_comp("c1", "httpx", "0.27.0", "pkg:pypi/httpx@0.27.0")])
    curr = _inv("curr", [_comp("c1", "httpx", "0.28.0", "pkg:pypi/httpx@0.28.0", sha256="b" * 64)])
    diff = compare_sbom_inventories(base, curr)
    res = evaluate_sbom_diff_policy(
        diff,
        SbomDiffPolicy(denied_licenses=("GPL-3.0-only",), max_new_gaps=0),
    )
    assert res["schema"] == SBOM_POLICY_SCHEMA
    assert res["decision"] == "allow"
    assert res["violation_count"] == 0
    assert "ALLOW" in render_sbom_policy_markdown(res)


def test_policy_denies_same_version_checksum_tampering_and_denied_license_and_purl() -> None:
    base = _inv(
        "base",
        [
            _comp("c1", "requests", "2.32.3", "pkg:pypi/requests@2.32.3", ["Apache-2.0"], "a" * 64),
            _comp("c2", "libfoo", "1.0.0", "pkg:pypi/libfoo@1.0.0", ["MIT"], "c" * 64),
        ],
    )
    curr = _inv(
        "curr",
        [
            _comp("c1", "requests", "2.32.3", "pkg:pypi/requests@2.32.3", ["Apache-2.0"], "f" * 64),
            _comp("c2", "libfoo", "1.0.0", "pkg:pypi/libfoo@1.0.0", ["GPL-3.0-only"], "c" * 64),
            _comp(
                "c3",
                "evil-pkg",
                "0.1.0",
                "pkg:npm/@untrusted/evil-pkg@0.1.0",
                ["AGPL-3.0-only"],
                "",
            ),
        ],
    )
    diff = compare_sbom_inventories(base, curr)
    policy = SbomDiffPolicy(
        forbid_same_version_checksum_change=True,
        forbid_removed_licenses=True,
        denied_licenses=("gpl-3.0-only", "AGPL-3.0-only"),
        denied_purls=("pkg:npm/@untrusted/",),
        max_new_gaps=0,
        max_added_components=0,
    )
    res = evaluate_sbom_diff_policy(diff, policy)
    assert res["decision"] == "deny"
    violations = cast(list[dict[str, str]], res["violations"])
    rule_ids = [v["rule_id"] for v in violations]
    assert rule_ids[0] == "SBOM-POL-001"  # critical sorted first
    assert set(rule_ids) == {
        "SBOM-POL-001",
        "SBOM-POL-002",
        "SBOM-POL-003",
        "SBOM-POL-004",
        "SBOM-POL-005",
        "SBOM-POL-006",
    }
    md = render_sbom_policy_markdown(res)
    assert "DENY" in md
    assert "SBOM-POL-001" in md


def test_load_sbom_policy_valid_and_fail_closed(tmp_path: Path) -> None:
    good = tmp_path / "policy.json"
    good.write_text(
        json.dumps(
            {
                "forbid_same_version_checksum_change": True,
                "forbid_removed_licenses": True,
                "denied_licenses": ["GPL-3.0-only"],
                "denied_purls": ["pkg:pypi/banned"],
                "max_new_gaps": 2,
                "max_added_components": 10,
            }
        ),
        encoding="utf-8",
    )
    pol = load_sbom_policy(good)
    assert pol.denied_licenses == ("GPL-3.0-only",)
    assert pol.max_new_gaps == 2

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"max_new_gaps": -1}), encoding="utf-8")
    with pytest.raises(SbomError):
        load_sbom_policy(bad)

    typo = tmp_path / "typo.json"
    typo.write_text(json.dumps({"deny_licenses": ["GPL-3.0-only"]}), encoding="utf-8")
    with pytest.raises(SbomError, match="unknown SBOM policy key"):
        load_sbom_policy(typo)


def test_denied_purl_respects_boundary_and_markdown_escapes_pipes() -> None:
    base = _inv("base", [])
    curr = _inv(
        "curr",
        [
            _comp("c1", "evil-twin", "1.0.0", "pkg:npm/evil-twin@1.0.0"),
            _comp("c2", "bad|pkg", "1.0.0", "pkg:npm/evil@1.0.0"),
        ],
    )
    diff = compare_sbom_inventories(base, curr)
    res = evaluate_sbom_diff_policy(diff, SbomDiffPolicy(denied_purls=("pkg:npm/evil",)))
    violations = cast(list[dict[str, str]], res["violations"])
    assert len(violations) == 1
    assert violations[0]["component"] == "bad|pkg@1.0.0"
    md = render_sbom_policy_markdown(res)
    assert "bad\\|pkg@1.0.0" in md


def test_large_sbom_diff_and_policy_scaling_2000_components() -> None:
    base_comps = [
        _comp(f"c{i}", f"pkg-{i}", "1.0.0", f"pkg:pypi/pkg-{i}@1.0.0")
        for i in range(2000)
    ]
    curr_comps = [
        _comp(
            f"c{i}",
            f"pkg-{i}",
            "1.0.1" if i % 20 == 0 else "1.0.0",
            f"pkg:pypi/pkg-{i}@{'1.0.1' if i % 20 == 0 else '1.0.0'}",
        )
        for i in range(2000)
    ]
    t0 = time.perf_counter()
    diff = compare_sbom_inventories(_inv("b2k", base_comps), _inv("c2k", curr_comps))
    res = evaluate_sbom_diff_policy(diff, SbomDiffPolicy(denied_licenses=("GPL-3.0-only",)))
    elapsed_ms = (time.perf_counter() - t0) * 1000
    assert res["decision"] == "allow"
    assert elapsed_ms < 5000.0, f"expected 2000-component diff+policy < 5s, got {elapsed_ms:.1f}ms"
