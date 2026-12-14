from __future__ import annotations

import json
import time
from pathlib import Path
from typing import cast

import pytest

from aethelgard.cli import C_SCRM_ERROR_EXIT_CODE
from aethelgard.cli import main as cli_main
from aethelgard.sbom import SBOM_INVENTORY_TYPE, SBOM_SCHEMA_VERSION, SbomError
from aethelgard.sbom_diff import compare_sbom_inventories
from aethelgard.sbom_policy import (
    SBOM_POLICY_CONFIG_SCHEMA_VERSION,
    SBOM_POLICY_JSON_NAME,
    SBOM_POLICY_MD_NAME,
    SBOM_POLICY_SCHEMA,
    SbomDiffPolicy,
    SpdxExpressionError,
    canonicalize_purl,
    evaluate_sbom_diff_policy,
    evaluate_spdx_expression,
    load_sbom_policy,
    parse_spdx_expression,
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
    assert res["schema_version"] == SBOM_POLICY_CONFIG_SCHEMA_VERSION
    assert res["decision"] == "allow"
    assert res["violation_count"] == 0
    prov = cast(dict[str, object], res["provenance"])
    assert prov["deterministic"] is True
    assert prov["offline"] is True
    assert len(str(prov["policy_sha256"])) == 64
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
                "schema_version": "1.0",
                "metadata": {"name": "release-gate", "owner": "secops"},
                "forbid_same_version_checksum_change": True,
                "forbid_removed_licenses": True,
                "denied_licenses": ["GPL-3.0-only"],
                "denied_purls": ["pkg:pypi/banned"],
                "max_new_gaps": 2,
                "max_added_components": 10,
                "severity_overrides": {"SBOM-POL-006": "medium"},
            }
        ),
        encoding="utf-8",
    )
    pol = load_sbom_policy(good)
    assert pol.schema_version == "1.0"
    assert pol.denied_licenses == ("GPL-3.0-only",)
    assert pol.max_new_gaps == 2
    assert pol.severity_overrides == (("SBOM-POL-006", "medium"),)

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"max_new_gaps": -1}), encoding="utf-8")
    with pytest.raises(SbomError, match=r"\$\.max_new_gaps"):
        load_sbom_policy(bad)

    typo = tmp_path / "typo.json"
    typo.write_text(json.dumps({"deny_licenses": ["GPL-3.0-only"]}), encoding="utf-8")
    with pytest.raises(SbomError, match=r"unknown SBOM policy key.*?\$\.deny_licenses"):
        load_sbom_policy(typo)

    bad_nested = tmp_path / "bad_nested.json"
    bad_nested.write_text(json.dumps({"metadata": {"unknown_field": "x"}}), encoding="utf-8")
    with pytest.raises(SbomError, match=r"\$\.metadata\.unknown_field"):
        load_sbom_policy(bad_nested)

    bad_ver = tmp_path / "bad_ver.json"
    bad_ver.write_text(json.dumps({"schema_version": "2.0"}), encoding="utf-8")
    with pytest.raises(SbomError, match=r"\$\.schema_version"):
        load_sbom_policy(bad_ver)

    bad_item = tmp_path / "bad_item.json"
    bad_item.write_text(json.dumps({"denied_licenses": ["MIT", ""]}), encoding="utf-8")
    with pytest.raises(SbomError, match=r"\$\.denied_licenses\[1\]"):
        load_sbom_policy(bad_item)


def test_policy_conflict_detection() -> None:
    with pytest.raises(SbomError, match="policy conflict: license"):
        SbomDiffPolicy(allowed_licenses=("MIT",), denied_licenses=("mit",))

    with pytest.raises(SbomError, match="policy conflict: PURL"):
        SbomDiffPolicy(
            allowed_purls=("pkg:PyPI/My_Pkg?vcs=1",),
            denied_purls=("pkg:pypi/my-pkg",),
        )

    with pytest.raises(SbomError, match="contradicted by denied PURL rule"):
        SbomDiffPolicy(
            allowed_purls=("pkg:npm/@untrusted/safe-pkg",),
            denied_purls=("pkg:npm/@untrusted/",),
        )

    with pytest.raises(SbomError, match=r"\$\.severity_overrides\.SBOM-POL-999"):
        SbomDiffPolicy(severity_overrides=(("SBOM-POL-999", "high"),))

    with pytest.raises(SbomError, match=r"\$\.severity_overrides\.SBOM-POL-006"):
        SbomDiffPolicy(severity_overrides=(("SBOM-POL-006", "urgent"),))

    with pytest.raises(SbomError, match=r"\$\.denied_licenses\[0\]"):
        SbomDiffPolicy(denied_licenses=("MIT OR GPL-3.0-only",))


def test_spdx_boolean_expression_parsing_and_evaluation() -> None:
    denied = frozenset({"gpl-3.0-only", "agpl-3.0-only"})

    ok_or, _ = evaluate_spdx_expression(
        parse_spdx_expression("MIT OR GPL-3.0-only"),
        denied_licenses=denied,
    )
    assert ok_or is True

    ok_and, reasons_and = evaluate_spdx_expression(
        parse_spdx_expression("MIT AND GPL-3.0-only"),
        denied_licenses=denied,
    )
    assert ok_and is False
    assert "denied:GPL-3.0-only" in reasons_and

    ok_both_denied, reasons_both = evaluate_spdx_expression(
        parse_spdx_expression("GPL-3.0-only OR AGPL-3.0-only"),
        denied_licenses=denied,
    )
    assert ok_both_denied is False
    assert set(reasons_both) == {"denied:GPL-3.0-only", "denied:AGPL-3.0-only"}

    ok_nested, _ = evaluate_spdx_expression(
        parse_spdx_expression("(MIT OR GPL-3.0-only) AND Apache-2.0"),
        denied_licenses=denied,
    )
    assert ok_nested is True

    ok_with_allowed, _ = evaluate_spdx_expression(
        parse_spdx_expression("GPL-2.0-only WITH Classpath-exception-2.0"),
        denied_licenses=denied,
        allowed_licenses=frozenset({"gpl-2.0-only with classpath-exception-2.0"}),
    )
    assert ok_with_allowed is True

    ok_with_denied_base, _ = evaluate_spdx_expression(
        parse_spdx_expression("GPL-2.0-only WITH Classpath-exception-2.0"),
        denied_licenses=frozenset({"gpl-2.0-only"}),
    )
    assert ok_with_denied_base is False

    for bad_expr in ("", "MIT XOR Apache-2.0", "(MIT OR Apache-2.0", "MIT AND", "MIT WITH", "()"):
        with pytest.raises(SpdxExpressionError):
            parse_spdx_expression(bad_expr)


def test_policy_evaluates_spdx_expressions_and_fails_closed_on_malformed() -> None:
    base = _inv("base", [])
    curr = _inv(
        "curr",
        [
            _comp("c1", "dual-ok", "1.0.0", "pkg:pypi/dual-ok@1.0.0", ["MIT OR GPL-3.0-only"]),
            _comp("c2", "conj-bad", "1.0.0", "pkg:pypi/conj-bad@1.0.0", ["MIT AND GPL-3.0-only"]),
            _comp("c3", "syntax-bad", "1.0.0", "pkg:pypi/syntax-bad@1.0.0", ["(MIT OR Apache-2.0"]),
        ],
    )
    diff = compare_sbom_inventories(base, curr)
    res = evaluate_sbom_diff_policy(diff, SbomDiffPolicy(denied_licenses=("GPL-3.0-only",)))
    assert res["decision"] == "deny"
    violations = cast(list[dict[str, str]], res["violations"])
    by_comp = {v["component"]: v["rule_id"] for v in violations}
    assert "dual-ok@1.0.0" not in by_comp
    assert by_comp["conj-bad@1.0.0"] == "SBOM-POL-002"
    assert by_comp["syntax-bad@1.0.0"] == "SBOM-POL-007"


def test_policy_allowed_licenses_emits_sbom_pol_008() -> None:
    base = _inv("base", [])
    curr = _inv(
        "curr",
        [
            _comp("c1", "ok-pkg", "1.0.0", "pkg:pypi/ok-pkg@1.0.0", ["MIT OR BSD-3-Clause"]),
            _comp("c2", "unapproved", "1.0.0", "pkg:pypi/unapproved@1.0.0", ["MPL-2.0"]),
        ],
    )
    diff = compare_sbom_inventories(base, curr)
    res = evaluate_sbom_diff_policy(diff, SbomDiffPolicy(allowed_licenses=("MIT",)))
    assert res["decision"] == "deny"
    violations = cast(list[dict[str, str]], res["violations"])
    assert len(violations) == 1
    assert violations[0]["rule_id"] == "SBOM-POL-008"
    assert violations[0]["component"] == "unapproved@1.0.0"


def test_canonical_purl_normalization_and_boundary_matching() -> None:
    assert (
        canonicalize_purl("pkg:PyPI/My_Pkg.Name@1.0.0?vcs_url=https://example.com#sub/path")
        == "pkg:pypi/my-pkg-name@1.0.0"
    )
    assert (
        canonicalize_purl("pkg:NPM/%40Untrusted/Evil-Pkg@0.1.0?arch=x64")
        == "pkg:npm/@untrusted/evil-pkg@0.1.0"
    )

    base = _inv("base", [])
    curr = _inv(
        "curr",
        [
            _comp("c1", "evil-twin", "1.0.0", "pkg:npm/evil-twin@1.0.0"),
            _comp("c2", "bad|pkg", "1.0.0", "pkg:NPM/Evil@1.0.0?arch=x64#dist"),
            _comp("c3", "scoped", "0.1.0", "pkg:npm/%40Untrusted/mod@0.1.0"),
        ],
    )
    diff = compare_sbom_inventories(base, curr)
    res = evaluate_sbom_diff_policy(
        diff,
        SbomDiffPolicy(denied_purls=("pkg:npm/evil", "pkg:npm/@untrusted/")),
    )
    violations = cast(list[dict[str, str]], res["violations"])
    comps = [v["component"] for v in violations]
    assert comps == ["bad|pkg@1.0.0", "scoped@0.1.0"]
    md = render_sbom_policy_markdown(res)
    assert "bad\\|pkg@1.0.0" in md


def test_deterministic_evaluation_and_provenance_digest() -> None:
    base = _inv("base", [])
    curr = _inv(
        "curr",
        [
            _comp("c2", "zeta", "1.0.0", "pkg:pypi/zeta@1.0.0", ["GPL-3.0-only"]),
            _comp("c1", "alpha", "1.0.0", "pkg:pypi/alpha@1.0.0", ["GPL-3.0-only"]),
        ],
    )
    diff = compare_sbom_inventories(base, curr)
    policy = SbomDiffPolicy(
        denied_licenses=("GPL-3.0-only",),
        severity_overrides=(("SBOM-POL-002", "critical"),),
    )
    eval_a = evaluate_sbom_diff_policy(diff, policy)
    eval_b = evaluate_sbom_diff_policy(diff, policy)
    assert json.dumps(eval_a, sort_keys=True) == json.dumps(eval_b, sort_keys=True)
    assert render_sbom_policy_markdown(eval_a) == render_sbom_policy_markdown(eval_b)
    violations = cast(list[dict[str, str]], eval_a["violations"])
    assert [v["component"] for v in violations] == ["alpha@1.0.0", "zeta@1.0.0"]
    assert all(v["severity"] == "critical" for v in violations)


def test_cli_sbom_policy_check_allow_deny_and_fail_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_path = tmp_path / "base.json"
    curr_ok_path = tmp_path / "curr_ok.json"
    curr_bad_path = tmp_path / "curr_bad.json"
    policy_path = tmp_path / "policy.json"
    bad_policy_path = tmp_path / "bad_policy.json"

    base_path.write_text(
        json.dumps(_inv("base", [_comp("c1", "httpx", "0.27.0", "pkg:pypi/httpx@0.27.0")])),
        encoding="utf-8",
    )
    curr_ok_path.write_text(
        json.dumps(
            _inv(
                "curr-ok",
                [_comp("c1", "httpx", "0.28.0", "pkg:pypi/httpx@0.28.0", sha256="b" * 64)],
            )
        ),
        encoding="utf-8",
    )
    curr_bad_path.write_text(
        json.dumps(
            _inv(
                "curr-bad",
                [
                    _comp("c1", "httpx", "0.28.0", "pkg:pypi/httpx@0.28.0", sha256="b" * 64),
                    _comp(
                        "c2",
                        "gpl-lib",
                        "1.0.0",
                        "pkg:pypi/gpl-lib@1.0.0",
                        ["MIT AND GPL-3.0-only"],
                    ),
                ],
            )
        ),
        encoding="utf-8",
    )
    policy_path.write_text(
        json.dumps({"schema_version": "1.0", "denied_licenses": ["GPL-3.0-only"]}),
        encoding="utf-8",
    )
    bad_policy_path.write_text(json.dumps({"unknown_key": True}), encoding="utf-8")

    out_dir = tmp_path / "out"
    rc_allow = cli_main(
        [
            "sbom",
            "policy-check",
            "--base",
            str(base_path),
            "--current",
            str(curr_ok_path),
            "--policy",
            str(policy_path),
            "--out",
            str(out_dir),
        ]
    )
    assert rc_allow == 0
    assert (out_dir / SBOM_POLICY_JSON_NAME).is_file()
    assert (out_dir / SBOM_POLICY_MD_NAME).is_file()
    written = json.loads((out_dir / SBOM_POLICY_JSON_NAME).read_text(encoding="utf-8"))
    assert written["decision"] == "allow"

    rc_deny = cli_main(
        [
            "sbom",
            "policy-check",
            "--base",
            str(base_path),
            "--current",
            str(curr_bad_path),
            "--policy",
            str(policy_path),
            "--format",
            "markdown",
        ]
    )
    captured = capsys.readouterr()
    assert rc_deny == 1
    assert "Decision: **DENY**" in captured.out
    assert "SBOM-POL-002" in captured.out

    rc_err = cli_main(
        [
            "sbom",
            "policy-check",
            "--base",
            str(base_path),
            "--current",
            str(curr_ok_path),
            "--policy",
            str(bad_policy_path),
        ]
    )
    assert rc_err == C_SCRM_ERROR_EXIT_CODE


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


def test_qa_regression_percent_encoded_purl_and_with_license_conflict() -> None:
    # QA Finding 1: percent-encoded PURL segments must not bypass denied_purls
    assert canonicalize_purl("pkg:npm/%65vil/pkg@1.0.0") == "pkg:npm/evil/pkg@1.0.0"
    base = _inv("base", [])
    curr = _inv(
        "curr",
        [_comp("c1", "pkg", "1.0.0", "pkg:npm/%65vil/pkg@1.0.0", ["MIT"])],
    )
    diff = compare_sbom_inventories(base, curr)
    res = evaluate_sbom_diff_policy(diff, SbomDiffPolicy(denied_purls=("pkg:npm/evil",)))
    assert res["decision"] == "deny"
    violations = cast(list[dict[str, str]], res["violations"])
    assert any(v["rule_id"] == "SBOM-POL-003" for v in violations)

    # QA Finding 2: allowed WITH-exception license contradicted by denied base license
    with pytest.raises(SbomError, match="contradicted by denied base license"):
        evaluate_sbom_diff_policy(
            diff,
            SbomDiffPolicy(
                denied_licenses=("GPL-2.0-only",),
                allowed_licenses=("GPL-2.0-only WITH Classpath-exception-2.0",),
            ),
        )
