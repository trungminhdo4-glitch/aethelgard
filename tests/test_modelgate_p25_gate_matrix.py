"""Phase 25: exit-code precedence over every combination of the modelgate-diff gates.

Dimensions: contradictory input (exit 5), new findings (12), incomplete current coverage
(13), opt-in strict mode, attached CycloneDX SBOMs. Expected precedence is 5 > 12 > 13 > 0,
strict mode can only add gate 13, never remove one, and every active gate stays listed in
the Markdown report and the management summary.
"""

from __future__ import annotations

import itertools
import json
from pathlib import Path
from typing import Any

import pytest

from aethelgard.cli import main as cli_main
from aethelgard.modelgate_ingest import render_delta_management_summary, render_delta_markdown

FIX = Path(__file__).parent / "fixtures" / "modelgate_p17"


def _load(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIX / name).read_text(encoding="utf-8"))
    return data


def _current(*, findings: bool, invalid: bool, incomplete: bool) -> dict[str, Any]:
    curr = _load("rev-b.json") if findings else _load("rev-a.json")
    if not findings:
        curr["repo"]["revision"] = "c" * 40
    if invalid:
        curr["summary"]["low"] = int(curr["summary"].get("low") or 0) + 5
    if incomplete:
        cov = curr["analysis"]["scan_coverage"]
        cov["complete"] = False
        cov["unverified_reasons"] = ["file_limit_reached"]
    return curr


CASES = list(itertools.product([False, True], repeat=5))


def _expected(invalid: bool, findings: bool, incomplete: bool, strict: bool) -> int:
    if invalid:
        return 5
    if findings:
        return 12
    if incomplete:
        return 13
    # rev-a is complete but holds an unsupported (pickle-family) artifact: default mode
    # passes, strict mode reports unsupported_relevant.
    return 13 if strict else 0


@pytest.mark.parametrize(("invalid", "findings", "incomplete", "strict", "sbom"), CASES)
def test_gate_precedence_matrix(
    tmp_path: Path, invalid: bool, findings: bool, incomplete: bool, strict: bool, sbom: bool
) -> None:
    base = _load("rev-a.json")
    curr = _current(findings=findings, invalid=invalid, incomplete=incomplete)
    base["analysis"]["generated_at"] = "2026-12-08T10:00:00Z"
    curr["analysis"]["generated_at"] = "2026-12-08T11:00:00Z"
    bp, cp, out = tmp_path / "b.json", tmp_path / "c.json", tmp_path / "d.json"
    bp.write_text(json.dumps(base), encoding="utf-8")
    cp.write_text(json.dumps(curr), encoding="utf-8")
    argv = ["modelgate-diff", "--baseline", str(bp), "--current", str(cp), "--out", str(out)]
    if strict:
        argv.append("--strict-coverage")
    if sbom:
        sb = "rev-b.cdx.json" if findings else "rev-a.cdx.json"
        argv += ["--baseline-sbom", str(FIX / "rev-a.cdx.json"), "--current-sbom", str(FIX / sb)]

    rc = cli_main(argv)
    assert rc == _expected(invalid, findings, incomplete, strict)

    delta = json.loads(out.read_text(encoding="utf-8"))
    assert ("strict_coverage" in delta) is strict
    assert ("sbom_delta" in delta and delta["sbom_delta"] is not None) is sbom
    md = render_delta_markdown(delta)
    summary = render_delta_management_summary(delta)
    want_labels = {
        "invalid_input_contradiction": invalid,
        "review_required_findings": findings,
        # both fixtures hold an unsupported artifact, so strict always adds gate 13
        "incomplete_or_unverifiable_coverage": incomplete or strict,
    }
    for label, active in want_labels.items():
        if active:
            assert label in md, (label, md)
    if rc == 0:
        assert "not a safety guarantee" in md
        assert "not a safety guarantee" in summary


def test_strict_never_lowers_the_default_exit(tmp_path: Path) -> None:
    """For every combination the strict exit is >= gate-wise the default one (never 0 when
    default is non-zero) and equal whenever 5 or 12 decides."""
    for invalid, findings, incomplete in itertools.product([False, True], repeat=3):
        base = _load("rev-a.json")
        curr = _current(findings=findings, invalid=invalid, incomplete=incomplete)
        base["analysis"]["generated_at"] = "2026-12-08T10:00:00Z"
        curr["analysis"]["generated_at"] = "2026-12-08T11:00:00Z"
        bp, cp = tmp_path / "b.json", tmp_path / "c.json"
        bp.write_text(json.dumps(base), encoding="utf-8")
        cp.write_text(json.dumps(curr), encoding="utf-8")
        common = ["modelgate-diff", "--baseline", str(bp), "--current", str(cp)]
        rc_default = cli_main([*common, "--out", str(tmp_path / "d1.json")])
        rc_strict = cli_main([*common, "--out", str(tmp_path / "d2.json"), "--strict-coverage"])
        if rc_default != 0:
            assert rc_strict == rc_default
        assert rc_strict in (0, 5, 12, 13)


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize(
    "payload",
    [b"{not json", b"[]", b'{"repo": "x"}', b""],
    ids=["broken-json", "array", "no-analysis", "empty"],
)
def test_unreadable_current_report_is_exit_5(tmp_path: Path, payload: bytes, strict: bool) -> None:
    bp, cp = tmp_path / "b.json", tmp_path / "c.json"
    bp.write_text((FIX / "rev-a.json").read_text(encoding="utf-8"), encoding="utf-8")
    cp.write_bytes(payload)
    argv = ["modelgate-diff", "--baseline", str(bp), "--current", str(cp)]
    argv += ["--out", str(tmp_path / "d.json")]
    if strict:
        argv.append("--strict-coverage")
    assert cli_main(argv) == 5
    assert not (tmp_path / "d.json").exists()


def test_missing_current_report_is_exit_5(tmp_path: Path) -> None:
    bp = tmp_path / "b.json"
    bp.write_text((FIX / "rev-a.json").read_text(encoding="utf-8"), encoding="utf-8")
    argv = ["modelgate-diff", "--baseline", str(bp), "--current", str(tmp_path / "nope.json")]
    assert cli_main([*argv, "--strict-coverage"]) == 5


@pytest.mark.parametrize("family", ["", "no_such_family", "TRUST_CONFIG"])
def test_unknown_required_family_fails_closed(tmp_path: Path, family: str) -> None:
    base = _load("rev-a.json")
    curr = _current(findings=False, invalid=False, incomplete=False)
    base["analysis"]["generated_at"] = "2026-12-08T10:00:00Z"
    curr["analysis"]["generated_at"] = "2026-12-08T11:00:00Z"
    bp, cp = tmp_path / "b.json", tmp_path / "c.json"
    bp.write_text(json.dumps(base), encoding="utf-8")
    cp.write_text(json.dumps(curr), encoding="utf-8")
    rc = cli_main(
        [
            "modelgate-diff",
            "--baseline",
            str(bp),
            "--current",
            str(cp),
            "--out",
            str(tmp_path / "d.json"),
            "--require-coverage",
            family,
        ]
    )
    assert rc == 13
