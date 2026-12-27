"""End-to-end test for the reproducible offline SME compliance pre-review workflow."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any, cast

import pytest

from aethelgard.release_review import RELEASE_REVIEW_JSON_NAME, RELEASE_REVIEW_MD_NAME
from aethelgard.sbom_diff import SBOM_DIFF_JSON_NAME, SBOM_DIFF_MD_NAME
from aethelgard.triage_diff import DIFF_JSON_NAME, DIFF_MD_NAME

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "demo_sme_e2e_workflow.py"


def _load_demo_module() -> Any:
    spec = importlib.util.spec_from_file_location("demo_sme_e2e_workflow", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_sme_e2e_workflow_proves_remediation_verification_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    module = _load_demo_module()
    out_dir = tmp_path / "sme_e2e"
    summary = cast(dict[str, Any], module.run_sme_e2e_workflow(out_dir))

    assert summary["all_steps_passed"] is True
    assert all(code == 0 for code in summary["exit_codes"].values())
    assert "not a compliance decision" in summary["disclaimer"]

    # Before snapshot: baseline SBOM has 4 metadata gaps.
    assert summary["before"]["sbom_gap_count"] == 4
    assert summary["before"]["gate_status"] == "review_required"

    # Remediation verification via sbom_diff and triage-diff.
    rem = summary["remediation_verification"]
    assert rem["sbom_resolved_gap_count"] == 4
    assert rem["sbom_new_gap_count"] == 0
    assert rem["sbom_total_gap_delta"] == -4
    assert rem["triage_has_regressions"] is False
    assert rem["triage_improved_controls"] >= 2

    # After snapshot: zero SBOM gaps, higher approved evidence, lower/equal risk.
    assert summary["after"]["sbom_gap_count"] == 0
    assert (
        summary["after"]["approved_evidence_count"]
        > summary["before"]["approved_evidence_count"]
    )
    assert summary["after"]["supplier_risk_score"] <= summary["before"]["supplier_risk_score"]
    assert summary["after"]["trust_bundle_id"]

    # Verify all key stage artifacts were written cleanly.
    assert (out_dir / "workflow_summary.json").is_file()
    assert (out_dir / "04_baseline_release_report" / RELEASE_REVIEW_JSON_NAME).is_file()
    assert (out_dir / "04_baseline_release_report" / RELEASE_REVIEW_MD_NAME).is_file()
    assert (out_dir / "05_remediation_sbom_diff" / SBOM_DIFF_JSON_NAME).is_file()
    assert (out_dir / "05_remediation_sbom_diff" / SBOM_DIFF_MD_NAME).is_file()
    assert (out_dir / "07_remediation_triage_diff" / DIFF_JSON_NAME).is_file()
    assert (out_dir / "07_remediation_triage_diff" / DIFF_MD_NAME).is_file()
    assert (out_dir / "08_verified_release_report" / RELEASE_REVIEW_JSON_NAME).is_file()
    assert (out_dir / "08_verified_release_report" / "trust-bundle" / "manifest.json").is_file()
