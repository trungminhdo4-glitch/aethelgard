"""Reproducible offline SME E2E workflow: Evidence Import -> Remediation Verification.

Uses 100% synthetic SME data ("Nordlicht Fertigung GmbH (Synthetic)") to run:
  1. EVIDENCE IMPORT (stage synthetic baseline & remediated SME docs + CycloneDX SBOMs)
  2. VALIDATION (redaction preflight, document ingest, SBOM ingest)
  3. ANALYSIS & FINDINGS (baseline SBOM metadata gaps + baseline release-review)
  4. REPORT (baseline release review packet, supplier risk, trust-bundle preview)
  5. REMEDIATION VERIFICATION (sbom diff before->after, triage-diff before->after,
     and verified release-review packet proving gap closure with zero regressions)

Offline only; no network calls, no customer data, no legal compliance claims.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, cast

from aethelgard.cli import main as cli_main
from aethelgard.release_review import RELEASE_REVIEW_JSON_NAME
from aethelgard.sbom_diff import SBOM_DIFF_JSON_NAME
from aethelgard.triage import REPORT_JSON_NAME
from aethelgard.triage_diff import DIFF_JSON_NAME

WORKFLOW_DISCLAIMER = (
    "Synthetic offline SME workflow demonstration only. This is not legal advice, "
    "not an audit, not a certification, and not a compliance decision."
)


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def _stage_synthetic_sme_inputs(work_dir: Path) -> dict[str, Path]:
    """Create deterministic synthetic SME baseline (before) and remediated (after) inputs."""
    inputs = work_dir / "inputs"
    docs_before = inputs / "docs_before"
    docs_after = inputs / "docs_after"
    docs_before.mkdir(parents=True, exist_ok=True)
    docs_after.mkdir(parents=True, exist_ok=True)

    # Baseline docs: incident reporting documented, but backup/restore & MFA evidence missing.
    (docs_before / "incident_policy.md").write_text(
        "# Nordlicht Fertigung GmbH (Synthetic) — Incident Policy\n\n"
        "Incident reporting: CSIRT notification is performed within 24 hours of a significant "
        "security incident, with a 72-hour follow-up report reviewed quarterly by the CISO.\n",
        encoding="utf-8",
    )

    # Remediated docs: keeps incident reporting AND adds concrete backup/restore + MFA evidence.
    (docs_after / "incident_policy.md").write_text(
        (docs_before / "incident_policy.md").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (docs_after / "continuity_and_access.md").write_text(
        "# Nordlicht Fertigung GmbH (Synthetic) — Continuity & Access Control\n\n"
        "Business continuity: Daily encrypted backups are restored and tested quarterly under "
        "our documented disaster recovery runbook (RTO 4 hours, RPO 1 hour).\n\n"
        "Access control: Multi-factor authentication (MFA) and least-privilege role-based access "
        "control are enforced for all administrative accounts with quarterly access reviews.\n\n"
        "Supplier security: Critical suppliers undergo an annual security assessment and "
        "maintain a CycloneDX Software Bill of Materials (SBOM).\n",
        encoding="utf-8",
    )

    questionnaire = inputs / "sme_questionnaire.csv"
    questionnaire.write_text(
        "question_id,question\n"
        "Q-01,Are security incidents reported within 24 to 72 hours?\n"
        "Q-02,Are backups and restore tests performed regularly?\n"
        "Q-03,Is multi-factor authentication enforced for privileged access?\n",
        encoding="utf-8",
    )

    supplier_profile = _write_json(
        inputs / "supplier_profile.json",
        {
            "supplier_id": "SUP-NORDLICHT-001",
            "name": "Nordlicht Fertigung GmbH (Synthetic)",
            "criticality": "high",
            "services": [
                "industrial telemetry gateway",
                "managed firmware updates",
            ],
        },
    )

    # Baseline SBOM: telemetry-sdk is missing license, checksum, and PURL (3 gaps);
    # crypto-utils is missing checksum (1 gap) -> 4 total baseline gaps.
    sbom_before = _write_json(
        inputs / "sbom_before.cdx.json",
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "component": {
                    "name": "nordlicht-gateway",
                    "type": "application",
                    "version": "1.0.0",
                }
            },
            "components": [
                {
                    "bom-ref": "comp-core",
                    "name": "core-runtime",
                    "version": "2.4.0",
                    "purl": "pkg:pypi/core-runtime@2.4.0",
                    "licenses": [{"license": {"id": "MIT"}}],
                    "hashes": [{"alg": "SHA-256", "content": "1" * 64}],
                },
                {
                    "bom-ref": "comp-telemetry",
                    "name": "telemetry-sdk",
                    "version": "1.2.0",
                },
                {
                    "bom-ref": "comp-crypto",
                    "name": "crypto-utils",
                    "version": "3.1.0",
                    "purl": "pkg:pypi/crypto-utils@3.1.0",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                },
            ],
        },
    )

    # Remediated SBOM: all 4 metadata gaps closed (PURLs, licenses, SHA-256 checksums added,
    # and crypto-utils upgraded cleanly from 3.1.0 -> 3.1.1).
    sbom_after = _write_json(
        inputs / "sbom_after.cdx.json",
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 2,
            "metadata": {
                "component": {
                    "name": "nordlicht-gateway",
                    "type": "application",
                    "version": "1.0.1",
                }
            },
            "components": [
                {
                    "bom-ref": "comp-core",
                    "name": "core-runtime",
                    "version": "2.4.0",
                    "purl": "pkg:pypi/core-runtime@2.4.0",
                    "licenses": [{"license": {"id": "MIT"}}],
                    "hashes": [{"alg": "SHA-256", "content": "1" * 64}],
                },
                {
                    "bom-ref": "comp-telemetry",
                    "name": "telemetry-sdk",
                    "version": "1.2.1",
                    "purl": "pkg:pypi/telemetry-sdk@1.2.1",
                    "licenses": [{"license": {"id": "BSD-3-Clause"}}],
                    "hashes": [{"alg": "SHA-256", "content": "2" * 64}],
                },
                {
                    "bom-ref": "comp-crypto",
                    "name": "crypto-utils",
                    "version": "3.1.1",
                    "purl": "pkg:pypi/crypto-utils@3.1.1",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                    "hashes": [{"alg": "SHA-256", "content": "3" * 64}],
                },
            ],
        },
    )

    return {
        "docs_before": docs_before,
        "docs_after": docs_after,
        "questionnaire": questionnaire,
        "supplier_profile": supplier_profile,
        "sbom_before": sbom_before,
        "sbom_after": sbom_after,
    }


def _run_cli(args: list[str]) -> int:
    return cli_main(args)


def run_sme_e2e_workflow(out_dir: Path | str) -> dict[str, Any]:
    """Execute the complete reproducible offline SME workflow and return structured results."""
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    staged = _stage_synthetic_sme_inputs(root)

    # Stage 1 & 2: Evidence Import + Validation (preflight + triage + document-ingest + sbom ingest)
    pilot_before_dir = root / "01_preflight_triage_before"
    rc_pilot = _run_cli(
        ["pilot-run", "--input", str(staged["docs_before"]), "--out", str(pilot_before_dir)]
    )
    ingest_dir = root / "02_document_ingest_before"
    rc_ingest = _run_cli(
        ["document-ingest", "--input", str(staged["docs_before"]), "--out", str(ingest_dir)]
    )
    sbom_before_inv = root / "03_sbom_before" / "sbom_inventory.json"
    sbom_before_findings = root / "03_sbom_before" / "sbom_findings.json"
    rc_sbom_inv = _run_cli(
        ["sbom", "ingest", "--input", str(staged["sbom_before"]), "--out", str(sbom_before_inv)]
    )
    rc_sbom_find = _run_cli(
        [
            "sbom",
            "findings",
            "--input",
            str(staged["sbom_before"]),
            "--out",
            str(sbom_before_findings),
        ]
    )

    # Stage 3 & 4: Baseline Analysis, Findings & Report
    baseline_report_dir = root / "04_baseline_release_report"
    rc_base_release = _run_cli(
        [
            "release-review",
            "run",
            "--docs",
            str(staged["docs_before"]),
            "--questionnaire",
            str(staged["questionnaire"]),
            "--supplier-profile",
            str(staged["supplier_profile"]),
            "--current-sbom",
            str(staged["sbom_before"]),
            "--synthetic-demo-reviews",
            "--out",
            str(baseline_report_dir),
        ]
    )

    # Stage 5: Remediation Verification (SBOM diff + Triage diff + Verified release report)
    sbom_diff_dir = root / "05_remediation_sbom_diff"
    rc_sbom_diff = _run_cli(
        [
            "sbom",
            "diff",
            "--base",
            str(staged["sbom_before"]),
            "--current",
            str(staged["sbom_after"]),
            "--out",
            str(sbom_diff_dir),
            "--fail-on-new-gaps",
            "--fail-on-removed-license",
            "--fail-on-checksum-change",
        ]
    )

    triage_after_dir = root / "06_triage_after"
    rc_triage_after = _run_cli(
        ["triage", "--input", str(staged["docs_after"]), "--out", str(triage_after_dir)]
    )
    triage_diff_dir = root / "07_remediation_triage_diff"
    rc_triage_diff = _run_cli(
        [
            "triage-diff",
            "--base",
            str(pilot_before_dir / REPORT_JSON_NAME),
            "--current",
            str(triage_after_dir / REPORT_JSON_NAME),
            "--out",
            str(triage_diff_dir),
            "--fail-on-regression",
        ]
    )

    verified_report_dir = root / "08_verified_release_report"
    rc_verified_release = _run_cli(
        [
            "release-review",
            "run",
            "--docs",
            str(staged["docs_after"]),
            "--questionnaire",
            str(staged["questionnaire"]),
            "--supplier-profile",
            str(staged["supplier_profile"]),
            "--base-sbom",
            str(staged["sbom_before"]),
            "--current-sbom",
            str(staged["sbom_after"]),
            "--synthetic-demo-reviews",
            "--out",
            str(verified_report_dir),
            "--fail-on-gate",
        ]
    )

    baseline_findings = cast(
        dict[str, Any], json.loads(sbom_before_findings.read_text(encoding="utf-8"))
    )
    baseline_packet = cast(
        dict[str, Any],
        json.loads((baseline_report_dir / RELEASE_REVIEW_JSON_NAME).read_text(encoding="utf-8")),
    )
    sbom_diff = cast(
        dict[str, Any],
        json.loads((sbom_diff_dir / SBOM_DIFF_JSON_NAME).read_text(encoding="utf-8")),
    )
    triage_diff = cast(
        dict[str, Any],
        json.loads((triage_diff_dir / DIFF_JSON_NAME).read_text(encoding="utf-8")),
    )
    verified_packet = cast(
        dict[str, Any],
        json.loads((verified_report_dir / RELEASE_REVIEW_JSON_NAME).read_text(encoding="utf-8")),
    )

    exit_codes = {
        "pilot_run_before": rc_pilot,
        "document_ingest_before": rc_ingest,
        "sbom_ingest_before": rc_sbom_inv,
        "sbom_findings_before": rc_sbom_find,
        "baseline_release_review": rc_base_release,
        "sbom_diff_remediation": rc_sbom_diff,
        "triage_after": rc_triage_after,
        "triage_diff_remediation": rc_triage_diff,
        "verified_release_review": rc_verified_release,
    }
    summary: dict[str, Any] = {
        "workflow": "aethelgard/sme-e2e-remediation-verification@1",
        "disclaimer": WORKFLOW_DISCLAIMER,
        "exit_codes": exit_codes,
        "all_steps_passed": all(code == 0 for code in exit_codes.values()),
        "before": {
            "sbom_gap_count": baseline_findings["finding_count"],
            "gate_status": baseline_packet["gate_status"],
            "supplier_risk_score": baseline_packet["supplier"]["risk_score"],
            "approved_evidence_count": baseline_packet["handover"]["approved_evidence_count"],
        },
        "remediation_verification": {
            "sbom_resolved_gap_count": sbom_diff["summary"]["resolved_gap_count"],
            "sbom_new_gap_count": sbom_diff["summary"]["new_gap_count"],
            "sbom_total_gap_delta": sbom_diff["metadata_gaps"]["total_delta"],
            "triage_improved_controls": triage_diff["summary"]["improved_count"],
            "triage_has_regressions": triage_diff["summary"]["has_regressions"],
        },
        "after": {
            "sbom_gap_count": verified_packet["sbom"]["metadata_gap_count"],
            "gate_status": verified_packet["gate_status"],
            "supplier_risk_score": verified_packet["supplier"]["risk_score"],
            "approved_evidence_count": verified_packet["handover"]["approved_evidence_count"],
            "trust_bundle_id": verified_packet["handover"]["trust_bundle_id"],
        },
    }
    _write_json(root / "workflow_summary.json", summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the reproducible offline SME E2E compliance pre-review workflow.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("reports") / "sme-e2e-demo",
        help="Output directory for all workflow stages (default: reports/sme-e2e-demo).",
    )
    args = parser.parse_args(argv)
    summary = run_sme_e2e_workflow(args.out)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["all_steps_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
