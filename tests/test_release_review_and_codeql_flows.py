"""Tests for CodeQL dataflow fixes, SBOM checksum-drift detection, and C-SCRM release-review."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, cast

import pytest
from scripts.check_public_fixtures import check_file

from aethelgard.cli import C_SCRM_ERROR_EXIT_CODE, main
from aethelgard.redaction_preflight import mask_sensitive_text, run_redaction_preflight
from aethelgard.release_review import (
    RELEASE_REVIEW_JSON_NAME,
    RELEASE_REVIEW_MD_NAME,
    RELEASE_REVIEW_SCHEMA,
)
from aethelgard.sbom import SbomError
from aethelgard.sbom_diff import load_sbom_inventory, render_sbom_diff_markdown, run_sbom_diff
from aethelgard.trust_bundle import TRUST_BUNDLE_MANIFEST_NAME, TRUST_BUNDLE_SBOM_DIFF_SUMMARY_NAME


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def _cyclonedx(components: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    }


def test_check_public_fixtures_redacts_phone_and_private_ip_values(tmp_path: Path) -> None:
    """Ensure CI fixture checker never logs raw phone numbers or private IPs in findings."""
    sample = tmp_path / "leak.md"
    raw_phone = "+49 30 98765432"
    raw_ip = "10.24.88.19"
    sample.write_text(
        f"Escalation phone: {raw_phone}\nInternal host IP: {raw_ip}\n",
        encoding="utf-8",
    )

    findings = check_file(sample)
    joined = "\n".join(findings)
    assert len(findings) == 2
    assert raw_phone not in joined
    assert raw_ip not in joined
    assert ":1: possible phone number detected (redacted)" in joined
    assert ":2: private IP address detected (redacted)" in joined


def test_redaction_preflight_masks_bearer_quoted_passphrases_aws_and_pem(
    tmp_path: Path,
) -> None:
    """Verify multi-token auth headers and quoted passphrases leave zero cleartext behind."""
    bearer_jwt = ".".join(("eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ0ZXN0In0", "synthetic_sig_123456"))
    passphrase = "correct horse battery staplesynthetic99"
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    pem_header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    doc = tmp_path / "notes.txt"
    doc.write_text(
        f"Authorization: Bearer {bearer_jwt}\n"
        f'password = "{passphrase}"\n'
        f"Backup key {aws_key}\n"
        f"{pem_header}\n",
        encoding="utf-8",
    )

    report = run_redaction_preflight(tmp_path)
    assert report["status"] == "block"
    snippets = "\n".join(f["snippet"] for f in report["findings"])
    assert bearer_jwt not in snippets
    assert "synthetic_sig_123456" not in snippets
    assert passphrase not in snippets
    assert "horse battery" not in snippets
    assert aws_key not in snippets
    assert "RSA PRIVATE KEY" not in snippets

    inline = mask_sensitive_text(
        f'Authorization: Bearer {bearer_jwt} and secret="{passphrase}" key={aws_key}'
    )
    assert bearer_jwt not in inline
    assert "horse battery" not in inline
    assert aws_key not in inline


def test_sbom_diff_sanitizes_inventory_json_inputs_against_bypass(tmp_path: Path) -> None:
    """Verify sbom_inventory JSON cannot bypass forbidden export markers or PII masking."""
    poisoned_inventory = _write_json(
        tmp_path / "poisoned_inv.json",
        {
            "inventory_type": "sbom_inventory",
            "inventory_id": "inv-1",
            "source_label": "C:/Users/alice/.env",
            "sbom_sha256": "a" * 64,
            "components": [],
        },
    )
    with pytest.raises(SbomError, match="forbidden"):
        load_sbom_inventory(poisoned_inventory)

    email_inventory = _write_json(
        tmp_path / "email_inv.json",
        {
            "inventory_type": "sbom_inventory",
            "inventory_id": "inv-2",
            "source_label": "release-contact@example.org",
            "sbom_sha256": "b" * 64,
            "components": [],
        },
    )
    normalized = load_sbom_inventory(email_inventory)
    assert "release-contact@example.org" not in str(normalized["source_label"])
    assert "[email:redacted]" in str(normalized["source_label"])


def test_sbom_diff_detects_same_version_checksum_drift_and_cli_gate(tmp_path: Path) -> None:
    """Detect silent supply-chain tarball re-tagging where version stays identical."""
    base_sbom = _write_json(
        tmp_path / "v1.cdx.json",
        _cyclonedx(
            [
                {
                    "bom-ref": "pkg-1",
                    "name": "auth-middleware",
                    "version": "2.4.0",
                    "purl": "pkg:pypi/auth-middleware@2.4.0",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                    "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
                }
            ]
        ),
    )
    tampered_sbom = _write_json(
        tmp_path / "v2.cdx.json",
        _cyclonedx(
            [
                {
                    "bom-ref": "pkg-1",
                    "name": "auth-middleware",
                    "version": "2.4.0",
                    "purl": "pkg:pypi/auth-middleware@2.4.0",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                    "hashes": [{"alg": "SHA-256", "content": "f" * 64}],
                }
            ]
        ),
    )

    diff = run_sbom_diff(base_sbom, tampered_sbom)
    summary = cast(dict[str, Any], diff["summary"])
    assert summary["version_changed_count"] == 0
    assert summary["unchanged_count"] == 0
    assert summary["checksum_changed_count"] == 1
    assert summary["has_checksum_changes"] is True
    drift = cast(list[dict[str, Any]], diff["checksum_changed"])
    assert drift[0]["name"] == "auth-middleware"
    assert drift[0]["version"] == "2.4.0"

    md = render_sbom_diff_markdown(diff)
    assert "## Checksum Changes (Same Version)" in md
    assert "`auth-middleware`" in md

    rc_gate = main(
        [
            "sbom",
            "diff",
            "--base",
            str(base_sbom),
            "--current",
            str(tampered_sbom),
            "--fail-on-checksum-change",
        ]
    )
    assert rc_gate == 1


def test_release_review_pilot_workflow_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Run full C-SCRM supplier release-review workflow: synthetic demo -> human CSV handover."""
    monkeypatch.chdir(tmp_path)
    docs_dir = tmp_path / "supplier_docs"
    docs_dir.mkdir()
    (docs_dir / "scrm_policy.md").write_text(
        "# Supplier Security & Continuity Policy\n\n"
        "Supplier security: All critical sub-processors undergo annual security review and "
        "contractual C-SCRM risk assessment approved by the CISO.\n\n"
        "Incident reporting: Significant security incidents are reported within 24 hours to "
        "CSIRT and affected customers under a quarterly-tested incident runbook.\n\n"
        "Vulnerability management: Coordinated vulnerability disclosure, SBOM verification, "
        "and critical patch remediation within 7 days are enforced across releases.\n\n"
        "Business continuity: Encrypted daily backups and disaster recovery drills are "
        "tested quarterly with documented RTO 4h and RPO 1h.\n\n"
        "Access control: Hardware MFA and least-privilege RBAC are enforced with quarterly "
        "privileged access reviews.\n",
        encoding="utf-8",
    )

    questions_csv = tmp_path / "questionnaire.csv"
    questions_csv.write_text(
        "question_id,question\n"
        "Q1,How do you govern supplier security and sub-processor risk?\n"
        "Q2,What is your incident reporting SLA and escalation process?\n"
        "Q3,How do you verify software supply-chain SBOMs and vulnerability remediation?\n",
        encoding="utf-8",
    )

    profile_json = _write_json(
        tmp_path / "supplier_profile.json",
        {
            "supplier_id": "SUP-PILOT-01",
            "name": "Synthetic Cloud Gateway GmbH",
            "criticality": "high",
            "services": ["managed-gateway"],
        },
    )

    sbom_v1 = _write_json(
        tmp_path / "sbom_v1.cdx.json",
        _cyclonedx(
            [
                {
                    "bom-ref": "gateway-core",
                    "name": "gateway-core",
                    "version": "1.0.0",
                    "purl": "pkg:pypi/gateway-core@1.0.0",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                    "hashes": [{"alg": "SHA-256", "content": "1" * 64}],
                }
            ]
        ),
    )
    sbom_v2_clean = _write_json(
        tmp_path / "sbom_v2.cdx.json",
        _cyclonedx(
            [
                {
                    "bom-ref": "gateway-core",
                    "name": "gateway-core",
                    "version": "1.1.0",
                    "purl": "pkg:pypi/gateway-core@1.1.0",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                    "hashes": [{"alg": "SHA-256", "content": "2" * 64}],
                }
            ]
        ),
    )

    # Run 1: Synthetic demo reviews -> produces complete trust bundle + sbom_diff_summary.json
    demo_out = tmp_path / "out_demo"
    rc_demo = main(
        [
            "release-review",
            "run",
            "--docs",
            str(docs_dir),
            "--questionnaire",
            str(questions_csv),
            "--supplier-profile",
            str(profile_json),
            "--base-sbom",
            str(sbom_v1),
            "--current-sbom",
            str(sbom_v2_clean),
            "--synthetic-demo-reviews",
            "--out",
            str(demo_out),
            "--fail-on-gate",
        ]
    )
    assert rc_demo == 0
    packet = json.loads((demo_out / RELEASE_REVIEW_JSON_NAME).read_text(encoding="utf-8"))
    assert packet["schema"] == RELEASE_REVIEW_SCHEMA
    assert packet["review_mode"] == "synthetic_demo"
    assert packet["gate_status"] == "review_required"  # synthetic demo never claims handover-ready!
    assert packet["blockers"] == []
    assert "sbom_diff_summary" in packet["handover"]["included_sections"]
    assert (demo_out / "trust-bundle" / TRUST_BUNDLE_SBOM_DIFF_SUMMARY_NAME).is_file()
    assert (demo_out / "trust-bundle" / TRUST_BUNDLE_MANIFEST_NAME).is_file()
    assert (demo_out / RELEASE_REVIEW_MD_NAME).is_file()

    # Run 2: Human CSV review pass -> achieves ready_for_handover when all items reviewed
    doc_csv_human = tmp_path / "human_doc_review.csv"
    with (demo_out / "triage" / "doc_review_items.csv").open(
        encoding="utf-8",
        newline="",
    ) as handle:
        reader = csv.DictReader(handle)
        doc_headers = list(reader.fieldnames or [])
        doc_rows = list(reader)
    scrm_categories = {
        "access_control",
        "asset_management",
        "business_continuity",
        "incident_reporting",
        "secure_auth_communications",
        "secure_development",
        "supplier_security",
        "vulnerability_management",
    }
    for row in doc_rows:
        row["review_status"] = (
            "accepted" if row.get("category") in scrm_categories else "not_applicable"
        )
        row["review_note"] = "Verified against supplier SOC2/NIS2 annex."
        row["reviewer"] = "Lead Security Architect"
        row["reviewed_at"] = "2026-12-03T12:00:00Z"
    with doc_csv_human.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=doc_headers, lineterminator="\n")
        writer.writeheader()
        writer.writerows(doc_rows)

    quest_csv_human = tmp_path / "human_quest_review.csv"
    with (demo_out / "questionnaire" / "review_items.csv").open(
        encoding="utf-8",
        newline="",
    ) as handle:
        q_reader = csv.DictReader(handle)
        q_headers = list(q_reader.fieldnames or [])
        q_rows = list(q_reader)
    for row in q_rows:
        row["review_status"] = "accepted"
        row["review_note"] = "Confirmed control mapping and evidence."
        row["reviewer"] = "Lead Security Architect"
        row["reviewed_at"] = "2026-12-03T12:05:00Z"
    with quest_csv_human.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=q_headers, lineterminator="\n")
        writer.writeheader()
        writer.writerows(q_rows)

    prod_out = tmp_path / "out_human"
    rc_human = main(
        [
            "release-review",
            "run",
            "--docs",
            str(docs_dir),
            "--questionnaire",
            str(questions_csv),
            "--supplier-profile",
            str(profile_json),
            "--base-sbom",
            str(sbom_v1),
            "--current-sbom",
            str(sbom_v2_clean),
            "--doc-review-csv",
            str(doc_csv_human),
            "--questionnaire-review-csv",
            str(quest_csv_human),
            "--out",
            str(prod_out),
            "--fail-on-gate",
        ]
    )
    assert rc_human == 0
    human_packet = json.loads((prod_out / RELEASE_REVIEW_JSON_NAME).read_text(encoding="utf-8"))
    assert human_packet["review_mode"] == "human_csv"
    assert human_packet["gate_status"] == "ready_for_handover"
    assert human_packet["blockers"] == []
    assert human_packet["review_actions"] == []

    # Run 3: Tampered same-version checksum triggers gate_failed & exit code 1 with --fail-on-gate
    sbom_v2_tampered = _write_json(
        tmp_path / "sbom_v2_tampered.cdx.json",
        _cyclonedx(
            [
                {
                    "bom-ref": "gateway-core",
                    "name": "gateway-core",
                    "version": "1.0.0",
                    "purl": "pkg:pypi/gateway-core@1.0.0",
                    "licenses": [],
                    "hashes": [{"alg": "SHA-256", "content": "9" * 64}],
                }
            ]
        ),
    )
    tampered_out = tmp_path / "out_tampered"
    rc_tampered = main(
        [
            "release-review",
            "run",
            "--docs",
            str(docs_dir),
            "--questionnaire",
            str(questions_csv),
            "--supplier-profile",
            str(profile_json),
            "--base-sbom",
            str(sbom_v1),
            "--current-sbom",
            str(sbom_v2_tampered),
            "--doc-review-csv",
            str(doc_csv_human),
            "--questionnaire-review-csv",
            str(quest_csv_human),
            "--out",
            str(tampered_out),
            "--fail-on-gate",
        ]
    )
    assert rc_tampered == 1
    tampered_packet = json.loads(
        (tampered_out / RELEASE_REVIEW_JSON_NAME).read_text(encoding="utf-8")
    )
    assert tampered_packet["gate_status"] == "gate_failed"
    assert "same_version_checksum_drift" in tampered_packet["blockers"]
    assert "removed_component_licenses" in tampered_packet["blockers"]

    # Missing input fails closed with C_SCRM_ERROR_EXIT_CODE
    assert (
        main(
            [
                "release-review",
                "run",
                "--docs",
                str(tmp_path / "nonexistent"),
                "--questionnaire",
                str(questions_csv),
                "--supplier-profile",
                str(profile_json),
                "--current-sbom",
                str(sbom_v2_clean),
                "--out",
                str(tmp_path / "out_err"),
            ]
        )
        == C_SCRM_ERROR_EXIT_CODE
    )
