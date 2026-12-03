"""Deterministic C-SCRM supplier release-review workflow.

Connects redaction preflight, document triage, SBOM inventory/gap analysis,
release-to-release SBOM diffing (including same-version checksum drift),
human-review CSV application, evidence-store bridging, questionnaire answering,
supplier-risk scoring, and metadata-only trust-bundle handover into a single
reproducible offline workflow.
"""

from __future__ import annotations

import csv
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final, Literal, cast

from aethelgard import __version__
from aethelgard.control_catalog import load_control_catalog_bundle
from aethelgard.evidence_bridge import (
    CATEGORY_CONTROL_MAP,
    build_evidence_store_from_reviewed_report,
)
from aethelgard.evidence_store import (
    EvidenceRecord,
    EvidenceStoreDocument,
    build_file_evidence_record,
    validate_evidence_store,
    write_evidence_store,
)
from aethelgard.questionnaire import QUESTIONNAIRE_JSON_NAME, run_questionnaire
from aethelgard.redaction_preflight import run_redaction_preflight, write_preflight_reports
from aethelgard.review import (
    REVIEW_CSV_COLUMNS,
    REVIEW_CSV_NAME,
    REVIEWED_REPORT_JSON_NAME,
    apply_review_csv,
    safe_review_csv_cell,
)
from aethelgard.sbom import (
    SBOM_MAPPED_CONTROLS,
    build_sbom_findings_report,
    build_sbom_inventory,
)
from aethelgard.sbom_diff import SBOM_DIFF_JSON_NAME, run_sbom_diff
from aethelgard.supplier_risk import SUPPLIER_RISK_JSON_NAME, run_supplier_risk
from aethelgard.triage import REPORT_JSON_NAME, run_triage
from aethelgard.trust_bundle import build_trust_bundle_preview

RELEASE_REVIEW_SCHEMA: Final[str] = "aethelgard/release-review@1"
RELEASE_REVIEW_JSON_NAME: Final[str] = "release_review_packet.json"
RELEASE_REVIEW_MD_NAME: Final[str] = "release_review_packet.md"
RELEASE_REVIEW_DISCLAIMER: Final[str] = (
    "Offline deterministic C-SCRM release review packet only. This is not legal advice, "
    "not an audit attestation, not a certification, and not a compliance confirmation."
)
SYNTHETIC_REVIEWED_AT: Final[str] = "2026-12-03T00:00:00Z"

GateStatus = Literal["ready_for_handover", "review_required", "gate_failed"]


class ReleaseReviewError(ValueError):
    """Raised when a release-review workflow cannot execute safely."""


def run_release_review_workflow(
    *,
    docs_dir: Path | str,
    questionnaire_csv: Path | str,
    supplier_profile_path: Path | str,
    current_sbom_path: Path | str,
    out_dir: Path | str,
    base_sbom_path: Path | str | None = None,
    doc_review_csv: Path | str | None = None,
    sbom_review_csv: Path | str | None = None,
    questionnaire_review_csv: Path | str | None = None,
    synthetic_demo_reviews: bool = False,
) -> dict[str, object]:
    """Run the offline C-SCRM supplier release-review pipeline end to end."""
    docs_path = Path(docs_dir)
    questions_path = Path(questionnaire_csv)
    profile_path = Path(supplier_profile_path)
    curr_sbom = Path(current_sbom_path)
    base_sbom = Path(base_sbom_path) if base_sbom_path is not None else None
    output_path = Path(out_dir)

    _require_existing(docs_path, "documents directory", expect_dir=True)
    _require_existing(questions_path, "questionnaire CSV")
    _require_existing(profile_path, "supplier profile JSON")
    _require_existing(curr_sbom, "current SBOM JSON")
    if base_sbom is not None:
        _require_existing(base_sbom, "base SBOM JSON")

    output_path.mkdir(parents=True, exist_ok=True)
    preflight_dir = output_path / "preflight"
    preflight_report = run_redaction_preflight(docs_path)
    write_preflight_reports(preflight_dir, preflight_report)
    if preflight_report["status"] == "block":
        raise ReleaseReviewError("redaction preflight blocked the input documents")

    # 1. Document Triage & Optional/Synthetic Review
    triage_dir = output_path / "triage"
    triage_result = run_triage(docs_path, triage_dir)
    triage_report = cast(dict[str, Any], triage_result["report"])
    generated_doc_csv = triage_dir / "doc_review_items.csv"
    _write_report_review_csv(generated_doc_csv, triage_report)

    active_doc_csv = _select_review_csv(
        explicit_csv=doc_review_csv,
        generated_csv=generated_doc_csv,
        synthetic_demo=synthetic_demo_reviews,
        mode="doc",
    )
    doc_reviewed_report_path: Path | None = None
    if active_doc_csv is not None:
        doc_reviewed_dir = triage_dir / "reviewed"
        apply_review_csv(
            triage_dir / REPORT_JSON_NAME,
            active_doc_csv,
            doc_reviewed_dir,
            strict=True,
        )
        doc_reviewed_report_path = doc_reviewed_dir / REVIEWED_REPORT_JSON_NAME

    # 2. SBOM Ingest, Gap Findings, Review Queue, and Optional Release Diff
    sbom_dir = output_path / "sbom"
    sbom_dir.mkdir(parents=True, exist_ok=True)
    sbom_inv_path = sbom_dir / "sbom_inventory.json"
    sbom_findings_path = sbom_dir / "sbom_findings.json"
    sbom_inventory = build_sbom_inventory(curr_sbom, sbom_inv_path)
    sbom_findings_report = build_sbom_findings_report(curr_sbom, sbom_findings_path)
    generated_sbom_csv = sbom_dir / "sbom_review_items.csv"
    _write_report_review_csv(generated_sbom_csv, sbom_findings_report)

    active_sbom_csv = _select_review_csv(
        explicit_csv=sbom_review_csv,
        generated_csv=generated_sbom_csv,
        synthetic_demo=synthetic_demo_reviews,
        mode="sbom",
    )
    sbom_reviewed_report_path: Path | None = None
    if active_sbom_csv is not None:
        sbom_reviewed_dir = sbom_dir / "reviewed"
        apply_review_csv(
            sbom_findings_path,
            active_sbom_csv,
            sbom_reviewed_dir,
            strict=True,
        )
        sbom_reviewed_report_path = sbom_reviewed_dir / REVIEWED_REPORT_JSON_NAME

    sbom_diff_json_path: Path | None = None
    sbom_diff_report: dict[str, object] | None = None
    if base_sbom is not None:
        sbom_diff_dir = sbom_dir / "diff"
        sbom_diff_report = run_sbom_diff(base_sbom, curr_sbom, sbom_diff_dir)
        sbom_diff_json_path = sbom_diff_dir / SBOM_DIFF_JSON_NAME

    # 3. Unified Evidence Store (Document Reviews + SBOM Reviews + Clean SBOM Provenance)
    evidence_store_path = output_path / "evidence_store.json"
    evidence_store = _build_combined_evidence_store(
        doc_reviewed_path=doc_reviewed_report_path,
        sbom_reviewed_path=sbom_reviewed_report_path,
        sbom_inventory_path=sbom_inv_path,
        sbom_findings_count=int(cast(int, sbom_findings_report["finding_count"])),
        synthetic_demo=synthetic_demo_reviews,
    )
    write_evidence_store(evidence_store_path, evidence_store)

    # 4. Questionnaire & Review
    questionnaire_dir = output_path / "questionnaire"
    run_questionnaire(questions_path, evidence_store_path, questionnaire_dir)
    active_quest_csv = _select_review_csv(
        explicit_csv=questionnaire_review_csv,
        generated_csv=questionnaire_dir / REVIEW_CSV_NAME,
        synthetic_demo=synthetic_demo_reviews,
        mode="questionnaire",
    )
    questionnaire_for_bundle = questionnaire_dir / QUESTIONNAIRE_JSON_NAME
    if active_quest_csv is not None:
        quest_reviewed_dir = questionnaire_dir / "reviewed"
        apply_review_csv(
            questionnaire_dir / QUESTIONNAIRE_JSON_NAME,
            active_quest_csv,
            quest_reviewed_dir,
            strict=True,
        )
        questionnaire_for_bundle = quest_reviewed_dir / REVIEWED_REPORT_JSON_NAME

    # 5. Combined Findings View for Supplier Risk Scoring
    combined_findings_path = output_path / "combined_findings_view.json"
    combined_findings = _merge_findings_for_risk(
        doc_report_path=doc_reviewed_report_path or (triage_dir / REPORT_JSON_NAME),
        sbom_report_path=sbom_reviewed_report_path or sbom_findings_path,
    )
    _write_json(combined_findings_path, combined_findings)

    risk_dir = output_path / "risk"
    risk_report = run_supplier_risk(
        profile_path,
        questionnaire_for_bundle,
        risk_dir,
        findings_report_path=combined_findings_path,
    )

    # 6. Trust Bundle Preview (with SBOM Diff Summary when base SBOM was provided)
    trust_bundle_dir = output_path / "trust-bundle"
    bundle_manifest = build_trust_bundle_preview(
        evidence_store_path,
        risk_dir / SUPPLIER_RISK_JSON_NAME,
        questionnaire_for_bundle,
        trust_bundle_dir,
        sbom_diff_path=sbom_diff_json_path,
    )

    review_mode = _determine_review_mode(
        synthetic_demo=synthetic_demo_reviews,
        has_human_csv=any(
            item is not None
            for item in (doc_review_csv, sbom_review_csv, questionnaire_review_csv)
        ),
    )
    packet = _build_release_packet(
        review_mode=review_mode,
        preflight_status=str(preflight_report["status"]),
        sbom_inventory=sbom_inventory,
        sbom_findings_report=sbom_findings_report,
        sbom_diff_report=sbom_diff_report,
        evidence_count=len(evidence_store.evidence),
        risk_report=risk_report,
        bundle_manifest=bundle_manifest,
        doc_reviewed=doc_reviewed_report_path is not None,
        quest_reviewed=active_quest_csv is not None,
    )
    _write_json(output_path / RELEASE_REVIEW_JSON_NAME, packet)
    (output_path / RELEASE_REVIEW_MD_NAME).write_text(
        render_release_review_markdown(packet),
        encoding="utf-8",
    )
    return packet


def _require_existing(path: Path, label: str, *, expect_dir: bool = False) -> None:
    if not path.exists():
        raise ReleaseReviewError("%s does not exist: %s" % (label, path.name or label))
    if expect_dir and not path.is_dir():
        raise ReleaseReviewError("%s must be a directory: %s" % (label, path.name or label))
    if not expect_dir and not path.is_file():
        raise ReleaseReviewError("%s must be a file: %s" % (label, path.name or label))


def _write_report_review_csv(path: Path, report: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    documents = cast(Sequence[Mapping[str, Any]], report.get("per_document", ()))
    with path.open("w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=list(REVIEW_CSV_COLUMNS), lineterminator="\n")
        writer.writeheader()
        for document in documents:
            doc_name = str(document.get("file", "report"))
            items = cast(Sequence[Mapping[str, Any]], document.get("evidence", ()))
            for index, item in enumerate(items, start=1):
                category = str(item.get("category", "vulnerability_management"))
                quality = str(item.get("quality", "warning"))
                row = {
                    "finding_id": str(item.get("finding_id", "")),
                    "category": category,
                    "control_area": category.replace("_", " "),
                    "document": doc_name,
                    "evidence_level": quality,
                    "status": "candidate_evidence" if quality == "strong" else "warning_review",
                    "finding": str(item.get("source_citation", "")),
                    "recommended_manual_check": str(item.get("recommended_manual_check", "")),
                    "source_reference": str(
                        item.get("source_reference", "%s#evidence-%d" % (doc_name, index))
                    ),
                    "review_status": "",
                    "review_note": "",
                    "reviewer": "",
                    "reviewed_at": "",
                }
                writer.writerow({k: safe_review_csv_cell(v) for k, v in row.items()})


def _select_review_csv(
    *,
    explicit_csv: Path | str | None,
    generated_csv: Path,
    synthetic_demo: bool,
    mode: Literal["doc", "sbom", "questionnaire"],
) -> Path | None:
    if explicit_csv is not None:
        csv_path = Path(explicit_csv)
        _require_existing(csv_path, "%s review CSV" % mode)
        return csv_path
    if not synthetic_demo:
        return None
    _populate_synthetic_review_csv(generated_csv, mode=mode)
    return generated_csv


def _populate_synthetic_review_csv(
    path: Path,
    *,
    mode: Literal["doc", "sbom", "questionnaire"],
) -> None:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        headers = list(reader.fieldnames or REVIEW_CSV_COLUMNS)
        rows = list(reader)
    for idx, row in enumerate(rows):
        if mode == "questionnaire":
            if row.get("status") == "needs_evidence":
                row["review_status"] = "needs_evidence"
            elif idx == 0:
                row["review_status"] = "accepted"
            else:
                row["review_status"] = "reviewed"
        elif mode == "sbom":
            row["review_status"] = "needs_evidence"
        elif (
            row.get("evidence_level") == "strong"
            and row.get("category", "") in CATEGORY_CONTROL_MAP
        ):
            row["review_status"] = "accepted" if idx == 0 else "reviewed"
        elif row.get("category", "") not in CATEGORY_CONTROL_MAP:
            row["review_status"] = "not_applicable"
        else:
            row["review_status"] = "needs_evidence"
        row["review_note"] = "Synthetic pilot review decision (non-production)."
        row["reviewer"] = "Synthetic Pilot Reviewer"
        row["reviewed_at"] = SYNTHETIC_REVIEWED_AT
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=headers, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def _build_combined_evidence_store(
    *,
    doc_reviewed_path: Path | None,
    sbom_reviewed_path: Path | None,
    sbom_inventory_path: Path,
    sbom_findings_count: int,
    synthetic_demo: bool,
) -> EvidenceStoreDocument:
    catalog_bundle = load_control_catalog_bundle()
    records: dict[str, EvidenceRecord] = {}
    for reviewed_path in (doc_reviewed_path, sbom_reviewed_path):
        if reviewed_path is None:
            continue
        payload = cast(
            Mapping[str, object],
            json.loads(reviewed_path.read_text(encoding="utf-8")),
        )
        partial = build_evidence_store_from_reviewed_report(
            payload,
            source_report=reviewed_path.name,
            catalog_bundle=catalog_bundle,
        )
        for rec in partial.evidence:
            records[rec.evidence_id] = rec

    if sbom_findings_count == 0 and (synthetic_demo or doc_reviewed_path is not None):
        base_rec = build_file_evidence_record(
            sbom_inventory_path,
            evidence_type="sbom",
            mapped_controls=SBOM_MAPPED_CONTROLS,
            claims=(
                "Complete CycloneDX SBOM component inventory verified with zero metadata gaps.",
            ),
            validity="current",
            review_required=False,
        )
        sbom_record = base_rec.model_copy(update={"review_status": "reviewed"})
        records[sbom_record.evidence_id] = sbom_record

    ordered = tuple(records[key] for key in sorted(records))
    store = EvidenceStoreDocument(evidence=ordered)
    validate_evidence_store(store, catalog_bundle=catalog_bundle)
    return store


def _merge_findings_for_risk(
    *,
    doc_report_path: Path,
    sbom_report_path: Path,
) -> dict[str, object]:
    doc_payload = cast(
        Mapping[str, object],
        json.loads(doc_report_path.read_text(encoding="utf-8")),
    )
    sbom_payload = cast(
        Mapping[str, object],
        json.loads(sbom_report_path.read_text(encoding="utf-8")),
    )
    doc_per = list(cast(Sequence[Mapping[str, object]], doc_payload.get("per_document", ())))
    sbom_per = list(cast(Sequence[Mapping[str, object]], sbom_payload.get("per_document", ())))
    return {
        "per_document": [*doc_per, *sbom_per],
    }


def _determine_review_mode(*, synthetic_demo: bool, has_human_csv: bool) -> str:
    if synthetic_demo:
        return "synthetic_demo"
    if has_human_csv:
        return "human_csv"
    return "pending_review"


def _build_release_packet(
    *,
    review_mode: str,
    preflight_status: str,
    sbom_inventory: Mapping[str, object],
    sbom_findings_report: Mapping[str, object],
    sbom_diff_report: Mapping[str, object] | None,
    evidence_count: int,
    risk_report: Mapping[str, object],
    bundle_manifest: Mapping[str, object],
    doc_reviewed: bool,
    quest_reviewed: bool,
) -> dict[str, object]:
    blockers: list[str] = []
    review_actions: list[str] = []

    sbom_gap_count = int(cast(int, sbom_findings_report.get("finding_count", 0)))
    diff_summary: Mapping[str, object] | None = None
    if sbom_diff_report is not None:
        diff_summary = cast(Mapping[str, object], sbom_diff_report["summary"])
        if bool(diff_summary.get("has_checksum_changes", False)):
            blockers.append("same_version_checksum_drift")
        if bool(diff_summary.get("has_removed_licenses", False)):
            blockers.append("removed_component_licenses")
        if bool(diff_summary.get("has_new_gaps", False)):
            review_actions.append("new_sbom_metadata_gaps")

    if not doc_reviewed:
        review_actions.append("document_findings_unreviewed")
    if not quest_reviewed:
        review_actions.append("questionnaire_answers_unreviewed")
    if sbom_gap_count > 0:
        review_actions.append("sbom_metadata_gaps_present")
    if int(cast(int, risk_report.get("evidence_gap_count", 0))) > 0:
        review_actions.append("questionnaire_evidence_gaps")

    gate_status: GateStatus
    if blockers:
        gate_status = "gate_failed"
    elif review_actions or review_mode == "synthetic_demo":
        gate_status = "review_required"
    else:
        gate_status = "ready_for_handover"

    supplier = cast(Mapping[str, object], risk_report["supplier"])
    return {
        "schema": RELEASE_REVIEW_SCHEMA,
        "tool_version": __version__,
        "disclaimer": RELEASE_REVIEW_DISCLAIMER,
        "gate_status": gate_status,
        "review_mode": review_mode,
        "preflight_status": preflight_status,
        "blockers": blockers,
        "review_actions": review_actions,
        "supplier": {
            "supplier_id": str(supplier["supplier_id"]),
            "name": str(supplier["name"]),
            "criticality": str(supplier["criticality"]),
            "risk_score": int(cast(int, risk_report["risk_score"])),
            "risk_level": str(risk_report["risk_level"]),
            "evidence_basis": str(risk_report.get("evidence_basis", "")),
            "open_findings": int(cast(int, risk_report["open_findings"])),
            "evidence_gap_count": int(cast(int, risk_report["evidence_gap_count"])),
        },
        "sbom": {
            "inventory_id": str(sbom_inventory["inventory_id"]),
            "component_count": int(cast(int, sbom_inventory["component_count"])),
            "metadata_gap_count": sbom_gap_count,
            "diff_summary": dict(diff_summary) if diff_summary is not None else None,
        },
        "handover": {
            "approved_evidence_count": evidence_count,
            "trust_bundle_id": str(bundle_manifest["bundle_id"]),
            "trust_bundle_sha256": str(bundle_manifest["content_sha256"]),
            "included_sections": list(
                cast(Sequence[str], bundle_manifest.get("included_sections", ()))
            ),
        },
    }


def render_release_review_markdown(packet: Mapping[str, object]) -> str:
    """Render a deterministic human-readable C-SCRM release review summary."""
    supplier = cast(Mapping[str, object], packet["supplier"])
    sbom = cast(Mapping[str, object], packet["sbom"])
    handover = cast(Mapping[str, object], packet["handover"])
    blockers = [str(item) for item in cast(Sequence[object], packet.get("blockers", ()))]
    actions = [str(item) for item in cast(Sequence[object], packet.get("review_actions", ()))]
    diff_summary = cast(Mapping[str, object] | None, sbom.get("diff_summary"))

    lines = [
        "# AethelGard C-SCRM Supplier & Release Review Packet",
        "",
        f"> **Disclaimer:** {packet['disclaimer']}",
        "",
        "## Release Gate Summary",
        f"- Gate status: `{packet['gate_status']}`",
        f"- Review mode: `{packet['review_mode']}`",
        f"- Redaction preflight: `{packet['preflight_status']}`",
        f"- Blockers: `{', '.join(blockers) if blockers else 'none'}`",
        f"- Open review actions: `{', '.join(actions) if actions else 'none'}`",
        "",
        "## Supplier Posture",
        f"- Supplier: `{supplier['name']}` (`{supplier['supplier_id']}`, "
        f"criticality `{supplier['criticality']}`)",
        f"- Risk score: `{supplier['risk_score']}` (`{supplier['risk_level']}`, "
        f"basis `{supplier['evidence_basis']}`)",
        f"- Open findings: `{supplier['open_findings']}` | "
        f"Questionnaire evidence gaps: `{supplier['evidence_gap_count']}`",
        "",
        "## SBOM & Release Integrity",
        f"- Inventory ID: `{sbom['inventory_id']}` (`{sbom['component_count']}` components)",
        f"- Current SBOM metadata gaps: `{sbom['metadata_gap_count']}`",
    ]
    if diff_summary is not None:
        lines.extend(
            (
                f"- Release delta: `+{diff_summary['added_count']}` added, "
                f"`-{diff_summary['removed_count']}` removed, "
                f"`{diff_summary['version_changed_count']}` version changed, "
                f"`{diff_summary['license_changed_count']}` license changed, "
                f"`{diff_summary['checksum_changed_count']}` same-version checksum changed",
                f"- Removed licenses: `{diff_summary['removed_license_count']}` | "
                f"New SBOM gaps: `{diff_summary['new_gap_count']}`",
            )
        )
    sections_text = ", ".join(cast(Sequence[str], handover["included_sections"]))
    lines.extend(
        (
            "",
            "## Trust Bundle Handover",
            f"- Bundle ID: `{handover['trust_bundle_id']}`",
            f"- Content SHA-256: `{handover['trust_bundle_sha256']}`",
            f"- Approved evidence records: `{handover['approved_evidence_count']}`",
            f"- Included sections: `{sections_text}`",
            "",
        )
    )
    return "\n".join(lines)


def _write_json(path: Path, payload: Mapping[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
