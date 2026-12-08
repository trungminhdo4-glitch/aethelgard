"""Offline ingestion and delta auditing of ModelGate static AI supply-chain reports.

Consumes ModelGate JSON reports (schema_version 1.0) and optional CycloneDX 1.6 SBOMs
without executing or deserializing any model artifacts, and produces deterministic
supply-chain audit and baseline-vs-current delta reports for human pre-review.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from aethelgard.sbom import (
    FORBIDDEN_SBOM_EXPORT_MARKERS,
    build_sbom_findings_report,
    build_sbom_inventory,
)

MODELGATE_BRIDGE_SCHEMA_VERSION: Final[str] = "1.0"
MODELGATE_MAPPED_CONTROLS: Final[tuple[str, ...]] = ("NIS2-SCRM-03", "OWASP-AISVS-SC")
MODELGATE_AUDIT_DISCLAIMER: Final[str] = (
    "Offline static AI supply-chain pre-review only. A static scanner finding is not a "
    "complete security proof, and a clean scan does not guarantee absence of malicious "
    "behavior. This report is not legal advice, not a certification, and not a compliance decision."
)

SEVERITY_RANK: Final[dict[str, int]] = {
    "none": 0,
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}


class ModelGateIngestError(ValueError):
    """Raised when a ModelGate report payload is malformed or unsupported."""


def _finding_fingerprint(item: Mapping[str, Any]) -> str:
    """Stable identity key for diffing ModelGate findings across revisions."""
    rule_id = str(item.get("rule_id") or item.get("id") or "UNKNOWN")
    path = str(item.get("file") or item.get("path") or "")
    line = str(item.get("line") or 0)
    severity = str(item.get("severity") or "info").lower()
    return f"{rule_id}|{severity}|{path}:{line}"


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _assert_no_forbidden_markers(payload: Mapping[str, Any]) -> None:
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=True).lower()
    for marker in FORBIDDEN_SBOM_EXPORT_MARKERS:
        if marker in blob:
            raise ModelGateIngestError(f"Export safety check failed: forbidden marker {marker!r} present")


def load_modelgate_report(report_path: Path | str) -> dict[str, Any]:
    """Load and validate a ModelGate canonical JSON report (schema_version 1.0)."""
    path = Path(report_path)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ModelGateIngestError(f"Failed to read ModelGate report: {exc}") from exc

    if not isinstance(raw, dict):
        raise ModelGateIngestError("ModelGate report root must be a JSON object")
    if str(raw.get("schema_version") or "") != "1.0":
        raise ModelGateIngestError(f"Unsupported ModelGate schema_version: {raw.get('schema_version')!r}")

    tool = raw.get("tool")
    if not isinstance(tool, dict) or str(tool.get("name") or "").lower() != "modelgate":
        raise ModelGateIngestError("Report tool.name must be 'modelgate'")
    if str(tool.get("mode") or "") != "static-read-only":
        raise ModelGateIngestError("Only static-read-only ModelGate reports are accepted")

    repo = raw.get("repo")
    if not isinstance(repo, dict) or not repo.get("id"):
        raise ModelGateIngestError("ModelGate report missing repo.id")

    findings = raw.get("findings")
    if findings is None:
        findings = []
    if not isinstance(findings, list):
        raise ModelGateIngestError("ModelGate report findings must be a list")

    summary = raw.get("summary")
    if not isinstance(summary, dict):
        raise ModelGateIngestError("ModelGate report missing summary object")

    return raw


def ingest_modelgate_snapshot(
    report_path: Path | str,
    sbom_path: Path | str | None = None,
) -> dict[str, Any]:
    """Ingest one ModelGate report (plus optional CycloneDX 1.6 SBOM) into AethelGard audit shape."""
    raw = load_modelgate_report(report_path)
    repo = raw["repo"]
    trust = raw.get("trust_remote_code") or {}
    summary = raw["summary"]
    findings_raw = raw.get("findings") or []

    normalized_findings: list[dict[str, Any]] = []
    for item in findings_raw:
        if not isinstance(item, dict):
            continue
        fp = _finding_fingerprint(item)
        sev = str(item.get("severity") or "info").lower()
        normalized_findings.append(
            {
                "fingerprint": fp,
                "rule_id": str(item.get("rule_id") or item.get("id") or "UNKNOWN"),
                "severity": sev,
                "file": str(item.get("file") or item.get("path") or ""),
                "line": int(item.get("line") or 0),
                "message": str(item.get("message") or item.get("title") or ""),
                "mapped_controls": list(MODELGATE_MAPPED_CONTROLS),
                "review_status": "needs_manual_review" if SEVERITY_RANK.get(sev, 0) >= 3 else "informational",
            }
        )
    normalized_findings.sort(key=lambda x: (-SEVERITY_RANK.get(x["severity"], 0), x["fingerprint"]))

    sbom_summary: dict[str, Any] | None = None
    if sbom_path is not None:
        inv = build_sbom_inventory(sbom_path)
        sbom_rep = build_sbom_findings_report(sbom_path)
        sbom_findings = list(sbom_rep.get("findings") or [])
        sbom_summary = {
            "inventory_id": str(inv.get("inventory_id") or ""),
            "sbom_sha256": str(inv.get("sbom_sha256") or ""),
            "component_count": int(inv.get("component_count") or 0),
            "metadata_gap_count": len(sbom_findings),
            "metadata_gap_types": sorted({str(f["finding_type"]) for f in sbom_findings}),
        }

    worst = str(summary.get("worst") or "none").lower()
    snapshot: dict[str, Any] = {
        "schema_version": MODELGATE_BRIDGE_SCHEMA_VERSION,
        "artifact_type": "ai_supply_chain_snapshot",
        "disclaimer": MODELGATE_AUDIT_DISCLAIMER,
        "source_tool": {
            "name": raw["tool"]["name"],
            "version": str(raw["tool"].get("version") or "unknown"),
            "mode": raw["tool"]["mode"],
        },
        "model_repo": {
            "id": str(repo["id"]),
            "type": str(repo.get("type") or "model"),
            "revision": str(repo.get("revision") or "unknown"),
            "pinned_revision": str(repo.get("pinned_revision") or ""),
        },
        "trust_remote_code": {
            "required": bool(trust.get("required", False)),
            "documented": bool(trust.get("documented", False)),
        },
        "severity_summary": {
            "critical": int(summary.get("critical", 0)),
            "high": int(summary.get("high", 0)),
            "medium": int(summary.get("medium", 0)),
            "low": int(summary.get("low", 0)),
            "info": int(summary.get("info", 0)),
            "worst": worst,
            "exit_code": int(summary.get("exit_code", 0)),
        },
        "findings": normalized_findings,
        "sbom": sbom_summary,
        "mapped_controls": list(MODELGATE_MAPPED_CONTROLS),
    }
    _assert_no_forbidden_markers(snapshot)
    snapshot["canonical_sha256"] = _canonical_sha256(snapshot)
    return snapshot


def diff_modelgate_snapshots(
    baseline: Mapping[str, Any],
    current: Mapping[str, Any],
) -> dict[str, Any]:
    """Compute a deterministic baseline-vs-current AI supply-chain delta audit."""
    base_map = {f["fingerprint"]: f for f in baseline.get("findings", [])}
    curr_map = {f["fingerprint"]: f for f in current.get("findings", [])}

    new_fps = sorted(set(curr_map) - set(base_map))
    resolved_fps = sorted(set(base_map) - set(curr_map))
    unchanged_fps = sorted(set(base_map) & set(curr_map))

    base_worst = str(baseline["severity_summary"]["worst"]).lower()
    curr_worst = str(current["severity_summary"]["worst"]).lower()
    severity_regression = SEVERITY_RANK.get(curr_worst, 0) > SEVERITY_RANK.get(base_worst, 0)

    base_trust = bool(baseline["trust_remote_code"]["required"])
    curr_trust = bool(current["trust_remote_code"]["required"])
    trust_regression = (not base_trust) and curr_trust

    sbom_delta: dict[str, Any] | None = None
    if baseline.get("sbom") is not None and current.get("sbom") is not None:
        sbom_delta = {
            "component_count_delta": current["sbom"]["component_count"] - baseline["sbom"]["component_count"],
            "metadata_gap_delta": current["sbom"]["metadata_gap_count"] - baseline["sbom"]["metadata_gap_count"],
        }

    needs_review = bool(new_fps or severity_regression or trust_regression)
    delta: dict[str, Any] = {
        "schema_version": MODELGATE_BRIDGE_SCHEMA_VERSION,
        "artifact_type": "ai_supply_chain_delta_audit",
        "disclaimer": MODELGATE_AUDIT_DISCLAIMER,
        "model_repo_id": current["model_repo"]["id"],
        "baseline_revision": baseline["model_repo"]["revision"],
        "current_revision": current["model_repo"]["revision"],
        "revision_changed": baseline["model_repo"]["revision"] != current["model_repo"]["revision"],
        "baseline_worst": base_worst,
        "current_worst": curr_worst,
        "severity_regression": severity_regression,
        "trust_remote_code_changed": base_trust != curr_trust,
        "trust_remote_code_regression": trust_regression,
        "new_findings": [curr_map[fp] for fp in new_fps],
        "resolved_findings": [base_map[fp] for fp in resolved_fps],
        "unchanged_finding_count": len(unchanged_fps),
        "sbom_delta": sbom_delta,
        "review_required": needs_review,
        "mapped_controls": list(MODELGATE_MAPPED_CONTROLS),
    }
    _assert_no_forbidden_markers(delta)
    delta["canonical_sha256"] = _canonical_sha256(delta)
    return delta


def render_delta_markdown(delta: Mapping[str, Any]) -> str:
    """Render a concise human-review Markdown report for an AI supply-chain delta audit."""
    lines = [
        f"# AI Supply-Chain Delta Audit — `{delta['model_repo_id']}`",
        "",
        f"> {delta['disclaimer']}",
        "",
        f"- **Baseline Revision:** `{delta['baseline_revision']}` (worst: `{delta['baseline_worst']}`)",
        f"- **Current Revision:** `{delta['current_revision']}` (worst: `{delta['current_worst']}`)",
        f"- **Severity Regression:** `{delta['severity_regression']}`",
        f"- **trust_remote_code Regression:** `{delta['trust_remote_code_regression']}`",
        f"- **Manual Review Required:** `{delta['review_required']}`",
        f"- **Mapped Controls:** {', '.join(delta['mapped_controls'])}",
        f"- **Canonical SHA-256:** `{delta['canonical_sha256']}`",
        "",
        f"## New Findings ({len(delta['new_findings'])})",
    ]
    if not delta["new_findings"]:
        lines.append("- None.")
    else:
        for f in delta["new_findings"]:
            lines.append(
                f"- **[{f['severity'].upper()}] `{f['rule_id']}`** at `{f['file']}:{f['line']}` — {f['message']}"
            )
    lines.append("")
    lines.append(f"## Resolved Findings ({len(delta['resolved_findings'])})")
    if not delta["resolved_findings"]:
        lines.append("- None.")
    else:
        for f in delta["resolved_findings"]:
            lines.append(f"- `{f['rule_id']}` at `{f['file']}:{f['line']}`")
    return "\n".join(lines) + "\n"
