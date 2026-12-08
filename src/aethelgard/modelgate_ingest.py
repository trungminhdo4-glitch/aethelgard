"""Offline ingestion and delta auditing of ModelGate static AI supply-chain reports.

Consumes real ModelGate canonical JSON reports (schema_version 1.0), SARIF 2.1.0 reports,
and optional CycloneDX 1.6 SBOMs as untrusted data without executing or deserializing any
model artifacts. Produces deterministic baseline-vs-current delta reports with explicit
finding-identity semantics (new, unchanged, escalated, downgraded, resolved, renamed,
unverifiable_coverage_gap) for human pre-review.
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

MODELGATE_BRIDGE_SCHEMA_VERSION: Final[str] = "1.2"
MAX_UNTRUSTED_REPORT_BYTES: Final[int] = 10 * 1024 * 1024  # 10 MiB

# Project-internal control-catalog mapping IDs (NOT official statutory certification codes).
MODELGATE_MAPPED_CONTROLS: Final[tuple[str, ...]] = ("NIS2-SCRM-03", "OWASP-AISVS-SC")
MODELGATE_INTERNAL_CONTROL_MAPPINGS: Final[tuple[dict[str, str], ...]] = (
    {
        "internal_id": "NIS2-SCRM-03",
        "kind": "project_internal_catalog_id",
        "reference_framework": "Directive (EU) 2022/2555 (NIS2) Art. 21(2)(d) — Supply-chain security",
        "note": "Project-internal AethelGard catalog mapping; static scan output does NOT constitute NIS2 legal compliance.",
    },
    {
        "internal_id": "OWASP-AISVS-SC",
        "kind": "project_internal_catalog_id",
        "reference_framework": "OWASP AI Security Verification Standard (AISVS) — Supply Chain / Model Provenance",
        "note": "Project-internal mapping to voluntary security guidance; not an external audit or certification.",
    },
)

MODELGATE_AUDIT_DISCLAIMER: Final[str] = (
    "Offline static AI supply-chain pre-review only. Input scanner reports are treated as untrusted "
    "data; a valid schema does NOT prove that a scan actually executed or was untampered. "
    "A static finding is not a complete security proof, and a clean scan does not guarantee absence "
    "of malicious behavior. This report is not legal advice, not a certification, and not a NIS2/EU-AI-Act/AISVS compliance decision."
)

SEVERITY_RANK: Final[dict[str, int]] = {
    "none": 0,
    "info": 1,
    "note": 1,
    "low": 2,
    "medium": 3,
    "warning": 3,
    "high": 4,
    "error": 4,
    "critical": 5,
}

_SARIF_LEVEL_MAP: Final[dict[str, str]] = {
    "none": "info",
    "note": "low",
    "warning": "medium",
    "error": "high",
}


class ModelGateIngestError(ValueError):
    """Raised when a ModelGate or SARIF report payload is malformed, oversized, or unsupported."""


def _finding_identity(item: Mapping[str, Any]) -> str:
    """Stable finding identity key independent of severity (supports SARIF partialFingerprints)."""
    fp = item.get("sarif_fingerprint")
    if isinstance(fp, str) and fp.strip():
        return f"sarif:{fp.strip()}"
    rule_id = str(item.get("rule_id") or item.get("rule") or item.get("id") or "UNKNOWN")
    path = str(item.get("file") or item.get("path") or "")
    line = str(int(item.get("line") or 0))
    return f"{rule_id}|{path}:{line}"


def _location_key(item: Mapping[str, Any]) -> tuple[str, int, str]:
    """Location + severity tuple used to detect rule renames across scanner versions."""
    return (
        str(item.get("file") or ""),
        int(item.get("line") or 0),
        str(item.get("severity") or "info").lower(),
    )


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _assert_no_forbidden_markers(payload: Mapping[str, Any]) -> None:
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=True).lower()
    for marker in FORBIDDEN_SBOM_EXPORT_MARKERS:
        if marker in blob:
            raise ModelGateIngestError(f"Export safety check failed: forbidden marker {marker!r} present")


def _read_bounded_json(report_path: Path | str) -> tuple[dict[str, Any], str]:
    """Read an untrusted JSON file with strict size bounds and compute its raw SHA-256."""
    path = Path(report_path)
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ModelGateIngestError(f"Failed to stat report {path}: {exc}") from exc
    if size > MAX_UNTRUSTED_REPORT_BYTES:
        raise ModelGateIngestError(
            f"Report exceeds max untrusted size ({size} > {MAX_UNTRUSTED_REPORT_BYTES} bytes)"
        )
    try:
        raw_bytes = path.read_bytes()
        raw = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ModelGateIngestError(f"Failed to read JSON report: {exc}") from exc
    if not isinstance(raw, dict):
        raise ModelGateIngestError("Report root must be a JSON object")
    return raw, hashlib.sha256(raw_bytes).hexdigest()


def _normalize_sarif_report(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a ModelGate-produced SARIF 2.1.0 document into canonical ModelGate report dict."""
    if str(raw.get("version") or "") != "2.1.0":
        raise ModelGateIngestError(f"Unsupported SARIF version: {raw.get('version')!r}")
    runs = raw.get("runs")
    if not isinstance(runs, list) or not runs or not isinstance(runs[0], dict):
        raise ModelGateIngestError("SARIF report must contain at least one run object")
    run0 = runs[0]
    driver = ((run0.get("tool") or {}).get("driver") or {}) if isinstance(run0.get("tool"), dict) else {}
    tool_name = str(driver.get("name") or "").lower()
    if tool_name != "modelgate":
        raise ModelGateIngestError(f"SARIF tool.driver.name must be 'modelgate' (got {tool_name!r})")

    props = run0.get("properties") if isinstance(run0.get("properties"), dict) else {}
    inv_props = {}
    if isinstance(run0.get("invocations"), list) and run0["invocations"] and isinstance(run0["invocations"][0], dict):
        inv_props = run0["invocations"][0].get("properties") or {}

    repo_id = str(props.get("repo_id") or inv_props.get("repo_id") or "sarif-unknown-repo")
    revision = str(props.get("revision") or inv_props.get("revision") or "unknown")

    findings_list: list[dict[str, Any]] = []
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for res in run0.get("results") or []:
        if not isinstance(res, dict):
            continue
        rule_id = str(res.get("ruleId") or "UNKNOWN")
        level = str(res.get("level") or "warning").lower()
        res_props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
        sev = str(res_props.get("severity") or _SARIF_LEVEL_MAP.get(level, "medium")).lower()
        if sev not in counts:
            sev = "medium"
        counts[sev] += 1

        file_path = ""
        line_no = 0
        locs = res.get("locations")
        if isinstance(locs, list) and locs and isinstance(locs[0], dict):
            phys = locs[0].get("physicalLocation") or {}
            if isinstance(phys, dict):
                art = phys.get("artifactLocation") or {}
                if isinstance(art, dict):
                    file_path = str(art.get("uri") or "")
                reg = phys.get("region") or {}
                if isinstance(reg, dict):
                    line_no = int(reg.get("startLine") or 0)

        msg_obj = res.get("message")
        msg_text = str(msg_obj.get("text") if isinstance(msg_obj, dict) else (msg_obj or ""))
        pfp = res.get("partialFingerprints") if isinstance(res.get("partialFingerprints"), dict) else {}
        sarif_fp = next((str(v) for v in pfp.values() if isinstance(v, str) and v.strip()), None)

        findings_list.append(
            {
                "rule": rule_id,
                "severity": sev,
                "file": file_path,
                "line": line_no,
                "message": msg_text,
                "sarif_fingerprint": sarif_fp,
            }
        )

    worst = "none"
    for sev_name in ("critical", "high", "medium", "low", "info"):
        if counts[sev_name] > 0:
            worst = sev_name
            break

    return {
        "schema_version": "1.0",
        "source_format": "sarif-2.1.0",
        "tool": {
            "name": "modelgate",
            "version": str(driver.get("version") or "unknown"),
            "mode": "static-read-only",
        },
        "repo": {"id": repo_id, "type": "model", "revision": revision},
        "analysis": {"scan_coverage": props.get("scan_coverage")},
        "trust_remote_code": {},
        "findings": findings_list,
        "summary": {**counts, "worst": worst, "exit_code": 1 if counts["critical"] + counts["high"] > 0 else 0},
    }


def load_modelgate_report(report_path: Path | str) -> dict[str, Any]:
    """Load and validate a ModelGate JSON (schema_version 1.0) or SARIF 2.1.0 report."""
    raw, raw_sha = _read_bounded_json(report_path)

    if "runs" in raw and "$schema" in raw or raw.get("version") == "2.1.0":
        normalized = _normalize_sarif_report(raw)
        normalized["_raw_sha256"] = raw_sha
        return normalized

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

    out = dict(raw)
    out.setdefault("source_format", "modelgate-json-1.0")
    out["_raw_sha256"] = raw_sha
    return out


def ingest_modelgate_snapshot(
    report_path: Path | str,
    sbom_path: Path | str | None = None,
) -> dict[str, Any]:
    """Ingest one ModelGate JSON or SARIF report (plus optional CycloneDX 1.6 SBOM)."""
    raw = load_modelgate_report(report_path)
    repo = raw["repo"]
    trust = raw.get("trust_remote_code") or {}
    analysis = raw.get("analysis") if isinstance(raw.get("analysis"), dict) else {}
    coverage_raw = analysis.get("scan_coverage") if isinstance(analysis.get("scan_coverage"), dict) else None
    summary = raw["summary"]
    findings_raw = raw.get("findings") or []

    # Real ModelGate JSON uses config_flag / auto_map_count / card_mentions; P14 synthetic used required / documented
    trust_required = bool(
        trust.get("required")
        or trust.get("config_flag")
        or int(trust.get("auto_map_count") or 0) > 0
    )
    trust_documented = bool(trust.get("documented") or int(trust.get("card_mentions") or 0) > 0)

    normalized_findings: list[dict[str, Any]] = []
    seen_identities: set[str] = set()
    duplicate_identities: list[str] = []

    for item in findings_raw:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("rule") or item.get("rule_id") or item.get("id") or "UNKNOWN")
        sev = str(item.get("severity") or "info").lower()
        file_path = str(item.get("file") or item.get("path") or "")
        line_no = int(item.get("line") or 0)
        ident = _finding_identity({**item, "rule_id": rule_id, "file": file_path, "line": line_no})
        if ident in seen_identities:
            duplicate_identities.append(ident)
        seen_identities.add(ident)
        normalized_findings.append(
            {
                "identity": ident,
                "fingerprint": f"{rule_id}|{sev}|{file_path}:{line_no}",
                "rule_id": rule_id,
                "severity": sev,
                "file": file_path,
                "line": line_no,
                "message": str(item.get("message") or item.get("title") or ""),
                "mapped_controls": list(MODELGATE_MAPPED_CONTROLS),
                "review_status": "needs_manual_review" if SEVERITY_RANK.get(sev, 0) >= 3 else "informational",
            }
        )
    normalized_findings.sort(key=lambda x: (-SEVERITY_RANK.get(x["severity"], 0), x["identity"]))

    # Determine scan coverage completeness (explicit scan_coverage or inferred from MG-MISS/MG-LIMIT findings)
    inferred_incomplete_rules = {"MG-MISS-001", "MG-LIMIT-001", "MG-LFS-001", "MG-CFG-001", "MG-CFG-002", "MG-AUTO-001"}
    inferred_reasons = sorted({f["rule_id"] for f in normalized_findings if f["rule_id"] in inferred_incomplete_rules})
    if coverage_raw is not None:
        scan_coverage = {
            "present": True,
            "complete": bool(coverage_raw.get("complete", False)),
            "unverified_reasons": list(coverage_raw.get("unverified_reasons") or []),
            "python_files_analyzed": int(coverage_raw.get("python_files_analyzed") or 0),
            "python_files_skipped": int(coverage_raw.get("python_files_skipped") or 0),
            "auto_map_unverified": int(coverage_raw.get("auto_map_unverified") or 0),
        }
    else:
        scan_coverage = {
            "present": False,
            "complete": len(inferred_reasons) == 0,
            "unverified_reasons": inferred_reasons,
            "python_files_analyzed": len(analysis.get("analyzed_files") or []),
            "python_files_skipped": 0,
            "auto_map_unverified": sum(1 for f in normalized_findings if f["rule_id"] == "MG-MISS-001"),
        }

    if coverage_raw is not None and isinstance(coverage_raw.get("artifacts"), list):
        scan_coverage["artifact_status"] = {
            str(a["path"]): str(a.get("status") or "unknown")
            for a in coverage_raw["artifacts"]
            if isinstance(a, dict) and a.get("path")
        }
        scan_coverage["unsupported_artifacts"] = int(coverage_raw.get("unsupported_artifacts") or 0)
        scan_coverage["status_counts"] = {
            str(k): int(v)
            for k, v in (coverage_raw.get("status_counts") or {}).items()
            if isinstance(v, int)
        }
        scan_coverage["rule_families"] = {
            str(f.get("family")): str(f.get("status"))
            for f in coverage_raw.get("rule_families") or []
            if isinstance(f, dict) and f.get("family")
        }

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
        "source_format": str(raw.get("source_format") or "modelgate-json-1.0"),
        "source_report_sha256": str(raw.get("_raw_sha256") or ""),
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
            "required": trust_required,
            "documented": trust_documented,
        },
        "scan_coverage": scan_coverage,
        "duplicate_finding_identities": sorted(set(duplicate_identities)),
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
        "internal_control_mappings": list(MODELGATE_INTERNAL_CONTROL_MAPPINGS),
    }
    _assert_no_forbidden_markers(snapshot)
    snapshot["canonical_sha256"] = _canonical_sha256(snapshot)
    return snapshot


def load_rule_catalog(path: Path | str) -> dict[str, str]:
    """Load the output of `modelgate rules --format json`: rule id -> sha256 of its definition."""
    p = Path(path)
    try:
        if p.stat().st_size > MAX_UNTRUSTED_REPORT_BYTES:
            raise ModelGateIngestError("rule catalog exceeds max untrusted size")
        raw = json.loads(p.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ModelGateIngestError(f"Failed to read rule catalog: {exc}") from exc
    if not isinstance(raw, list):
        raise ModelGateIngestError(
            "rule catalog must be the JSON list printed by `modelgate rules --format json`"
        )
    out: dict[str, str] = {}
    for item in raw:
        if not isinstance(item, dict) or not item.get("id"):
            raise ModelGateIngestError("rule catalog entry without id")
        out[str(item["id"])] = _canonical_sha256(item)
    return out


def _rule_changes(base: Mapping[str, str] | None, curr: Mapping[str, str] | None) -> dict[str, str]:
    if base is None or curr is None:
        return {}
    changes: dict[str, str] = {}
    for rid in sorted(set(base) | set(curr)):
        if rid not in curr:
            changes[rid] = "removed"
        elif rid not in base:
            changes[rid] = "added"
        elif base[rid] != curr[rid]:
            changes[rid] = "definition_changed"
    return changes


# Absence bases accepted as "absent in the current scan". None of them is proof of remediation.
ABSENCE_BASES: Final[tuple[str, ...]] = (
    "file_rescanned_fully",
    "file_removed_from_repository",
    "repository_rescanned_complete_scope",
)


def _absence_basis(
    finding: Mapping[str, Any],
    curr_cov: Mapping[str, Any],
    *,
    scanner_changed: bool,
    rules_known: bool,
    rule_changes: Mapping[str, str],
) -> tuple[str | None, str]:
    """Why a baseline finding is missing: (accepted basis, "") or (None, unverifiable reason)."""
    rid = str(finding.get("rule_id") or "")
    if rule_changes.get(rid) in ("removed", "definition_changed"):
        return None, f"rule_{rule_changes[rid]}"
    if scanner_changed and not rules_known:
        return None, "scanner_version_changed_rule_definitions_unknown"
    artifacts = curr_cov.get("artifact_status")
    file_path = str(finding.get("file") or "")
    if isinstance(artifacts, Mapping) and file_path:
        status = artifacts.get(file_path)
        known = {None: "file_removed_from_repository", "full": "file_rescanned_fully"}
        accepted = known.get(status)
        return (accepted, "") if accepted else (None, f"artifact_{status}")
    if bool(curr_cov.get("complete", False)):
        return "repository_rescanned_complete_scope", ""
    return None, ",".join(curr_cov.get("unverified_reasons") or ["coverage_unknown"])


def diff_modelgate_snapshots(
    baseline: Mapping[str, Any],
    current: Mapping[str, Any],
    *,
    allow_repo_mismatch: bool = False,
    baseline_rules: Mapping[str, str] | None = None,
    current_rules: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Compute a deterministic baseline-vs-current AI supply-chain delta audit.

    Finding states: new, unchanged, escalated, downgraded, renamed, absent,
    unverifiable_coverage_gap.
    A finding missing from the current scan is never reported as fixed: "absent" carries the basis
    (file re-scanned fully, file removed, complete scope) and remediation_verified=False; a missing
    finding whose file, rule definition or scanner context changed is "unverifiable_coverage_gap".
    """
    base_repo_id = str(baseline["model_repo"]["id"])
    curr_repo_id = str(current["model_repo"]["id"])
    if base_repo_id != curr_repo_id and not allow_repo_mismatch:
        raise ModelGateIngestError(
            f"Model repository identity mismatch: baseline={base_repo_id!r} != current={curr_repo_id!r} "
            "(pass allow_repo_mismatch=True to override)"
        )

    warnings: list[str] = []
    if base_repo_id != curr_repo_id:
        warnings.append(f"model_repo_mismatch:{base_repo_id}->{curr_repo_id}")
    scanner_changed = baseline["source_tool"]["version"] != current["source_tool"]["version"]
    rules_known = baseline_rules is not None and current_rules is not None
    rule_changes = _rule_changes(baseline_rules, current_rules)
    if rule_changes:
        warnings.append(
            "rule_definitions_changed:"
            + ",".join(f"{k}={v}" for k, v in sorted(rule_changes.items()))
        )
    if (
        baseline["model_repo"]["revision"] == current["model_repo"]["revision"]
        and baseline.get("source_report_sha256")
        and baseline.get("source_report_sha256") != current.get("source_report_sha256")
        and not scanner_changed
    ):
        warnings.append("same_revision_different_report")
    if scanner_changed:
        warnings.append(
            f"scanner_version_changed:{baseline['source_tool']['version']}->{current['source_tool']['version']}"
        )
    if baseline["model_repo"]["revision"] == "unknown" or current["model_repo"]["revision"] == "unknown":
        warnings.append("missing_revision_metadata")
    if baseline.get("duplicate_finding_identities") or current.get("duplicate_finding_identities"):
        warnings.append("duplicate_finding_identities_present")

    curr_cov = current.get("scan_coverage") or {"complete": True, "unverified_reasons": []}
    curr_scan_complete = bool(curr_cov.get("complete", True))
    if not curr_scan_complete:
        warnings.append("current_scan_coverage_incomplete:" + ",".join(curr_cov.get("unverified_reasons") or ["unknown"]))

    base_map = {f.get("identity", f["fingerprint"]): f for f in baseline.get("findings", [])}
    curr_map = {f.get("identity", f["fingerprint"]): f for f in current.get("findings", [])}

    unchanged: list[dict[str, Any]] = []
    escalated: list[dict[str, Any]] = []
    downgraded: list[dict[str, Any]] = []

    for ident in sorted(set(base_map) & set(curr_map)):
        bf, cf = base_map[ident], curr_map[ident]
        br = SEVERITY_RANK.get(bf["severity"], 0)
        cr = SEVERITY_RANK.get(cf["severity"], 0)
        if cr > br:
            escalated.append({**cf, "baseline_severity": bf["severity"], "delta_state": "escalated", "sarif_baseline_state": "updated"})
        elif cr < br:
            downgraded.append({**cf, "baseline_severity": bf["severity"], "delta_state": "downgraded", "sarif_baseline_state": "updated"})
        else:
            unchanged.append({**cf, "delta_state": "unchanged", "sarif_baseline_state": "unchanged"})

    only_base = {k: base_map[k] for k in sorted(set(base_map) - set(curr_map))}
    only_curr = {k: curr_map[k] for k in sorted(set(curr_map) - set(base_map))}

    # Detect rule renames (same file + line + severity, different rule_id)
    renamed: list[dict[str, Any]] = []
    matched_base_keys: set[str] = set()
    matched_curr_keys: set[str] = set()
    curr_by_loc: dict[tuple[str, int, str], list[str]] = {}
    for ck, cf in only_curr.items():
        if cf.get("file"):
            curr_by_loc.setdefault(_location_key(cf), []).append(ck)
    for bk, bf in only_base.items():
        lk = _location_key(bf)
        cands = [ck for ck in curr_by_loc.get(lk, []) if ck not in matched_curr_keys]
        if cands:
            ck = cands[0]
            cf = only_curr[ck]
            matched_base_keys.add(bk)
            matched_curr_keys.add(ck)
            renamed.append(
                {
                    **cf,
                    "previous_rule_id": bf["rule_id"],
                    "delta_state": "renamed",
                    "sarif_baseline_state": "updated",
                }
            )

    new_findings = [
        {**only_curr[k], "delta_state": "new", "sarif_baseline_state": "new"}
        for k in sorted(set(only_curr) - matched_curr_keys)
    ]

    # Missing findings are never "resolved": absence is judged per artifact, scanner and
    # rule definition.
    absent_findings: list[dict[str, Any]] = []
    unverifiable_findings: list[dict[str, Any]] = []
    for k in sorted(set(only_base) - matched_base_keys):
        bf = only_base[k]
        basis, reason = _absence_basis(
            bf,
            curr_cov,
            scanner_changed=scanner_changed,
            rules_known=rules_known,
            rule_changes=rule_changes,
        )
        if basis is not None:
            absent_findings.append(
                {
                    **bf,
                    "delta_state": "absent",
                    "absence_basis": basis,
                    "remediation_verified": False,
                    "sarif_baseline_state": "absent",
                }
            )
        else:
            unverifiable_findings.append(
                {
                    **bf,
                    "delta_state": "unverifiable_coverage_gap",
                    "sarif_baseline_state": "absent",
                    "remediation_verified": False,
                    "unverifiable_reasons": [r for r in reason.split(",") if r],
                }
            )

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

    needs_review = bool(
        new_findings
        or escalated
        or unverifiable_findings
        or severity_regression
        or trust_regression
        or (not curr_scan_complete)
    )
    delta: dict[str, Any] = {
        "schema_version": MODELGATE_BRIDGE_SCHEMA_VERSION,
        "artifact_type": "ai_supply_chain_delta_audit",
        "disclaimer": MODELGATE_AUDIT_DISCLAIMER,
        "model_repo_id": curr_repo_id,
        "baseline_revision": baseline["model_repo"]["revision"],
        "current_revision": current["model_repo"]["revision"],
        "revision_changed": baseline["model_repo"]["revision"] != current["model_repo"]["revision"],
        "baseline_tool_version": baseline["source_tool"]["version"],
        "current_tool_version": current["source_tool"]["version"],
        "baseline_report_sha256": baseline.get("source_report_sha256", ""),
        "current_report_sha256": current.get("source_report_sha256", ""),
        "current_scan_coverage": curr_cov,
        "warnings": warnings,
        "baseline_worst": base_worst,
        "current_worst": curr_worst,
        "severity_regression": severity_regression,
        "trust_remote_code_changed": base_trust != curr_trust,
        "trust_remote_code_regression": trust_regression,
        "new_findings": new_findings,
        "escalated_findings": escalated,
        "downgraded_findings": downgraded,
        "renamed_findings": renamed,
        "absent_findings": absent_findings,
        "unverifiable_findings": unverifiable_findings,
        "unchanged_findings": unchanged,
        "unchanged_finding_count": len(unchanged),
        "rule_definition_changes": rule_changes,
        "rule_definitions_compared": rules_known,
        "sbom_delta": sbom_delta,
        "review_required": needs_review,
        "mapped_controls": list(MODELGATE_MAPPED_CONTROLS),
        "internal_control_mappings": list(MODELGATE_INTERNAL_CONTROL_MAPPINGS),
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
        f"- **Baseline Revision:** `{delta['baseline_revision']}` (worst: `{delta['baseline_worst']}`, tool: `{delta.get('baseline_tool_version', 'unknown')}`)",
        f"- **Current Revision:** `{delta['current_revision']}` (worst: `{delta['current_worst']}`, tool: `{delta.get('current_tool_version', 'unknown')}`)",
        f"- **Current Scan Coverage Complete:** `{delta.get('current_scan_coverage', {}).get('complete', True)}`",
        f"- **Severity Regression:** `{delta['severity_regression']}`",
        f"- **trust_remote_code Regression:** `{delta['trust_remote_code_regression']}`",
        f"- **Manual Review Required:** `{delta['review_required']}`",
        f"- **Internal Control Mappings:** {', '.join(delta['mapped_controls'])} (project-internal IDs; not a compliance certification)",
        f"- **Canonical SHA-256:** `{delta['canonical_sha256']}`",
    ]
    if delta.get("warnings"):
        lines.append(f"- **Diagnostics / Warnings:** {', '.join(delta['warnings'])}")
    lines.extend(["", f"## New Findings ({len(delta['new_findings'])})"])
    if not delta["new_findings"]:
        lines.append("- None.")
    else:
        for f in delta["new_findings"]:
            lines.append(f"- **[{f['severity'].upper()}] `{f['rule_id']}`** at `{f['file']}:{f['line']}` — {f['message']}")

    if delta.get("escalated_findings"):
        lines.extend(["", f"## Escalated Findings ({len(delta['escalated_findings'])})"])
        for f in delta["escalated_findings"]:
            lines.append(f"- **`{f['rule_id']}`** at `{f['file']}:{f['line']}`: `{f['baseline_severity']}` -> `{f['severity']}`")

    if delta.get("unverifiable_findings"):
        lines.extend(["", f"## Unverifiable Due to Incomplete Coverage ({len(delta['unverifiable_findings'])})"])
        for f in delta["unverifiable_findings"]:
            lines.append(f"- **`{f['rule_id']}`** at `{f['file']}:{f['line']}` (NOT marked resolved; reasons: {', '.join(f.get('unverifiable_reasons') or [])})")

    lines.extend(
        [
            "",
            f"## Absent in Current Scan ({len(delta['absent_findings'])})",
            "_Absence is not independent proof of remediation; each entry states why "
            "the scanner no longer reports it._",
        ]
    )
    if not delta["absent_findings"]:
        lines.append("- None.")
    else:
        for f in delta["absent_findings"]:
            lines.append(
                f"- `{f['rule_id']}` at `{f['file']}:{f['line']}` — basis: `{f['absence_basis']}`"
            )
    cov = delta.get("current_scan_coverage") or {}
    if cov.get("status_counts"):
        counts = ", ".join(f"{k}={v}" for k, v in sorted(cov["status_counts"].items()))
        lines.extend(["", "## Current Scan Coverage (per artifact)", f"- {counts}"])
        for path, status in sorted((cov.get("artifact_status") or {}).items()):
            if status != "full":
                lines.append(f"- `{path}`: {status}")
    return "\n".join(lines) + "\n"


_SARIF_LEVEL_OUT: Final[dict[str, str]] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def render_delta_sarif(delta: Mapping[str, Any]) -> str:
    """SARIF 2.1.0 log of the delta: one result per finding with a standard baselineState.

    baselineState follows SARIF 2.1.0 section 3.27.24 (new / unchanged / updated / absent).
    Absent results are emitted with kind "informational" and level "none";
    properties.absence_basis says why they are absent and
    properties.remediation_verified is always false.
    """
    results: list[dict[str, Any]] = []
    groups = (
        ("new_findings", "new"),
        ("unchanged_findings", "unchanged"),
        ("escalated_findings", "updated"),
        ("downgraded_findings", "updated"),
        ("renamed_findings", "updated"),
        ("absent_findings", "absent"),
        ("unverifiable_findings", "absent"),
    )
    for key, state in groups:
        for f in delta.get(key) or []:
            res: dict[str, Any] = {
                "ruleId": f["rule_id"],
                "baselineState": state,
                "message": {"text": f.get("message") or f["rule_id"]},
                "partialFingerprints": {
                    "aethelgardIdentity/v1": f.get("identity", f.get("fingerprint", ""))
                },
                "properties": {"delta_state": f["delta_state"], "severity": f["severity"]},
            }
            if state == "absent":
                res["kind"] = "informational"
                res["level"] = "none"
                res["properties"]["remediation_verified"] = False
                if f.get("absence_basis"):
                    res["properties"]["absence_basis"] = f["absence_basis"]
                if f.get("unverifiable_reasons") is not None:
                    res["properties"]["unverifiable_reasons"] = f["unverifiable_reasons"]
            else:
                res["level"] = _SARIF_LEVEL_OUT.get(f["severity"], "warning")
            if f.get("previous_rule_id"):
                res["properties"]["previous_rule_id"] = f["previous_rule_id"]
            if f.get("baseline_severity"):
                res["properties"]["baseline_severity"] = f["baseline_severity"]
            if f.get("file"):
                loc: dict[str, Any] = {"artifactLocation": {"uri": f["file"]}}
                if int(f.get("line") or 0) > 0:
                    loc["region"] = {"startLine": int(f["line"])}
                res["locations"] = [{"physicalLocation": loc}]
            results.append(res)
    log = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "aethelgard-modelgate-diff"}},
                "automationDetails": {
                    "id": f"modelgate-diff/{delta['model_repo_id']}/{delta['current_revision']}"
                },
                "results": results,
                "properties": {
                    "disclaimer": delta["disclaimer"],
                    "baseline_revision": delta["baseline_revision"],
                    "current_revision": delta["current_revision"],
                    "warnings": list(delta.get("warnings") or []),
                    "current_scan_coverage": delta.get("current_scan_coverage"),
                    "review_required": delta["review_required"],
                    "canonical_sha256": delta["canonical_sha256"],
                },
            }
        ],
    }
    return json.dumps(log, indent=2, sort_keys=True) + "\n"
