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
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from aethelgard.errors import (
    EXIT_C_SCRM_ERROR,
    EXIT_MODELGATE_INCOMPLETE,
    EXIT_MODELGATE_REVIEW_REQUIRED,
)
from aethelgard.redaction_preflight import has_sensitive_markers, mask_sensitive_text
from aethelgard.sbom import (
    FORBIDDEN_SBOM_EXPORT_MARKERS,
    MAX_COMPONENTS,
    SbomError,
    build_sbom_findings_report,
    build_sbom_inventory,
    read_bounded_sbom_json,
)

MODELGATE_BRIDGE_SCHEMA_VERSION: Final[str] = "1.3"
# Identifier of the canonical representation used for every digest below (see
# docs/modelgate-provenance.md). Bump it whenever the canonical form changes.
CANONICALIZATION_ID: Final[str] = "aethelgard-modelgate-canonical/1"
# "header_inspected" (ModelGate report 1.0): a weight header was read, tensor
# payload bytes were not. It is valid coverage but never "file_rescanned_fully".
COVERAGE_STATES: Final[tuple[str, ...]] = (
    "full",
    "header_inspected",
    "partial",
    "unsupported",
    "not_checked",
    "failed",
    "unknown",
)
_COVERAGE_COUNTERS: Final[tuple[str, ...]] = (
    "total_tree_files",
    "python_files_discovered",
    "python_files_analyzed",
    "python_files_skipped",
    "auto_map_entries_total",
    "auto_map_targets_checked",
    "auto_map_unverified",
    "unsupported_artifacts",
)
_INFERRED_INCOMPLETE_RULES: Final[frozenset[str]] = frozenset(
    {"MG-MISS-001", "MG-LIMIT-001", "MG-LFS-001", "MG-CFG-001", "MG-CFG-002", "MG-AUTO-001"}
)
MAX_UNTRUSTED_REPORT_BYTES: Final[int] = 10 * 1024 * 1024  # 10 MiB

# Project-internal control-catalog mapping IDs (NOT official statutory certification codes).
MODELGATE_MAPPED_CONTROLS: Final[tuple[str, ...]] = ("NIS2-SCRM-03", "OWASP-AISVS-SC")
MODELGATE_INTERNAL_CONTROL_MAPPINGS: Final[tuple[dict[str, str], ...]] = (
    {
        "internal_id": "NIS2-SCRM-03",
        "kind": "project_internal_catalog_id",
        "reference_framework": (
            "Directive (EU) 2022/2555 (NIS2) Art. 21(2)(d) — Supply-chain security"
        ),
        "note": (
            "Project-internal AethelGard catalog mapping; static scan output does NOT "
            "constitute NIS2 legal compliance."
        ),
    },
    {
        "internal_id": "OWASP-AISVS-SC",
        "kind": "project_internal_catalog_id",
        "reference_framework": (
            "OWASP AI Security Verification Standard (AISVS) — Supply Chain / Model Provenance"
        ),
        "note": (
            "Project-internal mapping to voluntary security guidance; not an external audit "
            "or certification."
        ),
    },
)

MODELGATE_AUDIT_DISCLAIMER: Final[str] = (
    "Offline static AI supply-chain pre-review only. Input scanner reports are treated as "
    "untrusted data; a valid schema does NOT prove that a scan actually executed or was "
    "untampered. A static finding is not a complete security proof, and a clean scan does not "
    "guarantee absence of malicious behavior. This report is not legal advice, not a "
    "certification, and not a NIS2/EU-AI-Act/AISVS compliance decision."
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


def _findings_by_identity(findings: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Identity -> finding; with duplicate identities the most severe one wins.

    A report may list one identity twice with different severities. Keeping the last or
    first entry would make the result depend on order and could hide an escalation.
    """
    out: dict[str, Any] = {}
    for f in findings:
        key = f.get("identity", f["fingerprint"])
        prev = out.get(key)
        if prev is None or SEVERITY_RANK.get(f["severity"], 0) > SEVERITY_RANK.get(
            prev["severity"], 0
        ):
            out[key] = f
    return out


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
            raise ModelGateIngestError(
                f"Export safety check failed: forbidden marker {marker!r} present"
            )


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


_HF_PREFIX: Final[str] = "https://huggingface.co/"


def _repo_from_url(url: Any) -> tuple[str, str]:
    """Repository id from ModelGate's canonical URL; ("", "model") if it is not one."""
    if not isinstance(url, str) or not url.startswith(_HF_PREFIX):
        return "", "model"
    rest = url[len(_HF_PREFIX) :]
    repo_type = "model"
    if rest.startswith("datasets/"):
        rest, repo_type = rest[len("datasets/") :], "dataset"
    parts = rest.split("/")
    if len(parts) != 2 or not all(parts) or any(c in rest for c in "?#\\ "):
        return "", "model"
    return rest, repo_type


def _extract_sarif_location(res: Mapping[str, Any]) -> tuple[str, int]:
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
    return file_path, line_no


def _normalize_sarif_result(res: Mapping[str, Any], counts: dict[str, int]) -> dict[str, Any]:
    rule_id = str(res.get("ruleId") or "UNKNOWN")
    level = str(res.get("level") or "warning").lower()
    res_props: dict[str, Any] = (
        res["properties"] if isinstance(res.get("properties"), dict) else {}
    )
    sev = str(res_props.get("severity") or _SARIF_LEVEL_MAP.get(level, "medium")).lower()
    if sev not in counts:
        sev = "medium"
    counts[sev] += 1
    file_path, line_no = _extract_sarif_location(res)
    msg_obj = res.get("message")
    msg_text = str(msg_obj.get("text") if isinstance(msg_obj, dict) else (msg_obj or ""))
    pfp: dict[str, Any] = (
        res["partialFingerprints"] if isinstance(res.get("partialFingerprints"), dict) else {}
    )
    sarif_fp = next((str(v) for v in pfp.values() if isinstance(v, str) and v.strip()), None)
    return {
        "rule": rule_id,
        "severity": sev,
        "file": file_path,
        "line": line_no,
        "message": msg_text,
        "sarif_fingerprint": sarif_fp,
    }


def _normalize_sarif_report(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a ModelGate-produced SARIF 2.1.0 document into canonical ModelGate report dict."""
    if str(raw.get("version") or "") != "2.1.0":
        raise ModelGateIngestError(f"Unsupported SARIF version: {raw.get('version')!r}")
    runs = raw.get("runs")
    if not isinstance(runs, list) or not runs or not isinstance(runs[0], dict):
        raise ModelGateIngestError("SARIF report must contain at least one run object")
    run0 = runs[0]
    driver = (
        ((run0.get("tool") or {}).get("driver") or {}) if isinstance(run0.get("tool"), dict) else {}
    )
    tool_name = str(driver.get("name") or "").lower()
    if tool_name != "modelgate":
        raise ModelGateIngestError(
            f"SARIF tool.driver.name must be 'modelgate' (got {tool_name!r})"
        )

    props: dict[str, Any] = run0["properties"] if isinstance(run0.get("properties"), dict) else {}
    inv_props: dict[str, Any] = {}
    scan_time = None
    invocations = run0.get("invocations")
    if isinstance(invocations, list) and invocations and isinstance(invocations[0], dict):
        raw_inv_props = invocations[0].get("properties")
        if isinstance(raw_inv_props, dict):
            inv_props = raw_inv_props
        end = invocations[0].get("endTimeUtc")
        scan_time = str(end) if isinstance(end, str) and end else None

    repo_id = str(props.get("repo_id") or inv_props.get("repo_id") or "")
    repo_type = "model"
    if not repo_id:
        # SARIF from ModelGate before phase 16 carries only the canonical repository URL.
        repo_id, repo_type = _repo_from_url(inv_props.get("repository"))
    revision = str(props.get("revision") or inv_props.get("revision") or "unknown")

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    findings_list = [
        _normalize_sarif_result(res, counts)
        for res in (run0.get("results") or [])
        if isinstance(res, dict)
    ]

    worst = next(
        (s for s in ("critical", "high", "medium", "low", "info") if counts[s] > 0),
        "none",
    )

    return {
        "schema_version": "1.0",
        "source_format": "sarif-2.1.0",
        "tool": {
            "name": "modelgate",
            "version": str(driver.get("version") or "unknown"),
            "mode": "static-read-only",
        },
        "repo": {"id": repo_id, "type": repo_type, "revision": revision},
        "analysis": (
            {"scan_coverage": props["scan_coverage"], "generated_at": scan_time}
            if "scan_coverage" in props
            else {"generated_at": scan_time}
        ),
        "trust_remote_code": {},
        "findings": findings_list,
        "summary": {
            **counts,
            "worst": worst,
            "exit_code": 1 if counts["critical"] + counts["high"] > 0 else 0,
        },
    }


def load_modelgate_report(report_path: Path | str) -> dict[str, Any]:
    """Load and validate a ModelGate JSON (schema_version 1.0) or SARIF 2.1.0 report."""
    raw, raw_sha = _read_bounded_json(report_path)

    if ("runs" in raw and "$schema" in raw) or raw.get("version") == "2.1.0":
        normalized = _normalize_sarif_report(raw)
        normalized["_raw_sha256"] = raw_sha
        return normalized

    if str(raw.get("schema_version") or "") != "1.0":
        raise ModelGateIngestError(
            f"Unsupported ModelGate schema_version: {raw.get('schema_version')!r}"
        )

    tool = raw.get("tool")
    if not isinstance(tool, dict) or str(tool.get("name") or "").lower() != "modelgate":
        raise ModelGateIngestError("Report tool.name must be 'modelgate'")
    if str(tool.get("mode") or "") != "static-read-only":
        raise ModelGateIngestError("Only static-read-only ModelGate reports are accepted")

    repo = raw.get("repo")
    if not isinstance(repo, dict) or not isinstance(repo.get("id"), str) or not repo["id"].strip():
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


def _scan_time(analysis: Mapping[str, Any]) -> str | None:
    value = analysis.get("generated_at")
    return value if isinstance(value, str) and value.strip() else None


_RFC3339: Final = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d+))?([Zz]|[+-]\d{2}:\d{2})$"
)


def _parse_scan_time(value: Any) -> datetime | None:
    """RFC 3339 timestamp -> aware datetime (fraction cut to microseconds); None if invalid."""
    if not isinstance(value, str):
        return None
    m = _RFC3339.match(value.strip())
    if not m:
        return None
    frac = (m.group(7) or "")[:6].ljust(6, "0")
    tz = "+00:00" if m.group(8) in ("Z", "z") else m.group(8)
    try:
        return datetime.fromisoformat(
            f"{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)}:{m.group(5)}:{m.group(6)}.{frac}{tz}"
        )
    except ValueError:
        return None


def _input_consistency(
    repo: Mapping[str, Any],
    repo_id: str,
    analysis: Mapping[str, Any],
    summary: Mapping[str, Any],
    findings: list[dict[str, Any]],
) -> list[str]:
    """Internal contradictions of one untrusted report; reported as warnings, never resolved."""
    problems: list[str] = []
    url_id, _ = _repo_from_url(repo.get("url"))
    if url_id and repo_id and url_id != repo_id:
        problems.append("repo_url_id_mismatch")
    stamp = analysis.get("generated_at")
    if stamp is not None and _parse_scan_time(stamp) is None:
        problems.append("scan_time_invalid")
    counted = {sev: 0 for sev in ("critical", "high", "medium", "low", "info")}
    for f in findings:
        if f["severity"] in counted:
            counted[f["severity"]] += 1
    for sev, n in counted.items():
        if sev in summary and (not _is_count(summary[sev]) or summary[sev] != n):
            problems.append("summary_counts_mismatch")
            break
    computed_worst = "none"
    for sev_name in ("critical", "high", "medium", "low", "info"):
        if counted[sev_name] > 0:
            computed_worst = sev_name
            break
    if "worst" in summary:
        raw_worst = summary["worst"]
        if not isinstance(raw_worst, str) or raw_worst.strip().lower() != computed_worst:
            problems.append("summary_worst_mismatch")
    return problems


def _findings_digest(findings: list[dict[str, Any]]) -> str:
    """Semantic digest of what was found: the sorted multiset of (rule, severity, file, line).

    Scan time, report formatting, messages, evidence excerpts and the input format (JSON or
    SARIF) do not enter it, so a rescan with the same result keeps the digest.
    """
    items = sorted([f["rule_id"], f["severity"], f["file"], int(f["line"])] for f in findings)
    blob = json.dumps(items, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _normalize_coverage(
    analysis: Mapping[str, Any], findings: list[dict[str, Any]]
) -> dict[str, Any]:
    """Normalize analysis.scan_coverage. Missing or contradictory metadata is never "complete".

    state is "valid", "absent" (older reports without the block) or "invalid" (wrong types or
    internal contradictions). Only a valid block can support an absence basis.
    """
    inferred = sorted(
        {f["rule_id"] for f in findings if f["rule_id"] in _INFERRED_INCOMPLETE_RULES}
    )
    raw = analysis.get("scan_coverage")
    if raw is None:
        return {
            "present": False,
            "state": "absent",
            "complete": False,
            "unverified_reasons": [
                "scan_coverage_absent",
                *(f"inferred_from_{r}" for r in inferred),
            ],
            "python_files_analyzed": len(analysis.get("analyzed_files") or []),
            "python_files_skipped": 0,
            "auto_map_unverified": sum(1 for f in findings if f["rule_id"] == "MG-MISS-001"),
        }
    if not isinstance(raw, dict):
        return {
            "present": True,
            "state": "invalid",
            "complete": False,
            "unverified_reasons": ["scan_coverage_invalid:not_an_object"],
            "python_files_analyzed": 0,
            "python_files_skipped": 0,
            "auto_map_unverified": 0,
        }

    problems: list[str] = []
    complete = raw.get("complete")
    if not isinstance(complete, bool):
        problems.append("complete_not_boolean")
    reasons_raw = raw.get("unverified_reasons") or []
    if not isinstance(reasons_raw, list) or not all(isinstance(r, str) for r in reasons_raw):
        problems.append("unverified_reasons_not_string_list")
        reasons_raw = (
            [r for r in reasons_raw if isinstance(r, str)] if isinstance(reasons_raw, list) else []
        )
    if complete is True and reasons_raw:
        problems.append("complete_with_unverified_reasons")
    counters = _coverage_counters(raw, problems)
    skipped = counters.get("python_files_skipped", 0) + counters.get("auto_map_unverified", 0)
    if complete is True and skipped > 0:
        problems.append("complete_with_skipped_or_unverified")

    out: dict[str, Any] = {
        "present": True,
        "complete": complete is True,
        "unverified_reasons": list(reasons_raw),
        "python_files_analyzed": counters.get("python_files_analyzed", 0),
        "python_files_skipped": counters.get("python_files_skipped", 0),
        "auto_map_unverified": counters.get("auto_map_unverified", 0),
    }

    if raw.get("artifacts") is not None:
        out.update(_artifact_coverage(raw, complete is True, counters, problems))

    if problems:
        out["state"] = "invalid"
        out["complete"] = False
        out["unverified_reasons"] = [
            *out["unverified_reasons"],
            *(f"scan_coverage_invalid:{p}" for p in sorted(set(problems))),
        ]
    else:
        out["state"] = "valid"
    return out


def _coverage_counters(raw: Mapping[str, Any], problems: list[str]) -> dict[str, int]:
    """Validated non-negative counters; appends type errors and contradictions to problems."""
    counters: dict[str, int] = {}
    for key in _COVERAGE_COUNTERS:
        if key in raw:
            if _is_count(raw[key]):
                counters[key] = raw[key]
            else:
                problems.append(f"counter_invalid:{key}")
    for part, whole, problem in (
        ("python_files_analyzed", "python_files_discovered", "analyzed_exceeds_discovered"),
        ("auto_map_targets_checked", "auto_map_entries_total", "checked_exceeds_auto_map_entries"),
    ):
        if part in counters and whole in counters and counters[part] > counters[whole]:
            problems.append(problem)
    return counters


def _rule_family_coverage(raw: Mapping[str, Any], problems: list[str]) -> dict[str, str]:
    families: dict[str, str] = {}
    for fam in raw.get("rule_families") or []:
        if isinstance(fam, dict) and isinstance(fam.get("family"), str) and fam["family"]:
            fstatus = fam.get("status")
            if fstatus not in COVERAGE_STATES:
                problems.append(f"rule_family_status_unknown:{fstatus}")
                fstatus = "unknown"
            families[fam["family"]] = str(fstatus)
        else:
            problems.append("rule_family_without_name")
    return families


def _artifact_status(artifacts_raw: Any, problems: list[str]) -> dict[str, str]:
    artifact_status: dict[str, str] = {}
    if not isinstance(artifacts_raw, list):
        problems.append("artifacts_not_a_list")
        return artifact_status
    for a in artifacts_raw:
        if not isinstance(a, dict) or not isinstance(a.get("path"), str) or not a["path"]:
            problems.append("artifact_without_path")
            continue
        status = a.get("status")
        if status not in COVERAGE_STATES:
            problems.append(f"artifact_status_unknown:{status}")
            status = "unknown"
        if a["path"] in artifact_status:
            problems.append(f"artifact_duplicate:{a['path']}")
        artifact_status[a["path"]] = str(status)
    return artifact_status


def _artifact_coverage(
    raw: Mapping[str, Any], complete: bool, counters: Mapping[str, int], problems: list[str]
) -> dict[str, Any]:
    """Per-artifact and per-rule-family part of the coverage block; appends to problems."""
    artifact_status = _artifact_status(raw.get("artifacts"), problems)
    tally: dict[str, int] = {}
    for status in artifact_status.values():
        tally[status] = tally.get(status, 0) + 1
    counts_raw = raw.get("status_counts") or {}
    if not isinstance(counts_raw, dict) or not all(_is_count(v) for v in counts_raw.values()):
        problems.append("status_counts_invalid")
    elif counts_raw and {k: v for k, v in counts_raw.items() if v} != tally:
        problems.append("status_counts_disagree_with_artifacts")
    if complete and tally.get("failed"):
        problems.append("complete_with_failed_artifact")
    claimed_unsupported = counters.get("unsupported_artifacts")
    if claimed_unsupported is not None and claimed_unsupported != tally.get("unsupported", 0):
        problems.append("unsupported_count_disagrees_with_artifacts")
    return {
        "artifact_status": artifact_status,
        "unsupported_artifacts": tally.get("unsupported", 0),
        "status_counts": dict(sorted(tally.items())),
        "rule_families": _rule_family_coverage(raw, problems),
    }


def coverage_state(cov: Mapping[str, Any] | None) -> str:
    """valid / absent / invalid. Snapshots from bridge schema <= 1.2 carry no state key."""
    if not cov:
        return "absent"
    state = cov.get("state")
    if isinstance(state, str):
        return state
    return "valid" if cov.get("present") else "absent"


_FILE_NOISE_GAP_TYPES: Final[frozenset[str]] = frozenset(
    {"missing_license", "unknown_package_id"}
)
_MODEL_COMPONENT_TYPES: Final[frozenset[str]] = frozenset({"machine-learning-model", "data"})


_REDACTED_ASSIGNMENT_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:api[_-]?key|authorization|cookie|password|passwd|refresh[_-]?token|"
    r"secret|token|access[_-]?token)\s*=\s*\[(?:token|secret):redacted\]",
    re.IGNORECASE,
)


def _sanitize_cdx_text(text: str) -> str:
    """Mask sensitive values and prevent redacted tags from tripping export marker guards."""
    cleaned = mask_sensitive_text(text) if has_sensitive_markers(text) else text
    cleaned = _REDACTED_ASSIGNMENT_RE.sub("[redacted]", cleaned)
    return cleaned


def _extract_cdx_properties(raw_props: Any) -> dict[str, str]:
    """Extract CycloneDX ``properties[]`` into a deterministic string mapping."""
    if not isinstance(raw_props, Sequence) or isinstance(raw_props, (str, bytes, bytearray)):
        return {}
    out: dict[str, str] = {}
    for entry in raw_props:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("name") or "").strip()
        value = str(entry.get("value") or "").strip()
        if name:
            out[name] = _sanitize_cdx_text(value)
    return dict(sorted(out.items()))


def _extract_cdx_subject_component(raw: Mapping[str, Any]) -> dict[str, Any] | None:
    """Preserve CycloneDX 1.6 ``metadata.component`` (model/dataset identity)."""
    metadata = raw.get("metadata")
    if not isinstance(metadata, Mapping):
        return None
    comp = metadata.get("component")
    if not isinstance(comp, Mapping):
        return None
    bom_ref = str(comp.get("bom-ref") or "").strip()
    comp_type = str(comp.get("type") or "").strip()
    name = str(comp.get("name") or "").strip()
    version = str(comp.get("version") or "").strip()
    purl = str(comp.get("purl") or "").strip()
    if not (bom_ref or name or version):
        return None
    props = _extract_cdx_properties(comp.get("properties"))
    return {
        "bom_ref": bom_ref,
        "type": comp_type or "unknown",
        "name": name,
        "version": version,
        "purl": purl,
        "repository_url": props.get("modelgate:repository_url", ""),
        "repo_type": props.get("modelgate:repo_type", ""),
        "mode": props.get("modelgate:mode", ""),
        "properties": props,
    }


def _classify_cdx_components(
    raw_components: Any,
    subject_component: Mapping[str, Any] | None,
    *,
    max_depth: int = 32,
) -> tuple[dict[str, dict[str, str]], set[tuple[str, str, str]], dict[str, int]]:
    """Classify CycloneDX components by type and build a ``bom-ref`` lookup table."""
    ref_index: dict[str, dict[str, str]] = {}
    file_identities: set[tuple[str, str, str]] = set()
    counts = {"file": 0, "model": 0, "package": 0}

    if subject_component is not None and subject_component.get("bom_ref"):
        ref_index[str(subject_component["bom_ref"])] = {
            "bom_ref": str(subject_component["bom_ref"]),
            "name": str(subject_component.get("name") or ""),
            "type": str(subject_component.get("type") or "unknown"),
            "role": str(subject_component.get("repo_type") or "subject"),
        }

    def _walk(items: Any, depth: int = 1) -> None:
        if not isinstance(items, Sequence) or isinstance(items, (str, bytes, bytearray)):
            return
        if depth > max_depth:
            raise SbomError("CycloneDX component nesting depth exceeds maximum")
        for item in items:
            if not isinstance(item, Mapping):
                continue
            comp_type = str(item.get("type") or "").strip().lower()
            name = str(item.get("name") or "").strip()
            version = str(item.get("version") or "").strip()
            purl = str(item.get("purl") or "").strip()
            bom_ref = str(item.get("bom-ref") or "").strip()
            props = _extract_cdx_properties(item.get("properties"))
            role = props.get("modelgate:role", "")
            if comp_type == "file":
                counts["file"] += 1
                file_identities.add((name.casefold(), version.casefold(), purl.casefold()))
            elif comp_type in _MODEL_COMPONENT_TYPES:
                counts["model"] += 1
            else:
                counts["package"] += 1
            if bom_ref:
                ref_index[bom_ref] = {
                    "bom_ref": bom_ref,
                    "name": name,
                    "type": comp_type or "unknown",
                    "role": role,
                }
            if "components" in item:
                _walk(item.get("components"), depth + 1)

    _walk(raw_components, depth=1)
    return ref_index, file_identities, counts


def _extract_cdx_vulnerabilities(
    raw: Mapping[str, Any],
    *,
    ref_index: Mapping[str, Mapping[str, str]],
    sbom_sha256: str,
) -> list[dict[str, Any]]:
    """Preserve CycloneDX 1.6 ``vulnerabilities[]`` with resolved component provenance."""
    raw_vulns = raw.get("vulnerabilities")
    if not isinstance(raw_vulns, Sequence) or isinstance(raw_vulns, (str, bytes, bytearray)):
        return []
    out: list[dict[str, Any]] = []
    for entry in list(raw_vulns)[:MAX_COMPONENTS]:
        if not isinstance(entry, Mapping):
            continue
        vuln_id = str(entry.get("id") or "UNKNOWN").strip() or "UNKNOWN"
        source_obj = entry.get("source")
        source_name = (
            str(source_obj.get("name") or "").strip() if isinstance(source_obj, Mapping) else ""
        )
        raw_desc = str(entry.get("description") or "").strip()
        description = _sanitize_cdx_text(raw_desc)

        severity = "info"
        rating_method = ""
        ratings = entry.get("ratings")
        if isinstance(ratings, Sequence) and not isinstance(ratings, (str, bytes, bytearray)):
            for rating in ratings:
                if not isinstance(rating, Mapping):
                    continue
                cand_sev = str(rating.get("severity") or "").strip().lower()
                if cand_sev in SEVERITY_RANK:
                    severity = cand_sev
                    rating_method = str(rating.get("method") or "").strip()
                    break

        affected_refs: list[str] = []
        affects = entry.get("affects")
        if isinstance(affects, Sequence) and not isinstance(affects, (str, bytes, bytearray)):
            for aff in affects:
                if isinstance(aff, Mapping):
                    ref = str(aff.get("ref") or "").strip()
                    if ref:
                        affected_refs.append(ref)
        affected_refs = sorted(set(affected_refs))
        affected_components = [
            dict(
                ref_index.get(
                    ref,
                    {"bom_ref": ref, "name": "", "type": "unknown", "role": ""},
                )
            )
            for ref in affected_refs
        ]
        out.append(
            {
                "id": vuln_id,
                "source_name": source_name,
                "severity": severity,
                "rating_method": rating_method,
                "description": description,
                "affected_refs": affected_refs,
                "affected_components": affected_components,
                "provenance": {
                    "source_format": "cyclonedx-1.6",
                    "sbom_sha256": sbom_sha256,
                    "affected_refs": affected_refs,
                },
                "mapped_controls": list(MODELGATE_MAPPED_CONTROLS),
                "review_status": (
                    "needs_manual_review"
                    if SEVERITY_RANK.get(severity, 0) >= 3
                    else "informational"
                ),
            }
        )
    out.sort(
        key=lambda item: (
            -SEVERITY_RANK.get(item["severity"], 0),
            item["id"],
            item["affected_refs"],
        )
    )
    return out


def ingest_modelgate_cyclonedx(sbom_path: Path | str) -> dict[str, Any]:
    """Ingest a ModelGate CycloneDX 1.6 SBOM with full semantic fidelity.

    - Preserves ``metadata.component`` (model/dataset subject identity).
    - Preserves ``vulnerabilities[]`` with resolved ``affects[]`` component provenance.
    - Separates ``type == "file"`` model artifacts from software packages so file-level
      entries do not emit false ``missing_license`` / ``unknown_package_id`` noise.
    """
    path = Path(sbom_path)
    raw = read_bounded_sbom_json(path, label="SBOM")
    inv = build_sbom_inventory(path)
    sbom_rep = build_sbom_findings_report(path)
    sbom_sha256 = str(inv.get("sbom_sha256") or "")

    subject_component = _extract_cdx_subject_component(raw)
    ref_index, file_identities, class_counts = _classify_cdx_components(
        raw.get("components"), subject_component
    )

    # Map inventory component_id -> (name, version, purl) to distinguish file-artifact noise.
    inv_components = inv.get("components")
    comp_by_id: dict[str, tuple[str, str, str]] = {}
    if isinstance(inv_components, Sequence) and not isinstance(
        inv_components, (str, bytes, bytearray)
    ):
        for comp in inv_components:
            if isinstance(comp, Mapping):
                comp_by_id[str(comp.get("component_id") or "")] = (
                    str(comp.get("name") or "").casefold(),
                    str(comp.get("version") or "").casefold(),
                    str(comp.get("purl") or "").casefold(),
                )

    raw_sbom_findings = sbom_rep.get("findings")
    sbom_findings: list[Mapping[str, Any]] = (
        [f for f in raw_sbom_findings if isinstance(f, Mapping)]
        if isinstance(raw_sbom_findings, Sequence)
        and not isinstance(raw_sbom_findings, (str, bytes, bytearray))
        else []
    )
    relevant_findings: list[Mapping[str, Any]] = []
    suppressed_file_noise_count = 0
    for finding in sbom_findings:
        comp_id = str(finding.get("component_id") or "")
        finding_type = str(finding.get("finding_type") or "")
        if comp_by_id.get(comp_id) in file_identities and finding_type in _FILE_NOISE_GAP_TYPES:
            suppressed_file_noise_count += 1
            continue
        relevant_findings.append(finding)

    vulnerabilities = _extract_cdx_vulnerabilities(
        raw,
        ref_index=ref_index,
        sbom_sha256=sbom_sha256,
    )
    raw_comp_count = inv.get("component_count")
    component_count = raw_comp_count if _is_count(raw_comp_count) else 0

    summary: dict[str, Any] = {
        "inventory_id": str(inv.get("inventory_id") or ""),
        "sbom_sha256": sbom_sha256,
        "spec_version": str(raw.get("specVersion") or ""),
        "component_count": component_count,
        "component_classification": {
            "file": class_counts["file"],
            "model": class_counts["model"],
            "package": class_counts["package"],
        },
        "metadata_gap_count": len(relevant_findings),
        "metadata_gap_types": sorted({str(f["finding_type"]) for f in relevant_findings}),
        "suppressed_file_noise_count": suppressed_file_noise_count,
        "subject_component": subject_component,
        "vulnerability_count": len(vulnerabilities),
        "vulnerabilities": vulnerabilities,
    }
    _assert_no_forbidden_markers(summary)
    return summary


def ingest_modelgate_snapshot(
    report_path: Path | str,
    sbom_path: Path | str | None = None,
) -> dict[str, Any]:
    """Ingest one ModelGate JSON or SARIF report (plus optional CycloneDX 1.6 SBOM)."""
    raw = load_modelgate_report(report_path)
    repo = raw["repo"]
    trust = raw.get("trust_remote_code") or {}
    analysis: dict[str, Any] = raw["analysis"] if isinstance(raw.get("analysis"), dict) else {}
    summary = raw["summary"]
    findings_raw = raw.get("findings") or []

    # Real ModelGate JSON uses config_flag/auto_map_count/card_mentions;
    # P14 synthetic used required/documented.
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
                "review_status": "needs_manual_review"
                if SEVERITY_RANK.get(sev, 0) >= 3
                else "informational",
            }
        )
    normalized_findings.sort(key=lambda x: (-SEVERITY_RANK.get(x["severity"], 0), x["identity"]))

    scan_coverage = _normalize_coverage(analysis, normalized_findings)

    sbom_summary: dict[str, Any] | None = None
    if sbom_path is not None:
        sbom_summary = ingest_modelgate_cyclonedx(sbom_path)

    worst = str(summary.get("worst") or "none").lower()
    repo_id = str(repo.get("id") or "").strip()
    consistency_warnings = _input_consistency(
        repo, repo_id, analysis, summary, normalized_findings
    )
    if sbom_summary is not None:
        sbom_consistency_notes: list[str] = []
        subject = sbom_summary.get("subject_component")
        if isinstance(subject, Mapping):
            subj_name = str(subject.get("name") or "").strip()
            subj_ver = str(subject.get("version") or "").strip()
            repo_rev = str(repo.get("revision") or "unknown").strip()
            pinned_rev = str(repo.get("pinned_revision") or "").strip()
            known_revs = {rev for rev in (repo_rev, pinned_rev) if rev and rev != "unknown"}
            if subj_name and repo_id and subj_name != repo_id:
                sbom_consistency_notes.append("sbom_subject_repo_mismatch")
            if subj_ver and known_revs and subj_ver not in known_revs:
                sbom_consistency_notes.append("sbom_subject_revision_mismatch")
        sbom_summary["consistency_notes"] = sbom_consistency_notes
    provenance = {
        "canonicalization": CANONICALIZATION_ID,
        "report_file_sha256": str(raw.get("_raw_sha256") or ""),
        "findings_digest": _findings_digest(normalized_findings),
        "coverage_digest": _canonical_sha256(scan_coverage),
        "scan_time": _scan_time(analysis),
        "producer": {
            "name": str(raw["tool"]["name"]),
            "version": str(raw["tool"].get("version") or "unknown"),
        },
        "revision_identity": {
            "repo_id": repo_id or None,
            "repo_type": str(repo.get("type") or "model"),
            "revision": str(repo.get("revision") or "unknown"),
            "pinned_revision": str(repo.get("pinned_revision") or ""),
        },
    }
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
        "provenance": provenance,
        "model_repo": {
            "id": repo_id or "unknown",
            "identity_known": bool(repo_id),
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
        "input_consistency_warnings": consistency_warnings,
        "severity_summary": {
            "critical": summary["critical"] if _is_count(summary.get("critical")) else 0,
            "high": summary["high"] if _is_count(summary.get("high")) else 0,
            "medium": summary["medium"] if _is_count(summary.get("medium")) else 0,
            "low": summary["low"] if _is_count(summary.get("low")) else 0,
            "info": summary["info"] if _is_count(summary.get("info")) else 0,
            "worst": worst,
            "exit_code": summary["exit_code"] if _is_count(summary.get("exit_code")) else 0,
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
    state = coverage_state(curr_cov)
    if state != "valid":
        return None, f"scan_coverage_{state}"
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


def _collect_delta_warnings(
    baseline: Mapping[str, Any],
    current: Mapping[str, Any],
    *,
    identity_known: bool,
    scanner_changed: bool,
    rule_changes: Mapping[str, str],
    findings_changed: bool,
    coverage_changed: bool,
    curr_cov: Mapping[str, Any],
    curr_scan_complete: bool,
) -> list[str]:
    warnings: list[str] = []
    base_repo_id = str(baseline["model_repo"]["id"])
    curr_repo_id = str(current["model_repo"]["id"])
    base_prov = baseline.get("provenance") or {}
    curr_prov = current.get("provenance") or {}
    if not identity_known:
        warnings.append("missing_repo_identity")
    if base_repo_id != curr_repo_id:
        warnings.append(f"model_repo_mismatch:{base_repo_id}->{curr_repo_id}")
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
        if base_prov and curr_prov:
            warnings.append(
                "same_revision_different_analysis"
                if findings_changed or coverage_changed
                else "rescan_without_semantic_change"
            )
    if scanner_changed:
        base_ver = baseline["source_tool"]["version"]
        curr_ver = current["source_tool"]["version"]
        warnings.append(f"scanner_version_changed:{base_ver}->{curr_ver}")
    if (
        baseline["model_repo"]["revision"] == "unknown"
        or current["model_repo"]["revision"] == "unknown"
    ):
        warnings.append("missing_revision_metadata")
    if baseline.get("duplicate_finding_identities") or current.get("duplicate_finding_identities"):
        warnings.append("duplicate_finding_identities_present")
    for side, snap in (("baseline", baseline), ("current", current)):
        for problem in snap.get("input_consistency_warnings") or []:
            warnings.append(f"{side}_input_inconsistent:{problem}")
    base_time = _parse_scan_time(base_prov.get("scan_time"))
    curr_time = _parse_scan_time(curr_prov.get("scan_time"))
    if base_time is not None and curr_time is not None and curr_time < base_time:
        warnings.append("current_scan_older_than_baseline")
    warnings.extend(_collect_coverage_warnings(curr_cov, curr_scan_complete))
    return warnings


def _collect_coverage_warnings(curr_cov: Mapping[str, Any], curr_scan_complete: bool) -> list[str]:
    out: list[str] = []
    if coverage_state(curr_cov) != "valid":
        out.append(f"current_scan_coverage_{coverage_state(curr_cov)}")
    if not curr_scan_complete:
        out.append(
            "current_scan_coverage_incomplete:"
            + ",".join(curr_cov.get("unverified_reasons") or ["unknown"])
        )
    return out


def _match_renamed_findings(
    only_base: Mapping[str, dict[str, Any]],
    only_curr: Mapping[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], set[str], set[str]]:
    """Detect rule renames (same file + line + severity, different rule_id)."""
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
    return renamed, matched_base_keys, matched_curr_keys


def diff_modelgate_snapshots(
    baseline: Mapping[str, Any],
    current: Mapping[str, Any],
    *,
    allow_repo_mismatch: bool = False,
    baseline_rules: Mapping[str, str] | None = None,
    current_rules: Mapping[str, str] | None = None,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Compute a deterministic baseline-vs-current AI supply-chain delta audit.

    Finding states: new, unchanged, escalated, downgraded, renamed, absent,
    unverifiable_coverage_gap.
    canonical_sha256 covers every field except audit_generated_at (the audit's own clock), so
    identical inputs give an identical hash while each audit still records when it ran.
    A finding missing from the current scan is never reported as fixed: "absent" carries the basis
    (file re-scanned fully, file removed, complete scope) and remediation_verified=False; a missing
    finding whose file, rule definition or scanner context changed is "unverifiable_coverage_gap".
    """
    base_repo_id = str(baseline["model_repo"]["id"])
    curr_repo_id = str(current["model_repo"]["id"])
    identity_known = bool(baseline["model_repo"].get("identity_known", True)) and bool(
        current["model_repo"].get("identity_known", True)
    )
    if not identity_known and not allow_repo_mismatch:
        raise ModelGateIngestError(
            "Model repository identity missing in at least one report; the two reports cannot be "
            "shown to describe the same repository (pass allow_repo_mismatch=True to override)"
        )
    if base_repo_id != curr_repo_id and not allow_repo_mismatch:
        raise ModelGateIngestError(
            f"Model repository identity mismatch: baseline={base_repo_id!r} != "
            f"current={curr_repo_id!r} (pass allow_repo_mismatch=True to override)"
        )

    scanner_changed = baseline["source_tool"]["version"] != current["source_tool"]["version"]
    rules_known = baseline_rules is not None and current_rules is not None
    rule_changes = _rule_changes(baseline_rules, current_rules)
    base_prov = baseline.get("provenance") or {}
    curr_prov = current.get("provenance") or {}
    findings_changed = base_prov.get("findings_digest") != curr_prov.get("findings_digest")
    coverage_changed = base_prov.get("coverage_digest") != curr_prov.get("coverage_digest")
    curr_cov = current.get("scan_coverage") or {
        "present": False,
        "state": "absent",
        "complete": False,
        "unverified_reasons": ["scan_coverage_absent"],
    }
    curr_scan_complete = curr_cov.get("complete") is True and coverage_state(curr_cov) == "valid"
    warnings = _collect_delta_warnings(
        baseline,
        current,
        identity_known=identity_known,
        scanner_changed=scanner_changed,
        rule_changes=rule_changes,
        findings_changed=findings_changed,
        coverage_changed=coverage_changed,
        curr_cov=curr_cov,
        curr_scan_complete=curr_scan_complete,
    )

    base_map = _findings_by_identity(baseline.get("findings", []))
    curr_map = _findings_by_identity(current.get("findings", []))

    unchanged: list[dict[str, Any]] = []
    escalated: list[dict[str, Any]] = []
    downgraded: list[dict[str, Any]] = []

    for ident in sorted(set(base_map) & set(curr_map)):
        bf, cf = base_map[ident], curr_map[ident]
        br = SEVERITY_RANK.get(bf["severity"], 0)
        cr = SEVERITY_RANK.get(cf["severity"], 0)
        if cr > br:
            escalated.append(
                {
                    **cf,
                    "baseline_severity": bf["severity"],
                    "delta_state": "escalated",
                    "sarif_baseline_state": "updated",
                }
            )
        elif cr < br:
            downgraded.append(
                {
                    **cf,
                    "baseline_severity": bf["severity"],
                    "delta_state": "downgraded",
                    "sarif_baseline_state": "updated",
                }
            )
        else:
            unchanged.append(
                {**cf, "delta_state": "unchanged", "sarif_baseline_state": "unchanged"}
            )

    only_base = {k: base_map[k] for k in sorted(set(base_map) - set(curr_map))}
    only_curr = {k: curr_map[k] for k in sorted(set(curr_map) - set(base_map))}
    renamed, matched_base_keys, matched_curr_keys = _match_renamed_findings(only_base, only_curr)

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
        base_sbom = baseline["sbom"]
        curr_sbom = current["sbom"]
        sbom_delta = {
            "component_count_delta": curr_sbom["component_count"] - base_sbom["component_count"],
            "metadata_gap_delta": curr_sbom["metadata_gap_count"] - base_sbom["metadata_gap_count"],
        }
        base_vcount = int(base_sbom.get("vulnerability_count") or 0)
        curr_vcount = int(curr_sbom.get("vulnerability_count") or 0)
        if base_vcount > 0 or curr_vcount > 0:
            sbom_delta["vulnerability_count_delta"] = curr_vcount - base_vcount

    has_input_inconsistency = any(
        w.startswith(("baseline_input_inconsistent:", "current_input_inconsistent:"))
        for w in warnings
    )
    needs_review = bool(
        new_findings
        or escalated
        or unverifiable_findings
        or severity_regression
        or trust_regression
        or (not curr_scan_complete)
        or (not identity_known)
        or has_input_inconsistency
        or "current_scan_older_than_baseline" in warnings
        or "missing_revision_metadata" in warnings
        or "same_revision_different_analysis" in warnings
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
        "provenance": {
            "canonicalization": CANONICALIZATION_ID,
            "baseline": base_prov,
            "current": curr_prov,
        },
        "semantic_change": {
            "report_file_changed": (
                baseline.get("source_report_sha256") != current.get("source_report_sha256")
            ),
            "findings_digest_changed": findings_changed,
            "coverage_digest_changed": coverage_changed,
        },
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
    delta["audit_generated_at"] = (
        (generated_at or datetime.now(UTC)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    return delta


def delta_canonical_sha256(delta: Mapping[str, Any]) -> str:
    """Recompute a delta's canonical hash (all fields except audit_generated_at and the hash)."""
    return _canonical_sha256(
        {k: v for k, v in delta.items() if k not in ("canonical_sha256", "audit_generated_at")}
    )


LEGACY_RESOLVED_REASON: Final[str] = "legacy_resolved_basis_unknown"


def migrate_legacy_delta(delta: Mapping[str, Any]) -> dict[str, Any]:
    """Upgrade a delta written by bridge schema <= 1.1, which still had a "resolved" state.

    A legacy "resolved" entry carries no absence basis that this version can re-check, so it
    becomes unverifiable_coverage_gap (SARIF baselineState "absent") with
    remediation_verified=False and the reason "legacy_resolved_basis_unknown". It is never
    turned into an accepted absence and never kept as "resolved".
    """
    out: dict[str, Any] = json.loads(json.dumps(dict(delta)))
    legacy = out.pop("resolved_findings", None) or []
    if not legacy and out.get("schema_version") == MODELGATE_BRIDGE_SCHEMA_VERSION:
        return out
    migrated = [
        {
            **{k: v for k, v in f.items() if k not in ("delta_state", "sarif_baseline_state")},
            "delta_state": "unverifiable_coverage_gap",
            "sarif_baseline_state": "absent",
            "remediation_verified": False,
            "unverifiable_reasons": [LEGACY_RESOLVED_REASON],
        }
        for f in legacy
        if isinstance(f, dict)
    ]
    out["unverifiable_findings"] = list(out.get("unverifiable_findings") or []) + migrated
    out.setdefault("absent_findings", [])
    for key in (
        "new_findings",
        "escalated_findings",
        "downgraded_findings",
        "renamed_findings",
        "unchanged_findings",
    ):
        out.setdefault(key, [])
    out["warnings"] = [
        *(out.get("warnings") or []),
        f"migrated_from_bridge_schema:{out.get('schema_version', 'unknown')}",
    ]
    if migrated:
        out["review_required"] = True
    out["migrated_from_schema_version"] = str(out.get("schema_version", "unknown"))
    out["schema_version"] = MODELGATE_BRIDGE_SCHEMA_VERSION
    out["canonical_sha256"] = delta_canonical_sha256(out)
    return out


_INPUT_INCONSISTENT_PREFIXES: Final[tuple[str, ...]] = (
    "baseline_input_inconsistent:",
    "current_input_inconsistent:",
)


def _classify_delta_states(delta: Mapping[str, Any]) -> tuple[bool, bool, bool]:
    """Return (has_invalid_input, has_review_findings, has_incomplete_or_unverifiable)."""
    warnings = [str(w) for w in (delta.get("warnings") or [])]
    warning_set = set(warnings)
    has_invalid_input = any(w.startswith(_INPUT_INCONSISTENT_PREFIXES) for w in warnings)
    has_review_findings = bool(
        delta.get("new_findings")
        or delta.get("escalated_findings")
        or delta.get("severity_regression")
        or delta.get("trust_remote_code_regression")
        or "same_revision_different_analysis" in warning_set
    )
    curr_cov = delta.get("current_scan_coverage") or {}
    curr_complete = curr_cov.get("complete") is True and coverage_state(curr_cov) == "valid"
    has_incomplete = bool(
        delta.get("unverifiable_findings")
        or (not curr_complete)
        or "missing_repo_identity" in warning_set
        or "missing_revision_metadata" in warning_set
        or "current_scan_older_than_baseline" in warning_set
        or (delta.get("review_required") and not has_invalid_input and not has_review_findings)
    )
    # Opt-in strict coverage (only present with --strict-coverage / --require-coverage).
    strict = delta.get("strict_coverage")
    if isinstance(strict, Mapping) and strict.get("satisfied") is not True:
        has_incomplete = True
    return has_invalid_input, has_review_findings, has_incomplete


def _active_gate_labels(
    has_invalid_input: bool, has_review_findings: bool, has_incomplete: bool
) -> list[str]:
    labels: list[str] = []
    if has_invalid_input:
        labels.append("invalid_input_contradiction")
    if has_review_findings:
        labels.append("review_required_findings")
    if has_incomplete:
        labels.append("incomplete_or_unverifiable_coverage")
    return labels


NO_GATE_LABEL: Final[str] = "`none` (no gate triggered; not a safety guarantee)"


def _render_strict_coverage(delta: Mapping[str, Any]) -> list[str]:
    strict = delta.get("strict_coverage")
    if not isinstance(strict, Mapping):
        return []
    lines = [
        "",
        "## Strict Coverage (opt-in)",
        f"- **State:** `{strict.get('state')}` (satisfied: `{strict.get('satisfied')}`, "
        f"required families: {strict.get('required_source')})",
        f"- {strict.get('note')}",
    ]
    fams = strict.get("families") or {}
    for name in sorted(fams):
        fam = fams[name]
        mark = "required" if fam.get("required") else "informational"
        lines.append(
            f"- `{name}` ({mark}): status `{fam.get('status')}`, in scope "
            f"`{fam.get('in_scope')}` -> `{fam.get('state')}`"
        )
    for reason in strict.get("reasons") or []:
        lines.append(f"- reason: `{reason}`")
    return lines


def classify_modelgate_diff_exit_code(delta: Mapping[str, Any]) -> int:
    """Return a CI-ready exit code for a computed ModelGate delta audit.

    Precedence (non-colliding with AethelGard global exit codes 0..11):
      - 5 (EXIT_C_SCRM_ERROR): internally contradictory / invalid input report metadata
        (e.g., repo_url_id_mismatch, summary_counts_mismatch, summary_worst_mismatch,
        scan_time_invalid).
      - 12 (EXIT_MODELGATE_REVIEW_REQUIRED): concrete findings/regressions requiring review
        (new findings, escalated findings, severity regression, trust_remote_code regression,
        or same_revision_different_analysis).
      - 13 (EXIT_MODELGATE_INCOMPLETE): analysis is incomplete or unverifiable (incomplete/absent/
        invalid current coverage, unverifiable findings, missing repo/revision identity,
        stale current scan older than baseline, or - only in opt-in strict mode - required
        per-rule coverage evidence missing).
      - 0: no gate triggered. This is not a safety guarantee: unsupported or header-only
        files may still be uninspected unless strict mode was requested.
    """
    has_invalid_input, has_review_findings, has_incomplete = _classify_delta_states(delta)
    if has_invalid_input:
        return EXIT_C_SCRM_ERROR
    if has_review_findings:
        return EXIT_MODELGATE_REVIEW_REQUIRED
    if has_incomplete:
        return EXIT_MODELGATE_INCOMPLETE
    return 0


def _render_delta_finding_sections(delta: Mapping[str, Any]) -> list[str]:
    lines: list[str] = ["", f"## New Findings ({len(delta['new_findings'])})"]
    if not delta["new_findings"]:
        lines.append("- None.")
    else:
        for f in delta["new_findings"]:
            lines.append(
                f"- **[{f['severity'].upper()}] `{f['rule_id']}`** "
                f"at `{f['file']}:{f['line']}` — {f['message']}"
            )

    for key, title in (
        ("escalated_findings", "Escalated Findings"),
        ("downgraded_findings", "Downgraded Findings"),
    ):
        items = delta.get(key) or []
        if items:
            lines.extend(["", f"## {title} ({len(items)})"])
            for f in items:
                lines.append(
                    f"- **`{f['rule_id']}`** at `{f['file']}:{f['line']}`: "
                    f"`{f['baseline_severity']}` -> `{f['severity']}`"
                )

    if delta.get("renamed_findings"):
        lines.extend(["", f"## Renamed Findings ({len(delta['renamed_findings'])})"])
        for f in delta["renamed_findings"]:
            msg = f" — {f['message']}" if f.get("message") else ""
            lines.append(
                f"- **`{f['previous_rule_id']}` -> `{f['rule_id']}`** "
                f"(`{f['severity']}`) at `{f['file']}:{f['line']}`{msg}"
            )

    if delta.get("unverifiable_findings"):
        unverif_count = len(delta["unverifiable_findings"])
        lines.extend(["", f"## Unverifiable Due to Incomplete Coverage ({unverif_count})"])
        for f in delta["unverifiable_findings"]:
            reasons = ", ".join(f.get("unverifiable_reasons") or [])
            lines.append(
                f"- **`{f['rule_id']}`** at `{f['file']}:{f['line']}` "
                f"(NOT marked resolved; reasons: {reasons})"
            )

    lines.extend(_render_absent_and_unchanged_sections(delta))
    return lines


def _render_absent_and_unchanged_sections(delta: Mapping[str, Any]) -> list[str]:
    lines: list[str] = [
        "",
        f"## Absent in Current Scan ({len(delta['absent_findings'])})",
        "_Absence is not independent proof of remediation; each entry states why "
        "the scanner no longer reports it._",
    ]
    if not delta["absent_findings"]:
        lines.append("- None.")
    else:
        for f in delta["absent_findings"]:
            lines.append(
                f"- `{f['rule_id']}` at `{f['file']}:{f['line']}` — basis: `{f['absence_basis']}`"
            )

    unchanged_list = list(delta.get("unchanged_findings") or [])
    unchanged_count = int(delta.get("unchanged_finding_count", len(unchanged_list)))
    lines.extend(["", f"## Unchanged Findings ({unchanged_count})"])
    if unchanged_list:
        for f in unchanged_list:
            msg = f" — {f['message']}" if f.get("message") else ""
            lines.append(
                f"- **[{f['severity'].upper()}] `{f['rule_id']}`** "
                f"at `{f['file']}:{f['line']}`{msg}"
            )
    elif unchanged_count > 0:
        lines.append(f"- {unchanged_count} finding(s) unchanged from baseline.")
    else:
        lines.append("- None.")
    return lines


def render_delta_markdown(delta: Mapping[str, Any]) -> str:
    """Render a concise human-review Markdown report for an AI supply-chain delta audit."""
    has_invalid_input, has_review_findings, has_incomplete = _classify_delta_states(delta)
    gate_labels = _active_gate_labels(has_invalid_input, has_review_findings, has_incomplete)
    base_tool = delta.get("baseline_tool_version", "unknown")
    curr_tool = delta.get("current_tool_version", "unknown")
    controls = ", ".join(delta["mapped_controls"])
    lines = [
        f"# AI Supply-Chain Delta Audit — `{delta['model_repo_id']}`",
        "",
        f"> {delta['disclaimer']}",
        "",
        f"- **Baseline Revision:** `{delta['baseline_revision']}` "
        f"(worst: `{delta['baseline_worst']}`, tool: `{base_tool}`)",
        f"- **Current Revision:** `{delta['current_revision']}` "
        f"(worst: `{delta['current_worst']}`, tool: `{curr_tool}`)",
        "- **Current Scan Coverage Complete:** "
        f"`{(delta.get('current_scan_coverage') or {}).get('complete', False)}`"
        f" (coverage metadata: `{coverage_state(delta.get('current_scan_coverage'))}`)",
        f"- **Severity Regression:** `{delta['severity_regression']}`",
        f"- **trust_remote_code Regression:** `{delta['trust_remote_code_regression']}`",
        f"- **Manual Review Required:** `{delta['review_required']}`",
        "- **Active Gate States:** "
        + (", ".join(f"`{label}`" for label in gate_labels) if gate_labels else NO_GATE_LABEL),
        f"- **Internal Control Mappings:** {controls} "
        "(project-internal IDs; not a compliance certification)",
        f"- **Canonical SHA-256:** `{delta['canonical_sha256']}` (audit generated at "
        f"`{delta.get('audit_generated_at', 'unknown')}`, not part of the hash)",
    ]
    if delta.get("warnings"):
        lines.append(f"- **Diagnostics / Warnings:** {', '.join(delta['warnings'])}")
    lines.extend(_render_delta_finding_sections(delta))
    cov = delta.get("current_scan_coverage") or {}
    lines.extend(_render_not_verifiable(delta, cov))
    lines.extend(_render_provenance(delta))
    lines.extend(_render_strict_coverage(delta))
    if cov.get("status_counts"):
        counts = ", ".join(f"{k}={v}" for k, v in sorted(cov["status_counts"].items()))
        lines.extend(["", "## Current Scan Coverage (per artifact)", f"- {counts}"])
        for path, status in sorted((cov.get("artifact_status") or {}).items()):
            if status != "full":
                lines.append(f"- `{path}`: {status}")
    return "\n".join(lines) + "\n"


def render_delta_management_summary(
    delta: Mapping[str, Any],
    *,
    scanner_exit_codes: Mapping[str, int] | None = None,
) -> str:
    """Render an executive one-page Markdown management summary for a ModelGate delta audit."""
    cov = delta.get("current_scan_coverage") or {}
    cov_state = coverage_state(cov)
    counts = cov.get("status_counts") or {}
    not_inspected = sorted(p for p, s in (cov.get("artifact_status") or {}).items() if s != "full")
    has_invalid_input, has_review_findings, has_incomplete = _classify_delta_states(delta)
    gate_labels = _active_gate_labels(has_invalid_input, has_review_findings, has_incomplete)
    exit_code = classify_modelgate_diff_exit_code(delta)

    reasons: list[str] = []
    if has_invalid_input:
        reasons.append("contradictory or invalid input report metadata detected")
    if has_review_findings:
        reasons.append("new/escalated findings or regressions detected")
    if has_incomplete:
        reasons.append("scan coverage or verification is incomplete")
    if reasons:
        decision = (
            "**Manual review required before this update is used** ("
            + "; and ".join(reasons)
            + ")."
        )
    else:
        decision = (
            "No new or escalated findings; review the coverage limits below before relying on it. "
            "Exit 0 is not a safety guarantee."
        )

    new_findings = list(delta.get("new_findings") or [])
    absent_findings = list(delta.get("absent_findings") or [])
    sem = delta.get("semantic_change") or {}
    unchanged_count = int(
        delta.get("unchanged_finding_count", len(delta.get("unchanged_findings") or []))
    )

    lines = [
        f"# Management summary — model update `{delta['model_repo_id']}`",
        "",
        f"Baseline revision `{str(delta['baseline_revision'])[:12]}` -> "
        f"current revision `{str(delta['current_revision'])[:12]}` "
        f"(tool `{delta.get('baseline_tool_version', 'unknown')}` -> "
        f"`{delta.get('current_tool_version', 'unknown')}`).",
        "",
        "## Decision needed",
        "",
        decision,
        "",
        f"- CI exit status: `{exit_code}`",
        *(
            [
                f"- Strict coverage: `{delta['strict_coverage'].get('state')}` "
                f"(satisfied: `{delta['strict_coverage'].get('satisfied')}`)"
            ]
            if isinstance(delta.get("strict_coverage"), Mapping)
            else []
        ),
        "- Active gate states: "
        + (", ".join(f"`{label}`" for label in gate_labels) if gate_labels else NO_GATE_LABEL),
        "",
        "## What changed",
        "",
        f"- New findings: **{len(new_findings)}**"
        + (
            " ("
            + ", ".join(f"{f['rule_id']} {f['severity']} in {f['file']}" for f in new_findings)
            + ")"
            if new_findings
            else ""
        ),
        f"- Escalated: {len(delta.get('escalated_findings') or [])}, "
        f"downgraded: {len(delta.get('downgraded_findings') or [])}, "
        f"renamed: {len(delta.get('renamed_findings') or [])}, "
        f"unchanged: {unchanged_count}",
        f"- No longer reported: {len(absent_findings)}"
        + (
            " (" + ", ".join(f"{f['rule_id']}: {f['absence_basis']}" for f in absent_findings) + ")"
            if absent_findings
            else ""
        )
        + ". This is **not** confirmation that a risk was fixed.",
        f"- Could not be judged: {len(delta.get('unverifiable_findings') or [])}",
        "- Analysis changed (findings digest): "
        f"{sem.get('findings_digest_changed', 'unknown')}, "
        f"coverage changed: {sem.get('coverage_digest_changed', 'unknown')}",
        f"- `trust_remote_code` newly required: {delta.get('trust_remote_code_regression', False)}",
    ]
    if delta.get("warnings"):
        lines.append(f"- Diagnostics / Warnings: {', '.join(delta['warnings'])}")

    lines.extend(
        [
            "",
            "## How much was inspected",
            "",
            f"- Coverage metadata: `{cov_state}` (complete: `{cov.get('complete', False)}`)",
            "- Files: "
            + (
                ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
                or "per-artifact counts unavailable"
            ),
            "- Not fully inspected: " + (", ".join(f"`{p}`" for p in not_inspected) or "none"),
            "- Serialized model files are listed as *unsupported*: ModelGate does not open them.",
        ]
    )
    if scanner_exit_codes:
        lines.extend(
            [
                "",
                "## Scanner exit codes (fail-on=high)",
                "",
                *(f"- {k}: {v}" for k, v in sorted(scanner_exit_codes.items())),
            ]
        )
    lines.extend(
        [
            "",
            "## Limits",
            "",
            str(delta.get("disclaimer") or MODELGATE_AUDIT_DISCLAIMER),
        ]
    )
    return "\n".join(lines) + "\n"


_COVERAGE_STATE_TEXT: Final[dict[str, str]] = {
    "absent": (
        "The current report carries no scan_coverage block (older ModelGate version or "
        "stripped report). How much was inspected is UNKNOWN; no missing finding can be "
        "accepted as absent."
    ),
    "invalid": (
        "The current report's scan_coverage block is malformed or contradicts itself. "
        "It is ignored; how much was inspected is UNKNOWN."
    ),
}


def _render_not_verifiable(delta: Mapping[str, Any], cov: Mapping[str, Any]) -> list[str]:
    """Always-present section listing what this audit could not verify."""
    out = ["", "## What This Audit Could Not Verify"]
    state = coverage_state(cov)
    if state in _COVERAGE_STATE_TEXT:
        out.append(f"- **Coverage metadata {state}:** {_COVERAGE_STATE_TEXT[state]}")
    reasons = [r for r in cov.get("unverified_reasons") or [] if isinstance(r, str)]
    if reasons:
        out.append("- Scanner-reported gaps: " + ", ".join(f"`{r}`" for r in reasons))
    not_full = sorted(
        (p, st) for p, st in (cov.get("artifact_status") or {}).items() if st != "full"
    )
    for path, st in not_full:
        out.append(f"- `{path}`: {st} (not fully inspected)")
    families = sorted((f, st) for f, st in (cov.get("rule_families") or {}).items() if st != "full")
    if families:
        out.append(
            "- Rule families not fully applied: " + ", ".join(f"`{f}`={st}" for f, st in families)
        )
    if delta.get("unverifiable_findings"):
        out.append(
            f"- {len(delta['unverifiable_findings'])} baseline finding(s) are missing but "
            "could not be judged (see 'Unverifiable' above)."
        )
    if not delta.get("rule_definitions_compared"):
        out.append(
            "- Rule catalogs were not supplied; rule-definition changes between scanner "
            "runs are unknown."
        )
    out.append("- Serialized model weights are never opened; their content is not verified.")
    return out


def _render_provenance(delta: Mapping[str, Any]) -> list[str]:
    prov = delta.get("provenance") or {}
    rows = []
    for side in ("baseline", "current"):
        p = prov.get(side) or {}
        if not p:
            continue
        rid = p.get("revision_identity") or {}
        prod = p.get("producer") or {}
        rows.append(
            f"| {side} | `{rid.get('repo_id')}` @ `{str(rid.get('revision'))[:12]}` | "
            f"{prod.get('name')} {prod.get('version')} | {p.get('scan_time') or 'unknown'} | "
            f"`{str(p.get('report_file_sha256'))[:12]}` | `{str(p.get('findings_digest'))[:12]}` | "
            f"`{str(p.get('coverage_digest'))[:12]}` |"
        )
    if not rows:
        return []
    return [
        "",
        f"## Provenance ({prov.get('canonicalization', CANONICALIZATION_ID)})",
        "| side | repository @ revision | producer | scan time | report file sha256 "
        "| findings digest | coverage digest |",
        "|---|---|---|---|---|---|---|",
        *rows,
        "_A rescan changes the report file hash but not the findings or coverage digest "
        "unless the analysis changed._",
    ]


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
                    "provenance": delta.get("provenance"),
                    "semantic_change": delta.get("semantic_change"),
                },
            }
        ],
    }
    return json.dumps(log, indent=2, sort_keys=True) + "\n"
