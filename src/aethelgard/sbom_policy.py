"""Deterministic policy evaluation gate for AethelGard SBOM release diffs.

Evaluates an ``aethelgard/sbom-diff@1`` document against declarative supply-chain
release rules (same-version checksum tampering, denied licenses, denied PURLs,
license removal, metadata-gap ceilings, and component-sprawl limits).
Offline, deterministic, strictly metadata-driven.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

from aethelgard import __version__
from aethelgard.sbom import SbomError

SBOM_POLICY_SCHEMA: Final[str] = "aethelgard/sbom-policy-eval@1"
SBOM_POLICY_DISCLAIMER: Final[str] = (
    "Automated offline SBOM diff policy evaluation only. Not legal advice, "
    "not a vulnerability scan, and not a compliance certification."
)

_SEVERITY_RANK: Final[dict[str, int]] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


@dataclass(frozen=True)
class SbomDiffPolicy:
    """Declarative release-gate policy for ``compare_sbom_inventories`` diffs."""

    forbid_same_version_checksum_change: bool = True
    forbid_removed_licenses: bool = False
    denied_licenses: tuple[str, ...] = ()
    denied_purls: tuple[str, ...] = ()
    max_new_gaps: int | None = None
    max_added_components: int | None = None

    def __post_init__(self) -> None:
        if self.max_new_gaps is not None and self.max_new_gaps < 0:
            raise SbomError("policy max_new_gaps must be >= 0")
        if self.max_added_components is not None and self.max_added_components < 0:
            raise SbomError("policy max_added_components must be >= 0")


def _parse_str_tuple(raw: object, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        raise SbomError(f"policy '{field_name}' must be a list of strings")
    items: list[str] = []
    for entry in raw:
        if not isinstance(entry, str) or not entry.strip():
            raise SbomError(f"policy '{field_name}' entries must be non-empty strings")
        items.append(entry.strip())
    return tuple(sorted(set(items)))


def _parse_optional_nonneg_int(raw: object, field_name: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise SbomError(f"policy '{field_name}' must be a non-negative integer or null")
    return raw


def _parse_bool(raw: object, default: bool, field_name: str) -> bool:
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise SbomError(f"policy '{field_name}' must be a boolean")
    return raw


_ALLOWED_POLICY_KEYS: Final[frozenset[str]] = frozenset(
    {
        "forbid_same_version_checksum_change",
        "forbid_removed_licenses",
        "denied_licenses",
        "denied_purls",
        "max_new_gaps",
        "max_added_components",
    }
)


def load_sbom_policy(path: Path | str) -> SbomDiffPolicy:
    """Load and validate an SBOM diff policy JSON file (fail-closed)."""
    source = Path(path)
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SbomError(f"could not read SBOM policy: {source.name}") from exc
    except json.JSONDecodeError as exc:
        raise SbomError(f"invalid SBOM policy JSON: {source.name}") from exc
    if not isinstance(raw, Mapping):
        raise SbomError("SBOM policy must be a JSON object")
    data = cast(Mapping[str, object], raw)
    unknown = sorted(str(k) for k in data if k not in _ALLOWED_POLICY_KEYS)
    if unknown:
        raise SbomError(f"unknown SBOM policy key(s): {', '.join(unknown)}")
    return SbomDiffPolicy(
        forbid_same_version_checksum_change=_parse_bool(
            data.get("forbid_same_version_checksum_change"),
            True,
            "forbid_same_version_checksum_change",
        ),
        forbid_removed_licenses=_parse_bool(
            data.get("forbid_removed_licenses"),
            False,
            "forbid_removed_licenses",
        ),
        denied_licenses=_parse_str_tuple(data.get("denied_licenses"), "denied_licenses"),
        denied_purls=_parse_str_tuple(data.get("denied_purls"), "denied_purls"),
        max_new_gaps=_parse_optional_nonneg_int(data.get("max_new_gaps"), "max_new_gaps"),
        max_added_components=_parse_optional_nonneg_int(
            data.get("max_added_components"),
            "max_added_components",
        ),
    )


def _matches_denied_purl(purl: str, denied_prefixes: tuple[str, ...]) -> str | None:
    norm = purl.strip().casefold()
    if not norm:
        return None
    for prefix in denied_prefixes:
        p = prefix.casefold()
        if norm == p:
            return prefix
        if norm.startswith(p) and (p.endswith("/") or norm[len(p)] in ("/", "@", "?", "#")):
            return prefix
    return None


def _violation(rule_id: str, severity: str, component: str, detail: str) -> dict[str, str]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "component": component,
        "detail": detail,
    }


def _check_added_components(
    added: Sequence[Mapping[str, object]],
    denied_lic_fold: Mapping[str, str],
    denied_purls: tuple[str, ...],
    violations: list[dict[str, str]],
) -> None:
    for item in added:
        name = str(item.get("name", ""))
        version = str(item.get("version", ""))
        comp_label = f"{name}@{version}" if version else name
        purl = str(item.get("purl", ""))
        if denied_lic_fold:
            raw_lics = cast(Sequence[object], item.get("licenses", ()))
            for lic in raw_lics:
                folded = str(lic).strip().casefold()
                if folded in denied_lic_fold:
                    violations.append(
                        _violation(
                            "SBOM-POL-002",
                            "high",
                            comp_label,
                            f"added component carries denied license '{denied_lic_fold[folded]}'",
                        )
                    )
        matched_purl = _matches_denied_purl(purl, denied_purls)
        if matched_purl is not None:
            violations.append(
                _violation(
                    "SBOM-POL-003",
                    "high",
                    comp_label,
                    f"added component PURL '{purl}' matches denied rule '{matched_purl}'",
                )
            )


def _check_license_changes(
    license_changed: Sequence[Mapping[str, object]],
    denied_lic_fold: Mapping[str, str],
    forbid_removed: bool,
    violations: list[dict[str, str]],
) -> None:
    for item in license_changed:
        name = str(item.get("name", ""))
        curr_ver = str(item.get("current_version", ""))
        comp_label = f"{name}@{curr_ver}" if curr_ver else name
        if denied_lic_fold:
            added_lics = cast(Sequence[object], item.get("added_licenses", ()))
            for lic in added_lics:
                folded = str(lic).strip().casefold()
                if folded in denied_lic_fold:
                    violations.append(
                        _violation(
                            "SBOM-POL-002",
                            "high",
                            comp_label,
                            f"license change introduced denied license '{denied_lic_fold[folded]}'",
                        )
                    )
        if forbid_removed:
            removed_lics = cast(Sequence[object], item.get("removed_licenses", ()))
            if removed_lics:
                joined = ", ".join(str(x) for x in removed_lics)
                violations.append(
                    _violation(
                        "SBOM-POL-004",
                        "medium",
                        comp_label,
                        f"existing license(s) removed: {joined}",
                    )
                )


def evaluate_sbom_diff_policy(
    diff: Mapping[str, object],
    policy: SbomDiffPolicy,
) -> dict[str, object]:
    """Evaluate a deterministic ``compare_sbom_inventories`` diff against ``policy``."""
    summary = diff.get("summary")
    if not isinstance(summary, Mapping):
        raise SbomError("SBOM diff is missing a valid 'summary' object")

    violations: list[dict[str, str]] = []
    denied_lic_fold = {lic.casefold(): lic for lic in policy.denied_licenses}

    if policy.forbid_same_version_checksum_change:
        checksum_changed = cast(
            Sequence[Mapping[str, object]],
            diff.get("checksum_changed", ()),
        )
        for item in checksum_changed:
            name = str(item.get("name", ""))
            version = str(item.get("version", ""))
            violations.append(
                _violation(
                    "SBOM-POL-001",
                    "critical",
                    f"{name}@{version}" if version else name,
                    "checksum changed without a version change (possible artifact tampering)",
                )
            )

    _check_added_components(
        cast(Sequence[Mapping[str, object]], diff.get("added", ())),
        denied_lic_fold,
        policy.denied_purls,
        violations,
    )

    version_changed = cast(Sequence[Mapping[str, object]], diff.get("version_changed", ()))
    for item in version_changed:
        name = str(item.get("name", ""))
        curr_ver = str(item.get("current_version", ""))
        curr_purl = str(item.get("current_purl", ""))
        matched_purl = _matches_denied_purl(curr_purl, policy.denied_purls)
        if matched_purl is not None:
            violations.append(
                _violation(
                    "SBOM-POL-003",
                    "high",
                    f"{name}@{curr_ver}" if curr_ver else name,
                    f"updated component PURL '{curr_purl}' matches denied rule '{matched_purl}'",
                )
            )

    _check_license_changes(
        cast(Sequence[Mapping[str, object]], diff.get("license_changed", ())),
        denied_lic_fold,
        policy.forbid_removed_licenses,
        violations,
    )

    raw_new_gaps = summary.get("new_gap_count", 0)
    if isinstance(raw_new_gaps, bool) or not isinstance(raw_new_gaps, int):
        raise SbomError("SBOM diff summary 'new_gap_count' must be an integer")
    if policy.max_new_gaps is not None and raw_new_gaps > policy.max_new_gaps:
        detail = (
            f"newly introduced metadata gaps ({raw_new_gaps}) "
            f"exceed limit ({policy.max_new_gaps})"
        )
        violations.append(_violation("SBOM-POL-005", "medium", "<sbom>", detail))

    raw_added = summary.get("added_count", 0)
    if isinstance(raw_added, bool) or not isinstance(raw_added, int):
        raise SbomError("SBOM diff summary 'added_count' must be an integer")
    if policy.max_added_components is not None and raw_added > policy.max_added_components:
        detail = (
            f"added components ({raw_added}) "
            f"exceed limit ({policy.max_added_components})"
        )
        violations.append(_violation("SBOM-POL-006", "low", "<sbom>", detail))

    violations.sort(
        key=lambda v: (
            _SEVERITY_RANK.get(v["severity"], 99),
            v["rule_id"],
            v["component"].casefold(),
            v["detail"],
        )
    )
    decision = "allow" if not violations else "deny"
    return {
        "schema": SBOM_POLICY_SCHEMA,
        "tool_version": __version__,
        "disclaimer": SBOM_POLICY_DISCLAIMER,
        "decision": decision,
        "violation_count": len(violations),
        "violations": violations,
        "policy": {
            "forbid_same_version_checksum_change": policy.forbid_same_version_checksum_change,
            "forbid_removed_licenses": policy.forbid_removed_licenses,
            "denied_licenses": list(policy.denied_licenses),
            "denied_purls": list(policy.denied_purls),
            "max_new_gaps": policy.max_new_gaps,
            "max_added_components": policy.max_added_components,
        },
    }


def _md_cell(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "'")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def render_sbom_policy_markdown(evaluation: Mapping[str, object]) -> str:
    """Render a deterministic Markdown policy verdict for CI/PR review."""
    decision = str(evaluation.get("decision", "deny")).upper()
    violations = cast(Sequence[Mapping[str, str]], evaluation.get("violations", ()))
    lines: list[str] = [
        "# AethelGard SBOM Policy Gate Verdict",
        "",
        f"> **Disclaimer:** {evaluation.get('disclaimer', SBOM_POLICY_DISCLAIMER)}",
        "",
        f"- Decision: **{decision}**",
        f"- Violations: `{len(violations)}`",
        "",
    ]
    if not violations:
        lines.append("No policy violations detected.")
        lines.append("")
        return "\n".join(lines)
    lines.extend(
        (
            "| Severity | Rule | Component | Detail |",
            "| --- | --- | --- | --- |",
        )
    )
    for v in violations:
        sev = _md_cell(v["severity"])
        rid = _md_cell(v["rule_id"])
        comp = _md_cell(v["component"])
        det = _md_cell(v["detail"])
        lines.append(f"| `{sev}` | `{rid}` | `{comp}` | {det} |")
    lines.append("")
    return "\n".join(lines)
