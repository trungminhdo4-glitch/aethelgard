"""Opt-in strict coverage evaluation for ``aethelgard modelgate-diff --strict-coverage``.

ModelGate reports per-rule-family coverage (``analysis.scan_coverage.rule_families``).
Strict mode checks that the *required* rule families have usable evidence and maps the
current report to exactly one of six Phase-24 states:

* ``complete_in_scope``    every required family ran fully on its in-scope files
* ``sufficient_for_rule``  required families covered, some only as far as their rules need
                           (``header_inspected`` weights for the header rules)
* ``partial``              a required family covered only in part, or the scan is incomplete
* ``unsupported_relevant`` files of a format with a load-time code risk were not inspected
* ``no_evidence``          coverage block or a required family is missing, not checked,
                           failed or unknown
* ``invalid_report``       the coverage block is malformed or contradicts itself

Only the first two satisfy strict mode. "Satisfied" means the required coverage evidence is
present; it is not a safety guarantee. The default mode of ``modelgate-diff`` does not call
this module and its output is unchanged.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Final

STRICT_STATES: Final[tuple[str, ...]] = (
    "complete_in_scope",
    "sufficient_for_rule",
    "partial",
    "unsupported_relevant",
    "no_evidence",
    "invalid_report",
)
SATISFYING_STATES: Final[frozenset[str]] = frozenset({"complete_in_scope", "sufficient_for_rule"})

# Worst first: the overall state is the worst state of any required family or global check.
_PRECEDENCE: Final[tuple[str, ...]] = (
    "invalid_report",
    "no_evidence",
    "unsupported_relevant",
    "partial",
    "sufficient_for_rule",
    "complete_in_scope",
)

# Security-relevant ModelGate families. model_card (mention count by design) and
# revision_pin (only with --pin) are informational and not required by default.
DEFAULT_REQUIRED_FAMILIES: Final[tuple[str, ...]] = (
    "trust_config",
    "auto_map_resolution",
    "python_patterns",
    "chat_templates",
    "weight_headers",
    "archive_containers",
    "model_weights",
)

_FAMILY_STATE: Final[dict[str, str]] = {
    "full": "complete_in_scope",
    "header_inspected": "sufficient_for_rule",
    "partial": "partial",
    "unsupported": "unsupported_relevant",
    "not_checked": "no_evidence",
    "failed": "no_evidence",
    "unknown": "no_evidence",
}

STRICT_NOTE: Final[str] = (
    "satisfied=true means the required per-rule coverage evidence is present for the listed "
    "rule families; it is not a safety guarantee and says nothing about content that ModelGate "
    "does not inspect."
)


def _worst(states: Sequence[str]) -> str:
    for state in _PRECEDENCE:
        if state in states:
            return state
    return "complete_in_scope"


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _raw_families(raw_report: Mapping[str, Any]) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Family name -> {status, in_scope}; problems for malformed entries."""
    analysis = raw_report.get("analysis")
    cov = analysis.get("scan_coverage") if isinstance(analysis, Mapping) else None
    fams_raw = cov.get("rule_families") if isinstance(cov, Mapping) else None
    out: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    if fams_raw is None:
        return out, problems
    if not isinstance(fams_raw, list):
        return out, ["rule_families_not_a_list"]
    for fam in fams_raw:
        if not isinstance(fam, Mapping) or not isinstance(fam.get("family"), str):
            problems.append("rule_family_without_name")
            continue
        name = fam["family"]
        if not _is_count(fam.get("in_scope")) or not _is_count(fam.get("checked")):
            problems.append(f"rule_family_counts_invalid:{name}")
            continue
        if fam["checked"] > fam["in_scope"] and fam.get("status") != "full":
            problems.append(f"rule_family_checked_exceeds_in_scope:{name}")
        if name in out:
            problems.append(f"rule_family_duplicate:{name}")
        out[name] = {"status": fam.get("status"), "in_scope": fam["in_scope"]}
    return out, problems


def _global_states(
    raw_fams: Mapping[str, Any],
    problems: Sequence[str],
    normalized_coverage: Mapping[str, Any],
    required: Sequence[str],
    explicit: bool,
) -> tuple[list[str], list[str]]:
    """States and reasons that come from the coverage block as a whole."""
    states: list[str] = []
    reasons: list[str] = []
    cov_state = str(normalized_coverage.get("state") or "absent")
    if cov_state == "invalid" or problems:
        states.append("invalid_report")
        reasons.extend(f"invalid:{p}" for p in problems)
        if cov_state == "invalid":
            reasons.append("scan_coverage_invalid")
        return states, reasons
    if cov_state != "valid":
        return ["no_evidence"], ["scan_coverage_absent"]
    if not raw_fams:
        states.append("no_evidence")
        reasons.append("rule_families_absent")
    # An explicit list is the contract: only its families count. The default set also
    # takes the scanner's own completeness flag into account.
    if not explicit and normalized_coverage.get("complete") is not True:
        states.append("partial")
        reasons.append("scan_incomplete")
    unsupported = normalized_coverage.get("unsupported_artifacts")
    if "model_weights" in required and isinstance(unsupported, int) and unsupported > 0:
        states.append("unsupported_relevant")
        reasons.append(f"unsupported_artifacts:{unsupported}")
    return states, reasons


def _family_states(
    raw_fams: Mapping[str, Mapping[str, Any]],
    required: Sequence[str],
    explicit: bool,
) -> tuple[dict[str, dict[str, Any]], list[str], list[str]]:
    """Per-family view; returns (families, states of required families, reasons)."""
    families: dict[str, dict[str, Any]] = {}
    states: list[str] = []
    reasons: list[str] = []
    for name in sorted(set(required) | set(raw_fams)):
        fam = raw_fams.get(name)
        is_required = name in required
        if fam is None:
            # Missing from the report: an explicit requirement fails, a default one is
            # listed (older ModelGate versions do not emit every family).
            state = "no_evidence" if explicit else "not_reported"
            families[name] = {"status": None, "in_scope": None, "state": state, "required": True}
            if explicit:
                states.append(state)
                reasons.append(f"required_family_missing:{name}")
            continue
        status = str(fam["status"])
        if status == "not_checked" and fam["in_scope"] == 0:
            state = "not_applicable"
        else:
            state = _FAMILY_STATE.get(status, "invalid_report")
        families[name] = {
            "status": status,
            "in_scope": fam["in_scope"],
            "state": state,
            "required": is_required,
        }
        if is_required and state != "not_applicable":
            states.append(state)
            if state not in SATISFYING_STATES:
                reasons.append(f"required_family_{state}:{name}")
    return families, states, reasons


def evaluate_strict_coverage(
    raw_report: Mapping[str, Any],
    normalized_coverage: Mapping[str, Any],
    required_families: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Classify the current report's coverage for strict mode.

    ``raw_report`` is the output of ``load_modelgate_report`` (needed for per-family
    ``in_scope``); ``normalized_coverage`` is the snapshot's ``scan_coverage`` (validity,
    completeness, unsupported count).
    """
    explicit = bool(required_families)
    required = sorted(set(required_families or ())) if explicit else list(DEFAULT_REQUIRED_FAMILIES)
    raw_fams, problems = _raw_families(raw_report)
    global_states, global_reasons = _global_states(
        raw_fams, problems, normalized_coverage, required, explicit
    )
    families, family_states, family_reasons = _family_states(raw_fams, required, explicit)
    overall = _worst([*global_states, *family_states])
    return {
        "enabled": True,
        "state": overall,
        "satisfied": overall in SATISFYING_STATES,
        "required_families": required,
        "required_source": "explicit" if explicit else "default",
        "families": families,
        "reasons": sorted(set(global_reasons) | set(family_reasons)),
        "note": STRICT_NOTE,
    }
