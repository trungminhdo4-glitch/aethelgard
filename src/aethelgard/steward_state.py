"""Project-local steward state canary (offline, Aethelgard-only).

A steward session reconstructs mission, bottleneck, hypothesis, falsifier,
proof maturity, gates and frontier every run. This module verifies one small
curated document holding exactly that, so the next session reconciles a delta
instead of re-reading history.

Boundaries: the agent authors reasoning; this code only verifies schema,
project binding, git binding, evidence references, enum values, predecessor
linkage and impossible proof claims. It never grants Owner authority: gate
statuses other than NOT_GRANTED/PARKED fail closed. Stale git bindings fail
visibly (STALE flag), never catastrophically.
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, cast

_LOGGER = logging.getLogger(__name__)

STEWARD_STATE_SCHEMA_VERSION: Final[str] = "1.0"
STEWARD_PROJECT_ID: Final[str] = "aethelgard"
STEWARD_STATE_FILE: Final[str] = "state/steward_state.json"

STATUS_HYPOTHESIS: Final[str] = "HYPOTHESIS"
STATUS_SUPPORTED_LOCAL: Final[str] = "SUPPORTED_LOCAL"
STATUS_OBSERVED_REAL_INPUT: Final[str] = "OBSERVED_REAL_INPUT"
STATUS_PILOT_REVIEW_CAPTURED: Final[str] = "PILOT_REVIEW_CAPTURED"
STATUS_USER_VALUE_PROVEN: Final[str] = "USER_VALUE_PROVEN"
STATUS_FALSIFIED: Final[str] = "FALSIFIED"
STATUS_SUPERSEDED: Final[str] = "SUPERSEDED"

CLAIM_STATUSES: Final[tuple[str, ...]] = (
    STATUS_HYPOTHESIS,
    STATUS_SUPPORTED_LOCAL,
    STATUS_OBSERVED_REAL_INPUT,
    STATUS_PILOT_REVIEW_CAPTURED,
    STATUS_USER_VALUE_PROVEN,
    STATUS_FALSIFIED,
    STATUS_SUPERSEDED,
)

GATE_NOT_GRANTED: Final[str] = "NOT_GRANTED"
GATE_PARKED: Final[str] = "PARKED"
GATE_STATUSES: Final[tuple[str, ...]] = (GATE_NOT_GRANTED, GATE_PARKED)

SOURCE_CLASSES: Final[tuple[str, ...]] = (
    "git_state",
    "test_receipt",
    "artifact",
    "agent_inference",
    "owner_instruction",
    "reviewer_observation",
    "pilot_observation",
)

_EXTERNAL_PROOF_SOURCES: Final[frozenset[str]] = frozenset(
    {"pilot_observation", "owner_instruction"}
)

_REF_PATTERN: Final[re.Pattern[str]] = re.compile(r"^(file|doc|commit|gate):\S+$")
_COMMIT_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{7,40}$")
_HEAD_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{40}$")


class StewardStateError(ValueError):
    """Fail-closed steward state construction/validation error."""


@dataclass(frozen=True)
class StewardStateReport:
    """Deterministic validation outcome; stale is a flag, never an error."""

    errors: tuple[str, ...]
    stale: bool
    stored_head: str
    live_head: str
    active_claim_ids: tuple[str, ...]


def load_steward_state(path: Path | str) -> dict[str, Any]:
    """Read a steward state JSON document (schema checked by validate)."""
    state_path = Path(path)
    try:
        payload = json.loads(state_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise StewardStateError("cannot read steward state: %s" % state_path) from exc
    except json.JSONDecodeError as exc:
        raise StewardStateError("invalid steward state JSON: %s" % state_path) from exc
    if not isinstance(payload, dict):
        raise StewardStateError("steward state must contain a JSON object")
    return cast(dict[str, Any], payload)


def read_live_head(project_root: Path | str) -> str:
    """Read the live git HEAD (thin boundary; tests pass live_head directly)."""
    completed = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=Path(project_root),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0:
        raise StewardStateError("cannot read live git HEAD")
    head = completed.stdout.strip()
    if _HEAD_PATTERN.match(head) is None:
        raise StewardStateError("live git HEAD is malformed")
    return head


def active_claim_ids(state: Mapping[str, object]) -> tuple[str, ...]:
    """Ids of claims that are neither falsified nor superseded, in file order."""
    claims = _mapping_sequence(state.get("product_claims", ()), "product_claims")
    return tuple(
        str(claim.get("claim_id", ""))
        for claim in claims
        if str(claim.get("status", "")) not in (STATUS_FALSIFIED, STATUS_SUPERSEDED)
    )


def validate_steward_state(
    state: Mapping[str, object],
    *,
    project_root: Path | str,
    live_head: str,
) -> StewardStateReport:
    """Verify the full contract; raises StewardStateError on any violation."""
    root = Path(project_root)
    _require_text(state, "schema_version", "schema_version")
    if str(state.get("schema_version", "")) != STEWARD_STATE_SCHEMA_VERSION:
        raise StewardStateError(
            "unsupported steward schema: %s" % str(state.get("schema_version", ""))
        )
    if str(state.get("project_id", "")) != STEWARD_PROJECT_ID:
        raise StewardStateError(
            "steward state belongs to another project: %s" % str(state.get("project_id", ""))
        )
    _require_text(state, "mission", "mission")
    _require_text(state, "current_bottleneck", "current_bottleneck")
    lease = _require_mapping(state, "lease")
    _require_text(lease, "primary_project", "lease.primary_project")
    if str(lease.get("primary_project", "")) != STEWARD_PROJECT_ID:
        raise StewardStateError("steward lease points at another project")
    _require_text(lease, "status", "lease.status")
    _require_text(lease, "authority_reference", "lease.authority_reference")
    hypothesis = _require_mapping(state, "active_hypothesis")
    for field in ("statement", "falsifier", "expected_observable"):
        _require_text(hypothesis, field, "active_hypothesis.%s" % field)
    claims = _validate_claims(state, root)
    _validate_user_value_state(state, claims)
    closure = _require_mapping(state, "last_closure")
    for field in ("intervention", "verdict"):
        _require_text(closure, field, "last_closure.%s" % field)
    _validate_evidence_refs(closure.get("evidence_refs", ()), "last_closure", root)
    frontier = _require_mapping(state, "next_frontier")
    for field in ("hypothesis", "falsifier", "expected_value", "owner_gate"):
        _require_text(frontier, field, "next_frontier.%s" % field)
    gates = _validate_gates(state)
    gate_names = [str(entry.get("gate", "")) for entry in gates]
    frontier_gate = str(frontier.get("owner_gate", ""))
    if frontier_gate != "none" and frontier_gate not in gate_names:
        raise StewardStateError("next frontier names an unknown owner gate")
    revision = _require_mapping(state, "source_revision")
    stored_head = str(revision.get("git_head", "")).strip()
    if _HEAD_PATTERN.match(stored_head) is None:
        raise StewardStateError("source revision git_head is malformed")
    predecessor = str(revision.get("predecessor_git_head", "") or "").strip()
    if predecessor and _HEAD_PATTERN.match(predecessor) is None:
        raise StewardStateError("source revision predecessor is malformed")
    _LOGGER.info("steward state validated: %d active claims", len(claims))
    return StewardStateReport(
        errors=(),
        stale=stored_head != live_head.strip(),
        stored_head=stored_head,
        live_head=live_head.strip(),
        active_claim_ids=tuple(str(claim.get("claim_id", "")) for claim in claims),
    )


def render_steward_summary(state: Mapping[str, object], report: StewardStateReport) -> str:
    """Render the bounded boot projection (deterministic key order)."""
    lines = [
        "# Steward state (%s)" % STEWARD_PROJECT_ID,
        "",
        "Binding: %s" % ("STALE_STEWARD_STATE - RECONCILE" if report.stale else "CURRENT"),
        "Stored HEAD: %s" % report.stored_head,
        "Live HEAD: %s" % report.live_head,
        "",
        "## Mission",
        "",
        str(state.get("mission", "")),
        "",
        "## Current bottleneck",
        "",
        str(state.get("current_bottleneck", "")),
        "",
    ]
    hypothesis = cast(Mapping[str, object], state.get("active_hypothesis", {}))
    lines.extend(
        [
            "## Active hypothesis",
            "",
            "Statement: %s" % str(hypothesis.get("statement", "")),
            "Falsifier: %s" % str(hypothesis.get("falsifier", "")),
            "Expected: %s" % str(hypothesis.get("expected_observable", "")),
            "",
            "## Active claims",
            "",
        ]
    )
    claims = _mapping_sequence(state.get("product_claims", ()), "product_claims")
    for claim in claims:
        if str(claim.get("claim_id", "")) not in report.active_claim_ids:
            continue
        lines.append(
            "- [%s] %s: %s"
            % (
                str(claim.get("status", "")),
                str(claim.get("claim_id", "")),
                str(claim.get("statement", "")),
            )
        )
    user_value = cast(Mapping[str, object], state.get("current_user_value_state", {}))
    closure = cast(Mapping[str, object], state.get("last_closure", {}))
    frontier = cast(Mapping[str, object], state.get("next_frontier", {}))
    gates = _mapping_sequence(state.get("parked_owner_gates", ()), "parked_owner_gates")
    lines.extend(
        [
            "",
            "User value: claim %s, proven=%s"
            % (str(user_value.get("claim_id", "")), str(user_value.get("is_proven", ""))),
            "",
            "## Last closure",
            "",
            "%s -> %s" % (str(closure.get("intervention", "")), str(closure.get("verdict", ""))),
            "",
            "## Next frontier",
            "",
            "Hypothesis: %s" % str(frontier.get("hypothesis", "")),
            "Falsifier: %s" % str(frontier.get("falsifier", "")),
            "Expected value: %s" % str(frontier.get("expected_value", "")),
            "Owner gate: %s" % str(frontier.get("owner_gate", "")),
            "",
            "## Parked owner gates",
            "",
        ]
    )
    for entry in gates:
        lines.append("- %s: %s" % (str(entry.get("gate", "")), str(entry.get("status", ""))))
    return "\n".join(lines) + "\n"


def _validate_claims(state: Mapping[str, object], root: Path) -> list[Mapping[str, object]]:
    claims = _mapping_sequence(state.get("product_claims", ()), "product_claims")
    if not claims:
        raise StewardStateError("steward state has no product claims")
    seen: set[str] = set()
    for claim in claims:
        claim_id = str(claim.get("claim_id", "")).strip()
        if not claim_id:
            raise StewardStateError("steward claim is missing claim_id")
        if claim_id in seen:
            raise StewardStateError("duplicate steward claim: %s" % claim_id)
        seen.add(claim_id)
        _require_text(claim, "statement", "claim %s statement" % claim_id)
        status = str(claim.get("status", ""))
        if status not in CLAIM_STATUSES:
            raise StewardStateError("claim %s has unsupported status" % claim_id)
        falsifier = str(claim.get("falsifier", "") or "").strip()
        if status in (STATUS_HYPOTHESIS, STATUS_FALSIFIED) and not falsifier:
            raise StewardStateError("claim %s needs a falsifier" % claim_id)
        refs = _validate_evidence_refs(claim.get("evidence_refs", ()), "claim " + claim_id, root)
        if status == STATUS_USER_VALUE_PROVEN and not any(
            str(item.get("source", "")) in _EXTERNAL_PROOF_SOURCES for item in refs
        ):
            raise StewardStateError("user value cannot be proven without pilot or owner evidence")
        if status == STATUS_SUPERSEDED:
            target = str(claim.get("superseded_by", "") or "").strip()
            if not target:
                raise StewardStateError("superseded claim %s names no successor" % claim_id)
    for claim in claims:
        target = str(claim.get("superseded_by", "") or "").strip()
        if target and target not in seen:
            raise StewardStateError(
                "claim %s superseded by unknown claim" % str(claim.get("claim_id", ""))
            )
    actives = [
        claim
        for claim in claims
        if str(claim.get("status", "")) not in (STATUS_FALSIFIED, STATUS_SUPERSEDED)
    ]
    if not actives:
        raise StewardStateError("steward state has no active claim")
    return actives


def _validate_user_value_state(
    state: Mapping[str, object], actives: list[Mapping[str, object]]
) -> None:
    user_value = state.get("current_user_value_state", None)
    if not isinstance(user_value, Mapping):
        raise StewardStateError("current user value state is missing")
    claim_id = str(user_value.get("claim_id", "")).strip()
    by_id = {str(claim.get("claim_id", "")): claim for claim in actives}
    if claim_id not in by_id:
        raise StewardStateError("user value references a falsified or unknown claim")
    proven = user_value.get("is_proven", None)
    if not isinstance(proven, bool):
        raise StewardStateError("user value is_proven must be boolean")
    if proven != (str(by_id[claim_id].get("status", "")) == STATUS_USER_VALUE_PROVEN):
        raise StewardStateError("user value verdict contradicts its claim status")


def _validate_gates(state: Mapping[str, object]) -> list[Mapping[str, object]]:
    gates = _mapping_sequence(state.get("parked_owner_gates", ()), "parked_owner_gates")
    for entry in gates:
        _require_text(entry, "gate", "parked gate name")
        status = str(entry.get("status", ""))
        if status not in GATE_STATUSES:
            raise StewardStateError("owner gate must never be promoted by steward state")
        if str(entry.get("authority", "")) != "owner":
            raise StewardStateError("owner gate authority must stay with the owner")
    return gates


def _validate_evidence_refs(value: object, owner: str, root: Path) -> list[Mapping[str, object]]:
    refs = _mapping_sequence(value, "%s evidence_refs" % owner)
    for item in refs:
        ref = str(item.get("ref", "")).strip()
        if _REF_PATTERN.match(ref) is None:
            raise StewardStateError("%s has a malformed evidence ref" % owner)
        kind, _, target = ref.partition(":")
        if kind in ("file", "doc"):
            candidate = (root / target).resolve()
            try:
                inside = candidate.is_relative_to(root.resolve())
            except OSError as exc:
                raise StewardStateError("%s evidence is unreadable" % owner) from exc
            if not inside or not candidate.is_file():
                raise StewardStateError("%s evidence is missing: %s" % (owner, ref))
        elif kind == "commit":
            if _COMMIT_PATTERN.match(target) is None:
                raise StewardStateError("%s evidence commit is malformed" % owner)
        source = str(item.get("source", ""))
        if source not in SOURCE_CLASSES:
            raise StewardStateError("%s evidence has an unknown source class" % owner)
    return refs


def _require_text(owner: Mapping[str, object], field: str, label: str) -> str:
    value = owner.get(field, "")
    if not isinstance(value, str) or not value.strip():
        raise StewardStateError("steward state is missing %s" % label)
    return value.strip()


def _require_mapping(owner: Mapping[str, object], field: str) -> Mapping[str, object]:
    value = owner.get(field, None)
    if not isinstance(value, Mapping):
        raise StewardStateError("steward state is missing %s" % field)
    return cast(Mapping[str, object], value)


def _mapping_sequence(value: object, field_name: str) -> list[Mapping[str, object]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise StewardStateError("steward %s must be an array" % field_name)
    result: list[Mapping[str, object]] = []
    for item in value:
        if not isinstance(item, Mapping):
            raise StewardStateError("steward %s must contain objects" % field_name)
        result.append(cast(Mapping[str, object], item))
    return result
