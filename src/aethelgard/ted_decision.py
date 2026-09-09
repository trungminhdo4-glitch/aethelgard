"""Machine-readable log of one human reviewer decision on a TED handoff draft.

The handoff draft ends at an unfilled decision: it proposes one bounded next
action and lists everything unresolved. This module captures the reviewer's
answer as a separate receipt so the pilot workspace can consume it later
without re-transcribing the draft by hand.

It adds no new facts. Identity, lineage, recommendation and unresolved items
are copied from the passed draft; the only new content is the reviewer's own
choice (one of the draft's allowed decisions), the reviewer's identity, and an
optional short note. The draft itself is never mutated.

Trust chain: the passed mapping must be a handoff draft produced by
``ted_handoff.build_ted_handoff_draft`` (document type, schema version,
``review_required`` flag, non-empty inventory/candidate ids, and the exact
allowed-decision enum). A draft that already carries a decision is refused —
decisions are recorded once, never overwritten. No clock, no network.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Final

from aethelgard.ted_handoff import (
    HANDOFF_DECISIONS,
    TED_HANDOFF_DOCUMENT_TYPE,
    TED_HANDOFF_SCHEMA_VERSION,
)
from aethelgard.ted_notice import TedNoticeError

_LOGGER = logging.getLogger(__name__)

TED_DECISION_SCHEMA_VERSION: Final[str] = "1.0"
TED_DECISION_DOCUMENT_TYPE: Final[str] = "ted_reviewer_decision"
TED_DECISION_DISCLAIMER: Final[str] = (
    "Machine-readable log of one human reviewer decision on a TED handoff "
    "draft, recorded offline. It performs no outreach, no qualification, and "
    "no commitment. Pilot use still requires human review of the unresolved "
    "items. Not legal advice, not an award prediction, not a compliance "
    "decision."
)


def record_reviewer_decision(
    draft: Mapping[str, object],
    decision: str,
    decided_by: str,
    note: str | None = None,
) -> dict[str, object]:
    """Record one reviewer decision for a handoff draft as a new receipt."""
    _check_draft_binding(draft)
    wanted = decision.strip()
    if wanted not in HANDOFF_DECISIONS:
        raise TedNoticeError("TED reviewer decision is not allowed: %s" % decision.strip())
    reviewer = decided_by.strip()
    if not reviewer:
        raise TedNoticeError("TED reviewer decision needs a reviewer identity")
    clean_note: str | None = None
    if note is not None:
        clean_note = note.strip() or None
    facts = _mapping_field(draft, "supported_facts")
    identity = _mapping_field(facts, "identity")
    lineage = _mapping_field(facts, "lineage")
    candidate_id = str(draft.get("candidate_id", ""))
    inventory_id = str(draft.get("inventory_id", ""))
    _LOGGER.info("ted reviewer decision recorded: %s -> %s", candidate_id, wanted)
    return {
        "schema_version": TED_DECISION_SCHEMA_VERSION,
        "document_type": TED_DECISION_DOCUMENT_TYPE,
        "inventory_id": inventory_id,
        "candidate_id": candidate_id,
        "reviewer_decision": {
            "decision": wanted,
            "decided_by": reviewer,
            "note": clean_note,
        },
        "decision_basis": {
            "recommended_next_action": str(draft.get("recommended_next_action", "")),
            "recommendation_basis": str(draft.get("recommendation_basis", "")),
            "missing_unresolved": list(_raw_strings(draft.get("missing_unresolved", []))),
        },
        "candidate_ref": {
            "notice_record_id": str(identity.get("notice_record_id", "")),
            "notice_uuid": str(identity.get("notice_uuid", "")),
            "notice_version": str(identity.get("notice_version", "")),
            "publication_id": str(identity.get("publication_id", "")),
            "procedure_id": str(identity.get("procedure_id", "")),
            "effective_record_id": str(lineage.get("effective_record_id", "")),
        },
        "evidence_refs": list(_raw_sequence(draft.get("evidence_refs", []))),
        "review_required": True,
        "disclaimer": TED_DECISION_DISCLAIMER,
    }


def _check_draft_binding(draft: Mapping[str, object]) -> None:
    if not isinstance(draft, Mapping):
        raise TedNoticeError("TED reviewer decision needs a handoff draft object")
    if str(draft.get("document_type", "")) != TED_HANDOFF_DOCUMENT_TYPE:
        raise TedNoticeError("TED reviewer decision needs a ted_handoff_draft document")
    if str(draft.get("schema_version", "")) != TED_HANDOFF_SCHEMA_VERSION:
        raise TedNoticeError("TED handoff draft schema is unsupported for decision capture")
    if draft.get("review_required", False) is not True:
        raise TedNoticeError("TED handoff draft is not marked review_required")
    if not str(draft.get("inventory_id", "")).strip():
        raise TedNoticeError("TED handoff draft is missing inventory_id")
    if not str(draft.get("candidate_id", "")).strip():
        raise TedNoticeError("TED handoff draft is missing candidate_id")
    prior = draft.get("reviewer_decision", {})
    if not isinstance(prior, Mapping):
        raise TedNoticeError("TED handoff draft has an invalid reviewer_decision block")
    if list(_raw_sequence(prior.get("allowed", []))) != [str(item) for item in HANDOFF_DECISIONS]:
        raise TedNoticeError("TED handoff draft carries unexpected decision options")
    if prior.get("decision") is not None:
        raise TedNoticeError("TED handoff draft already carries a decision")


def _mapping_field(payload: Mapping[str, object], field_name: str) -> Mapping[str, object]:
    value = payload.get(field_name, {})
    if not isinstance(value, Mapping):
        raise TedNoticeError("TED handoff draft field is invalid: %s" % field_name)
    return value


def _raw_sequence(value: object) -> list[object]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise TedNoticeError("TED handoff draft sequence field is invalid")
    return list(value)


def _raw_strings(value: object) -> list[str]:
    return [str(item) for item in _raw_sequence(value)]
