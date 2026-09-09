"""Review-gated handoff draft for one actionable TED candidate (offline).

The review queue answers "what needs action first". This module answers the
next reviewer question for exactly one ``review_now`` item: "what is the one
bounded next action, and what evidence backs it".

It adds no new facts. Supported statements copy queue/candidate evidence;
everything else is listed under ``missing_unresolved``. The reviewer decision
stays unfilled — the system never approves, contacts, or commits anything.
Non-actionable items (superseded, cancelled, blocked) are refused with the
queue action named, never drafted.

Trust chain: the draft is bound to the inventory authority. The passed queue
item must equal a freshly rebuilt queue item from the passed inventory;
a hand-edited queue or a foreign inventory fails closed.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Final, cast

from aethelgard.ted_candidate import build_notice_candidates
from aethelgard.ted_notice import TedNoticeError
from aethelgard.ted_review import (
    ACTION_REVIEW_NOW,
    TED_REVIEW_SCHEMA_VERSION,
    build_ted_review_queue,
)

_LOGGER = logging.getLogger(__name__)

TED_HANDOFF_SCHEMA_VERSION: Final[str] = "1.0"
TED_HANDOFF_DOCUMENT_TYPE: Final[str] = "ted_handoff_draft"
TED_HANDOFF_DISCLAIMER: Final[str] = (
    "Metadata-only handoff draft derived offline from a stored TED notice "
    "inventory and its review queue. The draft proposes one bounded reviewer "
    "decision; it performs no outreach, no qualification, and no commitment. "
    "Every item requires human review before any pilot use. Not legal advice, "
    "not an award prediction, not a compliance decision."
)

DECISION_APPROVE: Final[str] = "approve_for_pilot_review"
DECISION_REQUEST_EVIDENCE: Final[str] = "request_missing_evidence"
DECISION_REJECT: Final[str] = "reject_no_fit"
DECISION_DEFER: Final[str] = "defer"

HANDOFF_DECISIONS: Final[tuple[str, ...]] = (
    DECISION_APPROVE,
    DECISION_REQUEST_EVIDENCE,
    DECISION_REJECT,
    DECISION_DEFER,
)


def build_ted_handoff_draft(
    inventory: Mapping[str, object],
    queue: Mapping[str, object],
    candidate_id: str,
) -> dict[str, object]:
    """Draft one bounded reviewer decision for a ``review_now`` candidate."""
    wanted = candidate_id.strip()
    if not wanted:
        raise TedNoticeError("TED handoff needs a candidate_id")
    _check_queue_binding(inventory, queue)
    queued = _queued_item(queue, wanted)
    if str(queued.get("action", "")) != ACTION_REVIEW_NOW:
        raise TedNoticeError(
            "TED candidate %s is not actionable (queue action: %s)"
            % (wanted, str(queued.get("action", "unknown")))
        )
    rebuilt = _rebuilt_item(inventory, wanted)
    if queued != rebuilt:
        raise TedNoticeError("TED queue item does not match the inventory authority: %s" % wanted)
    candidate = _candidate(inventory, wanted)
    missing = [str(field) for field in _raw_sequence(queued.get("missing_fields", ()))]
    if missing:
        recommended = DECISION_REQUEST_EVIDENCE
        because = "missing evidence: %s" % ", ".join(missing)
    else:
        recommended = DECISION_APPROVE
        because = "effective revision with complete core fields"
    _LOGGER.info("ted handoff drafted: %s -> %s", wanted, recommended)
    return {
        "schema_version": TED_HANDOFF_SCHEMA_VERSION,
        "document_type": TED_HANDOFF_DOCUMENT_TYPE,
        "inventory_id": str(inventory.get("inventory_id", "")),
        "candidate_id": wanted,
        "review_required": True,
        "supported_facts": {
            "identity": {
                "candidate_id": wanted,
                "notice_record_id": str(candidate.get("notice_record_id", "")),
                "notice_uuid": str(candidate.get("notice_uuid", "")),
                "notice_version": str(candidate.get("notice_version", "")),
                "publication_id": str(candidate.get("publication_id", "")),
                "procedure_id": str(candidate.get("procedure_id", "")),
            },
            "actionability": {
                "queue_rank": queued.get("rank", 0),
                "queue_action": ACTION_REVIEW_NOW,
                "reasons": list(_raw_sequence(queued.get("reasons", ()))),
            },
            "lineage": {
                "effective_record_id": str(candidate.get("effective_record_id", "")),
                "resolves_revision": str(candidate.get("resolves_revision", "")),
                "change_chain": [
                    str(item) for item in _raw_sequence(candidate.get("change_chain", ()))
                ],
                "cancel_marker": str(candidate.get("cancel_marker", "")),
                "cancelled_by": str(candidate.get("cancelled_by", "")),
            },
            "commercial": {
                "title": str(candidate.get("title", "")),
                "buyer_name": str(candidate.get("buyer_name", "")),
                "buyer_country": str(candidate.get("buyer_country", "")),
                "deadline": str(candidate.get("deadline", "")),
                "cpv_codes": [str(code) for code in _raw_sequence(candidate.get("cpv_codes", ()))],
                "eforms_sdk_version": str(candidate.get("eforms_sdk_version", "")),
            },
        },
        "missing_unresolved": _missing_unresolved(missing),
        "recommended_next_action": recommended,
        "recommendation_basis": because,
        "reviewer_decision": {
            "allowed": list(HANDOFF_DECISIONS),
            "decision": None,
            "decided_by": None,
            "decided_at": None,
            "note": None,
        },
        "evidence_refs": [candidate.get("evidence_source", {})],
        "disclaimer": TED_HANDOFF_DISCLAIMER,
    }


def _missing_unresolved(missing: list[str]) -> list[str]:
    unresolved = ["missing evidence: %s" % field for field in missing]
    unresolved.append(
        "capability fit unknown: TED evidence carries no ICP or capability "
        "signal; assess manually before any pilot commitment"
    )
    unresolved.append(
        "contact channel unresolved: TED evidence carries no contact; any "
        "outreach is owner-gated and out of scope for this draft"
    )
    return unresolved


def _check_queue_binding(inventory: Mapping[str, object], queue: Mapping[str, object]) -> None:
    inventory_id = inventory.get("inventory_id", "")
    if not isinstance(inventory_id, str) or not inventory_id.strip():
        raise TedNoticeError("TED inventory is missing inventory_id")
    if queue.get("schema_version", "") != TED_REVIEW_SCHEMA_VERSION:
        raise TedNoticeError("TED queue schema is unsupported for handoff")
    if str(queue.get("inventory_id", "")) != inventory_id.strip():
        raise TedNoticeError("TED queue does not belong to this inventory")


def _queued_item(queue: Mapping[str, object], candidate_id: str) -> dict[str, object]:
    for item in _mapping_sequence(queue.get("queue", ()), "queue"):
        if str(item.get("candidate_id", "")) == candidate_id:
            return dict(item)
    raise TedNoticeError("TED queue has unknown candidate: %s" % candidate_id)


def _rebuilt_item(inventory: Mapping[str, object], candidate_id: str) -> dict[str, object]:
    rebuilt = build_ted_review_queue(inventory)
    return _queued_item(rebuilt, candidate_id)


def _candidate(inventory: Mapping[str, object], candidate_id: str) -> Mapping[str, object]:
    for candidate in build_notice_candidates(inventory):
        if str(candidate.get("candidate_id", "")) == candidate_id:
            return candidate
    raise TedNoticeError("TED inventory has unknown candidate: %s" % candidate_id)


def _mapping_sequence(value: object, field_name: str) -> list[Mapping[str, object]]:
    items = _raw_sequence(value)
    result: list[Mapping[str, object]] = []
    for item in items:
        if not isinstance(item, Mapping):
            raise TedNoticeError("TED handoff %s must contain objects" % field_name)
        result.append(cast(Mapping[str, object], item))
    return result


def _raw_sequence(value: object) -> list[object]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise TedNoticeError("TED handoff sequence field is invalid")
    return list(value)
