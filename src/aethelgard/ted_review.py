"""Derived TED review queue (offline, metadata-only, read-only projection).

The inventory remains the only authority. The candidate list remains the only
1:1 revision mapping. This module adds no new facts: it ranks the existing
candidates so a reviewer sees what needs action first without interpreting
lifecycle internals by hand.

Ranking (deterministic, no clock, no network):

* ``review_now`` — the effective revision of its chain, not cancelled, with a
  resolvable change target. This is the only item per chain worth reviewing.
* ``blocked_missing_reference`` — a change whose BT-758 target is unknown.
  Re-verify the source export before any use; never invent the target.
* ``audit_only_superseded`` — a revision replaced by a newer effective
  revision. History only.
* ``audit_only_cancelled`` — a cancel/cancel-intent revision. Audit only.

Within one action, dated deadlines sort before unknown ones (lexical ISO
order), then ``candidate_id`` breaks ties so repeated runs are byte-identical.
Every item keeps ``review_required=True`` and its ``evidence_source`` binding.
No legal, award, or compliance claim is expressed.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any, Final, cast

from aethelgard.ted_candidate import build_notice_candidates
from aethelgard.ted_notice import (
    TED_CHANGE_REASON_CANCEL,
    TED_CHANGE_REASON_CANCEL_INTENT,
    TedNoticeError,
)

_LOGGER = logging.getLogger(__name__)

TED_REVIEW_SCHEMA_VERSION: Final[str] = "1.0"
TED_REVIEW_DOCUMENT_TYPE: Final[str] = "ted_review_queue"
TED_REVIEW_DISCLAIMER: Final[str] = (
    "Metadata-only derived review queue from a stored TED notice inventory. "
    "Ordering is a deterministic reading aid, not a priority guarantee. "
    "Every item requires human review before any pilot, outreach or "
    "qualification use. Not legal advice, not an award prediction, not a "
    "compliance decision."
)

ACTION_REVIEW_NOW: Final[str] = "review_now"
ACTION_BLOCKED_MISSING: Final[str] = "blocked_missing_reference"
ACTION_SUPERSEDED: Final[str] = "audit_only_superseded"
ACTION_CANCELLED: Final[str] = "audit_only_cancelled"

_ACTION_RANK: Final[dict[str, int]] = {
    ACTION_REVIEW_NOW: 0,
    ACTION_BLOCKED_MISSING: 1,
    ACTION_SUPERSEDED: 2,
    ACTION_CANCELLED: 3,
}

_CANCEL_MARKERS: Final[frozenset[str]] = frozenset(
    {TED_CHANGE_REASON_CANCEL, TED_CHANGE_REASON_CANCEL_INTENT}
)


def build_ted_review_queue(inventory: Mapping[str, object]) -> dict[str, object]:
    """Rank inventory candidates into a deterministic review queue document."""
    inventory_id = inventory.get("inventory_id", "")
    if not isinstance(inventory_id, str) or not inventory_id.strip():
        raise TedNoticeError("TED inventory is missing inventory_id")
    lifecycle = inventory.get("lifecycle", None)
    if not isinstance(lifecycle, Mapping):
        raise TedNoticeError("TED inventory is missing its lifecycle view")
    missing_records = _missing_change_records(lifecycle)
    candidates = build_notice_candidates(inventory)
    ranked: list[dict[str, object]] = []
    for candidate in candidates:
        ranked.append(_rank_candidate(candidate, missing_records))
    ranked.sort(
        key=lambda item: (
            _ACTION_RANK[str(item["action"])],
            1 if not str(item["deadline"]) else 0,
            str(item["deadline"]),
            str(item["candidate_id"]),
        )
    )
    queue: list[dict[str, object]] = []
    for position, item in enumerate(ranked, start=1):
        entry = dict(item)
        entry["rank"] = position
        queue.append(entry)
    _LOGGER.info("ted review queue built: %d items", len(queue))
    return {
        "schema_version": TED_REVIEW_SCHEMA_VERSION,
        "document_type": TED_REVIEW_DOCUMENT_TYPE,
        "inventory_id": inventory_id.strip(),
        "queue_count": len(queue),
        "candidate_count": len(candidates),
        "queue": queue,
        "disclaimer": TED_REVIEW_DISCLAIMER,
    }


def _rank_candidate(
    candidate: Mapping[str, object], missing_records: frozenset[str]
) -> dict[str, object]:
    record_id = str(candidate.get("notice_record_id", ""))
    candidate_id = str(candidate.get("candidate_id", ""))
    effective_id = str(candidate.get("effective_record_id", ""))
    cancel_marker = str(candidate.get("cancel_marker", ""))
    deadline = str(candidate.get("deadline", ""))
    resolves = str(candidate.get("resolves_revision", ""))
    evidence_source = candidate.get("evidence_source", {})
    notice_uuid = str(candidate.get("notice_uuid", ""))
    notice_version = str(candidate.get("notice_version", ""))
    publication_id = str(candidate.get("publication_id", ""))
    title = str(candidate.get("title", ""))
    buyer_name = str(candidate.get("buyer_name", ""))
    buyer_country = str(candidate.get("buyer_country", ""))
    missing_fields = _missing_fields(candidate)
    is_effective = bool(record_id) and record_id == effective_id
    if record_id in missing_records:
        action = ACTION_BLOCKED_MISSING
    elif cancel_marker in _CANCEL_MARKERS:
        action = ACTION_CANCELLED
    elif not is_effective:
        action = ACTION_SUPERSEDED
    else:
        action = ACTION_REVIEW_NOW
    reasons: list[str] = []
    if action == ACTION_BLOCKED_MISSING:
        reasons.append("change target missing; re-verify source before any use")
    elif action == ACTION_CANCELLED:
        reasons.append("cancel marker %s; audit only" % cancel_marker)
    elif action == ACTION_SUPERSEDED:
        reasons.append("superseded by %s; history only" % (effective_id or "unknown"))
    else:
        reasons.append("effective revision; latest in its chain")
    if resolves:
        reasons.append("resolves %s" % resolves)
    if deadline:
        reasons.append("deadline %s" % deadline)
    else:
        reasons.append("deadline unknown")
    if missing_fields:
        reasons.append("missing fields: %s" % ", ".join(missing_fields))
    return {
        "rank": 0,
        "candidate_id": candidate_id,
        "notice_record_id": record_id,
        "notice_uuid": notice_uuid,
        "notice_version": notice_version,
        "publication_id": publication_id,
        "title": title,
        "buyer_name": buyer_name,
        "buyer_country": buyer_country,
        "action": action,
        "reasons": reasons,
        "is_effective": is_effective,
        "is_superseded": action == ACTION_SUPERSEDED,
        "cancel_marker": cancel_marker,
        "effective_record_id": effective_id,
        "resolves_revision": resolves,
        "deadline": deadline,
        "missing_fields": missing_fields,
        "evidence_source": evidence_source,
        "review_required": True,
        "disclaimer": TED_REVIEW_DISCLAIMER,
    }


def _missing_change_records(lifecycle: Mapping[str, object]) -> frozenset[str]:
    changes = lifecycle.get("changes", ())
    if not isinstance(changes, (list, tuple)):
        raise TedNoticeError("TED inventory lifecycle changes must be an array")
    missing: set[str] = set()
    for entry in changes:
        if not isinstance(entry, Mapping):
            raise TedNoticeError("TED inventory lifecycle changes must contain objects")
        record = entry.get("change_record_id", "")
        resolution = entry.get("resolution", "")
        if isinstance(record, str) and record and str(resolution).startswith("missing"):
            missing.add(record)
    return frozenset(missing)


def _missing_fields(candidate: Mapping[str, object]) -> list[str]:
    missing: list[str] = []
    if not str(candidate.get("title", "")).strip():
        missing.append("title")
    if not str(candidate.get("buyer_name", "")).strip():
        missing.append("buyer_name")
    if not str(candidate.get("deadline", "")).strip():
        missing.append("deadline")
    if not str(candidate.get("procedure_id", "")).strip():
        missing.append("procedure_id")
    cpv = candidate.get("cpv_codes", ())
    if not isinstance(cpv, (list, tuple)) or len(cast(Any, cpv)) == 0:
        missing.append("cpv_codes")
    return missing
