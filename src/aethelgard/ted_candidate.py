"""Procurement candidates from TED notice revisions (offline, metadata-only).

This is the first real downstream path for the TED lifecycle: every raw
notice revision becomes exactly one candidate item carrying enough
provenance to answer which exact TED notice revision caused the fact.
History is never collapsed — a newer revision produces a new candidate and
never rewrites an older one.

Candidates are review-gated metadata, not compliance decisions: each item
requires human review before any pilot/outreach use, consistent with the
project's review workflow. No legal or award advice is expressed.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Mapping, Sequence
from typing import Any, Final, cast

from aethelgard.ted_notice import (
    TED_CANDIDATE_KIND,
    TED_ID_HASH_CHARS,
    TedNoticeError,
    ted_evidence_source,
)

_LOGGER = logging.getLogger(__name__)

TED_CANDIDATE_SCHEMA_VERSION: Final[str] = "1.0"
TED_CANDIDATE_DISCLAIMER: Final[str] = (
    "Metadata-only procurement candidate derived offline from a saved TED "
    "Search API export. Requires human review before any pilot, outreach or "
    "qualification use. Not legal advice, not an award prediction, not a "
    "compliance decision."
)


def build_notice_candidates(inventory: Mapping[str, object]) -> list[dict[str, object]]:
    """Map every inventory revision to one candidate with exact provenance."""
    inventory_id = inventory.get("inventory_id", "")
    if not isinstance(inventory_id, str) or not inventory_id.strip():
        raise TedNoticeError("TED inventory is missing inventory_id")
    raw_notices = inventory.get("notices", ())
    if not isinstance(raw_notices, Sequence) or isinstance(raw_notices, (str, bytes, bytearray)):
        raise TedNoticeError("TED inventory notices must be an array")
    lifecycle = inventory.get("lifecycle", {})
    if not isinstance(lifecycle, Mapping):
        raise TedNoticeError("TED inventory is missing its lifecycle view")
    identities: dict[str, Mapping[str, object]] = {}
    for group in _mapping_sequence(lifecycle.get("identities", ()), "lifecycle identities"):
        identities[str(group.get("notice_uuid", ""))] = group
    change_markers: dict[str, str] = {}
    change_targets: dict[str, str] = {}
    for entry in _mapping_sequence(lifecycle.get("changes", ()), "lifecycle changes"):
        change_markers[str(entry.get("change_record_id", ""))] = str(
            entry.get("cancel_marker", "change")
        )
        target = entry.get("target_record_id", None)
        if isinstance(target, str) and target:
            change_targets[str(entry.get("change_record_id", ""))] = target
    records: dict[str, Mapping[str, object]] = {}
    candidates: list[dict[str, object]] = []
    for raw in raw_notices:
        if not isinstance(raw, Mapping):
            raise TedNoticeError("TED inventory notice must be an object")
        notice = cast(Mapping[str, object], raw)
        record_id = str(notice.get("notice_record_id", ""))
        if not record_id:
            raise TedNoticeError("TED inventory notice is missing notice_record_id")
        records[record_id] = notice
    for record_id, notice in records.items():
        source = ted_evidence_source(notice, inventory_id.strip())
        notice_uuid = str(notice.get("notice_uuid", ""))
        notice_version = str(notice.get("notice_version", ""))
        publication_id = str(notice.get("notice_id", ""))
        root_id = _upstream_root(record_id, change_targets)
        root = records.get(root_id, notice)
        root_uuid = str(root.get("notice_uuid", ""))
        root_version = str(root.get("notice_version", ""))
        root_publication = str(root.get("notice_id", ""))
        identity = identities.get(root_uuid, {}) if root_uuid else {}
        chain = [str(item) for item in _raw_sequence(identity.get("change_chain", ()))]
        effective = str(identity.get("effective_record_id", "") or root_id)
        if root_uuid:
            resolves = "%s/%s" % (root_uuid, root_version or "unknown")
        else:
            resolves = "%s/%s" % (root_publication, root_version or "unknown")
        candidates.append(
            {
                "candidate_id": "tedc-%s" % _stable_id("ted-candidate", record_id),
                "kind": TED_CANDIDATE_KIND,
                "schema_version": TED_CANDIDATE_SCHEMA_VERSION,
                "inventory_id": inventory_id.strip(),
                "notice_record_id": record_id,
                "notice_uuid": notice_uuid,
                "notice_version": notice_version,
                "publication_id": publication_id,
                "procedure_id": str(notice.get("procedure_id", "")),
                "title": str(notice.get("title", "")),
                "buyer_name": str(notice.get("buyer_name", "")),
                "buyer_country": str(notice.get("buyer_country", "")),
                "cpv_codes": [str(code) for code in _raw_sequence(notice.get("cpv_codes", ()))],
                "deadline": str(notice.get("deadline", "")),
                "eforms_sdk_version": str(notice.get("eforms_sdk_version", "")),
                "resolves_revision": resolves,
                "change_chain": chain,
                "effective_record_id": effective,
                "cancel_marker": change_markers.get(record_id, "original"),
                "cancelled_by": str(identity.get("cancelled_by", "") or ""),
                "evidence_source": source,
                "review_required": True,
                "disclaimer": TED_CANDIDATE_DISCLAIMER,
            }
        )
    _LOGGER.info("ted candidates built: %d items", len(candidates))
    return candidates


def build_notice_candidates_document(
    inventory: Mapping[str, object],
) -> dict[str, object]:
    """Wrap candidates with the inventory binding for export."""
    candidates = build_notice_candidates(inventory)
    return {
        "schema_version": TED_CANDIDATE_SCHEMA_VERSION,
        "document_type": "ted_notice_candidates",
        "inventory_id": str(inventory.get("inventory_id", "")),
        "candidate_count": len(candidates),
        "candidates": candidates,
        "disclaimer": TED_CANDIDATE_DISCLAIMER,
    }


def _upstream_root(record_id: str, change_targets: dict[str, str]) -> str:
    """Walk BT-758 links upstream to the changed root revision (cycle-safe).

    A change candidate resolves the revision it refines: following exact
    change targets until a record with no (resolved) outgoing link. Missing
    references stop the walk at the change itself — the missing target is
    reported in the lifecycle, never invented here.
    """
    current = record_id
    visited = {record_id}
    while current in change_targets:
        target = change_targets[current]
        if target in visited:
            break
        visited.add(target)
        current = target
    return current


def _mapping_sequence(value: object, field_name: str) -> list[Mapping[str, object]]:
    items = _raw_sequence(value)
    result: list[Mapping[str, object]] = []
    for item in items:
        if not isinstance(item, Mapping):
            raise TedNoticeError("TED inventory %s must contain objects" % field_name)
        result.append(cast(Mapping[str, object], item))
    return result


def _raw_sequence(value: object) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise TedNoticeError("TED inventory sequence field is invalid")
    return list(value)


def _stable_id(*parts: str) -> str:
    canonical = json.dumps(parts, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:TED_ID_HASH_CHARS]
