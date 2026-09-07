"""Offline TED notice inventory from saved Search API v3 exports.

No network access: the caller saves a TED Search API v3 response
(``POST https://api.ted.europa.eu/v3/notices/search``) to a local file and
describes the retrieval in a sidecar manifest (query hash, scope, pagination
context, retrieval date). This module parses a minimal canonical subset of
each notice, records source provenance, and fails closed on unknown eForms
SDK versions instead of silently misparsing procurement fields.

Notice identity model (verified 2026-09-06 against TED Developer Docs,
``docs.ted.europa.eu`` — eForms identifiers reference):

* ``notice_id`` is the publication number (OPP-010, ``ojs-notice-id`` shape
  ``XXXXXXXX-YYYY``), assigned by the Publications Office prior to
  publication. It is NOT the eForms Notice Identifier.
* ``notice_uuid`` is the eForms Notice Identifier (BT-701), a UUID v4
  generated and assigned by OP/eSender. Despite the field label
  "Notice identifier/version" (BT-701-notice), it carries only the
  identifier — never the version (OP-TED/eForms-SDK issue #1384).
* ``notice_version`` is the eForms Notice Version (BT-757): ``"01"`` for the
  initial version, strictly increasing for later versions, two digits.
  Absent (``""``) when a saved export does not carry version information.
* ``procedure_id`` is the Procedure Identifier (BT-04), distinct from any
  notice identity.
* ``changes_notice_ref`` preserves a change-notice cross-version reference
  (BT-758 semantics: ``UUID-vv`` or a publication number). A change notice
  itself always carries its own BT-701, differing from the changed notice.

Raw notice records are append-only within one inventory: two versions of the
same publication coexist, derived state (``lineage``) exposes
``latest_version`` / ``is_current`` / ``superseded_by``, and "latest" is
never part of the primary identity. A conflicting ``(notice_id, version)``
pair with a different content hash raises ``TedNoticeConflictError`` instead
of silently overwriting; a byte-identical duplicate is deduplicated.

eForms SDK policy is SNAPSHOT_BASED, never live. The production/offline
ingestor reads ``data/ted_sdk_policy.json`` — a controlled metadata refresh
artifact recording which SDK range TED considered active, from which source,
and when — plus the locally supported set. "TED says active" never implies
"our parser understands it": a TED-active but locally unsupported SDK raises
``ActiveSdkUnsupportedError``.

Research basis (primary sources, retrieved 2026-09-06):

* TED API v3 is the current unified gateway; the Search API needs no key.
* Pagination mode is stateless and NOT consistency-guaranteed between
  pages; retrieval context is therefore recorded per inventory. Ceilings:
  max 15k retrievable notices per query, max 250 notices per page.
* eForms SDK lifespan policy (``eforms-common/active-versions``): a version
  is "active" while TED Central Validation Service accepts notices built
  with it; the manually listed table may lag and the TED Developer
  Operations API version-range operation is the source of truth.
* SDK 1.15.0 (released 2026-07-15, patch 1.15.1 on 2026-07-20) is therefore
  TED-active; 1.12 stays active until 2026-10-31. Minor versions imply the
  latest patch of that line; patch releases never affect validation.
* Notices carry their SDK version via ``CustomizationID`` semantics
  (``eforms-sdk-x.y``); the canonical subset accepts the bare ``x.y`` form
  and normalizes ``x.y.z`` / ``eforms-sdk-x.y`` spellings to ``x.y``.
* Job Object style guarantees do not apply here; TED-side truth only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sys
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, TypedDict, cast

from aethelgard import __version__

_LOGGER = logging.getLogger(__name__)

TED_SCHEMA_VERSION: Final[str] = "1.0"
TED_INVENTORY_TYPE: Final[str] = "ted_notice_inventory"
TED_API_VERSION: Final[str] = "v3"
TED_SEARCH_ENDPOINT: Final[str] = "https://api.ted.europa.eu/v3/notices/search"
TED_SEARCH_HOST: Final[str] = "api.ted.europa.eu"
TED_SDK_POLICY_FILE_NAME: Final[str] = "ted_sdk_policy.json"
TED_SDK_POLICY_SCHEMA_VERSION: Final[str] = "1.0"
SUPPORTED_SCOPES: Final[frozenset[str]] = frozenset({"ACTIVE", "ALL"})
SUPPORTED_PAGINATION_MODES: Final[frozenset[str]] = frozenset({"pagination", "iteration"})
TED_NOTICE_ID_PREFIX: Final[str] = "TED-"
TED_ID_HASH_CHARS: Final[int] = 12
TED_HASH_CHUNK_SIZE_BYTES: Final[int] = 1_048_576
MAX_NOTICES: Final[int] = 2_000
MAX_NOTICE_FIELD_CHARS: Final[int] = 256
MAX_IDENTITY_FIELD_CHARS: Final[int] = 64
MAX_SEARCH_API_PAGE_LIMIT: Final[int] = 250
TED_REVIEW_CATEGORY: Final[str] = "procurement_notice"
TED_MAPPED_CONTROLS: Final[tuple[str, ...]] = ("NIS2-SCRM-01",)
TED_DISCLAIMER: Final[str] = (
    "Offline inventory of a saved TED Search API export only. This is not a live "
    "retrieval, not legal advice, not an audit, not a certification, and not a "
    "compliance decision. Pagination-mode exports are not consistency-guaranteed "
    "across pages; see the recorded retrieval context."
)
TED_EVIDENCE_SOURCE_KIND: Final[str] = "ted_notice_evidence_source"
TED_CANDIDATE_KIND: Final[str] = "ted_procurement_candidate"
TED_NOTICE_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{1,7}-\d{4}$")
TED_VERSION_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[0-9]{2}$")
TED_REASON_CODE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
TED_CHANGE_REASON_CANCEL: Final[str] = "cancel"
TED_CHANGE_REASON_CANCEL_INTENT: Final[str] = "cancel-intent"
TED_SDK_PREFIX_PATTERN: Final[re.Pattern[str]] = re.compile(r"(?i)^eforms-sdk-")
TED_SDK_MINOR_PATTERN: Final[re.Pattern[str]] = re.compile(r"^(\d+)\.(\d+)$")
TED_UUID_VERSION_SUFFIX_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}-[0-9]{2}$"
)
SHA256_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-f0-9]{64}$")
ISO_DATE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$")
CPV_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{8}(-\d)?$")
COUNTRY_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Z]{3}$")


class TedNoticeError(ValueError):
    """Raised when a saved TED export or manifest cannot be processed safely."""


class UnsupportedTedNoticeError(TedNoticeError):
    """Raised for unknown TED API or eForms SDK versions (fail closed)."""


class ActiveSdkUnsupportedError(UnsupportedTedNoticeError):
    """Raised when TED considers an SDK version active but this build cannot parse it."""


class TedNoticeConflictError(TedNoticeError):
    """Raised when one (notice_id, version) identity carries conflicting content."""


class TedNotice(TypedDict):
    notice_record_id: str
    notice_id: str
    notice_uuid: str
    notice_version: str
    procedure_id: str
    changes_notice_ref: str
    change_reason: str
    eforms_sdk_version: str
    sdk_active: bool
    title: str
    buyer_name: str
    buyer_country: str
    cpv_codes: tuple[str, ...]
    publication_date: str
    deadline: str
    notice_type: str
    contract_nature: str
    payload_sha256: str


class TedRetrievalContext(TypedDict):
    api_version: str
    endpoint: str
    query_hash: str
    scope: str
    pagination_mode: str
    page: int
    limit: int
    total: int
    retrieved_at: str
    license_note: str


class TedSdkPolicy(TypedDict):
    schema_version: str
    source: str
    retrieved_at: str
    active_earliest: str
    active_latest: str
    active_excluded: tuple[str, ...]
    locally_supported: tuple[str, ...]
    policy_hash: str


def build_ted_notice_inventory(
    input_path: Path | str,
    manifest_path: Path | str,
    out_path: Path | str | None = None,
    policy_path: Path | str | None = None,
) -> dict[str, object]:
    """Build a deterministic notice inventory from a saved TED export."""
    source_path = Path(input_path)
    policy = load_sdk_policy(policy_path)
    manifest = _validate_manifest(Path(manifest_path), source_path)
    payload = _read_export_json(source_path)
    raw_notices = _notice_sequence(payload)
    notices = _extract_notices(raw_notices, policy)
    source_hash = _file_sha256(source_path)
    inventory = _inventory_document(source_path.name, source_hash, manifest, notices, policy)
    if out_path is not None:
        _write_json(Path(out_path), inventory)
    _LOGGER.info("ted-notice ingest complete: %d notices", len(notices))
    return inventory


def assert_inventory_matches_source(
    input_path: Path | str,
    manifest_path: Path | str,
    inventory: Mapping[str, object],
    policy_path: Path | str | None = None,
) -> None:
    """Rebuild an inventory from source and require byte-level equality.

    A stored inventory whose notices were hand-edited after ingest must never
    be laundered into downstream candidates: the rebuild from the verified
    export+manifest is deterministic, so any divergence fails closed here.
    """
    rebuilt = build_ted_notice_inventory(input_path, manifest_path, None, policy_path)
    if _canonical_json(rebuilt) != _canonical_json(dict(inventory)):
        raise TedNoticeError(
            "stored TED inventory does not match the rebuilt source export; "
            "re-ingest from the verified export instead of editing inventories"
        )


def _canonical_json(payload: Mapping[str, object]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def load_sdk_policy(policy_path: Path | str | None = None) -> TedSdkPolicy:
    """Load and verify the controlled eForms SDK policy snapshot (offline)."""
    path = Path(policy_path) if policy_path is not None else _default_sdk_policy_path()
    payload = _read_policy_json(path)
    if str(payload.get("schema_version", "")).strip() != TED_SDK_POLICY_SCHEMA_VERSION:
        raise TedNoticeError("TED SDK policy schema_version is invalid: %s" % path.name)
    source = str(payload.get("source", "")).strip()
    if not source:
        raise TedNoticeError("TED SDK policy source is required: %s" % path.name)
    retrieved_at = str(payload.get("retrieved_at", "")).strip()
    if not ISO_DATE_PATTERN.match(retrieved_at):
        raise TedNoticeError("TED SDK policy retrieved_at must be YYYY-MM-DD: %s" % path.name)
    active_range = payload.get("active_range", {})
    if not isinstance(active_range, Mapping):
        raise TedNoticeError("TED SDK policy active_range must be an object: %s" % path.name)
    earliest = _policy_minor_version(active_range.get("earliest"), "active_range.earliest", path)
    latest = _policy_minor_version(active_range.get("latest"), "active_range.latest", path)
    if _minor_tuple(earliest) > _minor_tuple(latest):
        raise TedNoticeError("TED SDK policy active range is inverted: %s" % path.name)
    excluded_raw = active_range.get("excluded", [])
    if not isinstance(excluded_raw, Sequence) or isinstance(excluded_raw, (str, bytes, bytearray)):
        raise TedNoticeError("TED SDK policy active_range.excluded must be an array")
    excluded = tuple(
        _policy_minor_version(entry, "active_range.excluded entry", path) for entry in excluded_raw
    )
    supported_raw = payload.get("locally_supported", [])
    if not isinstance(supported_raw, Sequence) or isinstance(
        supported_raw, (str, bytes, bytearray)
    ):
        raise TedNoticeError("TED SDK policy locally_supported must be an array")
    if not supported_raw:
        raise TedNoticeError("TED SDK policy locally_supported must not be empty")
    supported = tuple(
        _policy_minor_version(entry, "locally_supported entry", path) for entry in supported_raw
    )
    claimed_hash = str(payload.get("policy_hash", "")).strip()
    if not SHA256_PATTERN.match(claimed_hash):
        raise TedNoticeError("TED SDK policy policy_hash is invalid: %s" % path.name)
    _verify_policy_hash(payload, claimed_hash, path)
    return {
        "schema_version": TED_SDK_POLICY_SCHEMA_VERSION,
        "source": source,
        "retrieved_at": retrieved_at,
        "active_earliest": earliest,
        "active_latest": latest,
        "active_excluded": excluded,
        "locally_supported": supported,
        "policy_hash": claimed_hash,
    }


def ted_sdk_is_active(sdk_version: str, policy: TedSdkPolicy) -> bool:
    """Return True iff a canonical minor SDK version is TED-active per policy."""
    version = _minor_tuple(sdk_version)
    return (
        _minor_tuple(policy["active_earliest"]) <= version <= _minor_tuple(policy["active_latest"])
        and sdk_version not in policy["active_excluded"]
    )


def ted_evidence_source(notice: Mapping[str, object], inventory_id: str) -> dict[str, object]:
    """Describe the exact notice/version provenance for one candidate fact.

    This is the smallest trace link between a TED inventory record and a
    downstream candidate/evidence item: it binds the evidence to one
    ``(notice_id, notice_version)`` identity plus the content hash that was
    actually parsed. A newer notice version never rewrites this descriptor;
    it produces a new one.
    """
    record_id = str(notice.get("notice_record_id", "")).strip()
    notice_id = str(notice.get("notice_id", "")).strip()
    version = str(notice.get("notice_version", "")).strip()
    sdk_version = str(notice.get("eforms_sdk_version", "")).strip()
    payload_hash = str(notice.get("payload_sha256", "")).strip()
    if not record_id or not notice_id or not sdk_version:
        raise TedNoticeError("TED notice record is missing provenance fields")
    if not SHA256_PATTERN.match(payload_hash):
        raise TedNoticeError("TED notice record has an invalid payload_sha256")
    if not inventory_id.strip():
        raise TedNoticeError("TED evidence source requires an inventory_id")
    return {
        "kind": TED_EVIDENCE_SOURCE_KIND,
        "inventory_id": inventory_id.strip(),
        "notice_record_id": record_id,
        "publication_id": notice_id,
        "notice_version": version,
        "eforms_sdk_version": sdk_version,
        "payload_sha256": payload_hash,
    }


def _default_sdk_policy_path() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "data" / TED_SDK_POLICY_FILE_NAME
    return Path(__file__).resolve().parents[2] / "data" / TED_SDK_POLICY_FILE_NAME


def _policy_minor_version(value: object, field_name: str, path: Path) -> str:
    text = str(value).strip() if not isinstance(value, bool) else ""
    if not TED_SDK_MINOR_PATTERN.match(text):
        raise TedNoticeError("TED SDK policy %s is invalid: %s" % (field_name, path.name))
    return text


def _minor_tuple(version: str) -> tuple[int, int]:
    match = TED_SDK_MINOR_PATTERN.match(version)
    if match is None:
        raise TedNoticeError("invalid SDK minor version: %s" % version)
    return (int(match.group(1)), int(match.group(2)))


def _verify_policy_hash(payload: Mapping[str, object], claimed_hash: str, path: Path) -> None:
    content = {key: value for key, value in payload.items() if key != "policy_hash"}
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"))
    actual = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if actual != claimed_hash:
        raise TedNoticeError("TED SDK policy hash mismatch: %s" % path.name)


def _inventory_document(
    source_label: str,
    source_hash: str,
    manifest: TedRetrievalContext,
    notices: tuple[TedNotice, ...],
    policy: TedSdkPolicy,
) -> dict[str, object]:
    truncated = len(notices) > MAX_NOTICES
    kept = notices[:MAX_NOTICES] if truncated else notices
    inventory_id = _stable_id("ted-inventory", source_hash, manifest["query_hash"])
    return {
        "schema_version": TED_SCHEMA_VERSION,
        "inventory_type": TED_INVENTORY_TYPE,
        "inventory_id": inventory_id,
        "source_label": _safe_export_text(source_label, "source label"),
        "notices_sha256": source_hash,
        "api_version": TED_API_VERSION,
        "retrieval": dict(manifest),
        "sdk_policy": {
            "policy_hash": policy["policy_hash"],
            "retrieved_at": policy["retrieved_at"],
            "source": policy["source"],
            "active_earliest": policy["active_earliest"],
            "active_latest": policy["active_latest"],
            "active_excluded": list(policy["active_excluded"]),
            "locally_supported": list(policy["locally_supported"]),
        },
        "notice_count": len(kept),
        "notices": kept,
        "lineage": _build_lineage(kept),
        "lifecycle": _resolve_lifecycle(kept),
        "truncated": truncated,
        "original_notice_count": len(notices),
        "tool_version": __version__,
        "disclaimer": TED_DISCLAIMER,
    }


def _build_lineage(notices: tuple[TedNotice, ...]) -> list[dict[str, object]]:
    groups: dict[str, list[TedNotice]] = {}
    for notice in notices:
        groups.setdefault(notice["notice_id"], []).append(notice)
    lineage: list[dict[str, object]] = []
    for notice_id in sorted(groups):
        records = groups[notice_id]
        known = sorted({item["notice_version"] for item in records if item["notice_version"]})
        latest = known[-1] if known else ""
        current_id = ""
        for item in records:
            if item["notice_version"] == latest and latest:
                current_id = item["notice_record_id"]
                break
        versions: list[dict[str, object]] = []
        ordered = sorted(
            records, key=lambda item: (item["notice_version"] == "", item["notice_version"])
        )
        for item in ordered:
            version = item["notice_version"]
            is_current = bool(version) and version == latest
            versions.append(
                {
                    "version": version,
                    "notice_record_id": item["notice_record_id"],
                    "eforms_sdk_version": item["eforms_sdk_version"],
                    "sdk_active": item["sdk_active"],
                    "payload_sha256": item["payload_sha256"],
                    "is_current": is_current,
                    "superseded_by": None if is_current or not latest else current_id,
                }
            )
        procedure_ids = sorted({item["procedure_id"] for item in records if item["procedure_id"]})
        lineage.append(
            {
                "notice_id": notice_id,
                "procedure_ids": procedure_ids,
                "version_count": len(versions),
                "latest_version": latest,
                "currency_determinable": bool(latest),
                "unknown_version_present": any(not item["notice_version"] for item in records),
                "versions": versions,
            }
        )
    return lineage


def _parse_change_ref(ref: str) -> tuple[str, str, str, str]:
    """Split a validated BT-758 reference into (kind, uuid, version, publication).

    Kinds: ``uuid_version`` (UUID-vv, exact revision), ``uuid`` (bare UUID,
    identity only), ``publication`` (ojs-notice-id). The value was already
    shape-validated at parse time; this only classifies.
    """
    if TED_UUID_VERSION_SUFFIX_PATTERN.match(ref):
        return ("uuid_version", ref[:-3].lower(), ref[-2:], "")
    try:
        return ("uuid", str(uuid.UUID(ref)), "", "")
    except (ValueError, AttributeError, TypeError):
        return ("publication", "", "", ref)


def _resolve_lifecycle(notices: tuple[TedNotice, ...]) -> dict[str, object]:
    """Derive the notice/change lifecycle without mutating raw records.

    Identities lead on BT-701: revisions sharing one Notice Identifier form
    one identity, change notices keep their own BT-701 and link targets via
    BT-758. Cancel notices never join a change chain; they mark the targeted
    identity via ``cancelled_by``. Anything unresolvable is reported
    explicitly (``missing_reference`` / ``missing_revision``) — never
    silently pointed at "latest".
    """
    exact, by_uuid, by_pub = _index_revision_records(notices)
    issues: list[str] = []
    changes, targeted_by = _resolve_change_entries(notices, exact, by_uuid, by_pub, issues)
    identities = _build_lifecycle_identities(by_uuid, changes, targeted_by, issues)
    procedures = _build_lifecycle_procedures(notices, changes)
    return {
        "identities": identities,
        "procedures": procedures,
        "changes": changes,
        "unresolved": [
            entry for entry in changes if str(entry["resolution"]).startswith("missing")
        ],
        "issues": sorted(set(issues)),
    }


def _index_revision_records(
    notices: tuple[TedNotice, ...],
) -> tuple[
    dict[tuple[str, str], TedNotice], dict[str, list[TedNotice]], dict[str, list[TedNotice]]
]:
    exact: dict[tuple[str, str], TedNotice] = {}
    by_uuid: dict[str, list[TedNotice]] = {}
    by_pub: dict[str, list[TedNotice]] = {}
    for item in notices:
        if item["notice_uuid"]:
            by_uuid.setdefault(item["notice_uuid"], []).append(item)
            if item["notice_version"]:
                exact[(item["notice_uuid"], item["notice_version"])] = item
        by_pub.setdefault(item["notice_id"], []).append(item)
    return exact, by_uuid, by_pub


def _resolve_change_target(
    kind: str,
    ref_uuid: str,
    ref_version: str,
    ref_pub: str,
    exact: dict[tuple[str, str], TedNotice],
    by_uuid: dict[str, list[TedNotice]],
    by_pub: dict[str, list[TedNotice]],
) -> tuple[TedNotice | None, str, str, str]:
    """Resolve one BT-758 reference to a target record plus verdict details."""
    target: TedNotice | None = None
    resolution = ""
    target_uuid = ref_uuid
    target_version = ref_version
    if kind == "uuid_version":
        target = exact.get((ref_uuid, ref_version))
        if target is not None:
            resolution = "resolved"
        elif ref_uuid in by_uuid:
            resolution = "missing_revision"
        else:
            resolution = "missing_reference"
    elif kind == "uuid":
        known = sorted(
            entry["notice_version"]
            for entry in by_uuid.get(ref_uuid, [])
            if entry["notice_version"]
        )
        if known:
            target_version = known[-1]
            target = exact.get((ref_uuid, target_version))
            resolution = "resolved_uuid_latest"
        else:
            target_version = ""
            resolution = "missing_reference"
    else:
        versions = sorted(
            entry["notice_version"] for entry in by_pub.get(ref_pub, []) if entry["notice_version"]
        )
        if ref_pub not in by_pub:
            target_uuid = ""
            target_version = ""
            resolution = "missing_reference"
        else:
            target_version = versions[-1] if versions else ""
            target = next(
                (entry for entry in by_pub[ref_pub] if entry["notice_version"] == target_version),
                by_pub[ref_pub][0],
            )
            resolution = "resolved_publication_latest"
    return target, resolution, target_uuid, target_version


def _resolve_change_entries(
    notices: tuple[TedNotice, ...],
    exact: dict[tuple[str, str], TedNotice],
    by_uuid: dict[str, list[TedNotice]],
    by_pub: dict[str, list[TedNotice]],
    issues: list[str],
) -> tuple[list[dict[str, object]], dict[str, list[dict[str, object]]]]:
    changes: list[dict[str, object]] = []
    targeted_by: dict[str, list[dict[str, object]]] = {}
    for item in sorted(notices, key=lambda entry: entry["notice_record_id"]):
        if not item["changes_notice_ref"]:
            continue
        kind, ref_uuid, ref_version, ref_pub = _parse_change_ref(item["changes_notice_ref"])
        target, resolution, target_uuid, target_version = _resolve_change_target(
            kind, ref_uuid, ref_version, ref_pub, exact, by_uuid, by_pub
        )
        entry: dict[str, object] = {
            "change_record_id": item["notice_record_id"],
            "change_uuid": item["notice_uuid"],
            "change_publication_id": item["notice_id"],
            "ref_raw": item["changes_notice_ref"],
            "ref_kind": kind,
            "target_uuid": target_uuid,
            "target_version": target_version,
            "target_record_id": target["notice_record_id"] if target is not None else None,
            "resolution": resolution,
            "change_reason": item["change_reason"],
            "cancel_marker": _cancel_marker(item["change_reason"], True),
        }
        changes.append(entry)
        if target is not None:
            targeted_by.setdefault(target["notice_record_id"], []).append(entry)
            _check_change_type_match(item, target, issues)
    return changes, targeted_by


def _check_change_type_match(item: TedNotice, target: TedNotice, issues: list[str]) -> None:
    if (
        item["notice_type"]
        and target["notice_type"]
        and item["notice_type"] != target["notice_type"]
    ):
        issues.append(
            "notice-type mismatch: change %s (%s) targets %s (%s); "
            "a change notice must carry the original form/type"
            % (
                item["notice_record_id"],
                item["notice_type"],
                target["notice_record_id"],
                target["notice_type"],
            )
        )


def _walk_identity_chain(
    own_records: set[str],
    targeted_by: dict[str, list[dict[str, object]]],
    issues: list[str],
) -> tuple[list[str], str | None, str | None]:
    """Follow downstream change edges from one identity (cycle-safe).

    Cancel notices never join the chain; they mark the identity instead.
    """
    chain: list[str] = []
    visited: set[str] = set(own_records)
    stack = sorted(own_records)
    cancelled_by: str | None = None
    cancelled_by_record = ""
    cancel_intent_by: str | None = None
    while stack:
        current = stack.pop(0)
        edges = sorted(targeted_by.get(current, []), key=lambda edge: str(edge["change_record_id"]))
        for edge in edges:
            edge_uuid = str(edge["change_uuid"])
            edge_record = str(edge["change_record_id"])
            if edge["cancel_marker"] == TED_CHANGE_REASON_CANCEL:
                if cancelled_by is None or edge_record < cancelled_by_record:
                    cancelled_by = edge_uuid
                    cancelled_by_record = edge_record
                continue
            if edge["cancel_marker"] == TED_CHANGE_REASON_CANCEL_INTENT:
                if cancel_intent_by is None:
                    cancel_intent_by = edge_uuid
                continue
            if edge_record in visited:
                issues.append("change cycle detected involving %s near %s" % (edge_uuid, current))
                continue
            visited.add(edge_record)
            if edge_uuid and edge_uuid not in chain:
                chain.append(edge_uuid)
            stack.append(edge_record)
    return chain, cancelled_by, cancel_intent_by


def _build_lifecycle_identities(
    by_uuid: dict[str, list[TedNotice]],
    changes: list[dict[str, object]],
    targeted_by: dict[str, list[dict[str, object]]],
    issues: list[str],
) -> list[dict[str, object]]:
    identities: list[dict[str, object]] = []
    for notice_uuid in sorted(by_uuid):
        members = by_uuid[notice_uuid]
        known = sorted({entry["notice_version"] for entry in members if entry["notice_version"]})
        own_records = {entry["notice_record_id"] for entry in members}
        chain, cancelled_by, cancel_intent_by = _walk_identity_chain(
            own_records, targeted_by, issues
        )
        if known:
            latest_revision = next(
                entry for entry in members if entry["notice_version"] == known[-1]
            )
            terminal = chain[-1] if chain else None
            if terminal is not None:
                effective_record = next(
                    (
                        str(change["change_record_id"])
                        for change in changes
                        if str(change["change_uuid"]) == terminal
                    ),
                    str(latest_revision["notice_record_id"]),
                )
            else:
                effective_record = str(latest_revision["notice_record_id"])
        else:
            effective_record = str(members[0]["notice_record_id"])
        own_markers = sorted(
            {
                _cancel_marker(entry["change_reason"], bool(entry["changes_notice_ref"]))
                for entry in members
            }
        )
        own_marker = next((marker for marker in own_markers if marker != "original"), "original")
        identities.append(
            {
                "notice_uuid": notice_uuid,
                "publication_ids": sorted({entry["notice_id"] for entry in members}),
                "procedure_ids": sorted(
                    {entry["procedure_id"] for entry in members if entry["procedure_id"]}
                ),
                "revisions": [
                    {
                        "version": entry["notice_version"],
                        "notice_record_id": entry["notice_record_id"],
                        "publication_id": entry["notice_id"],
                        "eforms_sdk_version": entry["eforms_sdk_version"],
                        "sdk_active": entry["sdk_active"],
                        "payload_sha256": entry["payload_sha256"],
                    }
                    for entry in sorted(
                        members,
                        key=lambda entry: (entry["notice_version"] == "", entry["notice_version"]),
                    )
                ],
                "latest_version": known[-1] if known else "",
                "change_chain": chain,
                "effective_record_id": effective_record,
                "cancel_marker": own_marker,
                "cancelled_by": cancelled_by,
                "cancel_intent_by": cancel_intent_by,
            }
        )
    return identities


def _build_lifecycle_procedures(
    notices: tuple[TedNotice, ...], changes: list[dict[str, object]]
) -> list[dict[str, object]]:
    procedures: list[dict[str, object]] = []
    proc_groups: dict[str, list[TedNotice]] = {}
    for item in notices:
        if item["procedure_id"]:
            proc_groups.setdefault(item["procedure_id"], []).append(item)
    for procedure_id in sorted(proc_groups):
        members = proc_groups[procedure_id]
        member_records = {entry["notice_record_id"] for entry in members}
        proc_changes = [
            entry for entry in changes if str(entry["change_record_id"]) in member_records
        ]
        procedures.append(
            {
                "procedure_id": procedure_id,
                "notice_uuids": sorted(
                    {entry["notice_uuid"] for entry in members if entry["notice_uuid"]}
                ),
                "publication_ids": sorted({entry["notice_id"] for entry in members}),
                "revision_count": len(members),
                "change_count": len(proc_changes),
                "unresolved_count": len(
                    [
                        entry
                        for entry in proc_changes
                        if str(entry["resolution"]).startswith("missing")
                    ]
                ),
            }
        )
    return procedures


def _validate_manifest(manifest_path: Path, source_path: Path) -> TedRetrievalContext:
    payload = _read_manifest_json(manifest_path)
    if str(payload.get("schema_version", "")).strip() != TED_SCHEMA_VERSION:
        raise TedNoticeError("TED manifest schema_version is invalid")
    api_version = str(payload.get("api_version", "")).strip()
    if api_version != TED_API_VERSION:
        raise UnsupportedTedNoticeError("unsupported TED API version: %s" % api_version)
    endpoint = str(payload.get("endpoint", "")).strip()
    _validate_endpoint(endpoint)
    scope = str(payload.get("scope", "")).strip()
    if scope not in SUPPORTED_SCOPES:
        raise TedNoticeError("TED manifest scope is invalid")
    query_hash = str(payload.get("query_hash", "")).strip()
    if not SHA256_PATTERN.match(query_hash):
        raise TedNoticeError("TED manifest query_hash is invalid")
    retrieved_at = str(payload.get("retrieved_at", "")).strip()
    if not ISO_DATE_PATTERN.match(retrieved_at):
        raise TedNoticeError("TED manifest retrieved_at must be YYYY-MM-DD")
    license_note = str(payload.get("license_note", "")).strip()
    if not license_note:
        raise TedNoticeError("TED manifest license_note is required")
    pagination = payload.get("pagination", {})
    if not isinstance(pagination, Mapping):
        raise TedNoticeError("TED manifest pagination must be an object")
    mode = str(pagination.get("mode", "")).strip()
    if mode not in SUPPORTED_PAGINATION_MODES:
        raise TedNoticeError("TED manifest pagination mode is invalid")
    page = _positive_int(pagination.get("page"), "page")
    limit = _positive_int(pagination.get("limit"), "limit")
    if limit > MAX_SEARCH_API_PAGE_LIMIT:
        raise TedNoticeError("TED manifest limit exceeds Search API page maximum")
    total = _non_negative_int(pagination.get("total"), "total")
    expected_hash = str(payload.get("notices_sha256", "")).strip()
    if not SHA256_PATTERN.match(expected_hash):
        raise TedNoticeError("TED manifest notices_sha256 is invalid")
    actual_hash = _file_sha256(source_path)
    if actual_hash != expected_hash:
        raise TedNoticeError("TED export hash mismatch")
    return {
        "api_version": TED_API_VERSION,
        "endpoint": endpoint,
        "query_hash": query_hash,
        "scope": scope,
        "pagination_mode": mode,
        "page": page,
        "limit": limit,
        "total": total,
        "retrieved_at": retrieved_at,
        "license_note": _safe_export_text(license_note, "license note"),
    }


def _validate_endpoint(endpoint: str) -> None:
    if not endpoint.startswith("https://"):
        raise TedNoticeError("TED manifest endpoint must use https")
    host = endpoint[len("https://") :].split("/", 1)[0]
    if host != TED_SEARCH_HOST:
        raise TedNoticeError("TED manifest endpoint host is invalid")


def _extract_notices(raw_notices: Sequence[object], policy: TedSdkPolicy) -> tuple[TedNotice, ...]:
    notices: list[TedNotice] = []
    seen: dict[tuple[str, str, str], TedNotice] = {}
    for index, value in enumerate(raw_notices, start=1):
        if not isinstance(value, Mapping):
            raise TedNoticeError("TED notice %d must be an object" % index)
        notice = _extract_notice(cast(Mapping[str, object], value), index, policy)
        key = _revision_key(notice)
        existing = seen.get(key)
        if existing is None:
            seen[key] = notice
            notices.append(notice)
        elif existing["payload_sha256"] != notice["payload_sha256"]:
            raise TedNoticeConflictError(
                "conflicting content for TED revision %s" % _revision_label(notice)
            )
        # Byte-identical duplicates are idempotent: keep the first record.
    return tuple(notices)


def _revision_key(notice: TedNotice) -> tuple[str, str, str]:
    """Primary revision identity: (BT-701, BT-757), publication fallback.

    Search API exports are publication-centric, so a UUID-less export still
    yields a stable identity — but whenever BT-701 is present it leads, per
    the official lifecycle where revisions share one Notice Identifier.
    """
    if notice["notice_uuid"]:
        return ("uuid", notice["notice_uuid"], notice["notice_version"])
    return ("pub", notice["notice_id"], notice["notice_version"])


def _revision_label(notice: TedNotice) -> str:
    if notice["notice_uuid"]:
        return "%s/%s" % (notice["notice_uuid"], notice["notice_version"] or "unknown")
    return "%s/%s" % (notice["notice_id"], notice["notice_version"] or "unknown")


def _extract_notice(value: Mapping[str, object], index: int, policy: TedSdkPolicy) -> TedNotice:
    notice_id = str(value.get("publication-number", "")).strip()
    if not TED_NOTICE_ID_PATTERN.match(notice_id):
        raise TedNoticeError("TED notice %d has an invalid publication-number" % index)
    notice_uuid = _optional_uuid(value.get("notice-uuid"), notice_id)
    notice_version = _optional_version(value.get("notice-version"), notice_id)
    procedure_id = _optional_identity_text(
        value.get("procedure-identifier"), "procedure-identifier", notice_id
    )
    changes_ref = _optional_changes_ref(value.get("changes-notice-ref"), notice_id)
    change_reason = _optional_reason_code(value.get("change-reason-code"), notice_id)
    sdk_version, sdk_active = _resolve_sdk_version(
        value.get("eforms_sdk_version"), notice_id, policy
    )
    title = _multilingual_title(value.get("notice-title"), notice_id)
    buyer_name = _safe_optional_text(value.get("buyer-name"), "buyer-name", notice_id)
    buyer_country = str(value.get("buyer-country", "")).strip()
    if buyer_country and not COUNTRY_PATTERN.match(buyer_country):
        raise TedNoticeError("TED notice %s has an invalid buyer-country" % notice_id)
    cpv_codes = _cpv_sequence(value.get("classification-cpv"), notice_id)
    publication_date = _optional_iso_date(
        value.get("publication-date"), "publication-date", notice_id
    )
    deadline = _optional_iso_date(value.get("deadline"), "deadline", notice_id)
    notice_type = _safe_optional_text(value.get("notice-type"), "notice-type", notice_id)
    contract_nature = _safe_optional_text(
        value.get("contract-nature"), "contract-nature", notice_id
    )
    payload_sha256 = _stable_payload_hash(value)
    return {
        "notice_record_id": "%s%s"
        % (
            TED_NOTICE_ID_PREFIX,
            _stable_id(
                "notice",
                notice_id,
                notice_version if notice_version else "version-unknown",
                notice_uuid if notice_uuid else "no-uuid",
            ),
        ),
        "notice_id": notice_id,
        "notice_uuid": notice_uuid,
        "notice_version": notice_version,
        "procedure_id": procedure_id,
        "changes_notice_ref": changes_ref,
        "change_reason": change_reason,
        "eforms_sdk_version": sdk_version,
        "sdk_active": sdk_active,
        "title": title,
        "buyer_name": buyer_name,
        "buyer_country": buyer_country,
        "cpv_codes": cpv_codes,
        "publication_date": publication_date,
        "deadline": deadline,
        "notice_type": notice_type,
        "contract_nature": contract_nature,
        "payload_sha256": payload_sha256,
    }


def _resolve_sdk_version(value: object, notice_id: str, policy: TedSdkPolicy) -> tuple[str, bool]:
    raw = str(value).strip() if not isinstance(value, bool) else ""
    if not raw:
        raise TedNoticeError("TED notice %s is missing eforms_sdk_version" % notice_id)
    canonical = _canonical_sdk_minor(raw, notice_id)
    if canonical in policy["locally_supported"]:
        return canonical, ted_sdk_is_active(canonical, policy)
    if ted_sdk_is_active(canonical, policy):
        raise ActiveSdkUnsupportedError(
            "TED notice %s uses TED-active eForms SDK version %s which this build "
            "cannot parse (locally supported: %s; policy %s retrieved %s)"
            % (
                notice_id,
                canonical,
                ", ".join(policy["locally_supported"]),
                policy["policy_hash"][:TED_ID_HASH_CHARS],
                policy["retrieved_at"],
            )
        )
    raise UnsupportedTedNoticeError(
        "TED notice %s uses unknown eForms SDK version: %s" % (notice_id, canonical)
    )


def _canonical_sdk_minor(raw: str, notice_id: str) -> str:
    text = TED_SDK_PREFIX_PATTERN.sub("", raw.strip())
    parts = text.split(".")
    if len(parts) == 3 and all(part.isdigit() for part in parts):
        # Patch releases never affect validation; the minor line implies its
        # latest patch per the SDK versioning policy.
        text = "%s.%s" % (parts[0], parts[1])
    if not TED_SDK_MINOR_PATTERN.match(text):
        raise TedNoticeError(
            "TED notice %s has an invalid eforms_sdk_version: %s" % (notice_id, raw)
        )
    return text


def _optional_version(value: object, notice_id: str) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if not TED_VERSION_PATTERN.match(text) or text == "00":
        raise TedNoticeError("TED notice %s has an invalid notice-version" % notice_id)
    return text


def _optional_uuid(value: object, notice_id: str) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        parsed = uuid.UUID(text)
    except (ValueError, AttributeError, TypeError) as exc:
        raise TedNoticeError(
            "TED notice %s has an invalid notice-uuid (BT-701 must be a UUID)" % notice_id
        ) from exc
    return str(parsed)


def _optional_identity_text(value: object, field_name: str, notice_id: str) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if len(text) > MAX_IDENTITY_FIELD_CHARS:
        raise TedNoticeError("TED notice %s: %s exceeds length limit" % (notice_id, field_name))
    return text


def _optional_reason_code(value: object, notice_id: str) -> str:
    """Parse the BT-140 change reason code (change-corrig-justification codelist).

    Only ``cancel`` and ``cancel-intent`` carry lifecycle semantics here; any
    other well-formed code passes through as ``other`` and is never silently
    interpreted. Malformed codes fail closed.
    """
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if not TED_REASON_CODE_PATTERN.match(text):
        raise TedNoticeError("TED notice %s has an invalid change-reason-code" % notice_id)
    return text


def _cancel_marker(change_reason: str, has_ref: bool) -> str:
    if change_reason == TED_CHANGE_REASON_CANCEL:
        return TED_CHANGE_REASON_CANCEL
    if change_reason == TED_CHANGE_REASON_CANCEL_INTENT:
        return TED_CHANGE_REASON_CANCEL_INTENT
    if has_ref:
        return "change"
    if change_reason:
        return "other"
    return "original"


def _optional_changes_ref(value: object, notice_id: str) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if TED_UUID_VERSION_SUFFIX_PATTERN.match(text):
        return text
    try:
        return str(uuid.UUID(text))
    except (ValueError, AttributeError, TypeError):
        pass
    if TED_NOTICE_ID_PATTERN.match(text):
        # Publication-number reference (ojs-notice-id) for TED XML notices.
        return text
    raise TedNoticeError(
        "TED notice %s has an invalid changes-notice-ref (BT-758 must be UUID-vv "
        "or a publication number)" % notice_id
    )


def _multilingual_title(value: object, notice_id: str) -> str:
    if not isinstance(value, Mapping) or not value:
        raise TedNoticeError("TED notice %s is missing notice-title" % notice_id)
    candidates: Sequence[object] = ()
    english = value.get("eng")
    if isinstance(english, Sequence) and not isinstance(english, (str, bytes, bytearray)):
        candidates = english
    if not candidates:
        for entry in value.values():
            if isinstance(entry, Sequence) and not isinstance(entry, (str, bytes, bytearray)):
                non_empty = [str(item).strip() for item in entry if str(item).strip()]
                if non_empty:
                    candidates = non_empty
                    break
    titles = [str(item).strip() for item in candidates if str(item).strip()]
    if not titles:
        raise TedNoticeError("TED notice %s has an empty notice-title" % notice_id)
    return _safe_export_text(titles[0], "notice-title")


def _cpv_sequence(value: object, notice_id: str) -> tuple[str, ...]:
    if value is None:
        return ()
    items = (
        value
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))
        else (value,)
    )
    codes: list[str] = []
    for item in items:
        code = str(item).strip()
        if not CPV_PATTERN.match(code):
            raise TedNoticeError("TED notice %s has an invalid CPV code" % notice_id)
        codes.append(code)
    return tuple(codes)


def _optional_iso_date(value: object, field_name: str, notice_id: str) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if not ISO_DATE_PATTERN.match(text):
        raise TedNoticeError("TED notice %s has an invalid %s" % (notice_id, field_name))
    return text


def _safe_optional_text(value: object, field_name: str, notice_id: str) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        return _safe_export_text(text, field_name)
    except TedNoticeError as exc:
        raise TedNoticeError("TED notice %s: %s" % (notice_id, exc)) from exc


def _notice_sequence(payload: Mapping[str, object]) -> Sequence[object]:
    if "notices" not in payload:
        raise TedNoticeError("TED export must contain a notices array")
    raw = payload.get("notices", ())
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        raise TedNoticeError("TED export notices must be an array")
    return raw


def _positive_int(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise TedNoticeError("TED manifest pagination %s must be a positive integer" % field_name)
    return value


def _non_negative_int(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise TedNoticeError(
            "TED manifest pagination %s must be a non-negative integer" % field_name
        )
    return value


def _read_export_json(path: Path) -> Mapping[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise TedNoticeError("could not read TED export: %s" % _safe_path_label(path)) from exc
    except json.JSONDecodeError as exc:
        raise TedNoticeError("invalid TED export JSON: %s" % _safe_path_label(path)) from exc
    if not isinstance(payload, Mapping):
        raise TedNoticeError("TED export must contain a JSON object")
    return cast(Mapping[str, object], payload)


def _read_manifest_json(path: Path) -> Mapping[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise TedNoticeError("could not read TED manifest: %s" % _safe_path_label(path)) from exc
    except json.JSONDecodeError as exc:
        raise TedNoticeError("invalid TED manifest JSON: %s" % _safe_path_label(path)) from exc
    if not isinstance(payload, Mapping):
        raise TedNoticeError("TED manifest must contain a JSON object")
    return cast(Mapping[str, object], payload)


def _read_policy_json(path: Path) -> Mapping[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise TedNoticeError(
            "could not read TED SDK policy (offline snapshot required): %s" % _safe_path_label(path)
        ) from exc
    except json.JSONDecodeError as exc:
        raise TedNoticeError("invalid TED SDK policy JSON: %s" % _safe_path_label(path)) from exc
    if not isinstance(payload, Mapping):
        raise TedNoticeError("TED SDK policy must contain a JSON object")
    return cast(Mapping[str, object], payload)


def _stable_id(*parts: str) -> str:
    canonical = json.dumps(parts, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:TED_ID_HASH_CHARS]


def _stable_payload_hash(value: Mapping[str, object]) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _safe_export_text(value: str, field_name: str) -> str:
    if len(value) > MAX_NOTICE_FIELD_CHARS:
        raise TedNoticeError("%s exceeds length limit" % field_name)
    return value


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as input_file:
            for chunk in iter(lambda: input_file.read(TED_HASH_CHUNK_SIZE_BYTES), b""):
                digest.update(chunk)
    except OSError as exc:
        raise TedNoticeError("could not hash TED file: %s" % _safe_path_label(path)) from exc
    return digest.hexdigest()


def _safe_path_label(path: Path) -> str:
    return path.name or "TED export"


def _write_json(path: Path, payload: Mapping[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
