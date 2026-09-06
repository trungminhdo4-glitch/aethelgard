"""Offline TED notice inventory from saved Search API v3 exports.

No network access: the caller saves a TED Search API v3 response
(``POST https://api.ted.europa.eu/v3/notices/search``) to a local file and
describes the retrieval in a sidecar manifest (query hash, scope, pagination
context, retrieval date). This module parses a minimal canonical subset of
each notice, records source provenance, and fails closed on unknown eForms
SDK versions instead of silently misparsing procurement fields.

Research basis (verified 2026-09-06, TED Developer Docs):
- TED API v3 is the current unified gateway; the Search API needs no key.
- Pagination mode is stateless and NOT consistency-guaranteed between
  pages (notices can be missed or duplicated across pages); retrieval
  context (query hash, page, limit, total) is therefore recorded per
  inventory. Documented ceilings: max 15k retrievable notices per query,
  max 250 notices per page.
- eForms SDK 1.14 is the latest active version; 1.12 stays active until
  2026-10-31; 1.15 and 2.0 are on the 2026 roadmap. Notices carry their
  SDK version (``CustomizationID`` semantics); versions outside the
  known-compatible set raise ``UnsupportedTedNoticeError``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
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
# Known-compatible eForms SDK versions (active per Publications Office docs,
# verified 2026-09-06). Anything else fails closed; extend deliberately with
# a roadmap check, never by guessing.
SUPPORTED_EFORMS_SDK_VERSIONS: Final[frozenset[str]] = frozenset({"1.12", "1.13", "1.14"})
SUPPORTED_SCOPES: Final[frozenset[str]] = frozenset({"ACTIVE", "ALL"})
SUPPORTED_PAGINATION_MODES: Final[frozenset[str]] = frozenset({"pagination", "iteration"})
TED_NOTICE_ID_PREFIX: Final[str] = "TED-"
TED_ID_HASH_CHARS: Final[int] = 12
TED_HASH_CHUNK_SIZE_BYTES: Final[int] = 1_048_576
MAX_NOTICES: Final[int] = 2_000
MAX_NOTICE_FIELD_CHARS: Final[int] = 256
MAX_SEARCH_API_PAGE_LIMIT: Final[int] = 250
TED_REVIEW_CATEGORY: Final[str] = "procurement_notice"
TED_MAPPED_CONTROLS: Final[tuple[str, ...]] = ("NIS2-SCRM-01",)
TED_DISCLAIMER: Final[str] = (
    "Offline inventory of a saved TED Search API export only. This is not a live "
    "retrieval, not legal advice, not an audit, not a certification, and not a "
    "compliance decision. Pagination-mode exports are not consistency-guaranteed "
    "across pages; see the recorded retrieval context."
)
TED_NOTICE_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{1,7}-\d{4}$")
SHA256_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-f0-9]{64}$")
ISO_DATE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$")
CPV_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{8}(-\d)?$")
COUNTRY_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Z]{3}$")


class TedNoticeError(ValueError):
    """Raised when a saved TED export or manifest cannot be processed safely."""


class UnsupportedTedNoticeError(TedNoticeError):
    """Raised for unknown TED API or eForms SDK versions (fail closed)."""


class TedNotice(TypedDict):
    notice_record_id: str
    notice_id: str
    eforms_sdk_version: str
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


def build_ted_notice_inventory(
    input_path: Path | str,
    manifest_path: Path | str,
    out_path: Path | str | None = None,
) -> dict[str, object]:
    """Build a deterministic notice inventory from a saved TED export."""
    source_path = Path(input_path)
    manifest = _validate_manifest(Path(manifest_path), source_path)
    payload = _read_export_json(source_path)
    raw_notices = _notice_sequence(payload)
    notices = _extract_notices(raw_notices)
    source_hash = _file_sha256(source_path)
    inventory = _inventory_document(source_path.name, source_hash, manifest, notices)
    if out_path is not None:
        _write_json(Path(out_path), inventory)
    _LOGGER.info("ted-notice ingest complete: %d notices", len(notices))
    return inventory


def _inventory_document(
    source_label: str,
    source_hash: str,
    manifest: TedRetrievalContext,
    notices: tuple[TedNotice, ...],
) -> dict[str, object]:
    truncated = len(notices) > MAX_NOTICES
    kept = notices[:MAX_NOTICES] if truncated else notices
    return {
        "schema_version": TED_SCHEMA_VERSION,
        "inventory_type": TED_INVENTORY_TYPE,
        "inventory_id": _stable_id("ted-inventory", source_hash, manifest["query_hash"]),
        "source_label": _safe_export_text(source_label, "source label"),
        "notices_sha256": source_hash,
        "api_version": TED_API_VERSION,
        "retrieval": dict(manifest),
        "notice_count": len(kept),
        "notices": kept,
        "truncated": truncated,
        "original_notice_count": len(notices),
        "tool_version": __version__,
        "disclaimer": TED_DISCLAIMER,
    }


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


def _extract_notices(raw_notices: Sequence[object]) -> tuple[TedNotice, ...]:
    notices: list[TedNotice] = []
    seen_ids: set[str] = set()
    for index, value in enumerate(raw_notices, start=1):
        if not isinstance(value, Mapping):
            raise TedNoticeError("TED notice %d must be an object" % index)
        notice = _extract_notice(cast(Mapping[str, object], value), index)
        if notice["notice_id"] in seen_ids:
            raise TedNoticeError("duplicate TED notice id: %s" % notice["notice_id"])
        seen_ids.add(notice["notice_id"])
        notices.append(notice)
    return tuple(notices)


def _extract_notice(value: Mapping[str, object], index: int) -> TedNotice:
    notice_id = str(value.get("publication-number", "")).strip()
    if not TED_NOTICE_ID_PATTERN.match(notice_id):
        raise TedNoticeError("TED notice %d has an invalid publication-number" % index)
    sdk_version = str(value.get("eforms_sdk_version", "")).strip()
    if not sdk_version:
        raise TedNoticeError("TED notice %s is missing eforms_sdk_version" % notice_id)
    if sdk_version not in SUPPORTED_EFORMS_SDK_VERSIONS:
        raise UnsupportedTedNoticeError(
            "TED notice %s uses unknown eForms SDK version: %s" % (notice_id, sdk_version)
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
        "notice_record_id": "%s%s" % (TED_NOTICE_ID_PREFIX, _stable_id("notice", notice_id)),
        "notice_id": notice_id,
        "eforms_sdk_version": sdk_version,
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
