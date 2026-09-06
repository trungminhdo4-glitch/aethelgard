"""Tests for the offline TED notice inventory (saved Search API v3 exports)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any, cast
from unittest import mock

import pytest

from aethelgard.cli import C_SCRM_ERROR_EXIT_CODE, main
from aethelgard.ted_notice import (
    TED_API_VERSION,
    TED_SCHEMA_VERSION,
    TedNoticeError,
    UnsupportedTedNoticeError,
    build_ted_notice_inventory,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TED_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "ted"
ACTIVE_EXPORT = TED_FIXTURES / "search_cyber_active.json"
ACTIVE_MANIFEST = TED_FIXTURES / "manifest_active.json"
UNKNOWN_SDK_EXPORT = TED_FIXTURES / "search_unknown_sdk.json"
UNKNOWN_SDK_MANIFEST = TED_FIXTURES / "manifest_unknown_sdk.json"


def _read_json(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _copy_with_manifest(tmp_path: Path, export: Path, manifest: Path) -> tuple[Path, Path]:
    export_copy = tmp_path / export.name
    export_copy.write_bytes(export.read_bytes())
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export_copy.read_bytes()).hexdigest()
    manifest_copy = tmp_path / manifest.name
    _write_json(manifest_copy, manifest_payload)
    return export_copy, manifest_copy


def test_ted_ingest_extracts_canonical_procurement_fields(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    inventory = build_ted_notice_inventory(export, manifest, tmp_path / "inventory.json")

    assert inventory["schema_version"] == TED_SCHEMA_VERSION
    assert inventory["inventory_type"] == "ted_notice_inventory"
    assert inventory["api_version"] == TED_API_VERSION
    assert inventory["notice_count"] == 2
    assert inventory["truncated"] is False
    assert inventory["original_notice_count"] == 2

    notices = cast(list[dict[str, Any]], inventory["notices"])
    first = notices[0]
    assert first["notice_id"] == "477851-2026"
    assert first["eforms_sdk_version"] == "1.14"
    assert first["title"] == "Synthetic cybersecurity operations centre services"
    assert first["buyer_name"] == "Synthetic Buyer Authority"
    assert first["buyer_country"] == "DEU"
    assert list(first["cpv_codes"]) == ["72000000-5", "72212730-7"]
    assert first["publication_date"] == "2026-08-20"
    assert first["deadline"] == "2026-10-01"
    assert first["notice_type"] == "cn-standard"
    assert first["contract_nature"] == "services"
    assert len(str(first["payload_sha256"])) == 64

    # Non-English title falls back to the available language.
    assert notices[1]["title"] == "Services fictifs de réponse aux incidents"

    retrieval = cast(dict[str, Any], inventory["retrieval"])
    assert retrieval["scope"] == "ACTIVE"
    assert retrieval["page"] == 1
    assert retrieval["retrieved_at"] == "2026-09-06"


def test_ted_ingest_is_deterministic(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    first = build_ted_notice_inventory(export, manifest)
    second = build_ted_notice_inventory(export, manifest)
    assert first == second


def test_ted_ingest_rejects_unknown_eforms_sdk_version(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, UNKNOWN_SDK_EXPORT, UNKNOWN_SDK_MANIFEST)
    with pytest.raises(UnsupportedTedNoticeError):
        build_ted_notice_inventory(export, manifest)


def test_ted_ingest_rejects_missing_eforms_sdk_version(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    payload = _read_json(export)
    del payload["notices"][0]["eforms_sdk_version"]
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)
    with pytest.raises(TedNoticeError):
        build_ted_notice_inventory(export, manifest)


def test_ted_ingest_rejects_duplicate_notice_id(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    payload = _read_json(export)
    payload["notices"].append(copy.deepcopy(payload["notices"][0]))
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)
    with pytest.raises(TedNoticeError, match="duplicate"):
        build_ted_notice_inventory(export, manifest)


def test_ted_ingest_rejects_manifest_hash_mismatch(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    export.write_text('{"notices": []}', encoding="utf-8")
    with pytest.raises(TedNoticeError, match="hash mismatch"):
        build_ted_notice_inventory(export, manifest)


def test_ted_ingest_rejects_legacy_api_version(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    manifest_payload = _read_json(manifest)
    manifest_payload["api_version"] = "v2"
    _write_json(manifest, manifest_payload)
    with pytest.raises(UnsupportedTedNoticeError):
        build_ted_notice_inventory(export, manifest)


def test_ted_ingest_rejects_page_limit_above_api_ceiling(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    manifest_payload = _read_json(manifest)
    manifest_payload["pagination"]["limit"] = 251
    _write_json(manifest, manifest_payload)
    with pytest.raises(TedNoticeError, match="limit"):
        build_ted_notice_inventory(export, manifest)


def test_ted_ingest_flags_truncation_instead_of_silent_drop(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    payload = _read_json(export)
    base = copy.deepcopy(payload["notices"][0])
    payload["notices"] = [
        {**copy.deepcopy(base), "publication-number": "400%03d-2026" % number}
        for number in range(5)
    ]
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)
    with mock.patch("aethelgard.ted_notice.MAX_NOTICES", 2):
        inventory = build_ted_notice_inventory(export, manifest)
    assert inventory["truncated"] is True
    assert inventory["original_notice_count"] == 5
    assert inventory["notice_count"] == 2


def test_ted_notice_cli_ingest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    out_path = tmp_path / "ted-out" / "inventory.json"
    exit_code = main(
        [
            "ted-notice",
            "ingest",
            "--input",
            str(export),
            "--manifest",
            str(manifest),
            "--out",
            str(out_path),
        ]
    )
    assert exit_code == 0
    stored = _read_json(out_path)
    assert stored["notice_count"] == 2


def test_ted_notice_cli_unknown_sdk_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    export, manifest = _copy_with_manifest(tmp_path, UNKNOWN_SDK_EXPORT, UNKNOWN_SDK_MANIFEST)
    exit_code = main(
        [
            "ted-notice",
            "ingest",
            "--input",
            str(export),
            "--manifest",
            str(manifest),
            "--out",
            str(tmp_path / "ted-out" / "inventory.json"),
        ]
    )
    assert exit_code == C_SCRM_ERROR_EXIT_CODE
