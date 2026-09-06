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
    ActiveSdkUnsupportedError,
    TedNoticeConflictError,
    TedNoticeError,
    UnsupportedTedNoticeError,
    build_ted_notice_inventory,
    load_sdk_policy,
    ted_evidence_source,
    ted_sdk_is_active,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TED_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "ted"
ACTIVE_EXPORT = TED_FIXTURES / "search_cyber_active.json"
ACTIVE_MANIFEST = TED_FIXTURES / "manifest_active.json"
UNKNOWN_SDK_EXPORT = TED_FIXTURES / "search_unknown_sdk.json"
UNKNOWN_SDK_MANIFEST = TED_FIXTURES / "manifest_unknown_sdk.json"
VERSIONS_EXPORT = TED_FIXTURES / "search_versions.json"
VERSIONS_MANIFEST = TED_FIXTURES / "manifest_versions.json"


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


def test_ted_ingest_dedupes_identical_duplicate_notice(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    payload = _read_json(export)
    payload["notices"].append(copy.deepcopy(payload["notices"][0]))
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)
    inventory = build_ted_notice_inventory(export, manifest)
    assert inventory["notice_count"] == 2
    assert inventory["truncated"] is False


def test_ted_ingest_rejects_conflicting_duplicate_version(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    payload = _read_json(export)
    tampered = copy.deepcopy(payload["notices"][0])
    tampered["deadline"] = "2027-01-01"
    payload["notices"].append(tampered)
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)
    with pytest.raises(TedNoticeConflictError, match="conflicting content"):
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


def _lineage_by_id(inventory: dict[str, Any], notice_id: str) -> dict[str, Any]:
    lineage = cast(list[dict[str, Any]], inventory["lineage"])
    for group in lineage:
        if group["notice_id"] == notice_id:
            return group
    raise AssertionError("missing lineage group: %s" % notice_id)


def test_ted_version_lineage_keeps_both_versions_append_only(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, VERSIONS_EXPORT, VERSIONS_MANIFEST)
    inventory = build_ted_notice_inventory(export, manifest)

    assert inventory["notice_count"] == 3
    notices = cast(list[dict[str, Any]], inventory["notices"])
    v01 = notices[0]
    v02 = notices[1]
    assert v01["notice_id"] == "477861-2026"
    assert v01["notice_version"] == "01"
    assert v02["notice_version"] == "02"
    # Distinct versions never share an evidence identity.
    assert v01["notice_record_id"] != v02["notice_record_id"]
    assert v01["payload_sha256"] != v02["payload_sha256"]
    # Identity separation is preserved, not conflated.
    assert v01["notice_uuid"] == "11111111-1111-4111-8111-111111111111"
    assert v01["procedure_id"] == "proc-2026-001"
    assert v02["changes_notice_ref"] == "11111111-1111-4111-8111-111111111111-01"

    group = _lineage_by_id(inventory, "477861-2026")
    assert group["version_count"] == 2
    assert group["latest_version"] == "02"
    assert group["currency_determinable"] is True
    assert group["procedure_ids"] == ["proc-2026-001"]
    versions = cast(list[dict[str, Any]], group["versions"])
    assert [entry["version"] for entry in versions] == ["01", "02"]
    assert versions[0]["is_current"] is False
    assert versions[0]["superseded_by"] == v02["notice_record_id"]
    assert versions[1]["is_current"] is True
    assert versions[1]["superseded_by"] is None


def test_ted_version_lineage_is_arrival_order_independent(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, VERSIONS_EXPORT, VERSIONS_MANIFEST)
    payload = _read_json(export)
    payload["notices"] = [payload["notices"][1], payload["notices"][0], payload["notices"][2]]
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)

    inventory = build_ted_notice_inventory(export, manifest)
    group = _lineage_by_id(inventory, "477861-2026")
    # The older version arriving after the newer one never becomes current.
    assert group["latest_version"] == "02"
    versions = cast(list[dict[str, Any]], group["versions"])
    current = [entry for entry in versions if entry["is_current"]]
    assert [entry["version"] for entry in current] == ["02"]


def test_ted_version_lineage_unknown_version_has_no_currency(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, VERSIONS_EXPORT, VERSIONS_MANIFEST)
    inventory = build_ted_notice_inventory(export, manifest)
    group = _lineage_by_id(inventory, "477862-2026")
    assert group["latest_version"] == ""
    assert group["currency_determinable"] is False
    assert group["unknown_version_present"] is True
    # A different notice sharing the same procedure stays an independent group.
    assert group["procedure_ids"] == ["proc-2026-001"]


def test_ted_notice_version_validation(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    for bad_version in ("00", "1", "001", "v2", "AB"):
        payload = _read_json(export)
        payload["notices"][0]["notice-version"] = bad_version
        _write_json(export, payload)
        manifest_payload = _read_json(manifest)
        manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
        _write_json(manifest, manifest_payload)
        with pytest.raises(TedNoticeError, match="notice-version"):
            build_ted_notice_inventory(export, manifest)


def test_ted_notice_missing_version_is_explicit_unknown(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    inventory = build_ted_notice_inventory(export, manifest)
    notices = cast(list[dict[str, Any]], inventory["notices"])
    assert notices[0]["notice_version"] == ""
    assert notices[0]["notice_uuid"] == ""


def test_ted_notice_rejects_invalid_identity_fields(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    payload = _read_json(export)
    payload["notices"][0]["notice-uuid"] = "not-a-uuid"
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)
    with pytest.raises(TedNoticeError, match="notice-uuid"):
        build_ted_notice_inventory(export, manifest)

    payload = _read_json(export)
    payload["notices"][0]["notice-uuid"] = "11111111-1111-4111-8111-111111111111"
    payload["notices"][0]["changes-notice-ref"] = "garbage-ref"
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)
    with pytest.raises(TedNoticeError, match="changes-notice-ref"):
        build_ted_notice_inventory(export, manifest)


def test_ted_active_sdk_unsupported_fails_closed_with_precise_verdict(
    tmp_path: Path,
) -> None:
    # SDK 1.15 is TED-active (released 2026-07-15) but not locally supported.
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    payload = _read_json(export)
    payload["notices"][0]["eforms_sdk_version"] = "1.15"
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)
    with pytest.raises(ActiveSdkUnsupportedError, match="TED-active"):
        build_ted_notice_inventory(export, manifest)
    # ActiveSdkUnsupportedError stays catchable as the generic verdict.
    with pytest.raises(UnsupportedTedNoticeError):
        build_ted_notice_inventory(export, manifest)


def test_ted_sdk_patch_and_customization_id_normalize_to_minor(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    payload = _read_json(export)
    payload["notices"][0]["eforms_sdk_version"] = "eforms-sdk-1.14.2"
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)
    inventory = build_ted_notice_inventory(export, manifest)
    notices = cast(list[dict[str, Any]], inventory["notices"])
    assert notices[0]["eforms_sdk_version"] == "1.14"
    assert notices[0]["sdk_active"] is True


def test_ted_sdk_policy_records_provenance_in_inventory(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    inventory = build_ted_notice_inventory(export, manifest)
    sdk_policy = cast(dict[str, Any], inventory["sdk_policy"])
    assert sdk_policy["retrieved_at"] == "2026-09-06"
    assert sdk_policy["active_earliest"] == "1.12"
    assert sdk_policy["active_latest"] == "1.15"
    assert "1.14" in cast(list[str], sdk_policy["locally_supported"])
    assert len(str(sdk_policy["policy_hash"])) == 64
    assert (
        "developer-operations" in str(sdk_policy["source"]).lower()
        or "ted" in str(sdk_policy["source"]).lower()
    )


def test_ted_sdk_policy_supports_historical_replay_with_explicit_flag(
    tmp_path: Path,
) -> None:
    policy_payload = cast(
        dict[str, Any],
        json.loads((PROJECT_ROOT / "data" / "ted_sdk_policy.json").read_text(encoding="utf-8")),
    )
    policy_payload["active_range"] = {
        "earliest": "1.13",
        "latest": "1.15",
        "excluded": [],
    }
    policy_payload.pop("policy_hash")
    canonical = json.dumps(policy_payload, sort_keys=True, separators=(",", ":"))
    policy_payload["policy_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    policy_path = tmp_path / "policy.json"
    _write_json(policy_path, policy_payload)

    policy = load_sdk_policy(policy_path)
    assert ted_sdk_is_active("1.14", policy) is True
    assert ted_sdk_is_active("1.12", policy) is False

    export, manifest = _copy_with_manifest(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    payload = _read_json(export)
    payload["notices"][0]["eforms_sdk_version"] = "1.12"
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)
    inventory = build_ted_notice_inventory(export, manifest, policy_path=policy_path)
    notices = cast(list[dict[str, Any]], inventory["notices"])
    # Locally supported but no longer TED-active: parsed, explicitly flagged.
    assert notices[0]["sdk_active"] is False


def test_ted_sdk_policy_tamper_fails_closed(tmp_path: Path) -> None:
    policy_payload = cast(
        dict[str, Any],
        json.loads((PROJECT_ROOT / "data" / "ted_sdk_policy.json").read_text(encoding="utf-8")),
    )
    policy_payload["locally_supported"] = ["1.12", "1.13", "1.14", "9.9"]
    policy_path = tmp_path / "policy.json"
    _write_json(policy_path, policy_payload)
    with pytest.raises(TedNoticeError, match="hash mismatch"):
        load_sdk_policy(policy_path)


def test_ted_sdk_policy_missing_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(TedNoticeError, match="offline snapshot"):
        load_sdk_policy(tmp_path / "absent-policy.json")


def test_ted_version_gap_is_tolerated_without_fabrication(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, VERSIONS_EXPORT, VERSIONS_MANIFEST)
    payload = _read_json(export)
    payload["notices"][1]["notice-version"] = "03"
    payload["notices"][1]["changes-notice-ref"] = "11111111-1111-4111-8111-111111111111-01"
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)
    inventory = build_ted_notice_inventory(export, manifest)
    group = _lineage_by_id(inventory, "477861-2026")
    # No missing version is invented: latest is the observed maximum.
    assert group["latest_version"] == "03"
    versions = cast(list[dict[str, Any]], group["versions"])
    assert [entry["version"] for entry in versions] == ["01", "03"]


def test_ted_notice_cli_accepts_explicit_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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
            "--policy",
            str(PROJECT_ROOT / "data" / "ted_sdk_policy.json"),
        ]
    )
    assert exit_code == 0
    assert _read_json(out_path)["notice_count"] == 2


def test_ted_evidence_source_binds_exact_version_provenance(tmp_path: Path) -> None:
    export, manifest = _copy_with_manifest(tmp_path, VERSIONS_EXPORT, VERSIONS_MANIFEST)
    inventory = build_ted_notice_inventory(export, manifest)
    inventory_id = str(inventory["inventory_id"])
    notices = cast(list[dict[str, Any]], inventory["notices"])
    source_v01 = ted_evidence_source(notices[0], inventory_id)
    source_v02 = ted_evidence_source(notices[1], inventory_id)
    assert source_v01["kind"] == "ted_notice_evidence_source"
    assert source_v01["inventory_id"] == inventory_id
    assert source_v01["publication_id"] == "477861-2026"
    assert source_v01["notice_version"] == "01"
    assert source_v02["notice_version"] == "02"
    # A newer version produces a new descriptor; history is never rewritten.
    assert source_v01["notice_record_id"] != source_v02["notice_record_id"]
    assert source_v01["payload_sha256"] != source_v02["payload_sha256"]
    with pytest.raises(TedNoticeError):
        ted_evidence_source({"notice_id": "477861-2026"}, inventory_id)
