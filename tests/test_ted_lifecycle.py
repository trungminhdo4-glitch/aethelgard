"""Falsifiers for the TED notice lifecycle (BT-701 identity, BT-758 changes).

Lifecycle semantics (primary source: docs.ted.europa.eu change-notice,
verified 2026-09-07):

* A Change Notice carries its OWN BT-701, differing from the changed notice.
* BT-758 names the changed (BT-701, BT-757) revision (UUID-vv) or a
  publication number; a change concerns exactly one notice.
* BT-140 Change Reason is mandatory; ``cancel`` means cancel notice (no
  efac:Change expected), ``cancel-intent`` an intent to cancel.
* A change applied to a previous change integrates all earlier changes;
  only the latest changes are described (chains resolve transitively).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, cast

import pytest

from aethelgard.cli import C_SCRM_ERROR_EXIT_CODE, main
from aethelgard.ted_candidate import build_notice_candidates
from aethelgard.ted_notice import (
    TedNoticeError,
    build_ted_notice_inventory,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TED_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "ted"
LIFECYCLE_EXPORT = TED_FIXTURES / "search_lifecycle.json"
LIFECYCLE_MANIFEST = TED_FIXTURES / "manifest_lifecycle.json"


def _read_json(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _stage(tmp_path: Path) -> tuple[Path, Path]:
    export_copy = tmp_path / LIFECYCLE_EXPORT.name
    export_copy.write_bytes(LIFECYCLE_EXPORT.read_bytes())
    manifest_payload = _read_json(LIFECYCLE_MANIFEST)
    manifest_payload["notices_sha256"] = hashlib.sha256(export_copy.read_bytes()).hexdigest()
    manifest_copy = tmp_path / LIFECYCLE_MANIFEST.name
    _write_json(manifest_copy, manifest_payload)
    return export_copy, manifest_copy


def _restage(tmp_path: Path, export: Path, manifest: Path, payload: dict[str, Any]) -> None:
    _write_json(export, payload)
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    _write_json(manifest, manifest_payload)


def _changes(inventory: dict[str, Any]) -> list[dict[str, Any]]:
    lifecycle = cast(dict[str, Any], inventory["lifecycle"])
    return cast(list[dict[str, Any]], lifecycle["changes"])


def _identities(inventory: dict[str, Any]) -> dict[str, dict[str, Any]]:
    lifecycle = cast(dict[str, Any], inventory["lifecycle"])
    identities = cast(list[dict[str, Any]], lifecycle["identities"])
    return {str(group["notice_uuid"]): group for group in identities}


ORIGINAL_UUID = "22222222-2222-4222-8222-222222222222"
CHANGE1_UUID = "33333333-3333-4333-8333-333333333333"
CHANGE2_UUID = "44444444-4444-4444-8444-444444444444"
MISSING_UUID = "99999999-9999-4999-8999-999999999999"
CANCEL_UUID = "66666666-6666-4666-8666-666666666666"


def test_change_notice_keeps_own_identity_and_links_target(tmp_path: Path) -> None:
    export, manifest = _stage(tmp_path)
    inventory = build_ted_notice_inventory(export, manifest)
    changes = {entry["change_record_id"]: entry for entry in _changes(inventory)}
    assert len(changes) == 4
    # A change notice is NOT version n+1 of the original: own BT-701.
    entry = next(item for item in _changes(inventory) if item["change_uuid"] == CHANGE1_UUID)
    assert entry["target_uuid"] == ORIGINAL_UUID
    assert entry["target_version"] == "01"
    assert entry["resolution"] == "resolved"
    assert entry["target_record_id"] != entry["change_record_id"]
    assert entry["change_reason"] == "update-add"


def test_chained_changes_resolve_transitively(tmp_path: Path) -> None:
    export, manifest = _stage(tmp_path)
    inventory = build_ted_notice_inventory(export, manifest)
    identities = _identities(inventory)
    original = identities[ORIGINAL_UUID]
    # Change 2 targets change 1, which targets the original: one chain.
    assert original["change_chain"] == [CHANGE1_UUID, CHANGE2_UUID]
    assert original["effective_record_id"] != original["revisions"][0]["notice_record_id"]
    change1 = identities[CHANGE1_UUID]
    assert change1["effective_record_id"] == original["effective_record_id"]


def test_change_to_missing_revision_is_explicit_not_silent(tmp_path: Path) -> None:
    export, manifest = _stage(tmp_path)
    inventory = build_ted_notice_inventory(export, manifest)
    entry = next(
        item
        for item in _changes(inventory)
        if item["change_uuid"] == "55555555-5555-4555-8555-555555555555"
    )
    assert entry["resolution"] == "missing_reference"
    assert entry["target_record_id"] is None
    assert entry["target_uuid"] == MISSING_UUID
    # The missing reference never invents a target.
    identities = _identities(inventory)
    assert MISSING_UUID not in identities


def test_cancel_notice_is_marked_not_merged(tmp_path: Path) -> None:
    export, manifest = _stage(tmp_path)
    inventory = build_ted_notice_inventory(export, manifest)
    identities = _identities(inventory)
    cancel = identities[CANCEL_UUID]
    assert cancel["cancel_marker"] == "cancel"
    # A cancel notice carries its own identity; it does not become a revision.
    original = identities[ORIGINAL_UUID]
    assert CANCEL_UUID not in original["change_chain"]
    assert original["cancelled_by"] == CANCEL_UUID


def test_malformed_change_reference_fails_closed(tmp_path: Path) -> None:
    export, manifest = _stage(tmp_path)
    payload = _read_json(export)
    payload["notices"][1]["changes-notice-ref"] = "not-a-reference!!"
    _restage(tmp_path, export, manifest, payload)
    with pytest.raises(TedNoticeError, match="changes-notice-ref"):
        build_ted_notice_inventory(export, manifest)


def test_change_type_mismatch_is_reported_not_fatal(tmp_path: Path) -> None:
    export, manifest = _stage(tmp_path)
    payload = _read_json(export)
    payload["notices"][1]["notice-type"] = "cn-modified"
    _restage(tmp_path, export, manifest, payload)
    inventory = build_ted_notice_inventory(export, manifest)
    lifecycle = cast(dict[str, Any], inventory["lifecycle"])
    issues = cast(list[str], lifecycle["issues"])
    assert any("notice-type" in issue for issue in issues)
    # The inventory still builds: a suspect change is flagged, not dropped.
    assert inventory["notice_count"] == 5


def test_candidate_chain_answers_exact_source_revision(tmp_path: Path) -> None:
    export, manifest = _stage(tmp_path)
    inventory = build_ted_notice_inventory(export, manifest)
    candidates = build_notice_candidates(inventory)
    # One candidate per raw revision; history is never collapsed.
    assert len(candidates) == 5
    by_record = {str(item["notice_record_id"]): item for item in candidates}
    notices = cast(list[dict[str, Any]], inventory["notices"])
    for notice in notices:
        candidate = by_record[str(notice["notice_record_id"])]
        source = cast(dict[str, Any], candidate["evidence_source"])
        assert source["notice_record_id"] == notice["notice_record_id"]
        assert source["payload_sha256"] == notice["payload_sha256"]
        assert source["notice_version"] == notice["notice_version"]
    # The chained change-2 candidate knows its full chain and effective record.
    chain_candidate = next(item for item in candidates if str(item["notice_uuid"]) == CHANGE2_UUID)
    assert chain_candidate["change_chain"] == [CHANGE1_UUID, CHANGE2_UUID]
    assert chain_candidate["resolves_revision"] == ORIGINAL_UUID + "/01"
    # Newer revisions produce new candidates; v01 evidence is untouched.
    assert len({str(item["candidate_id"]) for item in candidates}) == 5


def test_candidates_cli_proves_end_to_end_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    export, manifest = _stage(tmp_path)
    inventory_path = tmp_path / "inv" / "inventory.json"
    assert (
        main(
            [
                "ted-notice",
                "ingest",
                "--input",
                str(export),
                "--manifest",
                str(manifest),
                "--out",
                str(inventory_path),
            ]
        )
        == 0
    )
    candidates_path = tmp_path / "out" / "candidates.json"
    assert (
        main(
            [
                "ted-notice",
                "candidates",
                "--inventory",
                str(inventory_path),
                "--out",
                str(candidates_path),
            ]
        )
        == 0
    )
    stored = _read_json(candidates_path)
    assert stored["candidate_count"] == 5
    assert stored["inventory_id"] == _read_json(inventory_path)["inventory_id"]


def test_candidates_cli_rejects_tampered_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    export, manifest = _stage(tmp_path)
    inventory_path = tmp_path / "inv" / "inventory.json"
    assert (
        main(
            [
                "ted-notice",
                "ingest",
                "--input",
                str(export),
                "--manifest",
                str(manifest),
                "--out",
                str(inventory_path),
            ]
        )
        == 0
    )
    stored = _read_json(inventory_path)
    stored["notices"][0]["deadline"] = "2099-01-01"
    _write_json(inventory_path, stored)
    exit_code = main(
        [
            "ted-notice",
            "candidates",
            "--inventory",
            str(inventory_path),
            "--out",
            str(tmp_path / "out" / "candidates.json"),
            "--input",
            str(export),
            "--manifest",
            str(manifest),
        ]
    )
    assert exit_code == C_SCRM_ERROR_EXIT_CODE


def test_unknown_change_reason_code_is_other_never_silent(tmp_path: Path) -> None:
    export, manifest = _stage(tmp_path)
    payload = _read_json(export)
    # Unknown reason WITH a valid change link: still a change, reason kept verbatim.
    payload["notices"][1]["change-reason-code"] = "future-code-99"
    _restage(tmp_path, export, manifest, payload)
    inventory = build_ted_notice_inventory(export, manifest)
    entry = next(item for item in _changes(inventory) if item["change_uuid"] == CHANGE1_UUID)
    assert entry["change_reason"] == "future-code-99"
    assert entry["cancel_marker"] == "change"
    # Unknown reason WITHOUT any change link: explicit "other", no change entry.
    payload["notices"][1]["change-reason-code"] = "future-code-99"
    del payload["notices"][1]["changes-notice-ref"]
    _restage(tmp_path, export, manifest, payload)
    inventory = build_ted_notice_inventory(export, manifest)
    assert all(item["change_uuid"] != CHANGE1_UUID for item in _changes(inventory))
    identities = _identities(inventory)
    assert identities[CHANGE1_UUID]["cancel_marker"] == "other"


def test_cycle_in_change_refs_terminates_with_marker(tmp_path: Path) -> None:
    export, manifest = _stage(tmp_path)
    payload = _read_json(export)
    # Close a cycle: original already exists; point change-1 back at change-2.
    payload["notices"][1]["changes-notice-ref"] = CHANGE2_UUID + "-01"
    _restage(tmp_path, export, manifest, payload)
    inventory = build_ted_notice_inventory(export, manifest)
    lifecycle = cast(dict[str, Any], inventory["lifecycle"])
    issues = cast(list[str], lifecycle["issues"])
    assert any("cycle" in issue for issue in issues)
    # Chains still terminate: no infinite walk.
    identities = _identities(inventory)
    assert len(identities[CHANGE1_UUID]["change_chain"]) <= 4
