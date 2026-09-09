"""Falsifiers for the TED handoff draft (offline, metadata-only, review-gated).

The draft is a read-only projection of exactly one ``review_now`` queue item.
It adds no new facts: every supported statement copies queue/candidate
evidence, everything else is listed under missing/unresolved. The reviewer
decision stays unfilled — the system never approves, contacts, or commits.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, cast

from aethelgard.cli import C_SCRM_ERROR_EXIT_CODE, main
from aethelgard.ted_handoff import (
    HANDOFF_DECISIONS,
    build_ted_handoff_draft,
)
from aethelgard.ted_notice import build_ted_notice_inventory
from aethelgard.ted_review import build_ted_review_queue

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TED_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "ted"
LIFECYCLE_EXPORT = TED_FIXTURES / "search_lifecycle.json"
LIFECYCLE_MANIFEST = TED_FIXTURES / "manifest_lifecycle.json"
ACTIVE_EXPORT = TED_FIXTURES / "search_cyber_active.json"
ACTIVE_MANIFEST = TED_FIXTURES / "manifest_active.json"


def _read_json(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _stage(tmp_path: Path, export: Path, manifest: Path) -> tuple[Path, Path]:
    export_copy = tmp_path / export.name
    export_copy.write_bytes(export.read_bytes())
    manifest_payload = _read_json(manifest)
    manifest_payload["notices_sha256"] = hashlib.sha256(export_copy.read_bytes()).hexdigest()
    manifest_copy = tmp_path / manifest.name
    _write_json(manifest_copy, manifest_payload)
    return export_copy, manifest_copy


def _build_lifecycle(tmp_path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    export, manifest = _stage(tmp_path, LIFECYCLE_EXPORT, LIFECYCLE_MANIFEST)
    inventory = build_ted_notice_inventory(export, manifest)
    queue = build_ted_review_queue(inventory)
    return inventory, queue


def _review_now_id(queue: dict[str, Any]) -> str:
    items = cast(list[dict[str, Any]], queue["queue"])
    top = next(item for item in items if str(item["action"]) == "review_now")
    return str(top["candidate_id"])


def test_complete_review_now_recommends_pilot_review(tmp_path: Path) -> None:
    inventory, queue = _build_lifecycle(tmp_path)
    draft = build_ted_handoff_draft(inventory, queue, _review_now_id(queue))
    assert draft["document_type"] == "ted_handoff_draft"
    assert draft["inventory_id"] == inventory["inventory_id"]
    assert draft["review_required"] is True
    assert draft["recommended_next_action"] == "approve_for_pilot_review"
    decision = cast(dict[str, Any], draft["reviewer_decision"])
    assert decision["decision"] is None
    assert list(decision["allowed"]) == list(HANDOFF_DECISIONS)
    # Lineage survives without opening inventory/candidates files by hand.
    facts = cast(dict[str, Any], draft["supported_facts"])
    lineage = cast(dict[str, Any], facts["lineage"])
    assert lineage["effective_record_id"]
    assert lineage["change_chain"]
    refs = cast(list[dict[str, Any]], draft["evidence_refs"])
    assert refs[0]["payload_sha256"]
    assert "disclaimer" in draft


def test_review_now_with_missing_deadline_requests_evidence(tmp_path: Path) -> None:
    export, manifest = _stage(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    inventory = build_ted_notice_inventory(export, manifest)
    queue = build_ted_review_queue(inventory)
    items = cast(list[dict[str, Any]], queue["queue"])
    incomplete = next(
        item
        for item in items
        if str(item["action"]) == "review_now" and "deadline" in list(item["missing_fields"])
    )
    draft = build_ted_handoff_draft(inventory, queue, str(incomplete["candidate_id"]))
    assert draft["recommended_next_action"] == "request_missing_evidence"
    assert any(
        "deadline" in str(entry) for entry in cast(list[object], draft["missing_unresolved"])
    )


def test_non_actionable_items_are_refused(tmp_path: Path) -> None:
    import pytest

    inventory, queue = _build_lifecycle(tmp_path)
    items = cast(list[dict[str, Any]], queue["queue"])
    refused = [item for item in items if str(item["action"]) != "review_now"]
    assert {str(item["action"]) for item in refused} == {
        "blocked_missing_reference",
        "audit_only_superseded",
        "audit_only_cancelled",
    }
    for item in refused:
        with pytest.raises(Exception, match="not actionable"):
            build_ted_handoff_draft(inventory, queue, str(item["candidate_id"]))


def test_unknown_candidate_is_refused(tmp_path: Path) -> None:
    import pytest

    inventory, queue = _build_lifecycle(tmp_path)
    with pytest.raises(Exception, match="unknown candidate"):
        build_ted_handoff_draft(inventory, queue, "tedc-000000000000")


def test_hand_edited_queue_is_refused(tmp_path: Path) -> None:
    import pytest

    inventory, queue = _build_lifecycle(tmp_path)
    edited = json.loads(json.dumps(queue))
    items = cast(list[dict[str, Any]], edited["queue"])
    items[0]["deadline"] = "2099-01-01"
    with pytest.raises(Exception, match="does not match"):
        build_ted_handoff_draft(inventory, edited, str(items[0]["candidate_id"]))


def test_inventory_mismatch_is_refused(tmp_path: Path) -> None:
    import pytest

    _, queue = _build_lifecycle(tmp_path)
    export, _ = _stage(tmp_path, ACTIVE_EXPORT, ACTIVE_MANIFEST)
    other_manifest = _read_json(ACTIVE_MANIFEST)
    other_manifest["notices_sha256"] = hashlib.sha256(export.read_bytes()).hexdigest()
    manifest_copy = tmp_path / "other_manifest.json"
    _write_json(manifest_copy, other_manifest)
    other_inventory = build_ted_notice_inventory(export, manifest_copy)
    with pytest.raises(Exception, match="inventory"):
        build_ted_handoff_draft(other_inventory, queue, _review_now_id(queue))


def test_unsupported_queue_fields_do_not_leak(tmp_path: Path) -> None:
    inventory, queue = _build_lifecycle(tmp_path)
    extended = json.loads(json.dumps(queue))
    extended["future_field"] = "should-be-ignored"
    draft = build_ted_handoff_draft(inventory, extended, _review_now_id(extended))
    assert "future_field" not in draft
    assert "future_field" not in json.dumps(draft)


def test_draft_is_deterministic(tmp_path: Path) -> None:
    inventory, queue = _build_lifecycle(tmp_path)
    candidate_id = _review_now_id(queue)
    first = build_ted_handoff_draft(inventory, queue, candidate_id)
    second = build_ted_handoff_draft(inventory, queue, candidate_id)
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_handoff_cli_end_to_end(tmp_path: Path, monkeypatch: object) -> None:
    cast(Any, monkeypatch).chdir(tmp_path)
    export, manifest = _stage(tmp_path, LIFECYCLE_EXPORT, LIFECYCLE_MANIFEST)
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
    queue_path = tmp_path / "out" / "queue.json"
    assert (
        main(
            [
                "ted-notice",
                "review-queue",
                "--inventory",
                str(inventory_path),
                "--out",
                str(queue_path),
            ]
        )
        == 0
    )
    candidate_id = _review_now_id(_read_json(queue_path))
    draft_path = tmp_path / "out" / "handoff.json"
    assert (
        main(
            [
                "ted-notice",
                "handoff",
                "--inventory",
                str(inventory_path),
                "--queue",
                str(queue_path),
                "--candidate",
                candidate_id,
                "--out",
                str(draft_path),
            ]
        )
        == 0
    )
    stored = _read_json(draft_path)
    assert stored["candidate_id"] == candidate_id
    assert stored["recommended_next_action"] == "approve_for_pilot_review"


def test_handoff_cli_refuses_superseded_with_reverify(tmp_path: Path, monkeypatch: object) -> None:
    cast(Any, monkeypatch).chdir(tmp_path)
    export, manifest = _stage(tmp_path, LIFECYCLE_EXPORT, LIFECYCLE_MANIFEST)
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
    queue_path = tmp_path / "out" / "queue.json"
    assert (
        main(
            [
                "ted-notice",
                "review-queue",
                "--inventory",
                str(inventory_path),
                "--out",
                str(queue_path),
            ]
        )
        == 0
    )
    items = cast(list[dict[str, Any]], _read_json(queue_path)["queue"])
    stale = next(item for item in items if str(item["action"]) == "audit_only_superseded")
    exit_code = main(
        [
            "ted-notice",
            "handoff",
            "--inventory",
            str(inventory_path),
            "--queue",
            str(queue_path),
            "--candidate",
            str(stale["candidate_id"]),
            "--out",
            str(tmp_path / "out" / "handoff.json"),
            "--input",
            str(export),
            "--manifest",
            str(manifest),
        ]
    )
    assert exit_code == C_SCRM_ERROR_EXIT_CODE
