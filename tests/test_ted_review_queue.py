"""Falsifiers for the derived TED review queue (offline, metadata-only).

The queue is a read-only projection over the inventory authority: it never
rewrites candidates or lifecycle state. It answers the reviewer question
"what needs action first" deterministically from fields that already exist
(effective_record_id, cancel_marker, change resolution, deadline).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, cast

from aethelgard.cli import C_SCRM_ERROR_EXIT_CODE, main
from aethelgard.ted_notice import build_ted_notice_inventory
from aethelgard.ted_review import build_ted_review_queue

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


def _queue_by_candidate(queue: dict[str, Any]) -> dict[str, dict[str, Any]]:
    items = cast(list[dict[str, Any]], queue["queue"])
    return {str(item["candidate_id"]): item for item in items}


def test_effective_candidate_ranks_before_superseded() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        export, manifest = _stage(tmp_path)
        inventory = build_ted_notice_inventory(export, manifest)
        queue = build_ted_review_queue(inventory)
        items = cast(list[dict[str, Any]], queue["queue"])
        assert len(items) == 5
        ranks = {str(item["candidate_id"]): int(item["rank"]) for item in items}
        assert sorted(ranks.values()) == [1, 2, 3, 4, 5]
        effective = [item for item in items if bool(item["is_effective"])]
        assert len(effective) >= 1
        top = items[0]
        assert top["action"] == "review_now"
        assert bool(top["is_effective"]) is True
        # Every superseded item sorts after every review_now item.
        max_review_rank = max(
            int(item["rank"]) for item in items if str(item["action"]) == "review_now"
        )
        for item in items:
            if bool(item["is_superseded"]):
                assert int(item["rank"]) > max_review_rank


def test_cancel_candidate_is_audit_only() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        export, manifest = _stage(tmp_path)
        inventory = build_ted_notice_inventory(export, manifest)
        queue = build_ted_review_queue(inventory)
        items = cast(list[dict[str, Any]], queue["queue"])
        cancel_items = [item for item in items if str(item["cancel_marker"]) == "cancel"]
        assert len(cancel_items) == 1
        assert cancel_items[0]["action"] == "audit_only_cancelled"
        assert cancel_items[0] == items[-1]


def test_missing_reference_candidate_is_blocked() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        export, manifest = _stage(tmp_path)
        inventory = build_ted_notice_inventory(export, manifest)
        queue = build_ted_review_queue(inventory)
        items = cast(list[dict[str, Any]], queue["queue"])
        blocked = [item for item in items if str(item["action"]) == "blocked_missing_reference"]
        assert len(blocked) == 1
        assert "missing" in str(blocked[0]["reasons"]).lower()


def test_queue_is_deterministic_and_stable() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        export, manifest = _stage(tmp_path)
        inventory = build_ted_notice_inventory(export, manifest)
        first = build_ted_review_queue(inventory)
        second = build_ted_review_queue(inventory)
        assert first == second


def test_review_gate_and_evidence_binding_preserved() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        export, manifest = _stage(tmp_path)
        inventory = build_ted_notice_inventory(export, manifest)
        queue = build_ted_review_queue(inventory)
        items = cast(list[dict[str, Any]], queue["queue"])
        assert queue["inventory_id"] == inventory["inventory_id"]
        for item in items:
            assert item["review_required"] is True
            source = cast(dict[str, Any], item["evidence_source"])
            assert str(source["notice_record_id"]) == str(item["notice_record_id"])
            assert "disclaimer" in item


def test_review_queue_cli_end_to_end(tmp_path: Path, monkeypatch: object) -> None:
    cast(Any, monkeypatch).chdir(tmp_path)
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
    queue_path = tmp_path / "out" / "review_queue.json"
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
    stored = _read_json(queue_path)
    assert stored["queue_count"] == 5
    assert stored["inventory_id"] == _read_json(inventory_path)["inventory_id"]


def test_review_queue_cli_rejects_tampered_inventory(tmp_path: Path, monkeypatch: object) -> None:
    cast(Any, monkeypatch).chdir(tmp_path)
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
            "review-queue",
            "--inventory",
            str(inventory_path),
            "--out",
            str(tmp_path / "out" / "review_queue.json"),
            "--input",
            str(export),
            "--manifest",
            str(manifest),
        ]
    )
    assert exit_code == C_SCRM_ERROR_EXIT_CODE
