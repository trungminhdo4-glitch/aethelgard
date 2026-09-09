"""Falsifiers for the TED reviewer decision receipt (offline, metadata-only).

The handoff draft ends at an unfilled decision. The receipt captures the
reviewer's answer without inventing facts: identity, lineage, recommendation
and unresolved items are copied from the draft; only the decision, the
reviewer identity and an optional note are new. The draft is never mutated,
recorded decisions are never overwritten, and no clock or network is used.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, cast

from aethelgard.cli import C_SCRM_ERROR_EXIT_CODE, main
from aethelgard.ted_decision import record_reviewer_decision
from aethelgard.ted_handoff import HANDOFF_DECISIONS, build_ted_handoff_draft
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


def _draft(tmp_path: Path) -> dict[str, Any]:
    export, manifest = _stage(tmp_path)
    inventory = build_ted_notice_inventory(export, manifest)
    queue = build_ted_review_queue(inventory)
    items = cast(list[dict[str, Any]], queue["queue"])
    top = next(item for item in items if str(item["action"]) == "review_now")
    return cast(
        dict[str, Any],
        build_ted_handoff_draft(inventory, queue, str(top["candidate_id"])),
    )


def test_decision_receipt_copies_draft_binding(tmp_path: Path) -> None:
    draft = _draft(tmp_path)
    receipt = record_reviewer_decision(draft, "approve_for_pilot_review", "reviewer-1")
    assert receipt["document_type"] == "ted_reviewer_decision"
    assert receipt["inventory_id"] == draft["inventory_id"]
    assert receipt["candidate_id"] == draft["candidate_id"]
    decision = cast(dict[str, Any], receipt["reviewer_decision"])
    assert decision["decision"] == "approve_for_pilot_review"
    assert decision["decided_by"] == "reviewer-1"
    assert decision["note"] is None
    basis = cast(dict[str, Any], receipt["decision_basis"])
    assert basis["recommended_next_action"] == draft["recommended_next_action"]
    assert basis["missing_unresolved"] == draft["missing_unresolved"]
    ref = cast(dict[str, Any], receipt["candidate_ref"])
    facts = cast(dict[str, Any], draft["supported_facts"])
    identity = cast(dict[str, Any], facts["identity"])
    assert ref["notice_record_id"] == identity["notice_record_id"]
    assert receipt["evidence_refs"] == draft["evidence_refs"]
    assert receipt["review_required"] is True
    assert "disclaimer" in receipt


def test_reject_decision_with_note(tmp_path: Path) -> None:
    draft = _draft(tmp_path)
    receipt = record_reviewer_decision(draft, "reject_no_fit", "reviewer-2", note="no capacity")
    decision = cast(dict[str, Any], receipt["reviewer_decision"])
    assert decision["decision"] == "reject_no_fit"
    assert decision["note"] == "no capacity"


def test_draft_is_not_mutated(tmp_path: Path) -> None:
    draft = _draft(tmp_path)
    before = json.dumps(draft, sort_keys=True)
    record_reviewer_decision(draft, "defer", "reviewer-1")
    assert json.dumps(draft, sort_keys=True) == before
    assert cast(dict[str, Any], draft["reviewer_decision"])["decision"] is None


def test_unknown_decision_is_refused(tmp_path: Path) -> None:
    import pytest

    draft = _draft(tmp_path)
    with pytest.raises(Exception, match="not allowed"):
        record_reviewer_decision(draft, "approve_everything", "reviewer-1")


def test_empty_reviewer_is_refused(tmp_path: Path) -> None:
    import pytest

    draft = _draft(tmp_path)
    with pytest.raises(Exception, match="reviewer identity"):
        record_reviewer_decision(draft, "defer", "   ")


def test_already_decided_draft_is_refused(tmp_path: Path) -> None:
    import pytest

    draft = _draft(tmp_path)
    decided = json.loads(json.dumps(draft))
    cast(dict[str, Any], decided["reviewer_decision"])["decision"] = "defer"
    with pytest.raises(Exception, match="already carries"):
        record_reviewer_decision(decided, "defer", "reviewer-1")


def test_foreign_document_is_refused(tmp_path: Path) -> None:
    import pytest

    draft = _draft(tmp_path)
    foreign = json.loads(json.dumps(draft))
    foreign["document_type"] = "ted_notice_inventory"
    with pytest.raises(Exception, match="handoff_draft"):
        record_reviewer_decision(foreign, "defer", "reviewer-1")


def test_all_allowed_decisions_record(tmp_path: Path) -> None:
    draft = _draft(tmp_path)
    for allowed in HANDOFF_DECISIONS:
        receipt = record_reviewer_decision(draft, str(allowed), "reviewer-1")
        assert cast(dict[str, Any], receipt["reviewer_decision"])["decision"] == allowed


def test_record_decision_cli_end_to_end(tmp_path: Path, monkeypatch: object) -> None:
    cast(Any, monkeypatch).chdir(tmp_path)
    draft = _draft(tmp_path)
    draft_path = tmp_path / "out" / "handoff.json"
    draft_path.parent.mkdir(parents=True, exist_ok=True)
    _write_json(draft_path, draft)
    receipt_path = tmp_path / "out" / "decision.json"
    assert (
        main(
            [
                "ted-notice",
                "record-decision",
                "--draft",
                str(draft_path),
                "--decision",
                "request_missing_evidence",
                "--decided-by",
                "reviewer-1",
                "--note",
                "deadline missing",
                "--out",
                str(receipt_path),
            ]
        )
        == 0
    )
    stored = _read_json(receipt_path)
    assert stored["candidate_id"] == draft["candidate_id"]
    decision = cast(dict[str, Any], stored["reviewer_decision"])
    assert decision["decision"] == "request_missing_evidence"
    assert decision["note"] == "deadline missing"


def test_record_decision_cli_refuses_bad_decision(tmp_path: Path, monkeypatch: object) -> None:
    cast(Any, monkeypatch).chdir(tmp_path)
    draft = _draft(tmp_path)
    draft_path = tmp_path / "out" / "handoff.json"
    draft_path.parent.mkdir(parents=True, exist_ok=True)
    _write_json(draft_path, draft)
    exit_code = main(
        [
            "ted-notice",
            "record-decision",
            "--draft",
            str(draft_path),
            "--decision",
            "approve_everything",
            "--decided-by",
            "reviewer-1",
            "--out",
            str(tmp_path / "out" / "decision.json"),
        ]
    )
    assert exit_code == C_SCRM_ERROR_EXIT_CODE
