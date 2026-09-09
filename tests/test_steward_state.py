"""Falsifiers for the project-local steward state canary (offline, no harness).

The state is a curated document plus deterministic verification. Tests target
the contract's failure modes: wrong project, stale HEAD, missing evidence,
impossible proof claims, gate promotion, malformed schema, and determinism.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest

from aethelgard.cli import main
from aethelgard.errors import EXIT_CONFIG_ERROR
from aethelgard.steward_state import (
    StewardStateError,
    render_steward_summary,
    validate_steward_state,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
HEAD = "f66eeccfccdf1a62d3b5deecf9dee6e4dc696047"


def _minimal_state(**overrides: object) -> dict[str, Any]:
    state: dict[str, Any] = {
        "schema_version": "1.0",
        "project_id": "aethelgard",
        "lease": {
            "primary_project": "aethelgard",
            "status": "ACTIVE",
            "authority_reference": "owner steward prompt 2026-09-09",
        },
        "mission": "Make Aethelgard useful to real organisations.",
        "current_bottleneck": "Reviewer decisions have no machine log.",
        "active_hypothesis": {
            "statement": "A small steward state removes repeated reconstruction.",
            "falsifier": "Three sessions still reconstruct from prose.",
            "expected_observable": "Sessions start with delta reconciliation.",
        },
        "product_claims": [
            {
                "claim_id": "handoff-local",
                "statement": "Handoff draft compresses review burden locally.",
                "status": "SUPPORTED_LOCAL",
                "falsifier": "Reviewer still opens three files per candidate.",
                "evidence_refs": [
                    {"ref": "file:pyproject.toml", "source": "test_receipt"},
                ],
            },
            {
                "claim_id": "user-value",
                "statement": "Aethelgard delivers proven user value.",
                "status": "HYPOTHESIS",
                "falsifier": "No pilot signal after three design-partner runs.",
                "evidence_refs": [],
            },
        ],
        "current_user_value_state": {"claim_id": "user-value", "is_proven": False},
        "last_closure": {
            "intervention": "Handoff draft for one review_now candidate.",
            "verdict": "HANDOFF_VALUE_LOCALLY_PROVEN",
            "evidence_refs": [{"ref": "file:pyproject.toml", "source": "test_receipt"}],
        },
        "next_frontier": {
            "hypothesis": "Decision capture removes transcription.",
            "falsifier": "Decisions stay out-of-band after one run.",
            "expected_value": "One fewer manual step per candidate.",
            "owner_gate": "none",
        },
        "parked_owner_gates": [
            {"gate": "push", "status": "NOT_GRANTED", "authority": "owner"},
        ],
        "source_revision": {"git_head": HEAD, "predecessor_git_head": ""},
    }
    state.update(cast(dict[str, Any], overrides))
    return state


def test_valid_state_has_no_errors() -> None:
    report = validate_steward_state(_minimal_state(), project_root=PROJECT_ROOT, live_head=HEAD)
    assert report.errors == ()
    assert report.stale is False
    assert report.active_claim_ids == ("handoff-local", "user-value")


def test_wrong_project_is_rejected() -> None:
    state = _minimal_state(project_id="other-project")
    with pytest.raises(StewardStateError, match="project"):
        validate_steward_state(state, project_root=PROJECT_ROOT, live_head=HEAD)


def test_stale_head_is_visible_not_fatal() -> None:
    report = validate_steward_state(_minimal_state(), project_root=PROJECT_ROOT, live_head="0" * 40)
    assert report.errors == ()
    assert report.stale is True
    assert "STALE" in render_steward_summary(_minimal_state(), report)


def test_missing_evidence_file_is_rejected(tmp_path: Path) -> None:
    state = _minimal_state()
    claims = cast(list[dict[str, Any]], state["product_claims"])
    claims[0]["evidence_refs"] = [{"ref": "file:does/not-exist.py", "source": "test_receipt"}]
    with pytest.raises(StewardStateError, match="evidence"):
        validate_steward_state(state, project_root=tmp_path, live_head=HEAD)


def test_falsified_user_value_claim_is_rejected() -> None:
    state = _minimal_state()
    claims = cast(list[dict[str, Any]], state["product_claims"])
    claims[1]["status"] = "FALSIFIED"
    with pytest.raises(StewardStateError, match=r"[Ff]alsified"):
        validate_steward_state(state, project_root=PROJECT_ROOT, live_head=HEAD)


def test_dangling_supersession_is_rejected() -> None:
    state = _minimal_state()
    claims = cast(list[dict[str, Any]], state["product_claims"])
    claims[0]["status"] = "SUPERSEDED"
    claims[0]["superseded_by"] = "no-such-claim"
    with pytest.raises(StewardStateError, match=r"[Ss]uperseded"):
        validate_steward_state(state, project_root=PROJECT_ROOT, live_head=HEAD)


def test_malformed_schema_is_rejected() -> None:
    state = _minimal_state()
    del state["mission"]
    with pytest.raises(StewardStateError, match=r"[Mm]ission"):
        validate_steward_state(state, project_root=PROJECT_ROOT, live_head=HEAD)


def test_owner_gate_promotion_is_rejected() -> None:
    state = _minimal_state()
    gates = cast(list[dict[str, Any]], state["parked_owner_gates"])
    gates[0]["status"] = "ALLOWED"
    with pytest.raises(StewardStateError, match=r"[Gg]ate"):
        validate_steward_state(state, project_root=PROJECT_ROOT, live_head=HEAD)


def test_unknown_schema_version_is_rejected() -> None:
    with pytest.raises(StewardStateError, match=r"[Ss]chema"):
        validate_steward_state(
            _minimal_state(schema_version="9.9"), project_root=PROJECT_ROOT, live_head=HEAD
        )


def test_hypothesis_without_falsifier_is_rejected() -> None:
    state = _minimal_state()
    claims = cast(list[dict[str, Any]], state["product_claims"])
    claims[1]["falsifier"] = "  "
    with pytest.raises(StewardStateError, match=r"[Ff]alsifier"):
        validate_steward_state(state, project_root=PROJECT_ROOT, live_head=HEAD)


def test_user_value_from_tests_only_is_rejected() -> None:
    state = _minimal_state()
    claims = cast(list[dict[str, Any]], state["product_claims"])
    claims[1]["status"] = "USER_VALUE_PROVEN"
    claims[1]["evidence_refs"] = [{"ref": "file:pyproject.toml", "source": "test_receipt"}]
    state["current_user_value_state"] = {"claim_id": "user-value", "is_proven": True}
    with pytest.raises(StewardStateError, match=r"[Uu]ser value"):
        validate_steward_state(state, project_root=PROJECT_ROOT, live_head=HEAD)


def test_user_value_with_pilot_evidence_is_accepted() -> None:
    state = _minimal_state()
    claims = cast(list[dict[str, Any]], state["product_claims"])
    claims[1]["status"] = "USER_VALUE_PROVEN"
    claims[1]["evidence_refs"] = [{"ref": "file:pyproject.toml", "source": "pilot_observation"}]
    state["current_user_value_state"] = {"claim_id": "user-value", "is_proven": True}
    report = validate_steward_state(state, project_root=PROJECT_ROOT, live_head=HEAD)
    assert report.errors == ()


def test_summary_is_deterministic() -> None:
    state = _minimal_state()
    report = validate_steward_state(state, project_root=PROJECT_ROOT, live_head=HEAD)
    assert render_steward_summary(state, report) == render_steward_summary(state, report)
    assert "Make Aethelgard useful" in render_steward_summary(state, report)


def test_shipped_state_validates_against_live_repo() -> None:
    shipped = json.loads(
        (PROJECT_ROOT / "state" / "steward_state.json").read_text(encoding="utf-8")
    )
    live_head = _git_head()
    report = validate_steward_state(shipped, project_root=PROJECT_ROOT, live_head=live_head)
    assert report.errors == ()


def test_cli_show_reports_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    state_path = tmp_path / "steward_state.json"
    state_path.write_text(json.dumps(_minimal_state(), indent=2, sort_keys=True), encoding="utf-8")
    assert main(["steward-state", "show", "--state", str(state_path)]) == 0


def test_cli_show_rejects_malformed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    state_path = tmp_path / "steward_state.json"
    state_path.write_text(json.dumps({"project_id": "aethelgard"}), encoding="utf-8")
    assert main(["steward-state", "show", "--state", str(state_path)]) == EXIT_CONFIG_ERROR


def _git_head() -> str:
    import subprocess

    completed = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0:
        raise StewardStateError("cannot read live git HEAD")
    return completed.stdout.strip()
