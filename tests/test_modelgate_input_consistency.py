"""Phase-18 acceptance: internal contradictions of an untrusted ModelGate report are surfaced, not trusted."""

import copy
import json
from pathlib import Path

import pytest

from aethelgard.modelgate_ingest import _parse_scan_time, diff_modelgate_snapshots, ingest_modelgate_snapshot

FIX = Path(__file__).parent / "fixtures" / "modelgate_p17"


def _delta(tmp_path, mutate):
    cur = json.loads((FIX / "rev-b.json").read_text(encoding="utf-8"))
    mutate(cur)
    p = tmp_path / "cur.json"
    p.write_text(json.dumps(cur), encoding="utf-8")
    return diff_modelgate_snapshots(ingest_modelgate_snapshot(FIX / "rev-a.json"), ingest_modelgate_snapshot(p))


def test_control_has_no_consistency_warnings(tmp_path):
    d = _delta(tmp_path, lambda c: None)
    assert not [w for w in d["warnings"] if "inconsistent" in w or "older" in w]


@pytest.mark.parametrize(
    ("mutate", "warning"),
    [
        (lambda c: c["repo"].__setitem__("url", "https://huggingface.co/other/model"),
         "current_input_inconsistent:repo_url_id_mismatch"),
        (lambda c: c["analysis"].__setitem__("generated_at", "not-a-timestamp"),
         "current_input_inconsistent:scan_time_invalid"),
        (lambda c: c["analysis"].__setitem__("generated_at", "2020-01-01T00:00:00Z"),
         "current_scan_older_than_baseline"),
        (lambda c: c["summary"].__setitem__("critical", 0), "current_input_inconsistent:summary_counts_mismatch"),
    ],
)
def test_contradictions_are_warned(tmp_path, mutate, warning):
    assert warning in _delta(tmp_path, mutate)["warnings"]


def test_complete_with_skipped_files_is_not_complete(tmp_path):
    def mutate(c):
        c["analysis"]["scan_coverage"]["complete"] = True
        c["analysis"]["scan_coverage"]["python_files_skipped"] = 2

    d = _delta(tmp_path, mutate)
    assert d["current_scan_coverage"]["complete"] is False
    assert d["absent_findings"] == []  # a missing finding is not reported as absent under contradictory coverage
    assert len(d["unverifiable_findings"]) == 1


def test_scan_time_parser():
    # 7 fraction digits, as emitted by ModelGate
    assert _parse_scan_time("2026-12-08T18:50:50.7330765Z") is not None
    assert _parse_scan_time("2026-12-08T18:50:50+01:00") is not None
    for bad in ("2026-13-08T00:00:00Z", "2026-12-08 18:50:50", "", None, 5):
        assert _parse_scan_time(bad) is None
