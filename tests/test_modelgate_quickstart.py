"""End-to-end run of examples/modelgate-ab-demo (needs Go and a ModelGate checkout).

Opt-in: set MODELGATE_REPO=<path to a ModelGate checkout>. Everything stays on 127.0.0.1.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MG = os.environ.get("MODELGATE_REPO")


@pytest.mark.skipif(
    not MG or shutil.which("go") is None, reason="set MODELGATE_REPO and install Go"
)
def test_quickstart_end_to_end(tmp_path: Path) -> None:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "examples" / "modelgate-ab-demo" / "run_demo.py"),
            "--modelgate-repo",
            str(MG),
            "--out",
            str(tmp_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    manifest = json.loads((tmp_path / "MANIFEST.json").read_text(encoding="utf-8"))
    assert set(manifest["schema_validation"].values()) == {"valid"}
    assert manifest["rescan_semantic_change"] == {
        "report_file_changed": True,
        "findings_digest_changed": False,
        "coverage_digest_changed": False,
    }
    md = (tmp_path / "audit" / "delta.md").read_text(encoding="utf-8")
    assert "What This Audit Could Not Verify" in md
    assert "`pytorch_model.bin`: unsupported" in md
    summary = (tmp_path / "audit" / "management-summary.md").read_text(encoding="utf-8")
    assert "Manual review required" in summary
