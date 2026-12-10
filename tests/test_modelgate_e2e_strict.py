"""Phase 24 producer -> consumer E2E: ModelGate reports, AethelGard strict coverage, SBOM policy.

Opt-in: set MODELGATE_REPO=<path to a ModelGate checkout> and have Go on PATH. ModelGate is
built from that checkout and scans harmless fixtures served by its own GET-only fixture server
on 127.0.0.1. No network access beyond loopback, no real model files, no pickles.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from aethelgard.sbom_diff import run_sbom_diff
from aethelgard.sbom_policy import SbomDiffPolicy, evaluate_sbom_diff_policy

ROOT = Path(__file__).resolve().parents[1]
MG = os.environ.get("MODELGATE_REPO")
EXE = ".exe" if os.name == "nt" else ""
REPO_ID = "demo/strict-e2e"
REV_A = "a" * 40
REV_B = "b" * 40

pytestmark = pytest.mark.skipif(
    not MG or shutil.which("go") is None, reason="set MODELGATE_REPO and install Go"
)


def _safetensors() -> bytes:
    header = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
    return struct.pack("<Q", len(header)) + header + b"\x00\x00\x00\x00"


def _npz() -> bytes:
    npy = b"\x93NUMPY\x01\x00v\x00{'descr': '<f4', 'fortran_order': False, 'shape': (1,), }"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("arr_0.npy", npy + b" " * (127 - len(npy)) + b"\n\x00\x00\x00\x00")
    return buf.getvalue()


def _write_rev(root: Path, extra: dict[str, bytes]) -> Path:
    root.mkdir(parents=True)
    files: dict[str, bytes] = {
        "config.json": json.dumps(
            {"model_type": "demo", "auto_map": {"AutoModel": "modeling_demo.DemoModel"}}
        ).encode(),
        "modeling_demo.py": b"class DemoModel:\n    pass\n",
        "README.md": b"# Demo model\n",
        "model.safetensors": _safetensors(),
        **extra,
    }
    for name, data in files.items():
        (root / name).write_bytes(data)
    return root


def _run(cmd: list[str], ok: tuple[int, ...], env: dict[str, str] | None = None) -> int:
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False, timeout=600)
    assert proc.returncode in ok, (cmd, proc.returncode, proc.stdout[-1500:], proc.stderr[-1500:])
    return proc.returncode


@pytest.fixture(scope="module")
def reports(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    assert MG is not None
    out = tmp_path_factory.mktemp("e2e")
    mg_repo = Path(MG).resolve()
    mg, fx = out / f"modelgate{EXE}", out / f"fixture-server{EXE}"
    for target, pkg in ((mg, "./cmd/modelgate"), (fx, "./examples/fixture-server")):
        proc = subprocess.run(
            ["go", "build", "-o", str(target), pkg],
            cwd=mg_repo,
            capture_output=True,
            text=True,
            check=False,
            timeout=600,
        )
        assert proc.returncode == 0, proc.stderr
    rev_a = _write_rev(out / "rev-a", {})
    # Harmless stand-ins: a text file named like a pickle checkpoint and a NumPy archive
    # with one float array. Neither is executed or loaded by anything in this test.
    rev_b = _write_rev(
        out / "rev-b",
        {
            "pytorch_model.bin": b"placeholder bytes, not a pickle\n",
            "arrays.npz": _npz(),
        },
    )
    srv = subprocess.Popen(
        [
            str(fx),
            "--id",
            REPO_ID,
            "--current",
            REV_B,
            "--rev",
            f"{REV_A}={rev_a}",
            "--rev",
            f"{REV_B}={rev_b}",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert srv.stdout is not None and srv.stdin is not None
    url = srv.stdout.readline().strip().removeprefix("FIXTURE_URL=")
    assert url.startswith("http://127.0.0.1"), url
    exits: dict[str, int] = {}
    try:
        for name, rev in (("rev-a", REV_A), ("rev-a.rescan", REV_A), ("rev-b", REV_B)):
            exits[name] = _run(
                [
                    str(mg),
                    "check",
                    REPO_ID,
                    "--api-url",
                    url,
                    "--revision",
                    rev,
                    "--format",
                    "json",
                    "--out",
                    str(out / f"{name}.json"),
                    "--sbom",
                    str(out / f"{name}.cdx.json"),
                ],
                (0, 1),
            )
        rules = subprocess.run(
            [str(mg), "rules", "--format", "json"], capture_output=True, text=True, check=True
        )
        (out / "rules.json").write_text(rules.stdout, encoding="utf-8")
    finally:
        srv.stdin.close()
        fx_rc = srv.wait(timeout=30)
        srv.stdout.close()
    assert fx_rc == 0, "fixture server saw a non-GET request or failed"
    return {"dir": out, "exits": exits}


def _diff(r: dict[str, Any], base: str, curr: str, *extra: str) -> tuple[int, dict[str, Any]]:
    out: Path = r["dir"]
    dest = out / f"delta-{base}-{curr}-{'-'.join(e.strip('-') for e in extra) or 'default'}.json"
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    rc = _run(
        [
            sys.executable,
            "-m",
            "aethelgard.cli",
            "modelgate-diff",
            "--baseline",
            str(out / f"{base}.json"),
            "--current",
            str(out / f"{curr}.json"),
            "--baseline-sbom",
            str(out / f"{base}.cdx.json"),
            "--current-sbom",
            str(out / f"{curr}.cdx.json"),
            "--baseline-rules",
            str(out / "rules.json"),
            "--current-rules",
            str(out / "rules.json"),
            "--format",
            "json",
            "--out",
            str(dest),
            *extra,
        ],
        (0, 12, 13),
        env=env,
    )
    return rc, json.loads(dest.read_text(encoding="utf-8"))


def _cov(r: dict[str, Any], name: str) -> dict[str, Any]:
    rep = json.loads((r["dir"] / f"{name}.json").read_text(encoding="utf-8"))
    cov: dict[str, Any] = rep["analysis"]["scan_coverage"]
    return cov


def test_producer_coverage_per_format(reports: dict[str, Any]) -> None:
    cov = _cov(reports, "rev-b")
    arts = {a["path"]: a for a in cov["artifacts"]}
    assert arts["model.safetensors"]["status"] == "header_inspected"
    assert arts["pytorch_model.bin"]["status"] == "unsupported"
    assert arts["arrays.npz"]["status"] == "partial"
    assert arts["arrays.npz"]["format"] == "numpy" and arts["arrays.npz"].get("risk_note")
    fams = {f["family"]: f for f in cov["rule_families"]}
    assert fams["model_weights"]["status"] == "unsupported"
    assert fams["model_weights"]["in_scope"] == 2  # .bin + opened .npz
    assert fams["archive_containers"]["status"] == "full"
    assert fams["weight_headers"]["status"] == "header_inspected"


def test_rescan_default_zero_strict_sufficient(reports: dict[str, Any]) -> None:
    rc, delta = _diff(reports, "rev-a", "rev-a.rescan")
    assert rc == 0 and "strict_coverage" not in delta
    rc_s, delta_s = _diff(reports, "rev-a", "rev-a.rescan", "--strict-coverage")
    assert rc_s == 0
    assert delta_s["strict_coverage"]["state"] == "sufficient_for_rule"


def test_update_with_risk_formats_strict_keeps_findings_and_coverage_visible(
    reports: dict[str, Any],
) -> None:
    rc, delta = _diff(reports, "rev-a", "rev-b")
    rc_s, delta_s = _diff(reports, "rev-a", "rev-b", "--strict-coverage")
    strict = delta_s["strict_coverage"]
    assert strict["state"] == "unsupported_relevant"
    assert strict["satisfied"] is False
    # rev-b adds a pickle-named checkpoint: ModelGate reports MG-ARTIFACT-001, so the finding
    # gate (12) wins in both modes while strict still shows the missing coverage evidence.
    assert [f["rule_id"] for f in delta["new_findings"]] == ["MG-ARTIFACT-001"]
    assert rc == 12 and rc_s == 12
    # Same findings in both modes; strict only adds the block.
    assert delta_s["new_findings"] == delta["new_findings"]


def test_sbom_policy_on_real_modelgate_sboms(reports: dict[str, Any]) -> None:
    out: Path = reports["dir"]
    diff = run_sbom_diff(out / "rev-a.cdx.json", out / "rev-b.cdx.json")
    summary = diff["summary"]
    assert isinstance(summary, dict)
    allow = evaluate_sbom_diff_policy(diff, SbomDiffPolicy())
    assert allow["decision"] == "allow", allow
    tight = evaluate_sbom_diff_policy(diff, SbomDiffPolicy(max_added_components=0))
    assert summary.get("added_count") == 2  # the .bin and the .npz
    assert tight["decision"] == "deny"
    violations = tight["violations"]
    assert isinstance(violations, list)
    assert {v["rule_id"] for v in violations} == {"SBOM-POL-006"}
