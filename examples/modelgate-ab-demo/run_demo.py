"""Offline A/B demo: local model revisions -> ModelGate CLI -> reports -> AethelGard modelgate-diff.

Everything runs on 127.0.0.1. The fixture files are harmless text placeholders; neither ModelGate
nor AethelGard executes or deserializes them. No network access beyond the local fixture server.

Usage:
    python examples/modelgate-ab-demo/run_demo.py --modelgate-repo <modelgate checkout> --out <dir>

Requires: Go toolchain (to build modelgate and the fixture server) and this repository's Python env.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))
from aethelgard.jsonschema_lite import (  # noqa: E402
    cyclonedx_16_schema,
    modelgate_report_schema,
    sarif_schema,
)

REPO_ID = "demo/model"
# Fixture revision ids (40 hex chars like a git SHA); they only label the two local directories.
REV_A = "a" * 40
REV_B = "b" * 40
EXE = ".exe" if os.name == "nt" else ""


def sh(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, ok=(0,)) -> int:
    print("$", " ".join(cmd))
    rc = subprocess.run(cmd, cwd=cwd, env=env, check=False).returncode
    if rc not in ok:
        raise SystemExit(f"command failed with exit {rc}: {' '.join(cmd)}")
    return rc


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def git_head(repo: Path) -> str:
    out = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=False
    )
    return out.stdout.strip() or "unknown"


def validate_artifacts(reports: Path, audit: Path) -> dict[str, str]:
    """Check every produced artefact against the vendored official schema."""
    sarif, cdx, mg = sarif_schema(), cyclonedx_16_schema(), modelgate_report_schema()
    targets: list[tuple[Path, object]] = []
    for p in sorted(reports.iterdir()):
        if p.name.endswith(".cdx.json"):
            targets.append((p, cdx))
        elif p.suffix == ".sarif":
            targets.append((p, sarif))
        elif p.suffix == ".json" and p.name != "rules.json":
            targets.append((p, mg))
    targets.append((audit / "delta.sarif", sarif))
    out: dict[str, str] = {}
    for path, schema in targets:
        errs = schema.validate(json.loads(path.read_text(encoding="utf-8")))  # type: ignore[attr-defined]
        out[f"{path.parent.name}/{path.name}"] = "valid" if not errs else "; ".join(errs[:5])
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--modelgate-repo", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    mg_repo = a.modelgate_repo.resolve()
    out = a.out.resolve()
    bins, reports, audit = out / "bin", out / "reports", out / "audit"
    for d in (bins, reports, audit):
        d.mkdir(parents=True, exist_ok=True)

    mg = bins / f"modelgate{EXE}"
    fx = bins / f"fixture-server{EXE}"
    sh(["go", "build", "-o", str(mg), "./cmd/modelgate"], cwd=mg_repo)
    sh(["go", "build", "-o", str(fx), "./examples/fixture-server"], cwd=mg_repo)

    proc = subprocess.Popen(
        [
            str(fx),
            "--id",
            REPO_ID,
            "--current",
            REV_B,
            "--rev",
            f"{REV_A}={HERE / 'fixtures' / 'rev-a'}",
            "--rev",
            f"{REV_B}={HERE / 'fixtures' / 'rev-b'}",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None and proc.stdin is not None
    url = proc.stdout.readline().strip().removeprefix("FIXTURE_URL=")
    if not url.startswith("http://127.0.0.1"):
        proc.kill()
        raise SystemExit(f"fixture server did not start: {url!r}")
    mg_exit: dict[str, int] = {}
    try:
        for name, rev in (("rev-a", REV_A), ("rev-b", REV_B)):
            for fmt in ("json", "sarif"):
                cmd = [
                    str(mg),
                    "check",
                    REPO_ID,
                    "--api-url",
                    url,
                    "--revision",
                    rev,
                    "--format",
                    fmt,
                    "--out",
                    str(reports / f"{name}.{fmt}"),
                ]
                if fmt == "json":
                    cmd += ["--sbom", str(reports / f"{name}.cdx.json")]
                mg_exit[f"{name}.{fmt}"] = sh(cmd, ok=(0, 1, 2))
        # Rescan of revision A: new scan time, so a new report file hash, but the same analysis.
        time.sleep(0.05)
        mg_exit["rev-a.rescan.json"] = sh(
            [
                str(mg),
                "check",
                REPO_ID,
                "--api-url",
                url,
                "--revision",
                REV_A,
                "--format",
                "json",
                "--out",
                str(reports / "rev-a.rescan.json"),
            ],
            ok=(0, 1, 2),
        )
        rules = subprocess.run(
            [str(mg), "rules", "--format", "json"], capture_output=True, text=True, check=True
        )
        (reports / "rules.json").write_text(rules.stdout, encoding="utf-8", newline="\n")
    finally:
        proc.stdin.close()
        fx_rc = proc.wait(timeout=30)
    if fx_rc != 0:
        raise SystemExit(f"fixture server reported non-GET requests or failed (exit {fx_rc})")

    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"))
    base = [
        "--baseline",
        str(reports / "rev-a.json"),
        "--current",
        str(reports / "rev-b.json"),
        "--baseline-sbom",
        str(reports / "rev-a.cdx.json"),
        "--current-sbom",
        str(reports / "rev-b.cdx.json"),
        "--baseline-rules",
        str(reports / "rules.json"),
        "--current-rules",
        str(reports / "rules.json"),
    ]
    ag_exit: dict[str, int] = {}
    for fmt, name in (
        ("json", "delta.json"),
        ("markdown", "delta.md"),
        ("sarif", "delta.sarif"),
        ("summary", "management-summary.md"),
    ):
        ag_exit[name] = sh(
            [
                sys.executable,
                "-m",
                "aethelgard.cli",
                "modelgate-diff",
                *base,
                "--format",
                fmt,
                "--out",
                str(audit / name),
            ],
            env=env,
            ok=(0, 12, 13),
        )
    # SARIF input path as well (the bridge accepts ModelGate SARIF reports).
    ag_exit["delta-from-sarif.json"] = sh(
        [
            sys.executable,
            "-m",
            "aethelgard.cli",
            "modelgate-diff",
            "--baseline",
            str(reports / "rev-a.sarif"),
            "--current",
            str(reports / "rev-b.sarif"),
            "--format",
            "json",
            "--out",
            str(audit / "delta-from-sarif.json"),
        ],
        env=env,
        ok=(0, 12, 13),
    )

    ag_exit["rescan-check.json"] = sh(
        [
            sys.executable,
            "-m",
            "aethelgard.cli",
            "modelgate-diff",
            "--baseline",
            str(reports / "rev-a.json"),
            "--current",
            str(reports / "rev-a.rescan.json"),
            "--baseline-rules",
            str(reports / "rules.json"),
            "--current-rules",
            str(reports / "rules.json"),
            "--format",
            "json",
            "--out",
            str(audit / "rescan-check.json"),
        ],
        env=env,
        ok=(0,),
    )
    rescan = json.loads((audit / "rescan-check.json").read_text(encoding="utf-8"))
    sc = rescan["semantic_change"]
    if (
        not sc["report_file_changed"]
        or sc["findings_digest_changed"]
        or sc["coverage_digest_changed"]
    ):
        raise SystemExit(f"rescan check failed: {sc}")

    validation = validate_artifacts(reports, audit)
    bad = {k: v for k, v in validation.items() if v != "valid"}
    if bad:
        raise SystemExit(f"schema validation failed: {json.dumps(bad, indent=2)}")

    delta = json.loads((audit / "delta.json").read_text(encoding="utf-8"))
    manifest = {
        "modelgate_commit": git_head(mg_repo),
        "aethelgard_commit": git_head(REPO_ROOT),
        "revisions": {"rev-a": REV_A, "rev-b": REV_B},
        "modelgate_exit_codes": mg_exit,
        "aethelgard_exit_codes": ag_exit,
        "files": {
            str(p.relative_to(out)).replace("\\", "/"): sha256(p)
            for p in sorted(list(reports.iterdir()) + list(audit.iterdir()))
        },
        "delta_canonical_sha256": delta["canonical_sha256"],
        "rescan_semantic_change": sc,
        "schema_validation": validation,
        "schema_validator": (
            "aethelgard.jsonschema_lite (draft-07 subset, fail-closed; not a reference validator)"
        ),
    }
    (out / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"done: {out / 'audit' / 'management-summary.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
