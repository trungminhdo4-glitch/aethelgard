"""Reproducible offline synthetic AI Supply-Chain Audit & Delta Demo (ModelGate -> AethelGard).

Generates a harmless synthetic 2-revision model package (v1 clean baseline vs v2 drifted
with static risk findings + CycloneDX 1.6 SBOMs), runs AethelGard ingestion and delta
auditing, and prints deterministic JSON + Markdown summary with SHA-256 hashes.
Zero network calls, zero model execution, zero deserialization.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from aethelgard.modelgate_ingest import (
    diff_modelgate_snapshots,
    ingest_modelgate_snapshot,
    render_delta_markdown,
)


def run_demo() -> dict:
    with tempfile.TemporaryDirectory(prefix="aethelgard-mg-demo-") as td:
        root = Path(td)
        r1 = root / "model_v1.modelgate.json"
        s1 = root / "model_v1.cdx.json"
        r2 = root / "model_v2.modelgate.json"
        s2 = root / "model_v2.cdx.json"

        r1.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "tool": {"name": "modelgate", "version": "0.1.0", "mode": "static-read-only"},
                    "repo": {
                        "id": "synthetic-lab/text-encoder-demo",
                        "type": "model",
                        "revision": "rev-0001",
                    },
                    "trust_remote_code": {"required": False, "documented": False},
                    "findings": [],
                    "summary": {
                        "info": 0,
                        "low": 0,
                        "medium": 0,
                        "high": 0,
                        "critical": 0,
                        "worst": "none",
                        "exit_code": 0,
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        s1.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "version": 1,
                    "components": [
                        {
                            "bom-ref": "file/config.json",
                            "type": "file",
                            "name": "config.json",
                            "version": "rev-0001",
                            "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
                            "licenses": [{"license": {"id": "Apache-2.0"}}],
                        }
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        r2.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "tool": {"name": "modelgate", "version": "0.1.0", "mode": "static-read-only"},
                    "repo": {
                        "id": "synthetic-lab/text-encoder-demo",
                        "type": "model",
                        "revision": "rev-0002",
                        "pinned_revision": "rev-0001",
                    },
                    "trust_remote_code": {"required": True, "documented": False},
                    "findings": [
                        {
                            "rule_id": "MG-DESER-001",
                            "severity": "high",
                            "file": "modeling_custom.py",
                            "line": 27,
                            "message": (
                                "Static deserialization pattern (joblib.load) in auto_map target"
                            ),
                        },
                        {
                            "rule_id": "MG-EXEC-001",
                            "severity": "critical",
                            "file": "modeling_custom.py",
                            "line": 64,
                            "message": "Static command execution pattern in auto_map target",
                        },
                    ],
                    "summary": {
                        "info": 0,
                        "low": 0,
                        "medium": 0,
                        "high": 1,
                        "critical": 1,
                        "worst": "critical",
                        "exit_code": 1,
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        s2.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "version": 1,
                    "components": [
                        {
                            "bom-ref": "file/config.json",
                            "type": "file",
                            "name": "config.json",
                            "version": "rev-0002",
                            "hashes": [{"alg": "SHA-256", "content": "b" * 64}],
                            "licenses": [{"license": {"id": "Apache-2.0"}}],
                        },
                        {
                            "bom-ref": "file/modeling_custom.py",
                            "type": "file",
                            "name": "modeling_custom.py",
                            "version": "rev-0002",
                            "hashes": [{"alg": "SHA-256", "content": "c" * 64}],
                        },
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        snap1 = ingest_modelgate_snapshot(r1, s1)
        snap2 = ingest_modelgate_snapshot(r2, s2)
        delta = diff_modelgate_snapshots(snap1, snap2)
        md = render_delta_markdown(delta)
        return {
            "baseline_sha256": snap1["canonical_sha256"],
            "current_sha256": snap2["canonical_sha256"],
            "delta_sha256": delta["canonical_sha256"],
            "review_required": delta["review_required"],
            "new_finding_rules": [f["rule_id"] for f in delta["new_findings"]],
            "sbom_delta": delta["sbom_delta"],
            "markdown_preview_lines": len(md.splitlines()),
        }


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2, sort_keys=True))
