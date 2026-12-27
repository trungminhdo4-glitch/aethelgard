"""Contract tests for P63 hardening: symlink containment, bounded SBOM reads, CycloneDX 1.6."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, cast

import pytest

import aethelgard.sbom as sbom_mod
from aethelgard.document_ingest import (
    DocumentIngestError,
    compute_document_hash,
    run_document_ingest,
    scan_input_dir,
)
from aethelgard.modelgate_ingest import (
    _classify_cdx_components,
    diff_modelgate_snapshots,
    ingest_modelgate_cyclonedx,
    ingest_modelgate_snapshot,
)
from aethelgard.redaction_preflight import _iter_input_files, run_redaction_preflight
from aethelgard.sbom import SbomError
from aethelgard.sbom_diff import load_sbom_inventory
from aethelgard.sbom_policy import load_sbom_policy

GOLDEN_DIR = Path(__file__).resolve().parent / "fixtures" / "modelgate_golden"


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _simulate_symlink(
    monkeypatch: pytest.MonkeyPatch,
    link_map: dict[Path, Path],
) -> None:
    """Create real symlinks when OS permits, or simulate them via Path.is_symlink/resolve."""
    created_real = True
    for link_path, target_path in link_map.items():
        try:
            os.symlink(target_path, link_path)
        except OSError:
            created_real = False
            break
    if created_real:
        return

    # Fallback for unprivileged Windows environments without SeCreateSymbolicLinkPrivilege:
    # create placeholder files and patch Path.is_symlink / Path.resolve deterministically.
    for link_path in link_map:
        if not link_path.exists():
            link_path.write_text("placeholder", encoding="utf-8")

    orig_is_symlink = Path.is_symlink
    orig_resolve = Path.resolve

    def _patched_is_symlink(self: Path) -> bool:
        if self in link_map:
            return True
        return orig_is_symlink(self)

    def _patched_resolve(self: Path, strict: bool = False) -> Path:
        if self in link_map:
            return orig_resolve(link_map[self], strict=strict)
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "is_symlink", _patched_is_symlink)
    monkeypatch.setattr(Path, "resolve", _patched_resolve)


# ---------------------------------------------------------------------------
# 1. Symlink / realpath containment & secret-file guard on resolved realpath
# ---------------------------------------------------------------------------


def test_document_ingest_rejects_symlink_escaping_input_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("Access control policy outside root.", encoding="utf-8")
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    _simulate_symlink(monkeypatch, {docs_dir / "escaped.txt": outside})

    with pytest.raises(DocumentIngestError, match="symlink escapes input root"):
        scan_input_dir(docs_dir)


def test_document_ingest_blocks_symlink_smuggling_secret_file_inside_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    secret_target = docs_dir / ".env"
    secret_target.write_text("API_KEY=not-a-real-secret\n", encoding="utf-8")
    alias = docs_dir / "harmless_policy.txt"
    _simulate_symlink(monkeypatch, {alias: secret_target})

    with pytest.raises(DocumentIngestError, match="forbidden secret-like document source path"):
        compute_document_hash(alias)

    report = run_document_ingest(docs_dir)
    inventory = cast(dict[str, object], report["inventory"])
    docs = cast(list[dict[str, object]], inventory["documents"])
    by_path = {str(d["source_path"]): d for d in docs}
    assert by_path["harmless_policy.txt"]["status"] == "unsupported"
    assert by_path["harmless_policy.txt"]["reason"] == "forbidden_secret_like_path"


def test_document_ingest_allows_in_root_non_secret_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    real_doc = docs_dir / "policy.txt"
    real_doc.write_text(
        "Access control and MFA are documented and reviewed quarterly by the owner.",
        encoding="utf-8",
    )
    _simulate_symlink(monkeypatch, {docs_dir / "policy_link.txt": real_doc})

    files = scan_input_dir(docs_dir)
    assert {f.name for f in files} == {"policy.txt", "policy_link.txt"}


def test_redaction_preflight_blocks_symlink_escape_and_secret_smuggling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("external content", encoding="utf-8")
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    _simulate_symlink(monkeypatch, {docs_dir / "escaped.txt": outside})

    # _iter_input_files must never yield a symlink escaping the input root.
    assert list(_iter_input_files(docs_dir)) == []

    report = run_redaction_preflight(docs_dir)
    assert report["status"] == "block"
    assert report["files_scanned"] == 0
    assert any("symlink-escape" in f["snippet"] for f in report["findings"])

    # Now test in-root symlink pointing to .env and .sqlite.
    docs_dir_2 = tmp_path / "docs2"
    docs_dir_2.mkdir()
    env_file = docs_dir_2 / ".env"
    env_file.write_text("SECRET=demo\n", encoding="utf-8")
    db_file = docs_dir_2 / "store.sqlite"
    db_file.write_bytes(b"SQLite format 3\x00")
    _simulate_symlink(
        monkeypatch,
        {
            docs_dir_2 / "readme_env.txt": env_file,
            docs_dir_2 / "readme_db.txt": db_file,
        },
    )

    report2 = run_redaction_preflight(docs_dir_2)
    assert report2["status"] == "block"
    assert report2["files_scanned"] == 0
    by_file = {f["file"]: f for f in report2["findings"]}
    assert by_file["readme_env.txt"]["type"] == "secret"
    assert by_file["readme_env.txt"]["severity"] == "high"
    assert by_file["readme_db.txt"]["type"] == "forbidden_binary"
    assert by_file["readme_db.txt"]["severity"] == "high"


# ---------------------------------------------------------------------------
# 2. Consistent bounded binary reads + UTF-8 error handling in sbom_diff/policy
# ---------------------------------------------------------------------------


def test_sbom_diff_and_policy_enforce_size_limit_and_utf8_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(SbomError, match="invalid SBOM UTF-8"):
        load_sbom_inventory(bad_utf8)
    with pytest.raises(SbomError, match="invalid SBOM policy UTF-8"):
        load_sbom_policy(bad_utf8)

    oversized_sbom = _write_json(
        tmp_path / "oversized_sbom.json",
        {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "a"}]},
    )
    oversized_policy = _write_json(
        tmp_path / "oversized_policy.json",
        {"denied_licenses": ["GPL-3.0-only"], "max_new_gaps": 0},
    )
    monkeypatch.setattr(sbom_mod, "MAX_SBOM_FILE_BYTES", 24)
    with pytest.raises(SbomError, match="SBOM exceeds size limit"):
        load_sbom_inventory(oversized_sbom)
    with pytest.raises(SbomError, match="SBOM policy exceeds size limit"):
        load_sbom_policy(oversized_policy)


# ---------------------------------------------------------------------------
# 3. ModelGate CycloneDX 1.6 semantic fidelity contract tests
# ---------------------------------------------------------------------------


def test_modelgate_cyclonedx_16_preserves_subject_vulnerabilities_and_eliminates_file_noise() -> (
    None
):
    base_cdx = ingest_modelgate_cyclonedx(GOLDEN_DIR / "baseline_rev_a.cdx.json")
    curr_cdx = ingest_modelgate_cyclonedx(GOLDEN_DIR / "current_rev_b.cdx.json")

    # Gap 1: file-level purl/license noise suppressed on type=="file" components.
    assert base_cdx["component_count"] == 3
    assert base_cdx["component_classification"] == {"file": 3, "model": 0, "package": 0}
    assert base_cdx["metadata_gap_count"] == 0
    assert base_cdx["suppressed_file_noise_count"] == 6

    # Gap 2a: metadata.component preserved with model identity & properties.
    subj = base_cdx["subject_component"]
    assert subj["type"] == "machine-learning-model"
    assert subj["name"] == "org/demo-model"
    assert subj["version"] == "a" * 40
    assert subj["repository_url"] == "https://huggingface.co/org/demo-model"
    assert subj["repo_type"] == "model"
    assert subj["mode"] == "static-read-only"

    # Gap 2b: vulnerabilities[] preserved with full provenance and resolved affects[].
    assert base_cdx["vulnerability_count"] == 1
    assert curr_cdx["vulnerability_count"] == 5
    by_id = {v["id"]: v for v in curr_cdx["vulnerabilities"]}
    assert set(by_id) == {
        "MG-CMD-002",
        "MG-MISS-001",
        "MG-TRUST-001",
        "MG-TRUST-002",
        "MG-TRUST-003",
    }
    cmd_vuln = by_id["MG-CMD-002"]
    assert cmd_vuln["severity"] == "critical"
    assert cmd_vuln["source_name"] == "ModelGate static analysis"
    assert cmd_vuln["review_status"] == "needs_manual_review"
    assert cmd_vuln["provenance"]["source_format"] == "cyclonedx-1.6"
    assert cmd_vuln["provenance"]["sbom_sha256"] == curr_cdx["sbom_sha256"]
    assert cmd_vuln["affected_components"][0]["name"] == "modeling.py"
    assert cmd_vuln["affected_components"][0]["type"] == "file"
    assert cmd_vuln["affected_components"][0]["role"] == "python-source"

    # MG-MISS-001 affects the model subject component (metadata.component bom-ref).
    miss_vuln = by_id["MG-MISS-001"]
    assert miss_vuln["affected_components"][0]["name"] == "org/demo-model"
    assert miss_vuln["affected_components"][0]["type"] == "machine-learning-model"

    # Round-trip delta preserves vulnerability_count_delta.
    base_snap = ingest_modelgate_snapshot(
        GOLDEN_DIR / "baseline_rev_a.json",
        sbom_path=GOLDEN_DIR / "baseline_rev_a.cdx.json",
    )
    curr_snap = ingest_modelgate_snapshot(
        GOLDEN_DIR / "current_rev_b.json",
        sbom_path=GOLDEN_DIR / "current_rev_b.cdx.json",
    )
    delta = diff_modelgate_snapshots(base_snap, curr_snap)
    assert delta["sbom_delta"] == {
        "component_count_delta": 0,
        "metadata_gap_delta": 0,
        "vulnerability_count_delta": 4,
    }


def test_modelgate_cyclonedx_16_mixed_components_and_subject_mismatch_warning(
    tmp_path: Path,
) -> None:
    """File components suppress purl/license noise while package components keep real gaps."""
    synthetic_cdx = _write_json(
        tmp_path / "synthetic_dataset.cdx.json",
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "bom-ref": "dataset/nordlicht/synthetic-qa@rev-99",
                    "type": "data",
                    "name": "nordlicht/other-dataset",
                    "version": "rev-99",
                    "properties": [
                        {"name": "modelgate:repo_type", "value": "dataset"},
                        {"name": "modelgate:mode", "value": "static-read-only"},
                    ],
                }
            },
            "components": [
                {
                    "bom-ref": "file/weights.safetensors@rev-99",
                    "type": "file",
                    "name": "weights.safetensors",
                    "version": "rev-99",
                    "hashes": [],  # Real integrity gap on a file component!
                    "properties": [{"name": "modelgate:role", "value": "model-weights"}],
                },
                {
                    "bom-ref": "pkg/helper-lib@1.0.0",
                    "type": "library",
                    "name": "helper-lib",
                    "version": "1.0.0",
                    # Missing purl, license, checksum -> all 3 must be reported for library!
                },
            ],
            "vulnerabilities": [
                {
                    "id": "MG-SYN-001",
                    "source": {"name": "ModelGate static analysis"},
                    "description": "Synthetic check referencing token=abc123456789 in config",
                    "ratings": [{"severity": "high", "method": "other"}],
                    "affects": [{"ref": "file/weights.safetensors@rev-99"}],
                }
            ],
        },
    )

    cdx = ingest_modelgate_cyclonedx(synthetic_cdx)
    assert cdx["component_classification"] == {"file": 1, "model": 0, "package": 1}
    # File component: missing_checksum kept (1), missing_license + unknown_package_id suppressed (2)
    # Library component: missing_checksum + missing_license + unknown_package_id kept (3)
    assert cdx["suppressed_file_noise_count"] == 2
    assert cdx["metadata_gap_count"] == 4
    assert cdx["metadata_gap_types"] == [
        "missing_checksum",
        "missing_license",
        "unknown_package_id",
    ]
    # Sensitive value in vulnerability description is masked, no marker collision.
    assert cdx["vulnerability_count"] == 1
    assert "abc123456789" not in cdx["vulnerabilities"][0]["description"]
    assert "[redacted]" in cdx["vulnerabilities"][0]["description"]

    # Subject component mismatch against ModelGate report raises consistency warnings.
    report_path = _write_json(
        tmp_path / "report.json",
        {
            "schema_version": "1.0",
            "tool": {"name": "modelgate", "version": "0.2.0", "mode": "static-read-only"},
            "repo": {"id": "nordlicht/expected-dataset", "type": "dataset", "revision": "rev-01"},
            "analysis": {"analyzed_files": [], "scan_coverage": {"complete": True}},
            "trust_remote_code": {},
            "findings": [],
            "summary": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0,
                "worst": "none",
                "exit_code": 0,
            },
        },
    )
    snap = ingest_modelgate_snapshot(report_path, sbom_path=synthetic_cdx)
    assert "sbom_subject_repo_mismatch" in snap["sbom"]["consistency_notes"]
    assert "sbom_subject_revision_mismatch" in snap["sbom"]["consistency_notes"]


def test_classify_cdx_components_rejects_excessive_nesting_depth(tmp_path: Path) -> None:
    """Deeply nested CycloneDX components[] must fail with SbomError, never RecursionError."""
    nested: dict[str, Any] = {"name": "leaf", "type": "file", "version": "1.0.0"}
    for idx in range(40):
        nested = {
            "name": f"layer-{idx}",
            "type": "library",
            "version": "1.0.0",
            "components": [nested],
        }

    with pytest.raises(SbomError, match="nesting depth exceeds maximum"):
        _classify_cdx_components([nested], None)

    deep_cdx = _write_json(
        tmp_path / "deep.cdx.json",
        {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [nested]},
    )
    with pytest.raises(SbomError, match="nesting depth exceeds maximum"):
        ingest_modelgate_cyclonedx(deep_cdx)
