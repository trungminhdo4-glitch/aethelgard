"""Structurally diverse schema mutation test matrices independent of producer output.

Validates three official draft-07 schemas separately:
  1. ModelGate JSON report 1.0 (modelgate-report-1.0.schema.json)
  2. OASIS SARIF 2.1.0 (sarif-schema-2.1.0.json)
  3. CycloneDX 1.6 BOM (bom-1.6.schema.json + spdx.schema.json + jsf-0.82.schema.json)

Each matrix starts from a minimal, hand-constructed canonical document (not loaded from
producer fixtures) and applies structurally distinct mutations across six categories:
  - missing_required
  - wrong_type
  - invalid_enum_or_const
  - extra_disallowed_property
  - malformed_pattern_or_bound
  - nested_structure_violation
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import pytest

from aethelgard.jsonschema_lite import (
    cyclonedx_16_schema,
    modelgate_report_schema,
    sarif_schema,
)

Mutator = Callable[[dict[str, Any]], None]


# ---------------------------------------------------------------------------
# Independent canonical valid base documents
# ---------------------------------------------------------------------------


def valid_modelgate_doc() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "tool": {
            "name": "modelgate",
            "version": "0.1.0",
            "homepage": "https://example.invalid/modelgate",
            "license": "Apache-2.0",
            "mode": "static-read-only",
        },
        "repo": {
            "id": "org/example-model",
            "type": "model",
            "url": "https://huggingface.co/org/example-model",
            "revision": "a" * 40,
        },
        "analysis": {
            "generated_at": "2026-12-09T12:00:00Z",
            "analyzed_files": ["modeling.py"],
            "auto_map_targets": ["modeling.py"],
            "scan_coverage": {
                "total_tree_files": 2,
                "python_files_discovered": 1,
                "python_files_analyzed": 1,
                "python_files_skipped": 0,
                "auto_map_entries_total": 1,
                "auto_map_targets_checked": 1,
                "auto_map_unverified": 0,
                "complete": True,
                "unverified_reasons": [],
                "unsupported_artifacts": 1,
                "status_counts": {
                    "full": 1,
                    "partial": 0,
                    "unsupported": 1,
                    "not_checked": 0,
                    "failed": 0,
                    "unknown": 0,
                },
                "rule_families": [
                    {
                        "family": "python_patterns",
                        "rule_ids": ["MG-NET-003"],
                        "status": "full",
                        "reason": "all in-scope targets checked",
                        "in_scope": 1,
                        "checked": 1,
                    }
                ],
                "artifacts": [
                    {"path": "modeling.py", "status": "full", "reason": "scanned"},
                    {"path": "weights.bin", "status": "unsupported", "reason": "binary weights"},
                ],
            },
        },
        "trust_remote_code": {
            "config_flag": True,
            "auto_map_count": 1,
            "card_mentions": 0,
            "dataset_scripts": False,
        },
        "findings": [
            {
                "rule": "MG-NET-003",
                "severity": "high",
                "title": "Hard-coded exfiltration endpoint",
                "message": "Found requestbin reference",
                "file": "modeling.py",
                "line": 12,
                "remediation": "Remove hard-coded endpoint.",
                "references": ["https://attack.mitre.org/techniques/T1041/"],
            }
        ],
        "summary": {
            "info": 0,
            "low": 0,
            "medium": 0,
            "high": 1,
            "critical": 0,
            "worst": "high",
            "fail_on": "high",
            "exit_code": 1,
        },
    }


def valid_sarif_doc() -> dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "modelgate",
                        "version": "0.1.0",
                        "guid": "11111111-2222-4333-8444-555555555555",
                    }
                },
                "language": "en-US",
                "columnKind": "utf16CodeUnits",
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": "2026-12-09T12:00:00Z",
                    }
                ],
                "results": [
                    {
                        "ruleId": "MG-NET-003",
                        "kind": "fail",
                        "level": "error",
                        "baselineState": "new",
                        "message": {"text": "Found exfiltration endpoint"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "modeling.py"},
                                    "region": {"startLine": 12},
                                }
                            }
                        ],
                        "partialFingerprints": {"primaryLocationLineHash": "abc123"},
                        "properties": {"severity": "high"},
                    }
                ],
                "properties": {"repo_id": "org/example-model"},
            }
        ],
    }


def valid_cyclonedx_doc() -> dict[str, Any]:
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555555",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-09T12:00:00Z",
            "component": {
                "type": "machine-learning-model",
                "name": "org/example-model",
                "version": "a" * 40,
                "bom-ref": "model-root",
            },
        },
        "components": [
            {
                "type": "file",
                "name": "modeling.py",
                "bom-ref": "file-modeling",
                "scope": "required",
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": "0" * 64,
                    }
                ],
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "externalReferences": [
                    {"type": "vcs", "url": "https://huggingface.co/org/example-model"}
                ],
            }
        ],
        "dependencies": [
            {"ref": "model-root", "dependsOn": ["file-modeling"]},
        ],
    }


# ---------------------------------------------------------------------------
# Helpers for concise structural mutations
# ---------------------------------------------------------------------------


def _del(doc: dict[str, Any], *path: str | int) -> None:
    cur: Any = doc
    for key in path[:-1]:
        cur = cur[key]
    del cur[path[-1]]


def _set(doc: dict[str, Any], value: Any, *path: str | int) -> None:
    cur: Any = doc
    for key in path[:-1]:
        cur = cur[key]
    cur[path[-1]] = value


# ---------------------------------------------------------------------------
# Matrix 1: ModelGate JSON 1.0 (18 structurally diverse mutations)
# ---------------------------------------------------------------------------

MODELGATE_MUTATIONS: list[tuple[str, str, Mutator]] = [
    # missing_required
    ("missing_root_summary", "missing_required", lambda d: _del(d, "summary")),
    ("missing_tool_mode", "missing_required", lambda d: _del(d, "tool", "mode")),
    (
        "missing_finding_remediation",
        "missing_required",
        lambda d: _del(d, "findings", 0, "remediation"),
    ),
    (
        "missing_coverage_complete",
        "missing_required",
        lambda d: _del(d, "analysis", "scan_coverage", "complete"),
    ),
    # wrong_type
    ("finding_line_as_string", "wrong_type", lambda d: _set(d, "12", "findings", 0, "line")),
    ("summary_high_as_bool", "wrong_type", lambda d: _set(d, True, "summary", "high")),
    (
        "trust_flag_as_string",
        "wrong_type",
        lambda d: _set(d, "true", "trust_remote_code", "config_flag"),
    ),
    (
        "coverage_complete_as_int",
        "wrong_type",
        lambda d: _set(d, 1, "analysis", "scan_coverage", "complete"),
    ),
    # invalid_enum_or_const
    (
        "wrong_schema_version_const",
        "invalid_enum_or_const",
        lambda d: _set(d, "2.0", "schema_version"),
    ),
    (
        "wrong_tool_mode_const",
        "invalid_enum_or_const",
        lambda d: _set(d, "dynamic-exec", "tool", "mode"),
    ),
    ("invalid_repo_type_enum", "invalid_enum_or_const", lambda d: _set(d, "space", "repo", "type")),
    (
        "invalid_summary_exit_code_enum",
        "invalid_enum_or_const",
        lambda d: _set(d, 2, "summary", "exit_code"),
    ),
    (
        "invalid_artifact_status_enum",
        "invalid_enum_or_const",
        lambda d: _set(d, "safe", "analysis", "scan_coverage", "artifacts", 0, "status"),
    ),
    # extra_disallowed_property
    ("extra_root_property", "extra_disallowed_property", lambda d: _set(d, "x", "undeclared_root")),
    (
        "extra_finding_property",
        "extra_disallowed_property",
        lambda d: _set(d, 0.9, "findings", 0, "confidence"),
    ),
    (
        "extra_status_counts_key",
        "extra_disallowed_property",
        lambda d: _set(d, 1, "analysis", "scan_coverage", "status_counts", "skipped"),
    ),
    # malformed_pattern_or_bound
    (
        "malformed_rule_id_pattern",
        "malformed_pattern_or_bound",
        lambda d: _set(d, "INVALID_RULE", "findings", 0, "rule"),
    ),
    ("empty_repo_id_minlength", "malformed_pattern_or_bound", lambda d: _set(d, "", "repo", "id")),
    (
        "zero_finding_line_minimum",
        "malformed_pattern_or_bound",
        lambda d: _set(d, 0, "findings", 0, "line"),
    ),
    (
        "negative_counter_minimum",
        "malformed_pattern_or_bound",
        lambda d: _set(d, -1, "trust_remote_code", "auto_map_count"),
    ),
    # nested_structure_violation
    (
        "artifacts_object_instead_of_array",
        "nested_structure_violation",
        lambda d: _set(d, {"modeling.py": "full"}, "analysis", "scan_coverage", "artifacts"),
    ),
    (
        "rule_family_missing_required_fields",
        "nested_structure_violation",
        lambda d: _set(
            d, [{"family": "python_patterns"}], "analysis", "scan_coverage", "rule_families"
        ),
    ),
    (
        "delta_change_missing_path",
        "nested_structure_violation",
        lambda d: _set(
            d,
            {"pinned_revision": "a", "current_revision": "b", "changes": [{"change": "added"}]},
            "delta",
        ),
    ),
]


# ---------------------------------------------------------------------------
# Matrix 2: SARIF 2.1.0 (20 structurally diverse mutations)
# ---------------------------------------------------------------------------

SARIF_MUTATIONS: list[tuple[str, str, Mutator]] = [
    # missing_required
    ("missing_version", "missing_required", lambda d: _del(d, "version")),
    ("missing_runs", "missing_required", lambda d: _del(d, "runs")),
    ("missing_run_tool", "missing_required", lambda d: _del(d, "runs", 0, "tool")),
    (
        "missing_driver_name",
        "missing_required",
        lambda d: _del(d, "runs", 0, "tool", "driver", "name"),
    ),
    (
        "missing_result_message",
        "missing_required",
        lambda d: _del(d, "runs", 0, "results", 0, "message"),
    ),
    # wrong_type
    ("runs_as_object", "wrong_type", lambda d: _set(d, {}, "runs")),
    (
        "region_start_line_as_string",
        "wrong_type",
        lambda d: _set(
            d,
            "12",
            "runs",
            0,
            "results",
            0,
            "locations",
            0,
            "physicalLocation",
            "region",
            "startLine",
        ),
    ),
    (
        "execution_successful_as_string",
        "wrong_type",
        lambda d: _set(d, "true", "runs", 0, "invocations", 0, "executionSuccessful"),
    ),
    (
        "partial_fingerprints_non_string_val",
        "wrong_type",
        lambda d: _set(
            d, 42, "runs", 0, "results", 0, "partialFingerprints", "primaryLocationLineHash"
        ),
    ),
    # invalid_enum_or_const
    ("invalid_sarif_version", "invalid_enum_or_const", lambda d: _set(d, "2.0.0", "version")),
    (
        "invalid_result_level",
        "invalid_enum_or_const",
        lambda d: _set(d, "fatal", "runs", 0, "results", 0, "level"),
    ),
    (
        "invalid_baseline_state",
        "invalid_enum_or_const",
        lambda d: _set(d, "resolved", "runs", 0, "results", 0, "baselineState"),
    ),
    (
        "invalid_result_kind",
        "invalid_enum_or_const",
        lambda d: _set(d, "vulnerability", "runs", 0, "results", 0, "kind"),
    ),
    (
        "invalid_column_kind",
        "invalid_enum_or_const",
        lambda d: _set(d, "bytes", "runs", 0, "columnKind"),
    ),
    # extra_disallowed_property
    ("extra_root_property", "extra_disallowed_property", lambda d: _set(d, True, "customRoot")),
    (
        "extra_result_property_outside_bag",
        "extra_disallowed_property",
        lambda d: _set(d, "critical", "runs", 0, "results", 0, "severity"),
    ),
    (
        "extra_physical_location_property",
        "extra_disallowed_property",
        lambda d: _set(
            d, "x", "runs", 0, "results", 0, "locations", 0, "physicalLocation", "extraField"
        ),
    ),
    # malformed_pattern_or_bound
    (
        "malformed_driver_guid_pattern",
        "malformed_pattern_or_bound",
        lambda d: _set(d, "not-a-valid-guid", "runs", 0, "tool", "driver", "guid"),
    ),
    (
        "malformed_language_pattern",
        "malformed_pattern_or_bound",
        lambda d: _set(d, "123", "runs", 0, "language"),
    ),
    (
        "zero_start_line_minimum",
        "malformed_pattern_or_bound",
        lambda d: _set(
            d, 0, "runs", 0, "results", 0, "locations", 0, "physicalLocation", "region", "startLine"
        ),
    ),
    # nested_structure_violation
    (
        "properties_bag_not_object",
        "nested_structure_violation",
        lambda d: _set(d, ["bad"], "runs", 0, "results", 0, "properties"),
    ),
    (
        "results_contains_primitive",
        "nested_structure_violation",
        lambda d: _set(d, ["not-a-result"], "runs", 0, "results"),
    ),
    (
        "artifact_location_not_object",
        "nested_structure_violation",
        lambda d: _set(
            d,
            "modeling.py",
            "runs",
            0,
            "results",
            0,
            "locations",
            0,
            "physicalLocation",
            "artifactLocation",
        ),
    ),
]


# ---------------------------------------------------------------------------
# Matrix 3: CycloneDX 1.6 (20 structurally diverse mutations)
# ---------------------------------------------------------------------------

CYCLONEDX_MUTATIONS: list[tuple[str, str, Mutator]] = [
    # missing_required
    ("missing_bom_format", "missing_required", lambda d: _del(d, "bomFormat")),
    ("missing_spec_version", "missing_required", lambda d: _del(d, "specVersion")),
    ("missing_component_type", "missing_required", lambda d: _del(d, "components", 0, "type")),
    ("missing_component_name", "missing_required", lambda d: _del(d, "components", 0, "name")),
    # wrong_type
    ("version_as_string", "wrong_type", lambda d: _set(d, "1", "version")),
    ("components_as_object", "wrong_type", lambda d: _set(d, {}, "components")),
    (
        "depends_on_as_string",
        "wrong_type",
        lambda d: _set(d, "file-modeling", "dependencies", 0, "dependsOn"),
    ),
    # invalid_enum_or_const
    ("invalid_bom_format_enum", "invalid_enum_or_const", lambda d: _set(d, "SPDX", "bomFormat")),
    (
        "invalid_component_type_enum",
        "invalid_enum_or_const",
        lambda d: _set(d, "dataset-blob", "components", 0, "type"),
    ),
    (
        "invalid_component_scope_enum",
        "invalid_enum_or_const",
        lambda d: _set(d, "mandatory", "components", 0, "scope"),
    ),
    (
        "invalid_hash_alg_enum",
        "invalid_enum_or_const",
        lambda d: _set(d, "MD4", "components", 0, "hashes", 0, "alg"),
    ),
    (
        "invalid_spdx_license_ref_enum",
        "invalid_enum_or_const",
        lambda d: _set(d, "NOT-A-VALID-SPDX-ID", "components", 0, "licenses", 0, "license", "id"),
    ),
    # extra_disallowed_property
    ("extra_root_property", "extra_disallowed_property", lambda d: _set(d, 1, "undeclaredRoot")),
    (
        "extra_component_property",
        "extra_disallowed_property",
        lambda d: _set(d, True, "components", 0, "undeclaredProp"),
    ),
    (
        "extra_hash_property",
        "extra_disallowed_property",
        lambda d: _set(d, "extra", "components", 0, "hashes", 0, "extra"),
    ),
    # malformed_pattern_or_bound
    (
        "malformed_serial_number_urn",
        "malformed_pattern_or_bound",
        lambda d: _set(d, "not-a-urn-uuid", "serialNumber"),
    ),
    (
        "malformed_hash_content_hex",
        "malformed_pattern_or_bound",
        lambda d: _set(d, "zzzz-not-hex!", "components", 0, "hashes", 0, "content"),
    ),
    ("zero_version_minimum", "malformed_pattern_or_bound", lambda d: _set(d, 0, "version")),
    # nested_structure_violation
    (
        "metadata_component_missing_type",
        "nested_structure_violation",
        lambda d: _del(d, "metadata", "component", "type"),
    ),
    (
        "hash_missing_content",
        "nested_structure_violation",
        lambda d: _del(d, "components", 0, "hashes", 0, "content"),
    ),
    (
        "dependency_missing_ref",
        "nested_structure_violation",
        lambda d: _del(d, "dependencies", 0, "ref"),
    ),
    (
        "external_reference_missing_url",
        "nested_structure_violation",
        lambda d: _del(d, "components", 0, "externalReferences", 0, "url"),
    ),
]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_independent_canonical_base_documents_are_valid() -> None:
    assert modelgate_report_schema().validate(valid_modelgate_doc()) == []
    assert sarif_schema().validate(valid_sarif_doc()) == []
    assert cyclonedx_16_schema().validate(valid_cyclonedx_doc()) == []


@pytest.mark.parametrize(
    ("name", "category", "mutate"),
    MODELGATE_MUTATIONS,
    ids=[f"{cat}:{name}" for name, cat, _ in MODELGATE_MUTATIONS],
)
def test_modelgate_json_schema_mutation_matrix(name: str, category: str, mutate: Mutator) -> None:
    doc = copy.deepcopy(valid_modelgate_doc())
    mutate(doc)
    errs = modelgate_report_schema().validate(doc)
    assert errs, f"ModelGate JSON mutation {category}:{name} was unexpectedly accepted"


@pytest.mark.parametrize(
    ("name", "category", "mutate"),
    SARIF_MUTATIONS,
    ids=[f"{cat}:{name}" for name, cat, _ in SARIF_MUTATIONS],
)
def test_sarif_210_schema_mutation_matrix(name: str, category: str, mutate: Mutator) -> None:
    doc = copy.deepcopy(valid_sarif_doc())
    mutate(doc)
    errs = sarif_schema().validate(doc)
    assert errs, f"SARIF 2.1.0 mutation {category}:{name} was unexpectedly accepted"


@pytest.mark.parametrize(
    ("name", "category", "mutate"),
    CYCLONEDX_MUTATIONS,
    ids=[f"{cat}:{name}" for name, cat, _ in CYCLONEDX_MUTATIONS],
)
def test_cyclonedx_16_schema_mutation_matrix(name: str, category: str, mutate: Mutator) -> None:
    doc = copy.deepcopy(valid_cyclonedx_doc())
    mutate(doc)
    errs = cyclonedx_16_schema().validate(doc)
    assert errs, f"CycloneDX 1.6 mutation {category}:{name} was unexpectedly accepted"
