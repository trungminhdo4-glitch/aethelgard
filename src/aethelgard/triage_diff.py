"""Deterministic delta comparison between two AethelGard triage runs.

Compares a baseline and current ``evidence_report.json`` to highlight improved,
regressed, and unchanged NIS-2 Article 21(2) control coverage topics, document
and evidence count shifts, and category-level changes. Local-only, offline,
strictly metadata/report-driven (no external calls, no legal/certification claims).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from aethelgard.nis2_controls import COVERAGE_MISSING, COVERAGE_REVIEW, COVERAGE_STRONG

DIFF_JSON_NAME: Final[str] = "triage_diff.json"
DIFF_MD_NAME: Final[str] = "triage_diff.md"

_STATUS_RANK: Final[dict[str, int]] = {
    COVERAGE_MISSING: 0,
    COVERAGE_REVIEW: 1,
    COVERAGE_STRONG: 2,
}


def _as_int(value: object) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    return 0


def _index_controls(report: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    coverage = report.get("control_coverage")
    if not isinstance(coverage, Mapping):
        raise ValueError("Report is missing a valid 'control_coverage' object.")
    controls = coverage.get("controls")
    if not isinstance(controls, Sequence) or isinstance(controls, (str, bytes)):
        raise ValueError("Report 'control_coverage.controls' must be a list.")
    indexed: dict[str, Mapping[str, Any]] = {}
    for item in controls:
        if not isinstance(item, Mapping):
            continue
        control_id = str(item.get("control_id", "")).strip()
        if control_id:
            indexed[control_id] = item
    return indexed


def _category_counts(report: Mapping[str, Any]) -> dict[str, int]:
    raw = report.get("categories")
    if not isinstance(raw, Mapping):
        return {}
    return {str(k): _as_int(v) for k, v in raw.items()}


def compare_triage_reports(
    base_report: Mapping[str, Any],
    current_report: Mapping[str, Any],
) -> dict[str, Any]:
    """Compare baseline and current triage report dictionaries deterministically."""
    base_controls = _index_controls(base_report)
    curr_controls = _index_controls(current_report)
    all_ids = sorted(set(base_controls) | set(curr_controls))

    improved: list[dict[str, Any]] = []
    regressed: list[dict[str, Any]] = []
    unchanged: list[dict[str, Any]] = []

    for cid in all_ids:
        b = base_controls.get(cid, {})
        c = curr_controls.get(cid, {})
        b_status = str(b.get("status", COVERAGE_MISSING))
        c_status = str(c.get("status", COVERAGE_MISSING))
        b_rank = _STATUS_RANK.get(b_status, -1)
        c_rank = _STATUS_RANK.get(c_status, -1)
        b_ev = _as_int(b.get("evidence_count", 0))
        c_ev = _as_int(c.get("evidence_count", 0))

        article_ref = str(c.get("article_reference") or b.get("article_reference") or "")
        entry: dict[str, Any] = {
            "control_id": cid,
            "article_reference": article_ref,
            "title": str(c.get("title") or b.get("title") or cid),
            "base_status": b_status,
            "current_status": c_status,
            "base_evidence_count": b_ev,
            "current_evidence_count": c_ev,
            "evidence_delta": c_ev - b_ev,
        }
        if c_rank > b_rank:
            entry["direction"] = "improved"
            improved.append(entry)
        elif c_rank < b_rank:
            entry["direction"] = "regressed"
            regressed.append(entry)
        else:
            entry["direction"] = "unchanged"
            unchanged.append(entry)

    base_cats = _category_counts(base_report)
    curr_cats = _category_counts(current_report)
    categories_delta = {
        cat: curr_cats.get(cat, 0) - base_cats.get(cat, 0)
        for cat in sorted(set(base_cats) | set(curr_cats))
        if curr_cats.get(cat, 0) != base_cats.get(cat, 0)
    }

    base_strong = sum(1 for item in base_controls.values() if item.get("status") == COVERAGE_STRONG)
    curr_strong = sum(1 for item in curr_controls.values() if item.get("status") == COVERAGE_STRONG)
    base_missing = sum(
        1 for item in base_controls.values() if item.get("status") == COVERAGE_MISSING
    )
    curr_missing = sum(
        1 for item in curr_controls.values() if item.get("status") == COVERAGE_MISSING
    )

    return {
        "schema": "aethelgard/triage-diff@1",
        "base_run_id": str(base_report.get("run_id", "")),
        "current_run_id": str(current_report.get("run_id", "")),
        "summary": {
            "controls_total": len(all_ids),
            "improved_count": len(improved),
            "regressed_count": len(regressed),
            "unchanged_count": len(unchanged),
            "has_regressions": len(regressed) > 0,
            "strong_controls_base": base_strong,
            "strong_controls_current": curr_strong,
            "strong_controls_delta": curr_strong - base_strong,
            "missing_controls_base": base_missing,
            "missing_controls_current": curr_missing,
            "missing_controls_delta": curr_missing - base_missing,
            "document_count_delta": _as_int(current_report.get("document_count", 0))
            - _as_int(base_report.get("document_count", 0)),
            "evidence_count_delta": _as_int(current_report.get("evidence_count", 0))
            - _as_int(base_report.get("evidence_count", 0)),
        },
        "improved": improved,
        "regressed": regressed,
        "unchanged": unchanged,
        "categories_delta": categories_delta,
    }


def render_triage_diff_markdown(diff: Mapping[str, Any]) -> str:
    """Render a deterministic Markdown delta report."""
    summary = diff["summary"]
    strong_line = (
        f"- Strong controls: `{summary['strong_controls_base']}` -> "
        f"`{summary['strong_controls_current']}` ({summary['strong_controls_delta']:+d})"
    )
    missing_line = (
        f"- Missing controls: `{summary['missing_controls_base']}` -> "
        f"`{summary['missing_controls_current']}` ({summary['missing_controls_delta']:+d})"
    )
    counts_line = (
        f"- Improved controls: `{summary['improved_count']}` | "
        f"Regressed controls: `{summary['regressed_count']}` | "
        f"Unchanged: `{summary['unchanged_count']}`"
    )
    delta_line = (
        f"- Document delta: `{summary['document_count_delta']:+d}` | "
        f"Evidence delta: `{summary['evidence_count_delta']:+d}`"
    )
    lines = [
        "# AethelGard Triage Delta Report",
        "",
        f"- Base run: `{diff.get('base_run_id', '')}`",
        f"- Current run: `{diff.get('current_run_id', '')}`",
        strong_line,
        missing_line,
        counts_line,
        delta_line,
        "",
    ]

    for heading, key in (("Regressed Controls", "regressed"), ("Improved Controls", "improved")):
        items = diff.get(key, [])
        lines.append(f"## {heading}")
        lines.append("")
        if not items:
            lines.append("None.")
            lines.append("")
            continue
        lines.append("| Control | Article | Base -> Current | Evidence Delta |")
        lines.append("| --- | --- | --- | --- |")
        for item in items:
            status_change = f"`{item['base_status']}` -> `{item['current_status']}`"
            lines.append(
                f"| `{item['control_id']}` ({item['title']}) | {item['article_reference']} "
                f"| {status_change} | `{item['evidence_delta']:+d}` |"
            )
        lines.append("")

    cat_delta = diff.get("categories_delta", {})
    if cat_delta:
        lines.append("## Category Deltas")
        lines.append("")
        for cat, delta in cat_delta.items():
            lines.append(f"- `{cat}`: `{delta:+d}`")
        lines.append("")

    return "\n".join(lines)


def _load_report(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in triage report: {path}")
    return data


def run_triage_diff(
    base_path: Path | str,
    current_path: Path | str,
    out_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Load two triage JSON reports, compute their delta, and optionally write outputs."""
    base_report = _load_report(Path(base_path))
    current_report = _load_report(Path(current_path))
    diff = compare_triage_reports(base_report, current_report)
    if out_dir is not None:
        out_path = Path(out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / DIFF_JSON_NAME).write_text(
            json.dumps(diff, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (out_path / DIFF_MD_NAME).write_text(
            render_triage_diff_markdown(diff),
            encoding="utf-8",
        )
    return diff
