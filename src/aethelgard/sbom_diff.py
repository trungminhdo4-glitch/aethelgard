"""Deterministic release-to-release CycloneDX SBOM comparison.

Compares two AethelGard SBOM inventory JSON files (from ``aethelgard sbom ingest``)
or raw CycloneDX JSON files offline to report added, removed, version-changed,
and license-changed components alongside metadata-gap deltas.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, cast

from aethelgard import __version__
from aethelgard.sbom import (
    SBOM_FINDING_TYPES,
    SBOM_INVENTORY_TYPE,
    SBOM_SCHEMA_VERSION,
    SbomComponent,
    SbomError,
    SbomFindingType,
    build_sbom_inventory,
    sanitize_sbom_field,
)

SBOM_DIFF_SCHEMA: Final[str] = "aethelgard/sbom-diff@1"
SBOM_DIFF_JSON_NAME: Final[str] = "sbom_diff.json"
SBOM_DIFF_MD_NAME: Final[str] = "sbom_diff.md"
SBOM_DIFF_DISCLAIMER: Final[str] = (
    "Offline SBOM metadata comparison only. This is not legal advice, not an audit, "
    "not a certification, not a vulnerability assessment, and not a compliance decision."
)


def load_sbom_inventory(path: Path | str) -> dict[str, object]:
    """Load an AethelGard SBOM inventory JSON or parse a raw CycloneDX JSON file."""
    source_path = Path(path)
    try:
        raw_payload = json.loads(source_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SbomError("could not read SBOM: %s" % (source_path.name or "SBOM")) from exc
    except json.JSONDecodeError as exc:
        raise SbomError("invalid SBOM JSON: %s" % (source_path.name or "SBOM")) from exc

    if not isinstance(raw_payload, Mapping):
        raise SbomError("SBOM must contain a JSON object")

    payload = cast(Mapping[str, object], raw_payload)
    if payload.get("inventory_type") == SBOM_INVENTORY_TYPE:
        return _normalize_inventory_payload(payload, source_path.name)
    return build_sbom_inventory(source_path)


def _normalize_inventory_payload(
    payload: Mapping[str, object],
    fallback_label: str,
) -> dict[str, object]:
    raw_components = payload.get("components")
    if not isinstance(raw_components, Sequence) or isinstance(
        raw_components,
        (str, bytes, bytearray),
    ):
        raise SbomError("SBOM inventory 'components' must be an array")

    components: list[SbomComponent] = []
    for index, item in enumerate(raw_components, start=1):
        if not isinstance(item, Mapping):
            raise SbomError("SBOM inventory component %d must be an object" % index)
        components.append(_normalize_component(cast(Mapping[str, object], item)))

    raw_label = str(payload.get("source_label", "")).strip() or fallback_label or "sbom"
    source_label = sanitize_sbom_field(raw_label, "source label")
    return {
        "schema_version": sanitize_sbom_field(
            str(payload.get("schema_version", SBOM_SCHEMA_VERSION)).strip(),
            "schema version",
        ),
        "inventory_type": SBOM_INVENTORY_TYPE,
        "inventory_id": sanitize_sbom_field(
            str(payload.get("inventory_id", "")).strip(),
            "inventory id",
        ),
        "source_label": source_label,
        "sbom_sha256": sanitize_sbom_field(
            str(payload.get("sbom_sha256", "")).strip(),
            "sbom sha256",
        ),
        "component_count": len(components),
        "components": tuple(components),
        "tool_version": sanitize_sbom_field(
            str(payload.get("tool_version", __version__)).strip(),
            "tool version",
        ),
    }


def _normalize_component(item: Mapping[str, object]) -> SbomComponent:
    raw_licenses = item.get("licenses", ())
    licenses: list[str] = []
    if isinstance(raw_licenses, Sequence) and not isinstance(raw_licenses, (str, bytes, bytearray)):
        for lic in raw_licenses:
            text = str(lic).strip()
            if text:
                licenses.append(sanitize_sbom_field(text, "component license"))

    raw_hashes = item.get("hashes", ())
    hashes: list[dict[str, str]] = []
    if isinstance(raw_hashes, Sequence) and not isinstance(raw_hashes, (str, bytes, bytearray)):
        for entry in raw_hashes:
            if not isinstance(entry, Mapping):
                continue
            alg = sanitize_sbom_field(str(entry.get("alg", "")).strip(), "hash algorithm")
            content = sanitize_sbom_field(str(entry.get("content", "")).strip(), "hash content")
            if alg and content:
                hashes.append({"alg": alg, "content": content})

    return {
        "component_id": sanitize_sbom_field(
            str(item.get("component_id", "")).strip(),
            "component id",
        ),
        "name": sanitize_sbom_field(str(item.get("name", "")).strip(), "component name"),
        "version": sanitize_sbom_field(
            str(item.get("version", "")).strip(),
            "component version",
        ),
        "purl": sanitize_sbom_field(str(item.get("purl", "")).strip(), "component purl"),
        "licenses": tuple(sorted(set(licenses))),
        "hashes": tuple(sorted(hashes, key=lambda h: (h["alg"], h["content"]))),
    }


def _extract_inventory_components(inventory: Mapping[str, object]) -> tuple[SbomComponent, ...]:
    raw_components = inventory.get("components")
    if not isinstance(raw_components, Sequence) or isinstance(
        raw_components,
        (str, bytes, bytearray),
    ):
        raise SbomError("SBOM inventory is missing a valid 'components' sequence")
    result: list[SbomComponent] = []
    for index, item in enumerate(raw_components, start=1):
        if not isinstance(item, Mapping):
            raise SbomError("SBOM inventory component %d must be an object" % index)
        result.append(_normalize_component(cast(Mapping[str, object], item)))
    return tuple(result)


def _versionless_purl(purl: str) -> str:
    """Strip subpath, qualifiers, and @version from a Package URL."""
    base = purl.split("#", 1)[0].split("?", 1)[0].strip()
    if not base:
        return ""
    if "/" in base:
        prefix, last_segment = base.rsplit("/", 1)
        if "@" in last_segment:
            last_segment = last_segment.split("@", 1)[0]
        return f"{prefix}/{last_segment}"
    return base.split("@", 1)[0]


def _logical_package_key(component: SbomComponent) -> str:
    purl_base = _versionless_purl(component["purl"])
    if purl_base:
        return "purl:" + purl_base.casefold()
    return "name:" + component["name"].casefold()


def _duplicate_key(component: SbomComponent) -> str:
    return "\n".join(
        (
            component["name"].casefold(),
            component["version"].casefold(),
            component["purl"].casefold(),
        )
    )


def _component_sort_key(component: SbomComponent) -> tuple[str, str, str, str]:
    return (
        component["name"].casefold(),
        component["version"].casefold(),
        component["purl"].casefold(),
        component["component_id"],
    )


def _match_components(
    base_components: Sequence[SbomComponent],
    current_components: Sequence[SbomComponent],
) -> tuple[
    list[tuple[SbomComponent, SbomComponent]],
    list[SbomComponent],
    list[SbomComponent],
]:
    """Deterministically pair base and current components across releases."""
    base_groups: dict[str, list[SbomComponent]] = {}
    curr_groups: dict[str, list[SbomComponent]] = {}
    for comp in base_components:
        base_groups.setdefault(_logical_package_key(comp), []).append(comp)
    for comp in current_components:
        curr_groups.setdefault(_logical_package_key(comp), []).append(comp)

    matched: list[tuple[SbomComponent, SbomComponent]] = []
    unmatched_base: list[SbomComponent] = []
    unmatched_curr: list[SbomComponent] = []

    for key in sorted(set(base_groups) | set(curr_groups)):
        b_list = sorted(base_groups.get(key, ()), key=_component_sort_key)
        c_list = sorted(curr_groups.get(key, ()), key=_component_sort_key)
        pairs, rem_b, rem_c = _pair_group(b_list, c_list)
        matched.extend(pairs)
        unmatched_base.extend(rem_b)
        unmatched_curr.extend(rem_c)

    extra_pairs, removed, added = _reconcile_by_name(unmatched_base, unmatched_curr)
    matched.extend(extra_pairs)
    matched.sort(key=lambda pair: (_component_sort_key(pair[1]), _component_sort_key(pair[0])))
    removed.sort(key=_component_sort_key)
    added.sort(key=_component_sort_key)
    return matched, removed, added


def _pair_group(
    base_items: list[SbomComponent],
    curr_items: list[SbomComponent],
) -> tuple[
    list[tuple[SbomComponent, SbomComponent]],
    list[SbomComponent],
    list[SbomComponent],
]:
    matched: list[tuple[SbomComponent, SbomComponent]] = []
    used_base: set[int] = set()
    used_curr: set[int] = set()

    # Pass 1: exact (version, purl) matches
    for b_idx, b_comp in enumerate(base_items):
        for c_idx, c_comp in enumerate(curr_items):
            if c_idx in used_curr:
                continue
            if b_comp["version"] == c_comp["version"] and b_comp["purl"] == c_comp["purl"]:
                matched.append((b_comp, c_comp))
                used_base.add(b_idx)
                used_curr.add(c_idx)
                break

    rem_b = [item for idx, item in enumerate(base_items) if idx not in used_base]
    rem_c = [item for idx, item in enumerate(curr_items) if idx not in used_curr]

    # Pass 2: positional pairing of remaining versions of the same logical package
    pair_count = min(len(rem_b), len(rem_c))
    for idx in range(pair_count):
        matched.append((rem_b[idx], rem_c[idx]))

    return matched, rem_b[pair_count:], rem_c[pair_count:]


def _reconcile_by_name(
    unmatched_base: list[SbomComponent],
    unmatched_curr: list[SbomComponent],
) -> tuple[
    list[tuple[SbomComponent, SbomComponent]],
    list[SbomComponent],
    list[SbomComponent],
]:
    """Pair unambiguous 1-to-1 name matches when purl was added or dropped.

    Only pairs where exactly one side carries a purl are eligible. When both
    sides carry a purl, the purls already decided the identity: a different
    versionless purl (``pkg:npm/debug`` vs ``pkg:pypi/debug``) is a different
    package and must surface as removed + added, never as a version change.
    Purls are compared as written (casefolded, no percent-decoding or
    ecosystem-specific name normalisation), so a respelled purl of the same
    package (``foo_bar`` vs ``foo-bar``) is also reported as removed + added:
    the conservative direction for a supply-chain report.
    """
    base_by_name: dict[str, list[int]] = {}
    curr_by_name: dict[str, list[int]] = {}
    for idx, comp in enumerate(unmatched_base):
        name_key = comp["name"].casefold()
        if name_key:
            base_by_name.setdefault(name_key, []).append(idx)
    for idx, comp in enumerate(unmatched_curr):
        name_key = comp["name"].casefold()
        if name_key:
            curr_by_name.setdefault(name_key, []).append(idx)
    # Ambiguity is judged on all same-name candidates before filtering, so a
    # purl-less entry is never paired while a purl-carrying twin competes for it.

    paired_b: set[int] = set()
    paired_c: set[int] = set()
    pairs: list[tuple[SbomComponent, SbomComponent]] = []
    for name_key in sorted(set(base_by_name) & set(curr_by_name)):
        b_indices = base_by_name[name_key]
        c_indices = curr_by_name[name_key]
        if len(b_indices) == 1 and len(c_indices) == 1:
            b_idx = b_indices[0]
            c_idx = c_indices[0]
            if bool(unmatched_base[b_idx]["purl"]) == bool(unmatched_curr[c_idx]["purl"]):
                continue
            pairs.append((unmatched_base[b_idx], unmatched_curr[c_idx]))
            paired_b.add(b_idx)
            paired_c.add(c_idx)

    removed = [comp for idx, comp in enumerate(unmatched_base) if idx not in paired_b]
    added = [comp for idx, comp in enumerate(unmatched_curr) if idx not in paired_c]
    return pairs, removed, added


def _component_gap_types(component: SbomComponent) -> set[SbomFindingType]:
    gaps: set[SbomFindingType] = set()
    if not component["version"]:
        gaps.add("missing_version")
    if not component["licenses"]:
        gaps.add("missing_license")
    if not component["hashes"]:
        gaps.add("missing_checksum")
    if not component["purl"]:
        gaps.add("unknown_package_id")
    return gaps


def _count_all_gaps(components: Sequence[SbomComponent]) -> dict[SbomFindingType, int]:
    counts: Counter[SbomFindingType] = Counter()
    dup_counts = Counter(_duplicate_key(comp) for comp in components)
    dup_keys = {key for key, count in dup_counts.items() if count > 1}
    for comp in components:
        for gap_type in _component_gap_types(comp):
            counts[gap_type] += 1
        if _duplicate_key(comp) in dup_keys:
            counts["duplicate_component"] += 1
    return {gap_type: counts.get(gap_type, 0) for gap_type in SBOM_FINDING_TYPES}


def _gap_entry(
    component: SbomComponent,
    gap_type: SbomFindingType,
    source: str,
) -> dict[str, str]:
    return {
        "component_name": component["name"],
        "component_version": component["version"],
        "purl": component["purl"],
        "gap_type": gap_type,
        "source": source,
    }


def _compute_gap_deltas(
    base_components: Sequence[SbomComponent],
    current_components: Sequence[SbomComponent],
    matched: Sequence[tuple[SbomComponent, SbomComponent]],
    removed: Sequence[SbomComponent],
    added: Sequence[SbomComponent],
) -> dict[str, object]:
    base_counts = _count_all_gaps(base_components)
    curr_counts = _count_all_gaps(current_components)
    counts_delta: dict[str, dict[str, int]] = {
        gap_type: {
            "base": base_counts[gap_type],
            "current": curr_counts[gap_type],
            "delta": curr_counts[gap_type] - base_counts[gap_type],
        }
        for gap_type in SBOM_FINDING_TYPES
    }

    new_gaps: list[dict[str, str]] = []
    resolved_gaps: list[dict[str, str]] = []

    for base_comp, curr_comp in matched:
        base_gaps = _component_gap_types(base_comp)
        curr_gaps = _component_gap_types(curr_comp)
        for gap_type in sorted(curr_gaps - base_gaps):
            new_gaps.append(_gap_entry(curr_comp, gap_type, "existing_component"))
        for gap_type in sorted(base_gaps - curr_gaps):
            resolved_gaps.append(_gap_entry(base_comp, gap_type, "existing_component"))

    for comp in added:
        for gap_type in sorted(_component_gap_types(comp)):
            new_gaps.append(_gap_entry(comp, gap_type, "added_component"))

    for comp in removed:
        for gap_type in sorted(_component_gap_types(comp)):
            resolved_gaps.append(_gap_entry(comp, gap_type, "removed_component"))

    _append_duplicate_gap_deltas(base_components, current_components, new_gaps, resolved_gaps)

    new_gaps.sort(key=_gap_sort_key)
    resolved_gaps.sort(key=_gap_sort_key)

    total_base = sum(base_counts.values())
    total_curr = sum(curr_counts.values())
    return {
        "counts": counts_delta,
        "total_base": total_base,
        "total_current": total_curr,
        "total_delta": total_curr - total_base,
        "new_gaps": new_gaps,
        "resolved_gaps": resolved_gaps,
    }


def _gap_sort_key(entry: Mapping[str, str]) -> tuple[str, str, str, str]:
    return (
        entry["gap_type"],
        entry["component_name"].casefold(),
        entry["component_version"].casefold(),
        entry["source"],
    )


def _append_duplicate_gap_deltas(
    base_components: Sequence[SbomComponent],
    current_components: Sequence[SbomComponent],
    new_gaps: list[dict[str, str]],
    resolved_gaps: list[dict[str, str]],
) -> None:
    base_dup_counts = Counter(_duplicate_key(comp) for comp in base_components)
    curr_dup_counts = Counter(_duplicate_key(comp) for comp in current_components)
    base_dup_keys = {key for key, count in base_dup_counts.items() if count > 1}
    curr_dup_keys = {key for key, count in curr_dup_counts.items() if count > 1}

    curr_by_key = {_duplicate_key(comp): comp for comp in current_components}
    base_by_key = {_duplicate_key(comp): comp for comp in base_components}

    for key in sorted(curr_dup_keys - base_dup_keys):
        new_gaps.append(_gap_entry(curr_by_key[key], "duplicate_component", "duplicate_entry"))
    for key in sorted(base_dup_keys - curr_dup_keys):
        resolved_gaps.append(_gap_entry(base_by_key[key], "duplicate_component", "duplicate_entry"))


def _serialize_component(component: SbomComponent) -> dict[str, object]:
    return {
        "component_id": component["component_id"],
        "name": component["name"],
        "version": component["version"],
        "purl": component["purl"],
        "licenses": list(component["licenses"]),
    }


def compare_sbom_inventories(
    base_inventory: Mapping[str, object],
    current_inventory: Mapping[str, object],
) -> dict[str, object]:
    """Compare two normalized SBOM inventory dictionaries deterministically."""
    base_components = _extract_inventory_components(base_inventory)
    curr_components = _extract_inventory_components(current_inventory)
    matched, removed, added = _match_components(base_components, curr_components)

    version_changed: list[dict[str, object]] = []
    license_changed: list[dict[str, object]] = []
    checksum_changed: list[dict[str, object]] = []
    unchanged_count = 0
    removed_license_count = 0

    for base_comp, curr_comp in matched:
        ver_diff = base_comp["version"] != curr_comp["version"]
        lic_diff = base_comp["licenses"] != curr_comp["licenses"]
        hash_diff = base_comp["hashes"] != curr_comp["hashes"]
        if ver_diff:
            version_changed.append(
                {
                    "name": curr_comp["name"] or base_comp["name"],
                    "base_component_id": base_comp["component_id"],
                    "current_component_id": curr_comp["component_id"],
                    "base_version": base_comp["version"],
                    "current_version": curr_comp["version"],
                    "base_purl": base_comp["purl"],
                    "current_purl": curr_comp["purl"],
                }
            )
        if lic_diff:
            base_lic_set = set(base_comp["licenses"])
            curr_lic_set = set(curr_comp["licenses"])
            added_licenses = sorted(curr_lic_set - base_lic_set)
            removed_licenses = sorted(base_lic_set - curr_lic_set)
            if removed_licenses:
                removed_license_count += 1
            license_changed.append(
                {
                    "name": curr_comp["name"] or base_comp["name"],
                    "base_component_id": base_comp["component_id"],
                    "current_component_id": curr_comp["component_id"],
                    "base_version": base_comp["version"],
                    "current_version": curr_comp["version"],
                    "purl": curr_comp["purl"] or base_comp["purl"],
                    "base_licenses": list(base_comp["licenses"]),
                    "current_licenses": list(curr_comp["licenses"]),
                    "added_licenses": added_licenses,
                    "removed_licenses": removed_licenses,
                }
            )
        if not ver_diff and hash_diff:
            checksum_changed.append(
                {
                    "name": curr_comp["name"] or base_comp["name"],
                    "version": curr_comp["version"],
                    "purl": curr_comp["purl"] or base_comp["purl"],
                    "base_component_id": base_comp["component_id"],
                    "current_component_id": curr_comp["component_id"],
                    "base_hashes": list(base_comp["hashes"]),
                    "current_hashes": list(curr_comp["hashes"]),
                }
            )
        if (
            not ver_diff
            and not lic_diff
            and base_comp["purl"] == curr_comp["purl"]
            and not hash_diff
        ):
            unchanged_count += 1

    metadata_gaps = _compute_gap_deltas(
        base_components,
        curr_components,
        matched,
        removed,
        added,
    )
    new_gaps = cast(list[dict[str, str]], metadata_gaps["new_gaps"])
    resolved_gaps = cast(list[dict[str, str]], metadata_gaps["resolved_gaps"])

    return {
        "schema": SBOM_DIFF_SCHEMA,
        "schema_version": SBOM_SCHEMA_VERSION,
        "tool_version": __version__,
        "disclaimer": SBOM_DIFF_DISCLAIMER,
        "base": {
            "inventory_id": str(base_inventory.get("inventory_id", "")),
            "source_label": str(base_inventory.get("source_label", "")),
            "sbom_sha256": str(base_inventory.get("sbom_sha256", "")),
            "component_count": len(base_components),
        },
        "current": {
            "inventory_id": str(current_inventory.get("inventory_id", "")),
            "source_label": str(current_inventory.get("source_label", "")),
            "sbom_sha256": str(current_inventory.get("sbom_sha256", "")),
            "component_count": len(curr_components),
        },
        "summary": {
            "base_component_count": len(base_components),
            "current_component_count": len(curr_components),
            "component_count_delta": len(curr_components) - len(base_components),
            "added_count": len(added),
            "removed_count": len(removed),
            "version_changed_count": len(version_changed),
            "license_changed_count": len(license_changed),
            "checksum_changed_count": len(checksum_changed),
            "unchanged_count": unchanged_count,
            "removed_license_count": removed_license_count,
            "has_removed_licenses": removed_license_count > 0,
            "has_checksum_changes": len(checksum_changed) > 0,
            "new_gap_count": len(new_gaps),
            "resolved_gap_count": len(resolved_gaps),
            "has_new_gaps": len(new_gaps) > 0,
        },
        "added": [_serialize_component(comp) for comp in added],
        "removed": [_serialize_component(comp) for comp in removed],
        "version_changed": version_changed,
        "license_changed": license_changed,
        "checksum_changed": checksum_changed,
        "metadata_gaps": metadata_gaps,
    }


def _format_licenses(licenses: object) -> str:
    if isinstance(licenses, Sequence) and not isinstance(licenses, (str, bytes, bytearray)):
        items = [str(item) for item in licenses if str(item).strip()]
        if items:
            return ", ".join(items)
    return "(none)"


def _format_value(value: object) -> str:
    text = str(value).strip()
    return f"`{text}`" if text else "(missing)"


def render_sbom_diff_markdown(diff: Mapping[str, object]) -> str:
    """Render a deterministic human-readable Markdown SBOM diff report."""
    base_meta = cast(Mapping[str, object], diff["base"])
    curr_meta = cast(Mapping[str, object], diff["current"])
    summary = cast(Mapping[str, object], diff["summary"])
    disclaimer = str(diff.get("disclaimer", SBOM_DIFF_DISCLAIMER))

    lines: list[str] = [
        "# AethelGard SBOM Release Diff Report",
        "",
        f"> **Disclaimer:** {disclaimer}",
        "",
        f"- Base SBOM: `{base_meta.get('source_label', '')}` "
        f"(`{summary['base_component_count']}` components)",
        f"- Current SBOM: `{curr_meta.get('source_label', '')}` "
        f"(`{summary['current_component_count']}` components, "
        f"delta `{int(cast(int, summary['component_count_delta'])):+d}`)",
        f"- Added: `{summary['added_count']}` | Removed: `{summary['removed_count']}` | "
        f"Version changed: `{summary['version_changed_count']}` | "
        f"License changed: `{summary['license_changed_count']}` | "
        f"Checksum changed (same version): `{summary.get('checksum_changed_count', 0)}` | "
        f"Unchanged: `{summary['unchanged_count']}`",
        f"- New metadata gaps: `{summary['new_gap_count']}` | "
        f"Resolved metadata gaps: `{summary['resolved_gap_count']}` | "
        f"Components with removed licenses: `{summary['removed_license_count']}`",
        "",
    ]

    _append_component_section(
        lines,
        "Added Components",
        cast(Sequence[Mapping[str, object]], diff.get("added", ())),
    )
    _append_component_section(
        lines,
        "Removed Components",
        cast(Sequence[Mapping[str, object]], diff.get("removed", ())),
    )
    _append_version_section(
        lines,
        cast(Sequence[Mapping[str, object]], diff.get("version_changed", ())),
    )
    _append_license_section(
        lines,
        cast(Sequence[Mapping[str, object]], diff.get("license_changed", ())),
    )
    _append_checksum_section(
        lines,
        cast(Sequence[Mapping[str, object]], diff.get("checksum_changed", ())),
    )
    _append_gap_section(
        lines,
        cast(Mapping[str, object], diff.get("metadata_gaps", {})),
    )

    return "\n".join(lines)


def _append_component_section(
    lines: list[str],
    heading: str,
    items: Sequence[Mapping[str, object]],
) -> None:
    lines.extend((f"## {heading}", ""))
    if not items:
        lines.extend(("None.", ""))
        return
    lines.extend(
        (
            "| Component | Version | PURL | Licenses |",
            "| --- | --- | --- | --- |",
        )
    )
    for item in items:
        lines.append(
            f"| `{item.get('name', '')}` | {_format_value(item.get('version', ''))} "
            f"| {_format_value(item.get('purl', ''))} "
            f"| {_format_licenses(item.get('licenses', ()))} |"
        )
    lines.append("")


def _append_version_section(
    lines: list[str],
    items: Sequence[Mapping[str, object]],
) -> None:
    lines.extend(("## Version Changes", ""))
    if not items:
        lines.extend(("None.", ""))
        return
    lines.extend(
        (
            "| Component | Base Version -> Current Version | Current PURL |",
            "| --- | --- | --- |",
        )
    )
    for item in items:
        lines.append(
            f"| `{item.get('name', '')}` "
            f"| {_format_value(item.get('base_version', ''))} -> "
            f"{_format_value(item.get('current_version', ''))} "
            f"| {_format_value(item.get('current_purl', ''))} |"
        )
    lines.append("")


def _append_license_section(
    lines: list[str],
    items: Sequence[Mapping[str, object]],
) -> None:
    lines.extend(("## License Changes", ""))
    if not items:
        lines.extend(("None.", ""))
        return
    lines.extend(
        (
            "| Component | Base Licenses -> Current Licenses | Removed Licenses |",
            "| --- | --- | --- |",
        )
    )
    for item in items:
        lines.append(
            f"| `{item.get('name', '')}` "
            f"| {_format_licenses(item.get('base_licenses', ()))} -> "
            f"{_format_licenses(item.get('current_licenses', ()))} "
            f"| {_format_licenses(item.get('removed_licenses', ()))} |"
        )
    lines.append("")


def _format_hashes(hashes: object) -> str:
    if isinstance(hashes, Sequence) and not isinstance(hashes, (str, bytes, bytearray)):
        parts: list[str] = []
        for entry in hashes:
            if isinstance(entry, Mapping):
                alg = str(entry.get("alg", "")).strip()
                content = str(entry.get("content", "")).strip()
                if alg and content:
                    short = content[:16] + "..." if len(content) > 16 else content
                    parts.append(f"`{alg}:{short}`")
        if parts:
            return ", ".join(parts)
    return "(none)"


def _append_checksum_section(
    lines: list[str],
    items: Sequence[Mapping[str, object]],
) -> None:
    lines.extend(("## Checksum Changes (Same Version)", ""))
    if not items:
        lines.extend(("None.", ""))
        return
    lines.extend(
        (
            "| Component | Version | Base Hashes -> Current Hashes |",
            "| --- | --- | --- |",
        )
    )
    for item in items:
        lines.append(
            f"| `{item.get('name', '')}` "
            f"| {_format_value(item.get('version', ''))} "
            f"| {_format_hashes(item.get('base_hashes', ()))} -> "
            f"{_format_hashes(item.get('current_hashes', ()))} |"
        )
    lines.append("")


def _append_gap_section(
    lines: list[str],
    metadata_gaps: Mapping[str, object],
) -> None:
    lines.extend(("## Metadata Gap Deltas", ""))
    counts = cast(Mapping[str, Mapping[str, int]], metadata_gaps.get("counts", {}))
    if counts:
        lines.extend(
            (
                "| Gap Type | Base | Current | Delta |",
                "| --- | --- | --- | --- |",
            )
        )
        for gap_type in sorted(counts):
            entry = counts[gap_type]
            lines.append(
                f"| `{gap_type}` | `{entry['base']}` | `{entry['current']}` "
                f"| `{entry['delta']:+d}` |"
            )
        lines.append("")

    new_gaps = cast(Sequence[Mapping[str, str]], metadata_gaps.get("new_gaps", ()))
    lines.extend(("### Newly Introduced Gaps", ""))
    if not new_gaps:
        lines.extend(("None.", ""))
    else:
        lines.extend(
            (
                "| Gap Type | Component | Version | Source |",
                "| --- | --- | --- | --- |",
            )
        )
        for gap in new_gaps:
            lines.append(
                f"| `{gap['gap_type']}` | `{gap['component_name']}` "
                f"| {_format_value(gap['component_version'])} | `{gap['source']}` |"
            )
        lines.append("")

    resolved_gaps = cast(Sequence[Mapping[str, str]], metadata_gaps.get("resolved_gaps", ()))
    lines.extend(("### Resolved Gaps", ""))
    if not resolved_gaps:
        lines.extend(("None.", ""))
    else:
        lines.extend(
            (
                "| Gap Type | Component | Version | Source |",
                "| --- | --- | --- | --- |",
            )
        )
        for gap in resolved_gaps:
            lines.append(
                f"| `{gap['gap_type']}` | `{gap['component_name']}` "
                f"| {_format_value(gap['component_version'])} | `{gap['source']}` |"
            )
        lines.append("")


def run_sbom_diff(
    base_path: Path | str,
    current_path: Path | str,
    out_dir: Path | str | None = None,
) -> dict[str, object]:
    """Load two SBOM files or inventories, compute their delta, and optionally write outputs."""
    base_inventory = load_sbom_inventory(base_path)
    current_inventory = load_sbom_inventory(current_path)
    diff = compare_sbom_inventories(base_inventory, current_inventory)
    if out_dir is not None:
        out_path = Path(out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / SBOM_DIFF_JSON_NAME).write_text(
            json.dumps(diff, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (out_path / SBOM_DIFF_MD_NAME).write_text(
            render_sbom_diff_markdown(diff),
            encoding="utf-8",
        )
    return diff
