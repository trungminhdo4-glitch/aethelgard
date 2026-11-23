"""PDF pilot benchmark with a PDF generated at test time from a readable recipe.

No binary PDF is versioned: ``tests/fixtures/pdf_pilot/restore_test_recipe.json``
holds the page texts and reference-case overlay, ``tests/pdf_fixture_writer.py``
renders them deterministically, and the dataset is assembled in ``tmp_path`` on top
of the committed ``public-evidence-v1`` benchmark.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import pytest

from aethelgard.public_evidence import (
    ANALYSIS_REPORT_NAME,
    ExecutionContext,
    PublicEvidenceError,
    run_public_evidence_benchmark,
)
from tests.pdf_fixture_writer import MAX_PAGES, PdfFixtureError, build_text_pdf

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RECIPE_PATH = PROJECT_ROOT / "tests" / "fixtures" / "pdf_pilot" / "restore_test_recipe.json"
# Pinned so a change in the writer (or a non-deterministic byte) is caught on every machine.
EXPECTED_PDF_SHA256 = "d6cb1015d4bd894a35e139639210697c5de7e611b77399e7e5dcfedddb08cd6e"

REQUIRED_RECIPE_KEYS = (
    "base_dataset",
    "dataset_id",
    "source_id",
    "pdf_local_path",
    "document_version",
    "used_excerpt_or_pages",
    "pages",
    "case_overrides",
    "added_cases",
    "negative_control",
)


def _context() -> ExecutionContext:
    return ExecutionContext.model_validate(
        {
            "tenant_id": "public-lab",
            "actor_id": "local-operator",
            "role": "operator",
            "offline": True,
            "deterministic": True,
        }
    )


def _read_json(path: Path) -> dict[str, object]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return cast(dict[str, object], payload)


def _write_json(path: Path, payload: Mapping[str, object]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_recipe(payload: object) -> dict[str, object]:
    """Validate a recipe; raise ``ValueError`` on anything malformed."""
    if not isinstance(payload, dict):
        raise ValueError("recipe must be a JSON object")
    missing = [key for key in REQUIRED_RECIPE_KEYS if key not in payload]
    if missing:
        raise ValueError("recipe is missing keys: %s" % ", ".join(missing))
    pages = payload["pages"]
    if not isinstance(pages, list) or not pages:
        raise ValueError("recipe pages must be a non-empty list")
    page_count = len(pages)
    cases = [*cast(dict[str, dict[str, object]], payload["case_overrides"]).values()]
    cases += cast(list[dict[str, object]], payload["added_cases"])
    for case in cases:
        page = case.get("expected_page")
        if not isinstance(page, int) or isinstance(page, bool) or not 1 <= page <= page_count:
            raise ValueError("expected_page out of range: %r" % (page,))
        text = case.get("expected_text")
        if not isinstance(text, str) or text not in pages[page - 1]:
            raise ValueError("expected_text %r not on page %d" % (text, page))
    negative = cast(dict[str, object], payload["negative_control"])
    wrong_page = negative.get("expected_page")
    if not isinstance(wrong_page, int) or not 1 <= wrong_page <= page_count:
        raise ValueError("negative_control expected_page out of range: %r" % (wrong_page,))
    return cast(dict[str, object], payload)


def _recipe() -> dict[str, object]:
    return load_recipe(json.loads(RECIPE_PATH.read_text(encoding="utf-8")))


def build_pilot_dataset(dest: Path, recipe: Mapping[str, object], *, negative: bool) -> bytes:
    """Assemble the PDF pilot dataset in ``dest``; return the generated PDF bytes."""
    shutil.copytree(PROJECT_ROOT / cast(str, recipe["base_dataset"]), dest)
    pdf_bytes = build_text_pdf(cast(list[str], recipe["pages"]))
    pdf_rel = cast(str, recipe["pdf_local_path"])
    (dest / pdf_rel).write_bytes(pdf_bytes)
    _update_source(
        dest,
        cast(str, recipe["source_id"]),
        {
            "document_version": cast(str, recipe["document_version"]),
            "file_type": "pdf",
            "local_path": pdf_rel,
            "sha256": hashlib.sha256(pdf_bytes).hexdigest(),
            "used_excerpt_or_pages": cast(str, recipe["used_excerpt_or_pages"]),
        },
        dataset_id=cast(str, recipe["dataset_id"]),
    )

    cases_path = dest / "expected" / "cases.json"
    cases_doc = _read_json(cases_path)
    cases = cast(list[dict[str, object]], cases_doc["cases"])
    overrides = cast(dict[str, dict[str, object]], recipe["case_overrides"])
    for case in cases:
        case.update(overrides.get(cast(str, case["case_id"]), {}))
    cases.extend(dict(case) for case in cast(list[dict[str, object]], recipe["added_cases"]))
    if negative:
        control = cast(dict[str, object], recipe["negative_control"])
        target = next(case for case in cases if case["case_id"] == control["case_id"])
        target["expected_page"] = control["expected_page"]
    _write_json(cases_path, cases_doc)
    return pdf_bytes


def _update_source(
    dest: Path, source_id: str, updates: Mapping[str, str], *, dataset_id: str | None = None
) -> None:
    """Apply the same source metadata to manifest.json and source_register.csv."""
    manifest_path = dest / "manifest.json"
    manifest = _read_json(manifest_path)
    if dataset_id is not None:
        manifest["dataset_id"] = dataset_id
    for source in cast(list[dict[str, object]], manifest["sources"]):
        if source.get("source_id") == source_id:
            source.update(updates)
    _write_json(manifest_path, manifest)

    register = dest / "licenses" / "source_register.csv"
    with register.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        fieldnames = list(reader.fieldnames or ())
        rows = [dict(row) for row in reader]
    for row in rows:
        if row.get("source_id") == source_id:
            row.update(updates)
    with register.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _parse_structure(data: bytes) -> dict[str, object]:
    """Minimal independent structure check (no pypdf): header, xref, trailer, pages."""
    assert data.startswith(b"%PDF-1.4\n")
    assert data.endswith(b"%%EOF\n")
    startxref = int(re.findall(rb"startxref\n(\d+)\n%%EOF\n$", data)[0])
    assert data[startxref:].startswith(b"xref\n")
    header = re.match(rb"xref\n0 (\d+)\n", data[startxref:])
    assert header is not None
    size = int(header.group(1))
    table_start = startxref + header.end()
    entries = [data[table_start + 20 * i : table_start + 20 * (i + 1)] for i in range(size)]
    assert entries[0] == b"0000000000 65535 f \n"
    for obj_id, entry in enumerate(entries[1:], start=1):
        assert re.fullmatch(rb"\d{10} 00000 n \n", entry), entry
        offset = int(entry[:10])
        assert data[offset:].startswith(b"%d 0 obj\n" % obj_id)
    trailer = data[table_start + 20 * size :]
    assert trailer.startswith(b"trailer\n<< /Size %d /Root 1 0 R >>\n" % size)
    count = re.search(rb"/Type /Pages /Kids \[[^\]]*\] /Count (\d+)", data)
    assert count is not None
    return {
        "objects": size - 1,
        "page_count": int(count.group(1)),
        "page_objects": len(re.findall(rb"/Type /Page\b(?!s)", data)),
    }


def _restore_findings(output: Path) -> list[dict[str, object]]:
    analysis = _read_json(output / ANALYSIS_REPORT_NAME)
    return [
        item
        for item in cast(list[dict[str, object]], analysis["findings"])
        if item.get("source_id") == "lab-restore-test"
    ]


def test_generated_pdf_is_byte_identical_across_generations(tmp_path: Path) -> None:
    pages = cast(list[str], _recipe()["pages"])
    first, second = tmp_path / "a.pdf", tmp_path / "b.pdf"
    first.write_bytes(build_text_pdf(pages))
    second.write_bytes(build_text_pdf(list(pages)))
    first_hash = hashlib.sha256(first.read_bytes()).hexdigest()
    assert first_hash == hashlib.sha256(second.read_bytes()).hexdigest()
    assert first_hash == EXPECTED_PDF_SHA256


def test_generated_pdf_has_valid_structure_and_three_pages() -> None:
    data = build_text_pdf(cast(list[str], _recipe()["pages"]))
    structure = _parse_structure(data)
    assert structure["page_count"] == 3
    assert structure["page_objects"] == 3
    # Catalog, Pages, Font + 3 Page objects + 2 content streams (page 2 is blank).
    assert structure["objects"] == 8
    assert data.isascii()


def test_generated_pdf_page_text_maps_to_pages_one_and_three(tmp_path: Path) -> None:
    import pypdf

    from aethelgard.document_ingest import parse_pdf_document_pages

    recipe = _recipe()
    pdf_path = tmp_path / "restore.pdf"
    pdf_path.write_bytes(build_text_pdf(cast(list[str], recipe["pages"])))

    reader = pypdf.PdfReader(pdf_path, strict=True)
    assert len(reader.pages) == 3
    assert reader.pages[1].extract_text().strip() == ""

    # Ingest skips the blank page but keeps the original 1-based page numbers.
    pages = dict(parse_pdf_document_pages(pdf_path))
    assert sorted(pages) == [1, 3]
    assert "Primary site record" in pages[1]
    assert "Recovery test record" in pages[3]


def test_pdf_pilot_benchmark_passes_with_page_accuracy_two_of_two(tmp_path: Path) -> None:
    dataset = tmp_path / "dataset"
    build_pilot_dataset(dataset, _recipe(), negative=False)
    assert len(cast(list[object], _read_json(dataset / "expected" / "cases.json")["cases"])) == 21

    output = tmp_path / "out"
    report = run_public_evidence_benchmark(dataset, output, _context())

    findings = _restore_findings(output)
    assert sorted(cast(int, item["page"]) for item in findings) == [1, 3]
    assert all(item["locator_basis"] == "pdf_page_text" for item in findings)
    metrics = cast(Mapping[str, object], report["metrics"])
    assert metrics["page_accuracy"] == {"numerator": 2, "denominator": 2, "value": 1.0}
    assert report["passed"] is True


def test_pdf_pilot_wrong_reference_page_fails_as_expected(tmp_path: Path) -> None:
    recipe = _recipe()
    positive_pdf = build_pilot_dataset(tmp_path / "positive", recipe, negative=False)
    negative_pdf = build_pilot_dataset(tmp_path / "negative", recipe, negative=True)
    assert negative_pdf == positive_pdf

    report = run_public_evidence_benchmark(tmp_path / "negative", tmp_path / "out", _context())

    metrics = cast(Mapping[str, object], report["metrics"])
    assert metrics["page_accuracy"] == {"numerator": 1, "denominator": 2, "value": 0.5}
    assert report["passed"] is False


@pytest.mark.parametrize(
    ("pages", "message"),
    (
        ([], "at least one page"),
        ("Restore test", "sequence of strings"),
        (b"Restore test", "sequence of strings"),
        (None, "sequence of strings"),
        (["ok", 3], "page 2 is not a string"),
        (["Wiederherstellung geprüft"], "unsupported character U\\+00FC"),
        (["line one\nline two"], "unsupported character U\\+000A"),
        (["x" * 2001], "exceeds 2000 characters"),
        ([""] * (MAX_PAGES + 1), "too many pages"),
    ),
)
def test_writer_rejects_malformed_page_input(pages: object, message: str) -> None:
    with pytest.raises(PdfFixtureError, match=message):
        build_text_pdf(pages)  # type: ignore[arg-type]


def test_writer_escapes_pdf_string_delimiters() -> None:
    data = build_text_pdf(["Restore (test) \\ ok"])
    assert b"(Restore \\(test\\) \\\\ ok) Tj" in data
    assert _parse_structure(data)["page_count"] == 1


@pytest.mark.parametrize(
    ("mutate", "message"),
    (
        (lambda r: r.pop("pages"), "missing keys: pages"),
        (lambda r: r.update(pages=[]), "non-empty list"),
        (lambda r: r["added_cases"][0].update(expected_page=4), "out of range"),
        (lambda r: r["added_cases"][0].update(expected_page=True), "out of range"),
        (lambda r: r["case_overrides"]["PEV-004"].update(expected_page=3), "not on page 3"),
        (lambda r: r["negative_control"].update(expected_page=0), "negative_control"),
    ),
)
def test_recipe_validation_rejects_malformed_recipes(mutate: object, message: str) -> None:
    recipe = json.loads(RECIPE_PATH.read_text(encoding="utf-8"))
    mutate(recipe)  # type: ignore[operator]
    with pytest.raises(ValueError, match=message):
        load_recipe(recipe)
    with pytest.raises(ValueError, match="JSON object"):
        load_recipe([recipe])


@pytest.mark.parametrize("damage", ("truncate", "garbage"))
def test_benchmark_blocks_corrupted_generated_pdf(tmp_path: Path, damage: str) -> None:
    recipe = _recipe()
    dataset = tmp_path / "dataset"
    pdf_bytes = build_pilot_dataset(dataset, recipe, negative=False)
    broken = pdf_bytes[: len(pdf_bytes) // 3] if damage == "truncate" else b"not a pdf at all\n"
    (dataset / cast(str, recipe["pdf_local_path"])).write_bytes(broken)

    # Unchanged manifest hash: the tampered file must be blocked before parsing.
    with pytest.raises(PublicEvidenceError, match="hash"):
        run_public_evidence_benchmark(dataset, tmp_path / "out-hash", _context())

    # Hash re-registered for the broken bytes: the parser itself must fail closed.
    _update_source(dataset, "lab-restore-test", {"sha256": hashlib.sha256(broken).hexdigest()})
    with pytest.raises(PublicEvidenceError):
        run_public_evidence_benchmark(dataset, tmp_path / "out-parse", _context())
