"""Regression test: text fixtures must stay LF-only on every OS."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]

TEXT_SUFFIXES: set[str] = {
    ".json",
    ".csv",
    ".md",
    ".txt",
    ".py",
    ".yml",
    ".yaml",
    ".toml",
    ".ps1",
    ".html",
    ".css",
    ".ini",
}

HASH_PINNED_SAMPLES: tuple[str, ...] = (
    "examples/pilot/sbom/cyclonedx_demo.json",
    "benchmarks/public-evidence-v1/manifest.json",
)


def _git(*args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        pytest.skip("git is not available")
    if completed.returncode != 0:
        pytest.skip("not a git checkout")
    return completed.stdout


def _require_project_checkout() -> None:
    toplevel = Path(_git("rev-parse", "--show-toplevel").strip()).resolve()
    if toplevel != PROJECT_ROOT:
        pytest.skip("project is not the root of its git checkout")


def test_tracked_text_files_contain_no_crlf() -> None:
    _require_project_checkout()
    offending: list[str] = []
    for relative in _git("ls-files").splitlines():
        path = PROJECT_ROOT / relative
        if path.suffix.lower() not in TEXT_SUFFIXES or not path.is_file():
            continue
        if b"\r\n" in path.read_bytes():
            offending.append(relative)
    assert not offending, (
        "CRLF line endings found in: " + ", ".join(sorted(offending)) + ". "
        "Check .gitattributes/core.autocrlf: text files must stay LF-only."
    )


def test_gitattributes_forces_lf_for_hash_pinned_fixtures() -> None:
    _require_project_checkout()
    output = _git("check-attr", "eol", "--", *HASH_PINNED_SAMPLES)
    attributes = dict(line.rsplit(": ", 1) for line in output.splitlines())
    assert attributes == {path + ": eol": "lf" for path in HASH_PINNED_SAMPLES}, output
