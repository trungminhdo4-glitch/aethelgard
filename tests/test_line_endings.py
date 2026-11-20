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


def _index_crlf_offenders(eol_listing: str) -> list[str]:
    """Return tracked text paths whose *committed* bytes contain CRLF.

    Parses `git ls-files --eol`, where each line is
    ``i/<eol> w/<eol> attr/<attrs>\\t<path>``. The index (``i/``) is what the
    repository ships; the working-tree side (``w/``) depends on the local
    core.autocrlf setting and is therefore not checked here.
    """
    offenders: list[str] = []
    for line in eol_listing.splitlines():
        meta, _, relative = line.partition("\t")
        fields = meta.split()
        if not fields or fields[0] not in ("i/crlf", "i/mixed"):
            continue
        if Path(relative).suffix.lower() in TEXT_SUFFIXES:
            offenders.append(relative)
    return offenders


def test_tracked_text_files_contain_no_crlf() -> None:
    _require_project_checkout()
    offending = _index_crlf_offenders(_git("ls-files", "--eol"))
    assert not offending, (
        "CRLF line endings committed in: " + ", ".join(sorted(offending)) + ". "
        "Check .gitattributes/core.autocrlf: text files must stay LF-only."
    )


def test_index_crlf_check_flags_committed_crlf_only() -> None:
    # Regression: the check used to read worktree bytes, so a Windows checkout
    # with core.autocrlf=true failed on LF-committed files. It must judge the
    # index and ignore w/crlf on LF blobs.
    listing = (
        "i/crlf w/lf   attr/text=auto eol=lf\tdata/committed_crlf.json\n"
        "i/lf   w/crlf attr/text=auto eol=lf\t.safegit/safegit.policy.json\n"
        "i/mixed w/mixed attr/\tnotes.md\n"
        "i/crlf w/crlf attr/\tpreview.png\n"
        "i/-text w/-text attr/ binary\tdocs/render.pdf\n"
    )
    assert _index_crlf_offenders(listing) == ["data/committed_crlf.json", "notes.md"]


def test_gitattributes_forces_lf_for_hash_pinned_fixtures() -> None:
    _require_project_checkout()
    output = _git("check-attr", "eol", "--", *HASH_PINNED_SAMPLES)
    attributes = dict(line.rsplit(": ", 1) for line in output.splitlines())
    assert attributes == {path + ": eol": "lf" for path in HASH_PINNED_SAMPLES}, output
