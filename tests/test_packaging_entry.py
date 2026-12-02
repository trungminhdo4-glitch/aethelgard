"""Packaging entry points: console script, python -m aethelgard, --version."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from aethelgard import __version__
from aethelgard.cli import main

PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"


def test_console_script_registered() -> None:
    text = PYPROJECT.read_text(encoding="utf-8")
    assert re.search(r'\[project\.scripts\]\s*\n\s*aethelgard\s*=\s*"aethelgard\.cli:main"', text)


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert __version__ in out


def test_module_entry_file_exists() -> None:
    pkg = PYPROJECT.parent / "src" / "aethelgard" / "__main__.py"
    assert pkg.is_file()
    text = pkg.read_text(encoding="utf-8")
    assert "raise SystemExit(main())" in text
