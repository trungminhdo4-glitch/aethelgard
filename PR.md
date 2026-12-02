# PR draft: packaging entry point + `python -m aethelgard` + `--version`

**Branch:** `agent/aethelgard-packaging-entry`
**Status:** committed locally; **not pushed** (policy: `git push` blocked; no merge; `main` is diverged)

## Summary
No behavior change. Adds a proper packaging entry surface.

## Changes
- `pyproject.toml`: `[project.scripts] aethelgard = "aethelgard.cli:main"` (`main()->int`; setuptools wraps `sys.exit(main())`).
- new `src/aethelgard/__main__.py`: `python -m aethelgard ...` → `raise SystemExit(main())`.
- `cli.py`: root `--version` (`argparse action="version"`, prints `aethelgard.__version__` = `0.1.0`); `from aethelgard import __version__`.
- `python -m aethelgard.cli ...` unchanged; `main(argv)` signature unchanged; no new dependency; `KNOWN_COMMANDS` untouched; strict mypy/ruff respected.
- new `tests/test_packaging_entry.py` (console-script registration; `--version` SystemExit 0 + version; `__main__.py` presence + body).

## Verification
`pytest -q` → **494 passed +1 skipped +17 subtests** (baseline 491 +3); `ruff check .` clean; `mypy` strict **107 files** clean; `python -m aethelgard --version`=0.1.0; `python -m aethelgard.cli --version`=0.1.0. (Console-script install not run to avoid mutating user venv; registration is declarative + tested.) `gitleaks protect --staged` clean; `safegit preflight --strict` ALLOW; `git diff --check` clean.

## Non-goals
No CLI behavior change; no `setup.py` change; no generated-artifact edits; no new dep; no push; no weakening strict mypy/ruff.

## How to open the PR (when push is approved)
```sh
git -C <repo> push -u origin agent/aethelgard-packaging-entry
gh -R <owner>/aethelgard pr create --draft --title "aethelgard: packaging entry + python -m + --version" --body-file PR.md
```
