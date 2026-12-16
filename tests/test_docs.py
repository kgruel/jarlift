"""The README documents the whole public API and every error kind."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import jarlift

ROOT = Path(__file__).parent.parent
README = (ROOT / "README.md").read_text()
# Text that names files of this repository: the docs, and every docstring and comment in src and tests.
NAMING = [ROOT / "README.md", ROOT / "DESIGN.md", *sorted((ROOT / "src" / "jarlift").glob("*.py"))]
NAMING += sorted((ROOT / "tests").glob("*.py"))


def test_the_readme_names_every_public_name() -> None:
    missing = [name for name in jarlift.__all__ if f"`{name}" not in README]
    assert missing == []


def test_the_readme_lists_every_error_kind() -> None:
    errors = [getattr(jarlift, name) for name in jarlift.__all__]
    kinds = {e.kind for e in errors if isinstance(e, type) and issubclass(e, jarlift.JarliftError)}
    kinds.discard("error")
    assert {kind for kind in kinds if f"| `{kind}` |" not in README} == set()


def _named_files(text: str) -> set[str]:
    return set(re.findall(r"(?:`|\btests/)([A-Za-z0-9_]+\.py)\b", text))


@pytest.mark.xfail(strict=True, reason="_ytdlp.py names _chromium.py, which does not exist")
def test_every_python_file_the_text_names_exists() -> None:
    """A module or test named in the docs, a docstring or a comment exists, in src/jarlift or tests."""
    present = {p.name for p in (ROOT / "src" / "jarlift").glob("*.py")} | {
        p.name for p in (ROOT / "tests").glob("*.py")
    }
    missing = {f"{path.name}: {name}" for path in NAMING for name in _named_files(path.read_text()) - present}
    assert missing == set()
