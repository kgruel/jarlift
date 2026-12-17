"""Doc checks only jarlift needs. The family's shared checks are in tests/test_docs.py."""

from __future__ import annotations

import re
from pathlib import Path

import jarlift

ROOT = Path(__file__).parent.parent
API_DOC = (ROOT / "docs" / "api.md").read_text(encoding="utf-8")
NAMING = [
    ROOT / "README.md",
    ROOT / "docs" / "api.md",
    ROOT / "DESIGN.md",
    *sorted((ROOT / "src" / "jarlift").glob("*.py")),
    *sorted(path for path in (ROOT / "tests").glob("*.py") if path.name != "test_docs.py"),
]


def _sections(text: str) -> dict[str, str]:
    """The text under each ``## `Name` `` or ``### `Name` `` heading of docs/api.md, by name, up to the
    next such heading."""
    parts = re.split(r"^#{2,4} `([A-Za-z_][\w.]*)[^\n]*\n", text, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def test_each_error_section_names_its_kind() -> None:
    errors = {
        name: error
        for name in jarlift.__all__
        if isinstance(error := getattr(jarlift, name), type) and issubclass(error, jarlift.JarliftError)
    }
    sections = _sections(API_DOC)
    unstated = [
        f"{name}: {error.kind}"
        for name, error in errors.items()
        if error is not jarlift.JarliftError and f"`kind` is `{error.kind}`" not in sections.get(name, "")
    ]
    assert unstated == [], "each error's section in docs/api.md states its kind as `kind` is `<kind>`"


def _named_files(text: str) -> set[str]:
    return set(re.findall(r"(?:`|\btests/)([A-Za-z0-9_]+\.py)\b", text))


def test_every_python_file_the_text_names_exists() -> None:
    """tests/test_docs.py is left out: it is the family's shared file, and the file names in it are
    sample text for its own pattern tests."""
    present = {p.name for p in (ROOT / "src" / "jarlift").glob("*.py")} | {
        p.name for p in (ROOT / "tests").glob("*.py")
    }
    missing = {
        f"{path.name}: {name}" for path in NAMING for name in _named_files(path.read_text(encoding="utf-8")) - present
    }
    assert missing == set()
