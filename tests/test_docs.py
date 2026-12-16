"""The README documents the whole public API and every error kind."""

from __future__ import annotations

from pathlib import Path

import jarlift

README = (Path(__file__).parent.parent / "README.md").read_text()


def test_the_readme_names_every_public_name() -> None:
    missing = [name for name in jarlift.__all__ if f"`{name}" not in README]
    assert missing == []


def test_the_readme_lists_every_error_kind() -> None:
    errors = [getattr(jarlift, name) for name in jarlift.__all__]
    kinds = {e.kind for e in errors if isinstance(e, type) and issubclass(e, jarlift.JarliftError)}
    kinds.discard("error")
    assert {kind for kind in kinds if f"| `{kind}` |" not in README} == set()
