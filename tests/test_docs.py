"""docs/api.md documents the whole public API and every error kind."""

from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path

import jarlift

ROOT = Path(__file__).parent.parent
README = (ROOT / "docs" / "api.md").read_text()
# Text that names files of this repository: the docs, and every docstring and comment in src and tests.
NAMING = [
    ROOT / "README.md",
    ROOT / "docs" / "api.md",
    ROOT / "DESIGN.md",
    *sorted((ROOT / "src" / "jarlift").glob("*.py")),
]
NAMING += sorted((ROOT / "tests").glob("*.py"))


def test_the_api_doc_names_every_public_name() -> None:
    missing = [name for name in jarlift.__all__ if f"`{name}" not in README]
    assert missing == []


def test_the_api_doc_lists_every_error_kind() -> None:
    errors = [getattr(jarlift, name) for name in jarlift.__all__]
    kinds = {e.kind for e in errors if isinstance(e, type) and issubclass(e, jarlift.JarliftError)}
    kinds.discard("error")
    assert {kind for kind in kinds if f"| `{kind}` |" not in README} == set()


def _named_files(text: str) -> set[str]:
    return set(re.findall(r"(?:`|\btests/)([A-Za-z0-9_]+\.py)\b", text))


def test_every_python_file_the_text_names_exists() -> None:
    """A module or test named in the docs, a docstring or a comment exists, in src/jarlift or tests."""
    present = {p.name for p in (ROOT / "src" / "jarlift").glob("*.py")} | {
        p.name for p in (ROOT / "tests").glob("*.py")
    }
    missing = {f"{path.name}: {name}" for path in NAMING for name in _named_files(path.read_text()) - present}
    assert missing == set()


# A library's docs describe that library only. Composition with other projects is documented elsewhere.
OTHER_PROJECTS = re.compile(
    r"siftd|stream[-_ ]?archiver|strange[-_ ]?loops|archpin|faceplate|ftsvec|harnesslog|platmap|rawcask|derived[-_ ]?cache",
    re.IGNORECASE,
)
# Shrink-only: "path: reason" for a mention that cannot be reworded. A stale entry fails the test.
NAMES_OTHER_PROJECTS_ALLOWED: dict[str, str] = {}


def _tracked_markdown() -> list[Path]:
    try:
        out = subprocess.run(
            ["git", "ls-files", "*.md"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.split()
    except (OSError, subprocess.CalledProcessError):
        out = [str(p.relative_to(ROOT)) for p in ROOT.rglob("*.md") if ".venv" not in p.parts]
    return [ROOT / p for p in sorted(out) if p.split("/")[0] not in {"tests", "scripts", "examples"}]


def _docstrings(path: Path) -> list[str]:
    tree = ast.parse(path.read_text())
    nodes = [
        n for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    texts = [d for n in nodes if (d := ast.get_docstring(n, clean=False))]
    # Sphinx-style attribute docs: "#:" comments.
    texts += [line for line in path.read_text().splitlines() if line.lstrip().startswith("#:")]
    return texts


def test_the_docs_name_no_other_project() -> None:
    found: set[str] = set()
    for path in _tracked_markdown():
        if OTHER_PROJECTS.search(path.read_text()):
            found.add(str(path.relative_to(ROOT)))
    for path in sorted((ROOT / "src" / "jarlift").glob("*.py")):
        if any(OTHER_PROJECTS.search(t) for t in _docstrings(path)):
            found.add(str(path.relative_to(ROOT)))
    assert found - set(NAMES_OTHER_PROJECTS_ALLOWED) == set()
    assert set(NAMES_OTHER_PROJECTS_ALLOWED) - found == set()
