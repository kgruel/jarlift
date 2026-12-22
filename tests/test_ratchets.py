from __future__ import annotations

import ast
import dataclasses
import importlib
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).parent.parent / "src" / "jarlift"
MODULES = {p.name: ast.parse(p.read_text(), str(p)) for p in sorted(SRC.glob("*.py"))}

THIRD_PARTY: dict[str, set[str]] = {"_crypt.py": {"cryptography"}, "_keyring.py": {"secretstorage"}}
PROCESS = {"_keyring.py": {"subprocess"}}

FORBIDDEN_IMPORTS = {
    "asyncio",
    "browser_cookie3",
    "ftplib",
    "gallery_dl",
    "http.client",
    "http.server",
    "httpx",
    "logging",
    "marshal",
    "pickle",
    "playwright",
    "requests",
    "rookiepy",
    "selenium",
    "shelve",
    "smtplib",
    "socket",
    "ssl",
    "subprocess",
    "urllib.request",
    "warnings",
    "websocket",
}

WRITERS: dict[tuple[str, str], set[str]] = {
    ("_files.py", "create_private"): {"open", "fchmod"},
    ("_files.py", "open_owned"): {"open"},
    ("_files.py", "private_dir"): {"mkdtemp", "chmod"},
    ("_files.py", "remove_dir"): {"rmtree"},
    ("_store.py", "_copied_unchanged"): {"unlink"},
    ("_store.py", "copy_file"): {"write"},
}
WRITE_CALLS = {
    "NamedTemporaryFile",
    "TemporaryDirectory",
    "chmod",
    "fchmod",
    "mkdir",
    "mkdtemp",
    "mkstemp",
    "open",
    "rename",
    "replace",
    "rmtree",
    "unlink",
    "write",
    "write_bytes",
    "write_text",
}


def _imports(module: ast.Module) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(module):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module)
    return found


def _third_party(name: str) -> bool:
    return name.split(".")[0] not in sys.stdlib_module_names


def test_third_party_imports_are_pinned_per_module() -> None:
    found = {
        name: {i.split(".")[0] for i in _imports(module) if _third_party(i)}
        for name, module in MODULES.items()
        if any(_third_party(i) for i in _imports(module))
    }
    assert found == THIRD_PARTY


def test_never_imports_network_process_or_logging() -> None:
    for name, module in MODULES.items():
        imports = _imports(module)
        banned = {i for i in imports if i in FORBIDDEN_IMPORTS or i.split(".")[0] in FORBIDDEN_IMPORTS}
        banned -= PROCESS.get(name, set())
        assert not banned, f"{name} imports {sorted(banned)}"


def test_never_prints() -> None:
    for name, module in MODULES.items():
        calls = [
            node
            for node in ast.walk(module)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"print", "breakpoint"}
        ]
        assert not calls, f"{name} calls print or breakpoint"


@pytest.mark.xfail(strict=True, reason="SafariRecord shows its value")
def test_every_dataclass_that_holds_a_value_hides_it() -> None:
    hidden = {
        cls.__name__: not field.repr
        for name in MODULES
        for cls in vars(importlib.import_module(f"jarlift.{name.removesuffix('.py')}")).values()
        if isinstance(cls, type) and dataclasses.is_dataclass(cls)
        for field in dataclasses.fields(cls)
        if field.name == "value"
    }
    assert hidden == {"Cookie": True, "SafariRecord": True}


OS_ONLY_CALLS = {"write", "replace"}


def _calls(fn: ast.AST) -> set[str]:
    called: set[str] = set()
    for node in ast.walk(fn):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
        if name in OS_ONLY_CALLS and not (isinstance(func, ast.Attribute) and getattr(func.value, "id", "") == "os"):
            continue
        if name in WRITE_CALLS:
            called.add(name)
    return called


def _writers() -> dict[tuple[str, str], set[str]]:
    found: dict[tuple[str, str], set[str]] = {}
    for name, module in MODULES.items():
        for scope in ast.walk(module):
            if not isinstance(scope, ast.ClassDef | ast.Module):
                continue
            for fn in scope.body:
                if not isinstance(fn, ast.FunctionDef):
                    continue
                qual = f"{scope.name}.{fn.name}" if isinstance(scope, ast.ClassDef) else fn.name
                called = _calls(fn)
                if called:
                    found[(name, qual)] = called
    return found


def test_writes_happen_only_where_pinned() -> None:
    assert _writers() == WRITERS
