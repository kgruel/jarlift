from __future__ import annotations

import ast
import sys
from pathlib import Path

SRC = Path(__file__).parent.parent / "src" / "jarlift"
MODULES = {p.name: ast.parse(p.read_text(), str(p)) for p in sorted(SRC.glob("*.py"))}

THIRD_PARTY: dict[str, set[str]] = {"_ytdlp.py": {"yt_dlp"}}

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

YTDLP_SURFACE = {
    "yt_dlp.aes.aes_cbc_decrypt_bytes",
    "yt_dlp.cookies.CHROMIUM_BASED_BROWSERS",
    "yt_dlp.cookies.LinuxChromeCookieDecryptor",
    "yt_dlp.cookies.MacChromeCookieDecryptor",
    "yt_dlp.cookies.ParserError",
    "yt_dlp.cookies.SUPPORTED_BROWSERS",
    "yt_dlp.cookies._firefox_browser_dirs",
    "yt_dlp.cookies._get_chromium_based_browser_settings",
    "yt_dlp.cookies.get_cookie_decryptor",
    "yt_dlp.cookies.parse_safari_cookies",
}
YTDLP_PRIVATE_ATTRIBUTES = {"_empty_key", "_v10_key", "_v11_key"}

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


def _ytdlp_names() -> set[str]:
    module = MODULES.get("_ytdlp.py")
    if module is None:
        return set()
    aliases: dict[str, str] = {}
    found: set[str] = set()
    for node in ast.walk(module):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("yt_dlp"):
            for alias in node.names:
                qualified = f"{node.module}.{alias.name}"
                aliases[alias.asname or alias.name] = qualified
                found.add(qualified)
    for node in ast.walk(module):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in aliases:
            found.add(f"{aliases[node.value.id]}.{node.attr}")
    modules = {q for a, q in aliases.items() if any(f.startswith(q + ".") for f in found)}
    return found - modules


def _ytdlp_private_attributes() -> set[str]:
    module = MODULES["_ytdlp.py"]
    return {
        node.attr
        for node in ast.walk(module)
        if isinstance(node, ast.Attribute)
        and node.attr.startswith("_")
        and not node.attr.startswith("__")
        and not (isinstance(node.value, ast.Name) and node.value.id in {"self", "cookies", "aes"})
    }


def test_ytdlp_surface_is_pinned() -> None:
    assert _ytdlp_names() == YTDLP_SURFACE
    assert _ytdlp_private_attributes() == YTDLP_PRIVATE_ATTRIBUTES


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
