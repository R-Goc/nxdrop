#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Repository hygiene linter for nxdrop (pre-commit hook and CTest check).

Enforces structural rules from ARCHITECTURE.md:
  1. Never branch on __cpp_lib_* feature-test macros (plain C++23 only).
  2. Never use `virtual` on hot-path modules (src/io/, src/coro/, src/resolver/, src/rules/).
  3. Never call mmap() under src/rules/ (use pread to avoid SIGBUS on removable/truncated filter files).
  4. Every non-interface/alias CMake target under src/ and tests/ must configure target_precompile_headers().
  5. Every C++ source/header and CMakeLists.txt under src/ and tests/ must have an SPDX-License-Identifier: BSD-3-Clause header in the first 2 lines.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

CPP_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
HOT_PATH_PREFIXES = ("src/io/", "src/coro/", "src/resolver/", "src/rules/")

RE_CPP_LIB_MACRO = re.compile(r"\b__cpp_lib_[A-Za-z0-9_]+\b")
RE_VIRTUAL_KW = re.compile(r"\bvirtual\b")
RE_MMAP_CALL = re.compile(r"\bmmap\s*\(")
RE_CMAKE_TARGET = re.compile(
    r"\badd_(?:library|executable)\s*\(\s*([A-Za-z0-9_.-]+)(?:\s+([A-Z]+))?",
    re.MULTILINE,
)
RE_CMAKE_PCH = re.compile(r"\btarget_precompile_headers\s*\(\s*([A-Za-z0-9_.-]+)\b")
SPDX_HEADER = "SPDX-License-Identifier: BSD-3-Clause"


def strip_cpp_comments_and_strings(text: str) -> str:
    """Replace C++ comments and string/char literals with spaces while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
        elif c == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
        elif c == '"' or c == "'":
            quote = c
            out.append(" ")
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if text[i] == quote:
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def check_spdx_header(rel_path: str, raw_text: str) -> list[str]:
    first_two = raw_text.splitlines()[:2]
    if any(SPDX_HEADER in line for line in first_two):
        return []
    return [f"{rel_path}:1: missing '{SPDX_HEADER}' header in first 2 lines"]


def check_cpp_source(rel_path: str, raw_text: str) -> list[str]:
    errors: list[str] = []
    cleaned = strip_cpp_comments_and_strings(raw_text)

    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        if RE_CPP_LIB_MACRO.search(line):
            errors.append(f"{rel_path}:{lineno}: avoid __cpp_lib_* feature-test macros (target plain C++23)")
        if rel_path.startswith(HOT_PATH_PREFIXES) and RE_VIRTUAL_KW.search(line):
            errors.append(f"{rel_path}:{lineno}: virtual dispatch forbidden in hot-path module")
        if rel_path.startswith("src/rules/") and RE_MMAP_CALL.search(line):
            errors.append(f"{rel_path}:{lineno}: mmap() forbidden under src/rules/ (use pread to avoid SIGBUS)")

    return errors


def check_cmake_file(rel_path: str, text: str) -> list[str]:
    errors: list[str] = []
    targets: list[str] = []
    for match in RE_CMAKE_TARGET.finditer(text):
        name, kind = match.group(1), match.group(2)
        if kind in {"INTERFACE", "ALIAS", "IMPORTED"}:
            continue
        targets.append(name)

    pch_targets = set(RE_CMAKE_PCH.findall(text))
    for target in targets:
        if target not in pch_targets:
            errors.append(f"{rel_path}: target '{target}' must configure target_precompile_headers()")
    return errors


def run_self_test() -> int:
    assert check_cpp_source("src/main.cpp", "#ifdef __cpp_lib_expected\n#endif\n")
    assert not check_cpp_source("src/main.cpp", "// __cpp_lib_expected in comment\nint main() {}\n")
    assert check_cpp_source("src/io/Foo.hpp", "struct Foo { virtual void run(); };\n")
    assert not check_cpp_source("src/io/Foo.hpp", "struct Foo { void (*run)(void*); };\n")
    assert check_cpp_source("src/rules/Loader.cpp", "void* p = mmap(nullptr, 1, 0, 0, fd, 0);\n")
    assert not check_cpp_source("src/rules/Loader.cpp", "ssize_t n = pread(fd, buf, len, off);\n")
    assert check_cmake_file("src/CMakeLists.txt", "add_library(foo STATIC a.cpp)\n")
    assert not check_cmake_file(
        "src/CMakeLists.txt",
        "add_library(foo STATIC a.cpp)\ntarget_precompile_headers(foo PRIVATE Pch.hpp)\n",
    )
    assert not check_spdx_header("src/main.cpp", f"// {SPDX_HEADER}\n\n#include <cstdio>\n")
    assert not check_spdx_header("src/CMakeLists.txt", f"# {SPDX_HEADER}\nproject(x)\n")
    assert not check_spdx_header("scripts/tool.py", f"#!/usr/bin/env python3\n# {SPDX_HEADER}\n")
    assert check_spdx_header("src/main.cpp", "#include <cstdio>\n")
    assert check_spdx_header("src/main.cpp", f"\n\n// {SPDX_HEADER}\n")
    return 0


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        return run_self_test()

    repo_root = Path(__file__).resolve().parent.parent
    errors: list[str] = []

    for root_name in ("src", "tests"):
        root = repo_root / root_name
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(repo_root).as_posix()
            raw_text = path.read_text(encoding="utf-8", errors="replace")
            if path.suffix.lower() in CPP_EXTENSIONS:
                errors.extend(check_spdx_header(rel, raw_text))
                errors.extend(check_cpp_source(rel, raw_text))
            elif path.name == "CMakeLists.txt":
                errors.extend(check_spdx_header(rel, raw_text))
                errors.extend(check_cmake_file(rel, raw_text))

    if errors:
        for err in errors:
            print(f"hygiene: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
