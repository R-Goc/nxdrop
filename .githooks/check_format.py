#!/usr/bin/env python3
"""Pre-commit clang-format check on staged C/C++ files under src/ and tests/."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

CPP_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}


def find_clang_format() -> str | None:
    exe = shutil.which("clang-format")
    if exe:
        return exe
    if os.name == "nt":
        candidate = Path(r"C:\Program Files\LLVM\bin\clang-format.exe")
        if candidate.is_file():
            return str(candidate)
    return None


def git_repo_root() -> Path:
    res = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        check=True,
        capture_output=True,
        text=True,
    )
    return Path(res.stdout.strip())


def staged_cpp_files(repo_root: Path) -> list[str]:
    res = subprocess.run(
        [
            "git",
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=ACMR",
            "-z",
            "--",
            "src",
            "tests",
        ],
        cwd=repo_root,
        check=True,
        capture_output=True,
    )
    files: list[str] = []
    for raw in res.stdout.split(b"\x00"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="surrogateescape")
        if Path(rel).suffix.lower() in CPP_EXTENSIONS:
            files.append(rel)
    return files


def check_file(clang_format: str, repo_root: Path, rel_path: str) -> bool:
    staged = subprocess.run(
        ["git", "show", f":{rel_path}"],
        cwd=repo_root,
        check=True,
        capture_output=True,
    )
    fmt = subprocess.run(
        [clang_format, f"--assume-filename={rel_path}", "--dry-run", "--Werror"],
        cwd=repo_root,
        input=staged.stdout,
        capture_output=True,
    )
    return fmt.returncode == 0


def main() -> int:
    repo_root = git_repo_root()
    files = staged_cpp_files(repo_root)
    if not files:
        return 0

    clang_format = find_clang_format()
    if not clang_format:
        print("pre-commit: clang-format not found in PATH", file=sys.stderr)
        return 1

    unformatted = [f for f in files if not check_file(clang_format, repo_root, f)]
    if unformatted:
        print("pre-commit: clang-format check failed on staged file(s):", file=sys.stderr)
        for path in unformatted:
            print(f"  {path}", file=sys.stderr)
        print(f"Run: clang-format -i {' '.join(unformatted)}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
