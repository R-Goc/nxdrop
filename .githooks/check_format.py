#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""clang-format check on staged or full-repo C/C++ files under src/, tests/, and verification/."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

CPP_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
CHECK_DIRS = ("src", "tests", "verification")


def find_clang_format(explicit: str | None = None) -> str | None:
    if explicit:
        exe = shutil.which(explicit)
        if exe:
            return exe
        if Path(explicit).is_file():
            return explicit
        return None

    env_exe = os.environ.get("CLANG_FORMAT")
    if env_exe:
        exe = shutil.which(env_exe)
        if exe:
            return exe
        if Path(env_exe).is_file():
            return env_exe
        return None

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
            *CHECK_DIRS,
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


def all_cpp_files(repo_root: Path) -> list[str]:
    files: list[str] = []
    for root_name in CHECK_DIRS:
        root = repo_root / root_name
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if path.is_file() and path.suffix.lower() in CPP_EXTENSIONS:
                files.append(path.relative_to(repo_root).as_posix())
    return files


def check_file(clang_format: str, repo_root: Path, rel_path: str, from_disk: bool) -> bool:
    if from_disk:
        fmt = subprocess.run(
            [clang_format, "--dry-run", "--Werror", rel_path],
            cwd=repo_root,
            capture_output=True,
        )
        return fmt.returncode == 0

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


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--all",
        action="store_true",
        help="Check all C/C++ files on disk under src/, tests/, and verification/",
    )
    parser.add_argument(
        "--clang-format",
        default=None,
        help="Path or name of clang-format executable (overrides CLANG_FORMAT)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    repo_root = Path(__file__).resolve().parent.parent if args.all else git_repo_root()
    files = all_cpp_files(repo_root) if args.all else staged_cpp_files(repo_root)
    if not files:
        return 0

    clang_format = find_clang_format(args.clang_format)
    if not clang_format:
        requested = args.clang_format or os.environ.get("CLANG_FORMAT") or "clang-format"
        print(f"pre-commit: {requested} not found in PATH", file=sys.stderr)
        return 1

    unformatted = [f for f in files if not check_file(clang_format, repo_root, f, args.all)]
    if unformatted:
        label = "file(s)" if args.all else "staged file(s)"
        print(f"pre-commit: clang-format check failed on {label}:", file=sys.stderr)
        for path in unformatted:
            print(f"  {path}", file=sys.stderr)
        print(f"Run: {clang_format} -i {' '.join(unformatted)}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
