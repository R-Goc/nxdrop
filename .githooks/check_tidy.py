#!/usr/bin/env python3
"""Pre-commit clang-tidy check on staged C/C++ translation units."""

from __future__ import annotations

import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

TU_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx"}
DEFAULT_BUILD_DIRS = (
    "build/dev",
    "build/Debug",
    "build/Release",
    "build/RelWithDebInfo",
    "build/Sanitizers",
)


def find_tool(name: str) -> str | None:
    exe = shutil.which(name)
    if exe:
        return exe
    if os.name == "nt":
        candidate = Path(rf"C:\Program Files\LLVM\bin\{name}.exe")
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


def staged_translation_units(repo_root: Path) -> list[Path]:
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
    tus: list[Path] = []
    for raw in res.stdout.split(b"\x00"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="surrogateescape")
        if Path(rel).suffix.lower() in TU_EXTENSIONS:
            tus.append(repo_root / rel)
    return tus


def resolve_build_dir(repo_root: Path) -> Path | None:
    env_dir = os.environ.get("NXDROP_BUILD_DIR")
    if env_dir:
        candidate = Path(env_dir)
        if not candidate.is_absolute():
            candidate = repo_root / candidate
        return candidate if (candidate / "compile_commands.json").is_file() else None

    for rel in DEFAULT_BUILD_DIRS:
        candidate = repo_root / rel
        if (candidate / "compile_commands.json").is_file():
            return candidate
    return None


def norm_path(path: Path) -> str:
    return os.path.normcase(str(path.resolve()))


def refresh_pch_targets(build_dir: Path, entries: list[dict[str, object]]) -> None:
    if not (build_dir / "build.ninja").is_file():
        return
    ninja = find_tool("ninja")
    if not ninja:
        return

    resolved_build = build_dir.resolve()
    pch_targets: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        output = entry.get("output")
        if not isinstance(output, str) or not output.endswith(".pch"):
            continue
        out_path = Path(output)
        full_path = out_path if out_path.is_absolute() else resolved_build / out_path
        if not full_path.exists():
            continue
        try:
            rel_target = full_path.resolve().relative_to(resolved_build).as_posix()
        except ValueError:
            continue
        if rel_target not in seen:
            seen.add(rel_target)
            pch_targets.append(rel_target)

    if pch_targets:
        subprocess.run(
            [ninja, "-C", str(build_dir), *pch_targets],
            check=True,
            stdout=subprocess.DEVNULL,
        )


def run_tidy_one(
    clang_tidy: str,
    build_dir: Path,
    repo_root: Path,
    tu: Path,
    strict: bool,
) -> tuple[int, str]:
    cmd = [clang_tidy, "-p", str(build_dir), "--quiet"]
    if strict:
        cmd.append("--warnings-as-errors=*")
    else:
        cmd.append("--warnings-as-errors=")
    cmd.append(str(tu))
    res = subprocess.run(
        cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    output = (res.stdout or "") + (res.stderr or "")
    return res.returncode, output


def main() -> int:
    repo_root = git_repo_root()
    tus = staged_translation_units(repo_root)
    if not tus:
        return 0

    build_dir = resolve_build_dir(repo_root)
    if build_dir is None:
        print(
            "pre-commit: skipping clang-tidy (compile_commands.json not found)",
            file=sys.stderr,
        )
        return 0

    clang_tidy = find_tool("clang-tidy")
    if not clang_tidy:
        print("pre-commit: clang-tidy not found in PATH", file=sys.stderr)
        return 1

    compile_db_path = build_dir / "compile_commands.json"
    entries = json.loads(compile_db_path.read_text(encoding="utf-8"))
    refresh_pch_targets(build_dir, entries)

    known_files = {
        norm_path(Path(entry["file"]))
        for entry in entries
        if isinstance(entry.get("file"), str)
    }

    target_tus: list[Path] = []
    for tu in tus:
        if norm_path(tu) in known_files:
            target_tus.append(tu)
        else:
            print(
                f"pre-commit: skipping {tu.relative_to(repo_root)} (not yet in {build_dir.relative_to(repo_root)}/compile_commands.json; reconfigure CMake)",
                file=sys.stderr,
            )

    if not target_tus:
        return 0

    strict = os.environ.get("NXDROP_CLANG_TIDY_STRICT", "1") != "0"
    workers = min(len(target_tus), os.cpu_count() or 4)
    exit_code = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(run_tidy_one, clang_tidy, build_dir, repo_root, tu, strict)
            for tu in target_tus
        ]
        for fut in futures:
            rc, output = fut.result()
            if output:
                sys.stderr.write(output)
                if not output.endswith("\n"):
                    sys.stderr.write("\n")
            if rc != 0:
                exit_code = rc

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
