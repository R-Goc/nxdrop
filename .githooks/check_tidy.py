#!/usr/bin/env python3
"""Pre-commit clang-tidy check on staged C/C++ translation units."""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

TU_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx"}
RE_UNITY_INCLUDE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE)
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
    config_file: Path | None = None,
) -> tuple[int, str]:
    cmd = [clang_tidy, "-p", str(build_dir), "--quiet"]
    if config_file is not None:
        cmd.append(f"--config-file={config_file}")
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

    known_files: dict[str, Path] = {}
    unity_map: dict[str, Path] = {}
    for entry in entries:
        raw_file = entry.get("file")
        if not isinstance(raw_file, str):
            continue
        tu_path = Path(raw_file)
        known_files[norm_path(tu_path)] = tu_path
        if tu_path.parent.name == "Unity" and tu_path.is_file():
            unity_text = tu_path.read_text(encoding="utf-8", errors="replace")
            for inc in RE_UNITY_INCLUDE.findall(unity_text):
                inc_path = Path(inc)
                if not inc_path.is_absolute():
                    inc_path = tu_path.parent / inc_path
                unity_map[norm_path(inc_path)] = tu_path

    target_tus: list[tuple[Path, Path | None]] = []
    seen_targets: set[str] = set()
    tests_cfg = repo_root / "tests" / ".clang-tidy"
    for tu in tus:
        key = norm_path(tu)
        resolved = known_files.get(key) or unity_map.get(key)
        if resolved is not None:
            rkey = norm_path(resolved)
            if rkey not in seen_targets:
                seen_targets.add(rkey)
                rel_parts = tu.resolve().relative_to(repo_root.resolve()).parts
                cfg = tests_cfg if (rel_parts and rel_parts[0] == "tests" and tests_cfg.is_file()) else None
                target_tus.append((resolved, cfg))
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
            pool.submit(run_tidy_one, clang_tidy, build_dir, repo_root, tu, strict, cfg)
            for tu, cfg in target_tus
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
