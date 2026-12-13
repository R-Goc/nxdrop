# Git Hooks (Git 2.55+)

Cross-platform `pre-commit` hooks running `clang-format`, strict `clang-tidy`,
and repo hygiene checks (`.githooks/check_hygiene.py`) on `src/` and `tests/`.

Enable locally (Linux & Windows):

```sh
git config --local --add include.path ../.githooks/hooks.gitconfig
```

Environment overrides:
- `NXDROP_BUILD_DIR`: override the build directory containing `compile_commands.json`
  (defaults to `build/dev`, then `build/{Debug,Release,RelWithDebInfo,Sanitizers}`).
- `NXDROP_CLANG_TIDY_STRICT=0`: treat `clang-tidy` findings as non-fatal warnings.
