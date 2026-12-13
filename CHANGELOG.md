# Changelog

## 0.1.0 - 2026-12-14

- Initial public beta: offline parsing of npm/pnpm/yarn/bun, pip/uv, and
  cargo install commands.
- Typosquat, confusable-name, raw-URL/git/local-path, custom-registry, and
  pipe-to-shell rules with BLOCK/ALLOW decisions and exit codes.
- Injected registry metadata / cache-file checks for existence (slopsquatting),
  package age, maintainers, deprecation, and adoption.
- CLI (`check`, `parse`, `--stdin`, JSON/text reports) and library API.
