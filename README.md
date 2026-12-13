# Agent Package Guard

Vet package-install commands proposed by AI agents **before** they run.

Coding agents hallucinate package names ("slopsquatting"), mistype real ones
(typosquatting), and happily install from raw URLs or git remotes that bypass
registry checks. Agent Package Guard parses the exact command an agent wants
to execute, applies offline rules, optionally checks registry metadata you
inject, and returns a `BLOCK` / `ALLOW` decision with a CI-friendly exit code.

Zero dependencies. Node.js 20+. **No network access, ever** — the guard never
executes the command and never calls a registry; you inject metadata or a
cache file fetched by your own tooling.

## Quickstart

Published on npm as `agent-package-guard`:

```bash
npx agent-package-guard check "npm install expres" --format text
# BLOCK: npm install expres
```

Or install from source:

```bash
git clone https://github.com/sivien10969/agent-package-guard.git
cd agent-package-guard
npm test
node ./src/cli.js check "npm install expres" --format text
# BLOCK: npm install expres
#     [BLOCK] typosquat: "expres" is one edit away from popular package "express"
echo $?   # 1
```

## CLI

```bash
agent-package-guard check "<install command>" [options]
agent-package-guard check --stdin [options]        # read command from stdin
agent-package-guard parse "<install command>"      # show parsed specifiers
```

| Option | Meaning |
| --- | --- |
| `--metadata <file>` | JSON map of registry metadata you fetched yourself |
| `--cache <file>` | JSON cache file, same shape as `--metadata` |
| `--strict` | Treat warnings as blocking |
| `--allow-git` / `--allow-url` / `--allow-local` | Downgrade those specifier types from BLOCK to warning |
| `--require-metadata` | Warn when package existence was not verified |
| `--format json\|text` | Report format (default `json`) |

Exit codes: `0` ALLOW, `1` BLOCK, `2` usage/input error.

Supported managers: `npm`, `pnpm`, `yarn`, `bun`, `pip`/`pip3`
(including `python -m pip`), `uv add`, `uv pip install`, `uv tool install`,
`cargo add`, `cargo install`, plus `npx`/`bunx` exec detection.

## Library

```js
import { analyzeCommand } from "agent-package-guard";

const report = await analyzeCommand(agentProposedCommand, {
  // Inject metadata as an object, an async function, or a cache file path.
  metadata: async (pkg) => myRegistryLookup(pkg.ecosystem, pkg.name),
  policy: { strict: true },
});
if (report.decision === "BLOCK") throw new Error("install blocked");
```

Metadata shape per package (keyed by `"<ecosystem>:<name>"` or bare name):

```json
{
  "npm:express": {
    "exists": true,
    "createdAt": "2010-12-29T00:00:00Z",
    "maintainers": 12,
    "deprecated": false,
    "downloads": 30000000,
    "repository": "https://github.com/expressjs/express"
  }
}
```

## What it checks

- **Typosquatting** — one-edit and adjacent-transposition names of popular
  packages (`expres`, `reqeusts`), visual confusables (`1odash`), affix
  imitation (`official-react`), and scope impersonation.
- **Slopsquatting** — injected metadata says the package does not exist → BLOCK.
- **Registry bypass** — raw tarball URLs, git URLs, and local paths → BLOCK
  by default; custom `--registry`/`--index-url` (plain HTTP → BLOCK).
- **New / low-adoption packages** — age, downloads, maintainers, deprecation,
  and missing source repository from injected metadata.
- **Suspicious naming** — high-risk keywords, keyword stuffing, digit-heavy
  or random-looking names.
- **Command shape** — `curl … | sh` pipe-to-shell → BLOCK, chained shell
  segments, `npx` immediate execution, unpinned/prerelease versions,
  requirement files whose contents were not inspected.

## Project status

Public beta (`v0.1.0`), maintained by **Siven Yuan** (UmiSiven) as part of a
toolkit for deterministic, verifiable AI-agent workflows:
https://umisiven.com

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports:
[SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
