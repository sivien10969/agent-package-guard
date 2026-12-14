---
name: agent-package-guard
description: Vet a package-install command before running it, checking for hallucinated (slopsquatted), typosquatted, raw-URL, and git-URL packages across npm, pnpm, yarn, bun, pip, uv, and cargo. Use whenever an install command is about to be executed, especially one an AI agent proposed or a package name you do not recognise.
---

# Agent Package Guard

Agents invent package names, and attackers register them. A single
`npm install <hallucinated-name>` can run arbitrary install scripts. Check
the exact command before it executes — the guard never runs the command and
never touches the network.

## When to use

- You are about to run, or the user asks you to run, any install command:
  `npm install`, `pnpm add`, `yarn add`, `bun add`, `pip install`,
  `uv add`, `cargo add`, one-shot package execution, and similar.
- A package name looks unfamiliar, misspelled, or suspiciously generic.
- Reviewing a script, Dockerfile, or CI step that installs dependencies from
  URLs, git remotes, or a custom registry.

## Workflow

1. **Check before executing.** Pass the exact command string:

   ```bash
   npx agent-package-guard@0.1.0 check "npm install expres" --format text
   # BLOCK: npm install expres
   #     [BLOCK] typosquat: "expres" is one edit away from popular package "express"
   ```

   Zero dependencies, Node.js 20+. For a command from a file or pipe, use
   `check --stdin`. To see how a command parses without a decision, use
   `parse "<command>"`.
2. **Obey the decision.**
   - Exit `0` (ALLOW): proceed, but still prefer pinned versions.
   - Exit `1` (BLOCK): do not run the command. Report which rule fired
     (typosquat, non-existent package, raw/git URL, plain-HTTP registry,
     pipe-to-shell) and suggest the likely intended package or a pinned,
     registry-hosted alternative. Ask the user before substituting.
   - Exit `2`: usage/input error — fix the invocation; do not treat it as
     an ALLOW.
3. **Strengthen with metadata when available.** The guard is offline by
   design; inject registry metadata your own tooling fetched to catch
   non-existent, brand-new, deprecated, or low-adoption packages:

   ```bash
   npx agent-package-guard@0.1.0 check "pip install reqeusts" --metadata registry.json --strict
   ```

   `--strict` treats warnings as blocking; `--require-metadata` warns when
   existence was not verified.
4. **Never downgrade silently.** `--allow-git`, `--allow-url`, and
   `--allow-local` exist for reviewed cases only. If you use one, state why
   in the change description; do not add it just to make a BLOCK go away.

## Honest limitations

- Offline rules catch naming and command-shape risks; without injected
  metadata the guard cannot prove a package exists or is well maintained.
- An ALLOW is not a safety guarantee: a correctly named package can still be
  compromised. Pin versions and review install scripts for anything new.

Full docs: https://github.com/sivien10969/agent-package-guard#readme
Apache-2.0. Maintained by Siven Yuan.
