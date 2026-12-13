#!/usr/bin/env node
// agent-package-guard — vet an install command before an agent runs it.
// Exit codes: 0 = ALLOW, 1 = BLOCK, 2 = usage / input error.
import { readFile } from "node:fs/promises";
import { analyzeCommand, formatText, parseInstallCommand } from "./index.js";

const HELP = `agent-package-guard — block risky package installs proposed by AI agents

Usage:
  agent-package-guard check "<install command>" [options]
  agent-package-guard check --stdin [options]
  agent-package-guard parse "<install command>"

Options:
  --metadata <file>   JSON map of registry metadata you fetched yourself
  --cache <file>      JSON cache file with the same shape as --metadata
  --strict            Treat warnings as blocking
  --allow-git         Downgrade git-URL installs from BLOCK to warning
  --allow-url         Downgrade raw-URL installs from BLOCK to warning
  --allow-local       Downgrade local-path installs from BLOCK to warning
  --require-metadata  Warn when package existence was not verified
  --format <fmt>      json (default) or text
  --help              Show this help

Exit codes: 0 ALLOW, 1 BLOCK, 2 usage/input error.
No network access is performed; metadata must be injected by the caller.
`;

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8").trim();
}

async function main(argv) {
  const [subcommand, ...rest] = argv;
  if (!subcommand || subcommand === "--help" || subcommand === "-h") {
    console.log(HELP);
    return subcommand ? 0 : 2;
  }
  if (!["check", "parse"].includes(subcommand)) {
    console.error(`unknown subcommand: ${subcommand}\n\n${HELP}`);
    return 2;
  }

  const options = { policy: {} };
  const positional = [];
  let format = "json";
  let useStdin = false;
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    const takeValue = () => {
      if (i + 1 >= rest.length) throw new Error(`${arg} requires a value`);
      return rest[++i];
    };
    switch (arg) {
      case "--stdin": useStdin = true; break;
      case "--strict": options.policy.strict = true; break;
      case "--allow-git": options.policy.allowGit = true; break;
      case "--allow-url": options.policy.allowUrl = true; break;
      case "--allow-local": options.policy.allowLocal = true; break;
      case "--require-metadata": options.policy.requireMetadata = true; break;
      case "--format": format = takeValue(); break;
      case "--metadata": options.metadata = JSON.parse(await readFile(takeValue(), "utf8")); break;
      case "--cache": options.cacheFile = takeValue(); break;
      case "--help": case "-h": console.log(HELP); return 0;
      default:
        if (arg.startsWith("--")) throw new Error(`unknown option: ${arg}`);
        positional.push(arg);
    }
  }
  if (!["json", "text"].includes(format)) throw new Error(`--format must be json or text`);

  const command = useStdin ? await readStdin() : positional.join(" ");
  if (!command) throw new Error("an install command is required (or use --stdin)");

  if (subcommand === "parse") {
    console.log(JSON.stringify(parseInstallCommand(command), null, 2));
    return 0;
  }
  const report = await analyzeCommand(command, options);
  console.log(format === "text" ? formatText(report) : JSON.stringify(report, null, 2));
  return report.decision === "BLOCK" ? 1 : 0;
}

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (error) => { console.error(`error: ${error.message}`); process.exitCode = 2; },
);
