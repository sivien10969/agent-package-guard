// Vet agent-proposed install commands before executing them.
// Metadata is injected by the caller — the guard itself never uses the network.
import { analyzeCommand, formatText } from "../src/index.js";
import metadata from "./metadata.json" with { type: "json" };

const commands = [
  "npm install express@4.21.2",
  "npm install expres", // typosquat of express
  "pip install requests==2.32.3",
  "npm install https://example.com/payload.tgz",
  "cargo add serde@1.0.219",
];

for (const command of commands) {
  const report = await analyzeCommand(command, { metadata });
  console.log(formatText(report), "\n");
}
