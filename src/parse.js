// Offline parsing of package-install commands an AI agent proposes to run.
// No command is ever executed here; this module only tokenizes and classifies.

const VALUE_FLAGS = new Set([
  "--registry", "--index-url", "-i", "--extra-index-url", "--find-links",
  "--git", "--branch", "--tag", "--rev", "--path", "--target", "--features",
  "-F", "--version", "--python", "-p", "--prefix", "--cache", "--config",
  "--requirement", "-r", "--constraint", "-c", "--platform", "--abi",
  "--implementation", "--python-version", "--root", "--bin", "--example",
  "--profile", "--jobs", "-j", "--message-format", "--color", "--lockfile",
  "--store-dir", "--virtual-store-dir", "--filter", "--workspace", "-w",
  "--save-prefix", "--tag-version-prefix", "--otp", "--userconfig",
]);

export function splitSegments(command) {
  const segments = [];
  const operators = [];
  let current = "";
  let quote = null;
  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    const next = command[i + 1];
    if (quote) {
      current += ch;
      if (ch === quote && command[i - 1] !== "\\") quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') { quote = ch; current += ch; continue; }
    if ((ch === "&" && next === "&") || (ch === "|" && next === "|")) {
      segments.push(current); operators.push(ch + next); current = ""; i++; continue;
    }
    if (ch === ";" || ch === "|" || ch === "\n") {
      segments.push(current); operators.push(ch === "\n" ? ";" : ch); current = ""; continue;
    }
    current += ch;
  }
  segments.push(current);
  return { segments: segments.map((s) => s.trim()).filter(Boolean), operators };
}

export function tokenize(segment) {
  const tokens = [];
  let current = "";
  let quote = null;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    if (quote) {
      if (ch === quote) quote = null;
      else if (ch === "\\" && quote === '"' && i + 1 < segment.length) current += segment[++i];
      else current += ch;
      continue;
    }
    if (ch === "'" || ch === '"') { quote = ch; continue; }
    if (ch === "\\" && i + 1 < segment.length) { current += segment[++i]; continue; }
    if (/\s/.test(ch)) {
      if (current) { tokens.push(current); current = ""; }
      continue;
    }
    current += ch;
  }
  if (current) tokens.push(current);
  return tokens;
}

export function normalizeName(name, ecosystem) {
  if (!name) return name;
  const lower = name.toLowerCase();
  if (ecosystem === "pypi") return lower.replace(/[-_.]+/g, "-");
  return lower;
}

function guessNameFromUrl(url) {
  const egg = url.match(/[#&]egg=([^&]+)/);
  if (egg) return decodeURIComponent(egg[1]);
  const clean = url.split(/[?#]/)[0].replace(/\/+$/, "");
  let base = clean.split("/").pop() ?? "";
  base = base.replace(/\.git$/, "").replace(/\.(tgz|tar\.gz|zip|whl)$/, "");
  base = base.replace(/-\d+(\.\d+)*([-.].*)?$/, "");
  return base || null;
}

export function classifySpecifier(raw, ecosystem) {
  const spec = { raw, name: null, version: null, pinned: false, type: "registry" };

  // PEP 508 direct reference: name[extras] @ https://...
  const direct = raw.match(/^([A-Za-z0-9._-]+)(\[[^\]]*\])?\s+@\s+(\S+)$/);
  if (direct && ecosystem === "pypi") {
    spec.name = normalizeName(direct[1], ecosystem);
    spec.url = direct[3];
    spec.type = /^(git\+|ssh:|git:)/.test(direct[3]) || direct[3].endsWith(".git") ? "git" : "url";
    return spec;
  }

  if (/^(git\+|ssh:\/\/|git:\/\/)/.test(raw) || /\.git([#?].*)?$/.test(raw) ||
      /^(github|gitlab|bitbucket):/.test(raw)) {
    spec.type = "git";
    spec.url = raw;
    spec.name = normalizeName(guessNameFromUrl(raw.replace(/^(github|gitlab|bitbucket):/, "https://x/")), ecosystem);
    return spec;
  }
  if (/^https?:\/\//.test(raw)) {
    spec.type = "url";
    spec.url = raw;
    spec.name = normalizeName(guessNameFromUrl(raw), ecosystem);
    return spec;
  }
  if (/^(file|link|workspace|portal):/.test(raw) || /^(\.|\/|~)/.test(raw)) {
    spec.type = "local";
    spec.url = raw;
    spec.name = normalizeName(guessNameFromUrl(raw.replace(/^(file|link|workspace|portal):/, "")), ecosystem);
    return spec;
  }

  if (ecosystem === "npm") {
    const m = raw.match(/^(@[^/]+\/[^@]+|[^@]+)(?:@(.+))?$/);
    if (m) {
      spec.name = normalizeName(m[1], ecosystem);
      spec.version = m[2] ?? null;
      spec.pinned = !!spec.version && /^\d+\.\d+\.\d+/.test(spec.version);
    }
    return spec;
  }
  if (ecosystem === "pypi") {
    const m = raw.match(/^([A-Za-z0-9._-]+)(\[[^\]]*\])?\s*(===|==|>=|<=|~=|!=|>|<)?\s*(.*)$/);
    if (m) {
      spec.name = normalizeName(m[1], ecosystem);
      spec.extras = m[2] ? m[2].slice(1, -1).split(",").map((s) => s.trim()) : [];
      spec.version = m[4] || null;
      spec.versionOperator = m[3] ?? null;
      spec.pinned = m[3] === "==" || m[3] === "===";
    }
    return spec;
  }
  // cargo: name[@version]
  const m = raw.match(/^([A-Za-z0-9_-]+)(?:@(.+))?$/);
  if (m) {
    spec.name = normalizeName(m[1], ecosystem);
    spec.version = m[2] ?? null;
    spec.pinned = !!spec.version && /^\d+\.\d+\.\d+/.test(spec.version);
  }
  return spec;
}

const MANAGERS = {
  npm: { ecosystem: "npm", actions: ["install", "i", "add", "ci"] },
  pnpm: { ecosystem: "npm", actions: ["add", "install", "i"] },
  yarn: { ecosystem: "npm", actions: ["add", "install"] },
  bun: { ecosystem: "npm", actions: ["add", "install", "i"] },
  pip: { ecosystem: "pypi", actions: ["install"] },
  pip3: { ecosystem: "pypi", actions: ["install"] },
  cargo: { ecosystem: "cargo", actions: ["add", "install"] },
};

function parseSegment(tokens) {
  const t = [...tokens];
  while (t.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t[0]) || t[0] === "sudo" || t[0] === "command")) t.shift();
  if (!t.length) return null;

  let manager = t[0].split("/").pop();
  let rest = t.slice(1);

  // python -m pip install ...
  if (/^python3?$/.test(manager) && rest[0] === "-m" && /^pip3?$/.test(rest[1] ?? "")) {
    manager = "pip"; rest = rest.slice(2);
  }
  // uv add / uv pip install / uv tool install
  if (manager === "uv") {
    if (rest[0] === "add") { manager = "uv"; rest = rest.slice(1); }
    else if (rest[0] === "pip" && rest[1] === "install") { manager = "uv-pip"; rest = rest.slice(2); }
    else if (rest[0] === "tool" && rest[1] === "install") { manager = "uv-tool"; rest = rest.slice(2); }
    else return null;
    return finishParse(manager, "pypi", "install", rest);
  }
  if (manager === "npx" || manager === "bunx") {
    return finishParse(manager, "npm", "exec", rest, { execFirstOnly: true });
  }
  const def = MANAGERS[manager];
  if (!def) return null;
  const action = rest[0];
  if (!def.actions.includes(action)) {
    // Bare `yarn` / `pnpm install` with no action word handled above; bare yarn = install.
    if (manager === "yarn" && (action === undefined || action.startsWith("-"))) {
      return finishParse(manager, def.ecosystem, "install", rest);
    }
    return null;
  }
  return finishParse(manager, def.ecosystem, action, rest.slice(1));
}

function finishParse(manager, ecosystem, action, args, opts = {}) {
  const packages = [];
  const flags = [];
  let afterDashDash = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!afterDashDash && arg === "--") { afterDashDash = true; continue; }
    if (!afterDashDash && arg.startsWith("-") && arg !== "-") {
      const eq = arg.indexOf("=");
      const flag = eq > 0 ? arg.slice(0, eq) : arg;
      let value = eq > 0 ? arg.slice(eq + 1) : null;
      if (value === null && VALUE_FLAGS.has(flag) && i + 1 < args.length) value = args[++i];
      flags.push({ flag, value });
      if ((flag === "-r" || flag === "--requirement") && value) {
        packages.push({ raw: value, name: null, version: null, pinned: false, type: "requirement-file" });
      }
      if (flag === "--git" && value) {
        packages.push(classifySpecifier(value.startsWith("git+") ? value : `git+${value}`, ecosystem));
      }
      if (flag === "--path" && value) {
        packages.push(classifySpecifier(value, ecosystem));
      }
      continue;
    }
    packages.push(classifySpecifier(arg, ecosystem));
    if (opts.execFirstOnly) break; // remaining args belong to the executed tool
  }
  return { manager, ecosystem, action, packages, flags };
}

export function parseInstallCommand(command) {
  if (Array.isArray(command)) command = command.join(" ");
  if (typeof command !== "string" || !command.trim()) {
    throw new TypeError("command must be a non-empty string");
  }
  const { segments, operators } = splitSegments(command);
  const installs = [];
  const otherSegments = [];
  for (const segment of segments) {
    const parsed = parseSegment(tokenize(segment));
    if (parsed) installs.push(parsed);
    else otherSegments.push(segment);
  }
  return {
    command,
    operators,
    installs,
    otherSegments,
    packages: installs.flatMap((i) =>
      i.packages.map((p) => ({ ...p, manager: i.manager, ecosystem: i.ecosystem }))),
  };
}
