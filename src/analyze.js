// Decision engine: combines parsed specifiers, offline rules, and injected
// registry metadata / cache. This module never touches the network; callers
// inject metadata (object, function, or cache file) they fetched themselves.
import { readFile } from "node:fs/promises";
import { parseInstallCommand } from "./parse.js";
import { typosquatFindings, suspiciousNameFindings } from "./rules.js";

export const DEFAULT_POLICY = {
  allowGit: false,
  allowUrl: false,
  allowLocal: false,
  strict: false, // treat warnings as blocking
  warnAgeDays: 30, // packages younger than this get a warning
  warnDownloads: 100, // monthly downloads below this (when known) warn
  requireMetadata: false, // warn when existence was not verified
};

export async function loadCacheFile(path) {
  const text = await readFile(path, "utf8");
  const data = JSON.parse(text);
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new TypeError(`cache file ${path} must contain a JSON object`);
  }
  return data;
}

function lookupIn(map, pkg) {
  if (!map || typeof map !== "object") return undefined;
  return map[`${pkg.ecosystem}:${pkg.name}`] ?? map[pkg.name] ?? undefined;
}

async function resolveMetadata(pkg, options) {
  if (typeof options.metadata === "function") {
    const result = await options.metadata(pkg);
    if (result !== undefined) return result;
  } else {
    const hit = lookupIn(options.metadata, pkg);
    if (hit !== undefined) return hit;
  }
  return lookupIn(options.cache, pkg);
}

function ageDays(createdAt, now) {
  const created = new Date(createdAt).getTime();
  if (Number.isNaN(created)) return null;
  return Math.floor((now.getTime() - created) / 86_400_000);
}

function metadataFindings(pkg, meta, policy, now) {
  const findings = [];
  if (meta === undefined || meta === null) {
    findings.push({
      severity: policy.requireMetadata ? "warn" : "info",
      code: "metadata-unverified",
      message: `existence of "${pkg.name}" was not verified (no registry metadata/cache supplied)`,
    });
    return { findings, summary: null };
  }
  const summary = {
    exists: meta.exists !== false,
    createdAt: meta.createdAt ?? null,
    ageDays: meta.createdAt ? ageDays(meta.createdAt, now) : null,
    maintainers: Array.isArray(meta.maintainers) ? meta.maintainers.length
      : (typeof meta.maintainers === "number" ? meta.maintainers : null),
    deprecated: Boolean(meta.deprecated),
    downloads: typeof meta.downloads === "number" ? meta.downloads : null,
    repository: meta.repository ?? null,
  };
  if (meta.exists === false) {
    findings.push({
      severity: "block", code: "package-not-found",
      message: `"${pkg.name}" does not exist in the ${pkg.ecosystem} registry (possible hallucinated / slopsquatted name)`,
    });
    return { findings, summary };
  }
  if (summary.ageDays !== null && summary.ageDays < policy.warnAgeDays) {
    findings.push({
      severity: "warn", code: "new-package",
      message: `"${pkg.name}" is only ${summary.ageDays} day(s) old (created ${summary.createdAt})`,
    });
  }
  if (summary.deprecated) {
    findings.push({
      severity: "warn", code: "deprecated",
      message: `"${pkg.name}" is marked deprecated${typeof meta.deprecated === "string" ? `: ${meta.deprecated}` : ""}`,
    });
  }
  if (summary.maintainers === 0) {
    findings.push({
      severity: "warn", code: "no-maintainers",
      message: `"${pkg.name}" has no listed maintainers`,
    });
  }
  if (summary.downloads !== null && summary.downloads < policy.warnDownloads) {
    findings.push({
      severity: "warn", code: "low-adoption",
      message: `"${pkg.name}" has very low adoption (${summary.downloads} downloads in metadata)`,
    });
  }
  if (!summary.repository) {
    findings.push({
      severity: "info", code: "no-repository",
      message: `"${pkg.name}" metadata lists no source repository`,
    });
  }
  return { findings, summary };
}

function specifierFindings(pkg, policy) {
  const findings = [];
  if (pkg.type === "url") {
    findings.push({
      severity: policy.allowUrl ? "warn" : "block", code: "raw-url",
      message: `installs directly from a raw URL (${pkg.url}), bypassing registry checks`,
    });
  } else if (pkg.type === "git") {
    findings.push({
      severity: policy.allowGit ? "warn" : "block", code: "git-url",
      message: `installs from a git URL (${pkg.url}), bypassing registry checks`,
    });
  } else if (pkg.type === "local") {
    findings.push({
      severity: policy.allowLocal ? "warn" : "block", code: "local-path",
      message: `installs from a local path (${pkg.url})`,
    });
  } else if (pkg.type === "requirement-file") {
    findings.push({
      severity: "warn", code: "requirement-file",
      message: `installs from requirement file "${pkg.raw}" whose contents were not inspected`,
    });
  }
  if (pkg.type === "registry") {
    if (pkg.version && /-(alpha|beta|rc|dev|next|canary)/i.test(pkg.version)) {
      findings.push({
        severity: "warn", code: "prerelease",
        message: `"${pkg.name}" is pinned to a prerelease version (${pkg.version})`,
      });
    } else if (!pkg.pinned) {
      findings.push({
        severity: "info", code: "unpinned",
        message: `"${pkg.name}" is not pinned to an exact version`,
      });
    }
  }
  return findings;
}

function globalFindings(parsed, policy) {
  const findings = [];
  if (/\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh)\b/.test(parsed.command)) {
    findings.push({
      severity: "block", code: "pipe-to-shell",
      message: "command pipes a remote download straight into a shell",
    });
  } else if (parsed.operators.length) {
    findings.push({
      severity: "warn", code: "shell-operators",
      message: `command chains multiple shell segments (${parsed.operators.join(" ")})`,
    });
  }
  for (const install of parsed.installs) {
    for (const { flag, value } of install.flags) {
      if (["--registry", "--index-url", "-i", "--extra-index-url"].includes(flag) && value) {
        findings.push({
          severity: value.startsWith("http://") ? "block" : "warn",
          code: "custom-registry",
          message: `uses a custom registry/index (${flag} ${value})`,
        });
      }
      if (flag === "--ignore-scripts") {
        findings.push({
          severity: "info", code: "ignore-scripts",
          message: "lifecycle scripts are disabled (--ignore-scripts)",
        });
      }
    }
    if (install.action === "exec") {
      findings.push({
        severity: "warn", code: "exec-package",
        message: `${install.manager} downloads and executes a package immediately`,
      });
    }
  }
  if (!parsed.installs.length) {
    findings.push({
      severity: "warn", code: "no-install-command",
      message: "no recognized package-install command was found",
    });
  }
  void policy;
  return findings;
}

export async function analyzeCommand(command, options = {}) {
  const policy = { ...DEFAULT_POLICY, ...(options.policy ?? {}) };
  const now = options.now ? new Date(options.now) : new Date();
  const cache = options.cacheFile ? await loadCacheFile(options.cacheFile) : options.cache;
  const parsed = parseInstallCommand(command);

  const packages = [];
  for (const pkg of parsed.packages) {
    const findings = [
      ...specifierFindings(pkg, policy),
      ...typosquatFindings(pkg),
      ...suspiciousNameFindings(pkg),
    ];
    let metadata = null;
    if (pkg.type === "registry" && pkg.name) {
      const meta = await resolveMetadata(pkg, { ...options, cache });
      const result = metadataFindings(pkg, meta, policy, now);
      findings.push(...result.findings);
      metadata = result.summary;
    }
    packages.push({ ...pkg, metadata, findings });
  }

  const findings = globalFindings(parsed, policy);
  const all = [...findings, ...packages.flatMap((p) => p.findings)];
  const count = (sev) => all.filter((f) => f.severity === sev).length;
  const blocked = count("block") > 0 || (policy.strict && count("warn") > 0);

  return {
    decision: blocked ? "BLOCK" : "ALLOW",
    command: parsed.command,
    installs: parsed.installs.map(({ manager, ecosystem, action }) => ({ manager, ecosystem, action })),
    packages,
    findings,
    summary: {
      packages: packages.length,
      block: count("block"),
      warn: count("warn"),
      info: count("info"),
      strict: policy.strict,
    },
  };
}

export function formatText(report) {
  const lines = [`${report.decision}: ${report.command}`];
  const render = (f, indent) => lines.push(`${indent}[${f.severity.toUpperCase()}] ${f.code}: ${f.message}`);
  for (const f of report.findings) render(f, "  ");
  for (const pkg of report.packages) {
    lines.push(`  ${pkg.ecosystem}:${pkg.name ?? pkg.raw} (${pkg.type}${pkg.version ? `@${pkg.version}` : ""})`);
    for (const f of pkg.findings) render(f, "    ");
  }
  lines.push(
    `  summary: ${report.summary.packages} package(s), ${report.summary.block} block, ` +
    `${report.summary.warn} warn, ${report.summary.info} info`,
  );
  return lines.join("\n");
}
