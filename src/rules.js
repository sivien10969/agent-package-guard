// Offline name-similarity and suspicious-naming rules. No network access.
import { POPULAR } from "./popular.js";
import { normalizeName } from "./parse.js";

export function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      row[j] = Math.min(
        prev[j] + 1,
        row[j - 1] + 1,
        prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
    }
    prev = row;
  }
  return prev[b.length];
}

// Fold common visual confusables so "1odash" / "rnoment" compare equal to
// the names they imitate.
export function confusableFold(name) {
  return name
    .toLowerCase()
    .replace(/rn/g, "m")
    .replace(/vv/g, "w")
    .replace(/[0]/g, "o")
    .replace(/[1|]/g, "l")
    .replace(/[5]/g, "s")
    .replace(/[8]/g, "b")
    .replace(/[-_.]/g, "");
}

const AFFIXES = [
  "python-", "py-", "node-", "js-", "npm-", "official-", "real-", "get-",
  "-js", "-py", "-python", "-cli", "-tool", "-tools", "-official", "-pkg",
  "-package", "-lib", "-sdk", "-api", "-core", "-utils", "-helper",
];

export function typosquatFindings(pkg) {
  const findings = [];
  if (!pkg.name || pkg.type !== "registry") return findings;
  const ecosystem = pkg.ecosystem;
  const popular = POPULAR[ecosystem] ?? [];
  const name = normalizeName(pkg.name, ecosystem);
  const bare = name.includes("/") ? name.split("/").pop() : name;
  if (popular.includes(name)) return findings;

  for (const target of popular) {
    const targetBare = target.includes("/") ? target.split("/").pop() : target;
    if (bare === targetBare && name !== target) {
      findings.push({
        severity: "warn", code: "scope-impersonation",
        message: `"${name}" reuses the package name of popular "${target}" under a different scope`,
        similarTo: target,
      });
      continue;
    }
    if (confusableFold(bare) === confusableFold(targetBare) && bare !== targetBare) {
      findings.push({
        severity: "block", code: "confusable-name",
        message: `"${name}" is visually confusable with popular package "${target}"`,
        similarTo: target,
      });
      continue;
    }
    const stripped = AFFIXES.reduce(
      (acc, affix) => (acc.startsWith(affix) ? acc.slice(affix.length)
        : acc.endsWith(affix) ? acc.slice(0, -affix.length) : acc),
      bare,
    );
    if (stripped !== bare && stripped === targetBare) {
      findings.push({
        severity: "warn", code: "affix-imitation",
        message: `"${name}" looks like popular package "${target}" with an added prefix/suffix`,
        similarTo: target,
      });
      continue;
    }
    if (bare.length >= 4 && targetBare.length >= 4) {
      // Adjacent transposition ("reqeusts") is the classic typosquat shape.
      let transposed = false;
      if (bare.length === targetBare.length) {
        const diff = [...bare].map((c, i) => (c === targetBare[i] ? -1 : i)).filter((i) => i >= 0);
        transposed = diff.length === 2 && diff[1] === diff[0] + 1 &&
          bare[diff[0]] === targetBare[diff[1]] && bare[diff[1]] === targetBare[diff[0]];
      }
      const distance = transposed ? 1 : levenshtein(bare, targetBare);
      if (distance === 1) {
        findings.push({
          severity: "block", code: "typosquat",
          message: `"${name}" is one edit away from popular package "${target}" (possible typosquat / hallucinated name)`,
          similarTo: target,
        });
      } else if (distance === 2 && bare.length >= 6) {
        findings.push({
          severity: "warn", code: "near-name",
          message: `"${name}" is two edits away from popular package "${target}"`,
          similarTo: target,
        });
      }
    }
  }
  // Keep only the strongest finding per package to avoid report noise.
  const rank = { block: 0, warn: 1, info: 2 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity]);
  return findings.slice(0, 1);
}

const SUSPICIOUS_KEYWORDS = [
  "crack", "keygen", "free-download", "freedownload", "official-update",
  "secure-update", "wallet-connect", "seed-phrase", "private-key",
  "airdrop", "giveaway", "miner", "stealer", "bypass", "unlocker",
];

export function suspiciousNameFindings(pkg) {
  if (!pkg.name || pkg.type !== "registry") return [];
  const bare = pkg.name.includes("/") ? pkg.name.split("/").pop() : pkg.name;
  const signals = [];
  for (const kw of SUSPICIOUS_KEYWORDS) {
    if (bare.includes(kw)) signals.push(`contains high-risk keyword "${kw}"`);
  }
  if (bare.length > 32) signals.push(`unusually long name (${bare.length} chars)`);
  const hyphens = (bare.match(/-/g) ?? []).length;
  if (hyphens >= 4) signals.push(`keyword-stuffed name (${hyphens} hyphens)`);
  const digits = (bare.match(/\d/g) ?? []).length;
  if (digits >= 3 && digits / bare.length > 0.25) signals.push("digit-heavy name");
  const letters = bare.replace(/[^a-z]/g, "");
  if (letters.length >= 8) {
    const vowels = (letters.match(/[aeiou]/g) ?? []).length;
    if (vowels / letters.length < 0.18) signals.push("random-looking name (very few vowels)");
    if (/[^aeiou]{6,}/.test(letters)) signals.push("random-looking name (long consonant run)");
  }
  if (!signals.length) return [];
  return [{
    severity: "warn",
    code: "suspicious-name",
    message: `"${pkg.name}" has suspicious naming signals: ${signals.join("; ")}`,
    signals,
  }];
}
