import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(fileURLToPath(import.meta.url), "../..");
const llmsPath = resolve(repoRoot, "llms.txt");
const llmsText = readFileSync(llmsPath, "utf8");

const errors = [];

let currentSection = "";
let currentTargetFile = "";
let checkedFiles = 0;
let checkedSymbols = 0;

for (const rawLine of llmsText.split(/\r?\n/)) {
  const line = rawLine.trim();
  if (!line || line.startsWith("# ") || line.startsWith(">")) continue;
  if (line.startsWith("## ")) {
    const heading = line.slice(3).trim();
    if (heading === "Files") {
      currentSection = "files";
      currentTargetFile = "";
    } else if (heading.startsWith("Exports:")) {
      currentSection = "exports";
      currentTargetFile = heading.slice("Exports:".length).trim();
    } else if (heading.startsWith("Contracts:")) {
      currentSection = "contracts";
      currentTargetFile = heading.slice("Contracts:".length).trim();
    } else {
      currentSection = "other";
      currentTargetFile = "";
    }
    continue;
  }

  if (!line.startsWith("- ")) continue;
  const item = line.slice(2).trim();

  if (currentSection === "files") {
    const fullPath = resolve(repoRoot, item);
    checkedFiles += 1;
    if (!existsSync(fullPath)) {
      errors.push(`Missing file listed in llms.txt: ${item}`);
    }
  } else if (currentSection === "exports" || currentSection === "contracts") {
    const fullPath = resolve(repoRoot, currentTargetFile);
    checkedSymbols += 1;
    if (!existsSync(fullPath)) {
      errors.push(`Target file missing for symbol ${item}: ${currentTargetFile}`);
    } else {
      const content = readFileSync(fullPath, "utf8");
      const symRe = new RegExp(`\\b${item}\\b`);
      if (!symRe.test(content)) {
        errors.push(`Symbol "${item}" listed in llms.txt not found in ${currentTargetFile}`);
      }
    }
  }
}

// Copy hygiene check across README.md, llms.txt, and source files
const hygieneFiles = [
  "README.md",
  "llms.txt",
  "packages/widget/src/config.ts",
  "packages/widget/src/stealth.ts",
  "packages/widget/src/rpc.ts",
  "packages/widget/src/eip5792.ts",
  "packages/widget/src/flow.ts",
  "packages/widget/src/widget.ts",
  "packages/widget/src/watch-only.ts",
  "packages/widget/src/sweep.ts",
  "packages/ccip-resolver/contracts/StealthOffchainResolver.sol",
  "packages/ccip-resolver/src/eip712.ts",
  "packages/ccip-resolver/src/gateway.ts",
  "packages/ccip-resolver/src/client.ts",
  "packages/ccip-resolver/src/verified-resolution.ts",
  "packages/offline-html/src/offline-app.ts"
];

const bannedPatterns = [
  { label: "em dash", re: /\u2014/ },
  { label: "en dash", re: /\u2013/ },
  { label: "banned word: audited", re: /\baudited\b/i },
  { label: "banned word: KOL", re: /\bKOL\b/ },
  { label: "banned word: influencer", re: /\binfluencer\b/i },
  { label: "banned word: Railgun", re: /\bRailgun\b/i },
  { label: "banned token mention", re: /\$EPH\b|eph\.money/i }
];

for (const rel of hygieneFiles) {
  const full = resolve(repoRoot, rel);
  if (!existsSync(full)) continue;
  const text = readFileSync(full, "utf8");
  for (const { label, re } of bannedPatterns) {
    if (re.test(text)) {
      errors.push(`Copy hygiene violation (${label}) in ${rel}`);
    }
  }
}

if (errors.length > 0) {
  console.error("llms.txt & hygiene verification FAILED:");
  for (const e of errors) console.error("  -", e);
  process.exit(1);
}

console.log(
  `llms.txt & copy hygiene OK: ${checkedFiles} files verified, ${checkedSymbols} exports/contract symbols verified, ${hygieneFiles.length} files passed copy hygiene.`
);
