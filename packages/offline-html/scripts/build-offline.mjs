import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "../../..");
const entryFile = resolve(__dirname, "../src/offline-app.ts");
const outDir = resolve(repoRoot, "dist-ipfs");
const outHtmlPath = resolve(outDir, "stealth-receive-offline.html");
const outShaPath = resolve(outDir, "stealth-receive-offline.sha256");

// Strict host allowlist for pure offline IPFS build: empty set (zero external URLs allowed).
export const STRICT_HOST_ALLOWLIST = new Set([]);

export function findExternalUrls(htmlContent) {
  const re = /(?:https?:\/\/|wss?:\/\/)[^\s"'<>)`\\]+/gi;
  return htmlContent.match(re) ?? [];
}

export async function buildOfflineHtml() {
  const result = await esbuild.build({
    entryPoints: [entryFile],
    bundle: true,
    minify: true,
    format: "iife",
    target: ["es2022"],
    platform: "browser",
    write: false,
    legalComments: "none"
  });

  if (!result.outputFiles || result.outputFiles.length === 0) {
    throw new Error("esbuild produced no output.");
  }

  let jsBundle = result.outputFiles[0].text;
  jsBundle = jsBundle.replace(/<\/script>/gi, "<\\/script>");

  const csp = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'none'; img-src data:; base-uri 'none'; form-action 'none'";

  const html = [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1">',
    '  <meta http-equiv="Content-Security-Policy" content="' + csp + '">',
    "  <title>Stealth Receive Offline (IPFS Single-File)</title>",
    "  <style>",
    "    :root { color-scheme: dark; }",
    "    body { margin: 0; padding: 24px; background: #0d1117; color: #e6edf3; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }",
    "    main { max-width: 720px; margin: 0 auto; background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 20px; }",
    "    h1 { margin: 0 0 8px 0; font-size: 18px; }",
    "    p { margin: 0 0 16px 0; color: #8b949e; font-size: 13px; line-height: 1.5; }",
    "    label { display: block; font-size: 12px; color: #8b949e; margin-bottom: 6px; }",
    "    select, textarea { width: 100%; box-sizing: border-box; background: #0d1117; color: #e6edf3; border: 1px solid #30363d; border-radius: 6px; padding: 10px; font-family: inherit; font-size: 12px; margin-bottom: 14px; }",
    "    button { background: #1f6feb; color: #ffffff; border: 1px solid #388bfd; border-radius: 6px; padding: 10px 16px; font-family: inherit; font-size: 13px; font-weight: 600; cursor: pointer; }",
    "    #status-line { margin-top: 14px; padding: 10px; background: #0d1117; border-left: 3px solid #58a6ff; border-radius: 6px; font-size: 12px; }",
    "    pre { margin-top: 14px; padding: 12px; background: #0d1117; border: 1px solid #21262d; border-radius: 6px; font-size: 12px; overflow-x: auto; }",
    "  </style>",
    "</head>",
    "<body>",
    "  <main>",
    "    <h1>Stealth Receive Offline (ERC-5564)</h1>",
    "    <p>Self-contained IPFS-pinnable build. Zero external URLs. All stealth address derivation executes locally in memory.</p>",
    '    <form id="derive-form">',
    '      <label for="chain-select">Verified Chain Deployment</label>',
    '      <select id="chain-select">',
    '        <option value="1">1: Ethereum Mainnet</option>',
    '        <option value="10">10: OP Mainnet</option>',
    '        <option value="8453">8453: Base</option>',
    '        <option value="42161">42161: Arbitrum One</option>',
    '        <option value="11155111">11155111: Sepolia</option>',
    "      </select>",
    '      <label for="meta-input">ERC-5564 Stealth Meta-Address (st:eth:0x...)</label>',
    '      <textarea id="meta-input" rows="3" placeholder="st:eth:0x..."></textarea>',
    '      <button type="submit">Derive Verified Stealth Address Offline</button>',
    "    </form>",
    '    <div id="status-line">STATUS: IDLE</div>',
    '    <pre id="output-pre"></pre>',
    "  </main>",
    "  <script>" + jsBundle + "</script>",
    "</body>",
    "</html>",
    ""
  ].join("\n");

  const foundUrls = findExternalUrls(html);
  const disallowed = foundUrls.filter((u) => {
    try {
      const host = new URL(u).hostname.toLowerCase();
      return !STRICT_HOST_ALLOWLIST.has(host);
    } catch {
      return true;
    }
  });
  if (disallowed.length > 0) {
    throw new Error("Disallowed external URLs found in offline HTML: " + disallowed.join(", "));
  }

  const sha256 = createHash("sha256").update(html, "utf8").digest("hex");
  mkdirSync(outDir, { recursive: true });
  writeFileSync(outHtmlPath, html, "utf8");
  writeFileSync(outShaPath, sha256 + "  stealth-receive-offline.html\n", "utf8");

  return {
    outHtmlPath,
    outShaPath,
    bytes: Buffer.byteLength(html, "utf8"),
    sha256
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const info = await buildOfflineHtml();
  console.log(
    "Built offline HTML:",
    info.outHtmlPath,
    "(" + info.bytes + " bytes, sha256=" + info.sha256 + ")"
  );
}
