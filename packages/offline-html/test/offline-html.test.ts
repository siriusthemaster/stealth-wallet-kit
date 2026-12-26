import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  STRICT_HOST_ALLOWLIST,
  buildOfflineHtml,
  findExternalUrls
} from "../scripts/build-offline.mjs";

const repoRoot = resolve(import.meta.dirname, "../../..");
const htmlPath = resolve(repoRoot, "dist-ipfs/stealth-receive-offline.html");
const shaPath = resolve(repoRoot, "dist-ipfs/stealth-receive-offline.sha256");

describe("Single-file offline IPFS HTML build & allowlist check", () => {
  it("contains zero external URLs and satisfies strict host allowlist", () => {
    const html = readFileSync(htmlPath, "utf8");
    const urls = findExternalUrls(html);
    expect(STRICT_HOST_ALLOWLIST.size).toBe(0);
    expect(urls).toEqual([]);
  });

  it("enforces strict Content-Security-Policy with connect-src none", () => {
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain("Content-Security-Policy");
    expect(html).toContain("default-src 'none'");
    expect(html).toContain("connect-src 'none'");
  });

  it("matches recorded SHA-256 checksum and rebuilds deterministically", async () => {
    const html = readFileSync(htmlPath, "utf8");
    const recorded = readFileSync(shaPath, "utf8").trim().split(/\s+/)[0];
    const computed = createHash("sha256").update(html, "utf8").digest("hex");
    expect(computed).toBe(recorded);

    const rebuilt = await buildOfflineHtml();
    expect(rebuilt.sha256).toBe(recorded);
  });
});
