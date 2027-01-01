/**
 * Recovery from empty state with keys alone, on a LOCAL anvil chain.
 *
 * Chain label: local anvil, started with the Sepolia chain id (11155111) so the widget chain gate
 * passes, hardfork pinned to prague (anvil 1.10 defaults to amsterdam, whose repriced account
 * creation breaks 21000 gas transfers). It is NOT a fork of any network. Funds are anvil's disposable default account. The
 * announcer is a test-only contract placed at the canonical announcer address with anvil_setCode.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { spawn, type ChildProcess } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createServer } from "node:net";
import * as secp from "@noble/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { CANONICAL_ERC5564_ANNOUNCER } from "../src/index.js";
import type { RequestScheme } from "../src/index.js";

const CHAIN_ID = 11155111;
const MIN_BLOCKS = 2100;
const announcerFixture = JSON.parse(readFileSync(resolve(import.meta.dirname, "fixtures/test-announcer.json"), "utf8"));
const kat = JSON.parse(readFileSync(resolve(import.meta.dirname, "fixtures/erc8441-reference-kat.json"), "utf8"));

let anvil: ChildProcess | undefined;
let url = "";
let nextId = 1;

async function rpc<T = string>(method: string, params: unknown[] = []): Promise<T> {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: nextId++, method, params }) });
  const body = (await res.json()) as { result?: T; error?: { message: string } };
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result as T;
}

function freePort(): Promise<number> {
  return new Promise((ok, fail) => {
    const s = createServer();
    s.listen(0, "127.0.0.1", () => {
      const port = (s.address() as { port: number }).port;
      s.close(() => ok(port));
    });
    s.on("error", fail);
  });
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h: string) => Uint8Array.from((h.replace(/^0x/, "").match(/../g) ?? []).map((x) => parseInt(x, 16)));
const word = (n: bigint) => n.toString(16).padStart(64, "0");
const padded = (b: Uint8Array) => hex(b) + "00".repeat((32 - (b.length % 32)) % 32);

function encodeAnnounce(schemeId: number, stealth: string, eph: Uint8Array, meta: Uint8Array): string {
  const sel = hex(keccak_256(new TextEncoder().encode("announce(uint256,address,bytes,bytes)")).slice(0, 4));
  const off1 = 0x80n;
  const off2 = off1 + 32n + BigInt(padded(eph).length / 2);
  return "0x" + sel + word(BigInt(schemeId)) + word(BigInt(stealth)) + word(off1) + word(off2) + word(BigInt(eph.length)) + padded(eph) + word(BigInt(meta.length)) + padded(meta);
}

function decodeBytesPair(data: string): { eph: Uint8Array; meta: Uint8Array } {
  const b = unhex(data);
  const readWord = (at: number) => Number(BigInt("0x" + hex(b.slice(at, at + 32))));
  const o1 = readWord(0), o2 = readWord(32);
  const l1 = readWord(o1), l2 = readWord(o2);
  return { eph: b.slice(o1 + 32, o1 + 32 + l1), meta: b.slice(o2 + 32, o2 + 32 + l2) };
}

const TOPIC0 = "0x" + hex(keccak_256(new TextEncoder().encode("Announcement(uint256,address,address,bytes,bytes)")));

// --- minimal legacy transaction signing, to prove a recovered key really spends ---
function rlpBytes(b: Uint8Array): Uint8Array {
  if (b.length === 1 && b[0] < 0x80) return b;
  return Uint8Array.from([...lenPrefix(b.length, 0x80), ...b]);
}
function lenPrefix(len: number, base: number): number[] {
  if (len < 56) return [base + len];
  const l = unhex(len.toString(16).padStart(len.toString(16).length % 2 ? len.toString(16).length + 1 : len.toString(16).length, "0"));
  return [base + 55 + l.length, ...l];
}
function rlpList(items: Uint8Array[]): Uint8Array {
  const body = items.flatMap((i) => [...i]);
  return Uint8Array.from([...lenPrefix(body.length, 0xc0), ...body]);
}
function intBytes(n: bigint): Uint8Array {
  if (n === 0n) return new Uint8Array(0);
  let h = n.toString(16);
  if (h.length % 2) h = "0" + h;
  return unhex(h);
}
function signLegacyTx(key: Uint8Array, p: { nonce: bigint; gasPrice: bigint; gas: bigint; to: string; value: bigint }): string {
  const base = [intBytes(p.nonce), intBytes(p.gasPrice), intBytes(p.gas), unhex(p.to), intBytes(p.value), new Uint8Array(0)];
  const digest = keccak_256(rlpList([...base.map(rlpBytes), rlpBytes(intBytes(BigInt(CHAIN_ID))), rlpBytes(new Uint8Array(0)), rlpBytes(new Uint8Array(0))]));
  const sig = secp.sign(digest, key, { lowS: true });
  const v = BigInt(sig.recovery) + BigInt(CHAIN_ID) * 2n + 35n;
  const raw = rlpList([...base.map(rlpBytes), rlpBytes(intBytes(v)), rlpBytes(intBytes(sig.r)), rlpBytes(intBytes(sig.s))]);
  return "0x" + hex(raw);
}

beforeAll(async () => {
  const port = await freePort();
  url = `http://127.0.0.1:${port}`;
  anvil = spawn("anvil", ["--port", String(port), "--host", "127.0.0.1", "--chain-id", String(CHAIN_ID), "--hardfork", "prague", "--silent"], { stdio: "ignore" });
  const spawnError = new Promise<never>((_, bad) => anvil!.once("error", bad));
  const ready = (async () => {
    for (let i = 0; i < 100; i++) {
      try {
        if (BigInt(await rpc("eth_chainId")) === BigInt(CHAIN_ID)) return;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    throw new Error("anvil did not start");
  })();
  await Promise.race([ready, spawnError]);
  await rpc("anvil_setCode", [CANONICAL_ERC5564_ANNOUNCER, announcerFixture.runtimeBytecode]);
}, 30_000);

afterAll(() => {
  anvil?.kill("SIGKILL");
});

interface Wallet {
  scheme: RequestScheme;
  /** Everything a wallet needs to restart from nothing. For hybrid: the 128-byte seed. For 5564: spending and viewing keys. */
  secret: { seed?: Uint8Array; spend?: Uint8Array; view?: Uint8Array };
}

function walletFor(scheme: RequestScheme, foreign = false): Wallet {
  if (scheme === "erc5564") {
    const spend = new Uint8Array(32).fill(foreign ? 0x51 : 0x11);
    const view = new Uint8Array(32).fill(foreign ? 0x52 : 0x22);
    return { scheme, secret: { spend, view } };
  }
  const seed = unhex(kat[scheme].seed);
  if (foreign) {
    seed.set(new Uint8Array(32).fill(0x61), 0);
    seed.set(new Uint8Array(32).fill(0x62), 32);
    for (let i = 64; i < seed.length; i++) seed[i] ^= 0xa5;
  }
  return { scheme, secret: { seed } };
}

describe("local anvil recovery from empty state (keys alone), 2000+ blocks, no fork", () => {
  const paid: Array<{ scheme: RequestScheme; stealth: string; value: bigint; block: number }> = [];
  const VALUE = 5_000_000_000_000_000n; // 0.005 ETH of anvil play money
  let sink = "";

  it("senders pay verified request addresses, then 2100 blocks pass", async () => {
    // Sender side uses only the public request. Fresh module graph per run proves nothing is shared with the scanner.
    const lib = await import("../src/index.js");
    const [acct] = await rpc<string[]>("eth_accounts");
    sink = "0x" + "13".repeat(20);
    for (const scheme of ["mlkem1024", "mlkem768", "erc5564"] as const) {
      const w = walletFor(scheme);
      let metaUri: string;
      let spendingKey: Uint8Array;
      if (scheme === "erc5564") {
        metaUri = lib.generateStealthMetaAddress(w.secret.spend!, w.secret.view!);
        spendingKey = w.secret.spend!;
      } else {
        const keys = lib.generateHybridKeys(w.secret.seed!, lib.HYBRID_SUITES[scheme]);
        metaUri = lib.hybridMetaAddressToUri(keys.metaAddress);
        spendingKey = keys.spendingKey;
      }
      const now = Math.floor(Date.now() / 1000);
      const env = lib.createPaymentRequest({ scheme, metaAddress: metaUri, spendingKey, chainId: CHAIN_ID, amount: VALUE.toString(), now, ttlSeconds: 3600 });
      const verified = lib.verifyPaymentRequest(lib.serializePaymentRequest(env), { now, expectedChainId: CHAIN_ID });
      if (!verified.ok) throw new Error(verified.reason);
      const addr = lib.derivePaymentRequestAddress(verified.request, { now });
      const eph = unhex(addr.ephemeralPubKey);
      await rpc("eth_sendTransaction", [{ from: acct, to: addr.stealthAddress, value: "0x" + VALUE.toString(16) }]);
      await rpc("eth_sendTransaction", [{ from: acct, to: CANONICAL_ERC5564_ANNOUNCER, data: encodeAnnounce(addr.schemeId, addr.stealthAddress, eph, Uint8Array.of(addr.viewTag)), gas: "0x1e8480" }]);
      paid.push({ scheme, stealth: addr.stealthAddress, value: VALUE, block: Number(BigInt(await rpc("eth_blockNumber"))) });
    }
    // Noise: a stranger's payment and a malformed announcement for every scheme id.
    const stranger = lib.generateStealthMetaAddress(new Uint8Array(32).fill(0x71), new Uint8Array(32).fill(0x72));
    const other = lib.deriveStealthAddress(stranger);
    await rpc("eth_sendTransaction", [{ from: acct, to: CANONICAL_ERC5564_ANNOUNCER, data: encodeAnnounce(1, other.stealthAddress, unhex(other.ephemeralPubKey), Uint8Array.of(other.viewTag)), gas: "0x1e8480" }]);
    for (const id of [1, 3, 0xfff1]) {
      await rpc("eth_sendTransaction", [{ from: acct, to: CANONICAL_ERC5564_ANNOUNCER, data: encodeAnnounce(id, "0x" + "cd".repeat(20), Uint8Array.of(1, 2, 3), Uint8Array.of(9)), gas: "0x1e8480" }]);
    }
    await rpc("anvil_mine", ["0x" + MIN_BLOCKS.toString(16)]);
    const head = Number(BigInt(await rpc("eth_blockNumber")));
    expect(head - paid[0].block).toBeGreaterThanOrEqual(2000);
  }, 60_000);

  async function scan(wallet: Wallet) {
    // Empty state: a fresh module graph, no storage, only the keys in `wallet.secret`.
    vi.resetModules();
    const lib = await import("../src/index.js");
    const logs = await rpc<Array<{ topics: string[]; data: string; blockNumber: string }>>("eth_getLogs", [
      { address: CANONICAL_ERC5564_ANNOUNCER, topics: [TOPIC0], fromBlock: "0x0", toBlock: "latest" }
    ]);
    const found: Array<{ stealth: string; key: Uint8Array; block: number }> = [];
    let suite: ReturnType<typeof lib.generateHybridKeys> | null = null;
    let spendPub: Uint8Array | null = null;
    if (wallet.scheme !== "erc5564") suite = lib.generateHybridKeys(wallet.secret.seed!, lib.HYBRID_SUITES[wallet.scheme]);
    else spendPub = secp.getPublicKey(wallet.secret.spend!, true);
    const wantedId = wallet.scheme === "erc5564" ? 1 : lib.HYBRID_SUITES[wallet.scheme].schemeId;
    for (const log of logs) {
      const schemeId = Number(BigInt(log.topics[1]));
      if (schemeId !== wantedId) continue;
      const stealth = "0x" + log.topics[2].slice(26);
      const { eph, meta } = decodeBytesPair(log.data);
      const ephHex = "0x" + hex(eph);
      const stealthChecksum = lib.toChecksumAddress(stealth);
      if (wallet.scheme === "erc5564") {
        if (eph.length !== 33) continue;
        const ok = lib.checkStealthAnnouncement({ stealthAddress: stealthChecksum, ephemeralPubKey: ephHex, viewTag: meta[0], viewingPrivKey: wallet.secret.view!, spendingPubKey: spendPub! });
        if (ok) found.push({ stealth: stealthChecksum, key: lib.computeStealthPrivateKey({ spendingPrivKey: wallet.secret.spend!, viewingPrivKey: wallet.secret.view!, ephemeralPubKey: ephHex }), block: Number(BigInt(log.blockNumber)) });
      } else {
        const hs = lib.HYBRID_SUITES[wallet.scheme];
        if (eph.length !== hs.ephemeralPubKeyLength) continue;
        const ok = lib.checkHybridAnnouncement({ suite: hs, metaAddress: suite!.metaAddress, trackingKey: suite!.trackingKey, stealthAddress: stealthChecksum, ephemeralPubKey: ephHex, viewTag: meta[0] });
        if (ok) found.push({ stealth: stealthChecksum, key: lib.computeHybridStealthPrivateKey({ suite: hs, metaAddress: suite!.metaAddress, spendingKey: suite!.spendingKey, trackingKey: suite!.trackingKey, ephemeralPubKey: ephHex }), block: Number(BigInt(log.blockNumber)) });
      }
    }
    return { found, total: logs.length, lib };
  }

  it.each(["mlkem1024", "mlkem768", "erc5564"] as const)("%s: finds the payment after 2000+ blocks and spends it with the recovered key", async (scheme) => {
    const { found, total, lib } = await scan(walletFor(scheme));
    expect(total).toBeGreaterThanOrEqual(7); // 3 payments + 1 stranger + 3 malformed
    expect(found).toHaveLength(1);
    const expected = paid.find((p) => p.scheme === scheme)!;
    expect(found[0].stealth).toBe(expected.stealth);
    const head = Number(BigInt(await rpc("eth_blockNumber")));
    expect(head - found[0].block).toBeGreaterThanOrEqual(2000);
    // The recovered key controls the address.
    expect(lib.publicKeyToAddress(secp.getPublicKey(found[0].key, false))).toBe(expected.stealth);
    // And it really spends: sweep to a sink with a signed legacy transaction.
    const before = BigInt(await rpc("eth_getBalance", [sink, "latest"]));
    const balance = BigInt(await rpc("eth_getBalance", [expected.stealth, "latest"]));
    expect(balance).toBe(expected.value);
    const gasPrice = BigInt(await rpc("eth_gasPrice"));
    const nonce = BigInt(await rpc("eth_getTransactionCount", [expected.stealth, "latest"]));
    const gas = BigInt(await rpc("eth_estimateGas", [{ from: expected.stealth, to: sink, value: "0x1" }]));
    expect(gas).toBe(21000n);
    const raw = signLegacyTx(found[0].key, { nonce, gasPrice, gas, to: sink, value: balance - gas * gasPrice });
    await rpc("eth_sendRawTransaction", [raw]);
    expect(BigInt(await rpc("eth_getBalance", [sink, "latest"])) - before).toBe(balance - gas * gasPrice);
  }, 60_000);

  it.each(["mlkem1024", "mlkem768", "erc5564"] as const)("%s: foreign keys find nothing", async (scheme) => {
    const { found, total } = await scan(walletFor(scheme, true));
    expect(total).toBeGreaterThanOrEqual(7);
    expect(found).toHaveLength(0);
  }, 60_000);

  it("a wallet holding the right viewing material but a foreign spending key derives a different, wrong key", async () => {
    const lib = await import("../src/index.js");
    const own = walletFor("mlkem1024");
    const keys = lib.generateHybridKeys(own.secret.seed!, lib.HYBRID_SUITES.mlkem1024);
    const foreign = lib.generateHybridKeys(walletFor("mlkem1024", true).secret.seed!, lib.HYBRID_SUITES.mlkem1024);
    const expected = paid.find((p) => p.scheme === "mlkem1024")!;
    const logs = await rpc<Array<{ topics: string[]; data: string }>>("eth_getLogs", [
      { address: CANONICAL_ERC5564_ANNOUNCER, topics: [TOPIC0, "0x" + word(BigInt(lib.HYBRID_SUITES.mlkem1024.schemeId))], fromBlock: "0x0", toBlock: "latest" }
    ]);
    const mine = logs.find((l) => lib.toChecksumAddress("0x" + l.topics[2].slice(26)) === expected.stealth)!;
    const { eph } = decodeBytesPair(mine.data);
    const wrong = lib.computeHybridStealthPrivateKey({
      suite: lib.HYBRID_SUITES.mlkem1024, metaAddress: keys.metaAddress, spendingKey: foreign.spendingKey, trackingKey: keys.trackingKey, ephemeralPubKey: "0x" + hex(eph)
    });
    expect(lib.publicKeyToAddress(secp.getPublicKey(wrong, false))).not.toBe(expected.stealth);
  });
});
