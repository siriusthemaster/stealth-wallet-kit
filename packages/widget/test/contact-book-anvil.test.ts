/**
 * Contact restore from empty state with keys alone, on a LOCAL anvil chain (not a fork; no external RPC).
 * Chain id is Sepolia's (11155111) so the verified deployment gate passes. Funds are anvil play money.
 * The announcer is the test-only contract placed with anvil_setCode.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import * as secp from "@noble/secp256k1";
import { CANONICAL_ERC5564_ANNOUNCER } from "../src/index.js";
import { startAnvil, type LocalChain } from "./helpers/anvil.js";
import { TOPIC0, encodeAnnounceCall, hex, identity, unhex } from "./helpers/announce.js";

const CHAIN_ID = 11155111;
const VALUE = 3_000_000_000_000_000n;
let chain: LocalChain;
let backup = "";
let paidTo = "";
let paidBlock = 0;

const alice = identity(0x11, 0x22); // the sender wallet whose keys restore the book
const bob = identity(0x41, 0x42); // a contact
const mallory = identity(0x51, 0x52); // a foreign wallet

beforeAll(async () => {
  chain = await startAnvil(CHAIN_ID);
}, 30_000);
afterAll(() => chain?.stop());

async function emptyWallet(spend: Uint8Array, view: Uint8Array) {
  vi.resetModules();
  const lib = await import("../src/index.js");
  const book = new lib.ContactBook({ keyMaterial: lib.contactBookKeyMaterial(spend, view), storage: lib.createMemoryStorage() });
  await book.load();
  return { lib, book };
}

async function scan(who: { spend: Uint8Array; view: Uint8Array }) {
  vi.resetModules();
  const lib = await import("../src/index.js");
  const logs = await chain.rpc<Array<{ topics: string[]; data: string; blockNumber: string }>>("eth_getLogs", [
    { address: CANONICAL_ERC5564_ANNOUNCER, topics: [TOPIC0], fromBlock: "0x0", toBlock: "latest" }
  ]);
  const spendPub = secp.getPublicKey(who.spend, true);
  const found: Array<{ stealth: string; block: number; key: Uint8Array; lib: typeof lib }> = [];
  for (const log of logs) {
    const b = unhex(log.data);
    const rd = (at: number) => Number(BigInt("0x" + hex(b.slice(at, at + 32))));
    const o1 = rd(0), o2 = rd(32);
    const eph = b.slice(o1 + 32, o1 + 32 + rd(o1));
    const meta = b.slice(o2 + 32, o2 + 32 + rd(o2));
    if (eph.length !== 33) continue;
    const stealth = lib.toChecksumAddress("0x" + log.topics[2].slice(26));
    const ephHex = "0x" + hex(eph);
    if (lib.checkStealthAnnouncement({ stealthAddress: stealth, ephemeralPubKey: ephHex, viewTag: meta[0], viewingPrivKey: who.view, spendingPubKey: spendPub })) {
      found.push({ stealth, block: Number(BigInt(log.blockNumber)), key: lib.computeStealthPrivateKey({ spendingPrivKey: who.spend, viewingPrivKey: who.view, ephemeralPubKey: ephHex }), lib });
    }
  }
  return { found, total: logs.length };
}

describe("restore contacts into an empty wallet from keys, then pay and recover after 2000+ blocks", () => {
  it("backs up, restores into empty storage with the same keys, and pays the restored contact", async () => {
    const original = await emptyWallet(alice.spend, alice.view);
    await original.book.add("Bob", bob.meta);
    backup = await original.book.exportBackup();

    // Brand new wallet: empty storage, fresh module graph, only keys and the backup text.
    const fresh = await emptyWallet(alice.spend, alice.view);
    expect(fresh.book.size).toBe(0);
    const report = await fresh.book.importBackup(backup);
    expect(report.added).toHaveLength(1);
    const contact = fresh.book.list(CHAIN_ID)[0];
    expect(contact.metaAddress).toBe(bob.meta);

    const derived = fresh.lib.deriveVerifiedStealthAddress(contact.metaAddress, CHAIN_ID);
    const [acct] = await chain.rpc<string[]>("eth_accounts");
    await chain.rpc("eth_sendTransaction", [{ from: acct, to: derived.stealthAddress, value: "0x" + VALUE.toString(16) }]);
    await chain.rpc("eth_sendTransaction", [
      { from: acct, to: CANONICAL_ERC5564_ANNOUNCER, data: encodeAnnounceCall(1, derived.stealthAddress, unhex(derived.ephemeralPubKey), Uint8Array.of(derived.viewTag)), gas: "0x1e8480" }
    ]);
    paidTo = derived.stealthAddress;
    paidBlock = Number(BigInt(await chain.rpc("eth_blockNumber")));
    // Noise from a stranger so the scan has something to reject.
    const stranger = identity(0x71, 0x72);
    const sd = fresh.lib.deriveStealthAddress(stranger.meta);
    await chain.rpc("eth_sendTransaction", [
      { from: acct, to: CANONICAL_ERC5564_ANNOUNCER, data: encodeAnnounceCall(1, sd.stealthAddress, unhex(sd.ephemeralPubKey), Uint8Array.of(sd.viewTag)), gas: "0x1e8480" }
    ]);
    await chain.rpc("anvil_mine", ["0x" + (2100).toString(16)]);
    expect(Number(BigInt(await chain.rpc("eth_blockNumber"))) - paidBlock).toBeGreaterThanOrEqual(2000);
  }, 60_000);

  it("the contact recovers the payment from keys alone after 2000+ blocks", async () => {
    const { found, total } = await scan(bob);
    expect(total).toBeGreaterThanOrEqual(2);
    expect(found).toHaveLength(1);
    expect(found[0].stealth).toBe(paidTo);
    expect(Number(BigInt(await chain.rpc("eth_blockNumber"))) - found[0].block).toBeGreaterThanOrEqual(2000);
    expect(found[0].lib.publicKeyToAddress(secp.getPublicKey(found[0].key, false))).toBe(paidTo);
    expect(BigInt(await chain.rpc("eth_getBalance", [paidTo, "latest"]))).toBe(VALUE);
  }, 60_000);

  it("negative: foreign keys find nothing and cannot open the backup", async () => {
    const { found, total } = await scan(mallory);
    expect(total).toBeGreaterThanOrEqual(2);
    expect(found).toHaveLength(0);
    const foreign = await emptyWallet(mallory.spend, mallory.view);
    await expect(foreign.book.importBackup(backup)).rejects.toMatchObject({ code: "AUTH_FAILED" });
    expect(foreign.book.size).toBe(0);
    // A contact holder's own keys are not the sender's keys either.
    const bobWallet = await emptyWallet(bob.spend, bob.view);
    await expect(bobWallet.book.importBackup(backup)).rejects.toMatchObject({ code: "AUTH_FAILED" });
  });
});
