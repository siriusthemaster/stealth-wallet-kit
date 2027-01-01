/**
 * Watch-only recovery from empty state on LOCAL anvil chains.
 *
 * Chain label: two local anvil instances, started with chain ids 11155111 and 42161 so the widget
 * chain gate passes, hardfork prague. They are NOT forks of any network and no external RPC is used.
 * Funds are anvil's disposable default account. The announcer is a test-only contract placed at the
 * canonical announcer address with anvil_setCode.
 *
 * The scanner gets a viewing private key plus the meta-address (public keys). It never gets a spending key.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { CANONICAL_ERC5564_ANNOUNCER, createMemoryStorage, formatWatchKey, watchIndexStorageKey } from "../src/index.js";
import { startAnvil, type LocalChain } from "./helpers/anvil.js";
import { encodeAnnounceCall, hex, identity, unhex, type TestIdentity } from "./helpers/announce.js";

const SEPOLIA = 11155111;
const OTHER_CHAIN = 42161; // anvil refuses prague with chain id 8453 (it treats it as Base)
const MIN_BLOCKS = 2100;
const VALUE = 5_000_000_000_000_000n;

const ME = identity(0x11, 0x22);
// FOREIGN received a payment of its own (noise for ME). STRANGER was never paid by anyone.
const FOREIGN = identity(0x51, 0x52);
const STRANGER = identity(0x71, 0x72);
// Foreign spending key but MY viewing key: viewing alone must not be enough to claim a payment.
const SAME_VIEW_FOREIGN_SPEND = identity(0x99, 0x22);

let A: LocalChain;
let B: LocalChain;
const seeded = { A: [] as Array<{ stealth: string; block: number }>, B: [] as Array<{ stealth: string; block: number }> };

async function pay(chain: LocalChain, who: TestIdentity, ephFill: number, lib: typeof import("../src/index.js")) {
  const [acct] = await chain.rpc<string[]>("eth_accounts");
  const d = lib.deriveStealthAddress(who.meta, new Uint8Array(32).fill(ephFill));
  await chain.rpc("eth_sendTransaction", [{ from: acct, to: d.stealthAddress, value: "0x" + VALUE.toString(16) }]);
  await chain.rpc("eth_sendTransaction", [{ from: acct, to: CANONICAL_ERC5564_ANNOUNCER, data: encodeAnnounceCall(1, d.stealthAddress, unhex(d.ephemeralPubKey), Uint8Array.of(d.viewTag)), gas: "0x1e8480" }]);
  const block = Number(BigInt(await chain.rpc("eth_blockNumber")));
  return { stealth: d.stealthAddress, block };
}

beforeAll(async () => {
  // Sequential: parallel free-port probes can hand out the same port twice.
  A = await startAnvil(SEPOLIA);
  B = await startAnvil(OTHER_CHAIN);
  const lib = await import("../src/index.js");
  const [acct] = await A.rpc<string[]>("eth_accounts");
  // Chain A: three payments to ME with other traffic in between.
  seeded.A.push(await pay(A, ME, 0x31, lib));
  await pay(A, FOREIGN, 0x32, lib);
  seeded.A.push(await pay(A, ME, 0x33, lib));
  await A.rpc("anvil_mine", ["0x64"]);
  seeded.A.push(await pay(A, ME, 0x34, lib));
  // Malformed announcements: wrong eph length, other scheme ids.
  for (const id of [1, 3, 0xfff1]) {
    await A.rpc("eth_sendTransaction", [{ from: acct, to: CANONICAL_ERC5564_ANNOUNCER, data: encodeAnnounceCall(id, "0x" + "cd".repeat(20), Uint8Array.of(1, 2, 3), Uint8Array.of(9)), gas: "0x1e8480" }]);
  }
  // A payment that uses my viewing key but another spending key. It is not mine.
  await pay(A, SAME_VIEW_FOREIGN_SPEND, 0x35, lib);
  // Chain B: one payment to ME, a different ephemeral key, so addresses differ per chain.
  seeded.B.push(await pay(B, ME, 0x41, lib));
  await pay(B, FOREIGN, 0x42, lib);
  await Promise.all([A.rpc("anvil_mine", ["0x" + MIN_BLOCKS.toString(16)]), B.rpc("anvil_mine", ["0x" + MIN_BLOCKS.toString(16)])]);
}, 120_000);

afterAll(() => {
  A?.stop();
  B?.stop();
});

/** Fresh module graph and empty storage: the scanner holds nothing but the key text. */
async function freshSession(chain: LocalChain, id: TestIdentity, storage = createMemoryStorage(), opts: Record<string, unknown> = {}) {
  vi.resetModules();
  const lib = await import("../src/index.js");
  const s = new lib.WatchOnlySession({ chainId: chain.chainId, provider: chain.provider, storage, batchBlocks: 500, ...opts });
  const loaded = s.loadKey(lib.formatWatchKey(id.view, id.meta));
  return { s, loaded, lib, storage };
}

describe("watch-only recovery on local anvil, 2000+ blocks, no fork", () => {
  it("chain A: the seeded payments are 2000+ blocks old", async () => {
    const head = Number(BigInt(await A.rpc("eth_blockNumber")));
    expect(head - seeded.A[0].block).toBeGreaterThanOrEqual(2000);
    expect(head - seeded.A[2].block).toBeGreaterThanOrEqual(2000);
  });

  it("recovers every seeded payment from empty state with the viewing key, and nothing else", async () => {
    const { s, loaded } = await freshSession(A, ME);
    expect(loaded).toBe(true);
    const out = await s.scan();
    expect(out).toMatchObject({ ok: true, code: "OK", found: 3 });
    const v = s.view();
    expect(v.status).toBe("SYNCED");
    expect(v.matches.map((m) => m.stealthAddress)).toEqual(seeded.A.map((p) => p.stealth));
    expect(v.matches.map((m) => m.block)).toEqual(seeded.A.map((p) => p.block));
    // the addresses really hold the funds
    for (const m of v.matches) expect(BigInt(await A.rpc("eth_getBalance", [m.stealthAddress, "latest"]))).toBe(VALUE);
    // 2100+ blocks in batches of 500
    expect(A.provider.calls.filter((c) => c === "eth_getLogs").length).toBeGreaterThanOrEqual(5);
  }, 60_000);

  it("a foreign key recovers none", async () => {
    const { s } = await freshSession(A, STRANGER);
    const out = await s.scan();
    expect(out).toMatchObject({ ok: true, found: 0 });
    expect(s.view().matches).toEqual([]);
    expect(s.view().status).toBe("SYNCED");
    // another payee sees only its own single payment, none of ME's three
    const other = await freshSession(A, FOREIGN);
    await other.s.scan();
    expect(other.s.view().matches).toHaveLength(1);
    expect(seeded.A.map((p) => p.stealth)).not.toContain(other.s.view().matches[0].stealthAddress);
  }, 60_000);

  it("my viewing key with a foreign spending public key recovers none", async () => {
    const { s } = await freshSession(A, SAME_VIEW_FOREIGN_SPEND);
    // It does find the one payment that was made to that identity, and none of mine.
    await s.scan();
    const mine = new Set(seeded.A.map((p) => p.stealth));
    expect(s.view().matches).toHaveLength(1);
    for (const m of s.view().matches) expect(mine.has(m.stealthAddress)).toBe(false);
  }, 60_000);

  it("switching chains with one storage never mixes results", async () => {
    const storage = createMemoryStorage();
    const a = await freshSession(A, ME, storage);
    const b = await freshSession(B, ME, storage);
    await a.s.scan();
    await b.s.scan();
    expect(a.s.view().matches.map((m) => m.stealthAddress)).toEqual(seeded.A.map((p) => p.stealth));
    expect(b.s.view().matches.map((m) => m.stealthAddress)).toEqual(seeded.B.map((p) => p.stealth));
    const idA = watchIndexStorageKey(SEPOLIA, a.lib.parseWatchKey(formatWatchKey(ME.view, ME.meta)).ok ? (a.lib.parseWatchKey(formatWatchKey(ME.view, ME.meta)) as { key: { keyId: string } }).key.keyId : "");
    expect(storage.getItem(idA)).not.toBeNull();
    // A session configured for the second chain but pointed at chain A is refused and shows nothing.
    const wrong = await freshSession({ ...B, provider: A.provider } as LocalChain, ME, createMemoryStorage());
    const out = await wrong.s.scan();
    expect(out.code).toBe("CHAIN_MISMATCH");
    expect(wrong.s.view().matches).toEqual([]);
  }, 60_000);

  it("switching keys on one chain never mixes results", async () => {
    const storage = createMemoryStorage();
    const mine = await freshSession(A, ME, storage);
    const theirs = await freshSession(A, FOREIGN, storage);
    await Promise.all([mine.s.scan(), theirs.s.scan()]);
    expect(mine.s.view().matches).toHaveLength(3);
    expect(theirs.s.view().matches).toHaveLength(1);
    const a = new Set(mine.s.view().matches.map((m) => m.stealthAddress));
    for (const m of theirs.s.view().matches) expect(a.has(m.stealthAddress)).toBe(false);
  }, 60_000);

  it("a saved cursor survives a restart: the second run scans only new blocks, and an empty-storage restore recovers the same set", async () => {
    const storage = createMemoryStorage();
    const first = await freshSession(A, ME, storage);
    await first.s.scan();
    const late = await pay(A, ME, 0x36, first.lib);
    await A.rpc("anvil_mine", ["0x10"]);
    A.provider.calls.length = 0;
    const second = await freshSession(A, ME, storage);
    expect(second.s.view().matches).toHaveLength(3); // already known before any network call
    expect(A.provider.calls).toEqual([]);
    await second.s.scan();
    expect(second.s.view().matches.map((m) => m.stealthAddress)).toEqual([...seeded.A.map((p) => p.stealth), late.stealth]);
    expect(A.provider.calls.filter((c) => c === "eth_getLogs").length).toBe(1);
    // restore from nothing: same answer
    const empty = await freshSession(A, ME, createMemoryStorage());
    await empty.s.scan();
    expect(empty.s.view().matches.map((m) => m.stealthAddress)).toEqual(second.s.view().matches.map((m) => m.stealthAddress));
    seeded.A.push(late);
    // the tests above that count seeded payments run before this one
  }, 60_000);

  it("spending stays disabled after recovery, and the session holds no spending key", async () => {
    const { s, lib } = await freshSession(A, ME);
    await s.scan();
    const v = s.view();
    for (const a of ["spend", "claim", "sweep", "exportSpendingKey", "pay"] as const) {
      expect(v.controls[a].enabled).toBe(false);
      expect(v.controls[a].disabledReason).toBe(lib.WATCH_ONLY_REASON);
    }
    expect(() => s.assertSpendAllowed("Sweep")).toThrow(lib.WatchOnlyError);
    expect(JSON.stringify(v)).not.toContain(hex(ME.spend));
    // a spending key pasted as the viewing key is refused outright
    const bad = await freshSession(A, { ...ME, view: ME.spend });
    expect(bad.loaded).toBe(false);
    expect(bad.s.view().rejection?.code).toBe("SPENDING_KEY_SUPPLIED");
  }, 60_000);
});
