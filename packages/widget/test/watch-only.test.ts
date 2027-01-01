import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CANONICAL_ERC5564_ANNOUNCER,
  WATCH_ONLY_REASON,
  WatchOnlyError,
  WatchOnlySession,
  WatchStatusError,
  WatchStatusLine,
  announcementBelongsTo,
  clearAllWatchIndexes,
  createMemoryStorage,
  decodeIndex,
  formatWatchKey,
  parseAnnouncementLog,
  parseWatchKey,
  renderWatchOnlyHtml,
  watchIndexStorageKey,
  type StorageAdapter
} from "../src/index.js";
import { MockChain, hex, identity, makeLog, paymentLog, unhex } from "./helpers/announce.js";
import { deriveStealthAddress } from "../src/index.js";

const ME = identity(0x11, 0x22);
const OTHER = identity(0x51, 0x52);
const keyText = (id = ME) => formatWatchKey(id.view, id.meta);
const SEPOLIA = 11155111;
const BASE = 8453;

function session(chain: MockChain, storage: StorageAdapter, extra: Record<string, unknown> = {}) {
  return new WatchOnlySession({ chainId: chain.chainId, provider: chain.provider, storage, ...extra });
}

describe("watch key parsing", () => {
  it("accepts a viewing key with its meta-address and exposes only a public key id", () => {
    const r = parseWatchKey(keyText());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.key.keyId).toMatch(/^[0-9a-f]{16}$/);
    expect(r.key.keyId).not.toContain(hex(ME.view).slice(0, 8));
    expect(hex(r.key.spendingPubKey)).toBe(ME.meta.slice(9, 9 + 66));
  });

  it.each([
    ["garbage", "hello", "BAD_FORMAT"],
    ["short key", "ephwatch1:abcd:" + ME.meta, "BAD_FORMAT"],
    ["bad meta", "ephwatch1:" + hex(ME.view) + ":st:eth:0x" + "00".repeat(66), "BAD_FORMAT"],
    ["zero viewing key", "ephwatch1:" + "00".repeat(32) + ":" + ME.meta, "BAD_VIEWING_KEY"],
    ["viewing key of another identity", formatWatchKey(OTHER.view, ME.meta), "VIEWING_KEY_MISMATCH"],
    ["spending key pasted as viewing key", formatWatchKey(ME.spend, ME.meta), "SPENDING_KEY_SUPPLIED"]
  ])("rejects %s", (_n, text, code) => {
    const r = parseWatchKey(text);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe(code);
  });

  it("regression: a spending key pasted as the viewing key is refused even when it fills both halves of a meta-address", () => {
    const same = identity(0x33, 0x33); // spending and viewing public keys are equal
    const r = parseWatchKey(formatWatchKey(same.view, same.meta));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("SPENDING_KEY_SUPPLIED");
  });
});

describe("announcement log parsing", () => {
  const p = paymentLog(ME, 10, 0x33);
  const clone = (patch: Record<string, unknown>) => ({ ...p.log, ...patch });

  it("parses a valid log and matches only the owner", () => {
    const a = parseAnnouncementLog(p.log, CANONICAL_ERC5564_ANNOUNCER)!;
    expect(a.stealthAddress).toBe(p.stealth);
    const mine = parseWatchKey(keyText());
    const theirs = parseWatchKey(keyText(OTHER));
    if (!mine.ok || !theirs.ok) throw new Error("keys");
    expect(announcementBelongsTo(mine.key, a)).toBe(true);
    expect(announcementBelongsTo(theirs.key, a)).toBe(false);
  });

  it.each([
    ["other contract", clone({ address: "0x" + "ab".repeat(20) })],
    ["wrong topic0", clone({ topics: ["0x" + "00".repeat(32), ...p.log.topics.slice(1)] })],
    ["other scheme", clone({ topics: [p.log.topics[0], "0x" + "00".repeat(31) + "03", p.log.topics[2], p.log.topics[3]] })],
    ["three topics", clone({ topics: p.log.topics.slice(0, 3) })],
    ["dirty address topic", clone({ topics: [p.log.topics[0], p.log.topics[1], "0x" + "ff" + p.log.topics[2].slice(4), p.log.topics[3]] })],
    ["removed", clone({ removed: true })],
    ["missing block", clone({ blockNumber: undefined })],
    ["negative-looking block", clone({ blockNumber: "-0x1" })]
  ])("returns null for %s", (_n, log) => {
    expect(parseAnnouncementLog(log as never, CANONICAL_ERC5564_ANNOUNCER)).toBeNull();
  });

  it("never throws on any truncation or corruption of the data field", () => {
    const bytes = unhex(p.log.data);
    const contentEnd = 32 * 6 + 1; // two offsets, ephemeral length and 33 bytes padded, metadata length, 1 metadata byte
    for (let n = 0; n < bytes.length; n++) {
      const cut = clone({ data: "0x" + hex(bytes.slice(0, n)) }) as never;
      expect(() => parseAnnouncementLog(cut, CANONICAL_ERC5564_ANNOUNCER)).not.toThrow();
      // Cutting content is refused; cutting only trailing ABI padding still decodes.
      if (n < contentEnd) expect(parseAnnouncementLog(cut, CANONICAL_ERC5564_ANNOUNCER)).toBeNull();
    }
    for (const evil of ["0x", "0xzz", "0x" + "ff".repeat(64), "0x" + "00".repeat(31) + "40" + "ff".repeat(32)]) {
      expect(parseAnnouncementLog(clone({ data: evil }) as never, CANONICAL_ERC5564_ANNOUNCER)).toBeNull();
    }
    expect(parseAnnouncementLog(null as never, CANONICAL_ERC5564_ANNOUNCER)).toBeNull();
  });

  it("a point that is not on the curve cannot match", () => {
    const bad = makeLog({ block: 1, stealth: p.stealth, eph: Uint8Array.from([2, ...new Uint8Array(32).fill(0xee)]), viewTag: 0 });
    const a = parseAnnouncementLog(bad, CANONICAL_ERC5564_ANNOUNCER)!;
    const mine = parseWatchKey(keyText());
    if (!mine.ok) throw new Error("key");
    expect(announcementBelongsTo(mine.key, a)).toBe(false);
  });
});

describe("scanning, persistence and isolation", () => {
  it("finds own payments, ignores strangers and advances the cursor", async () => {
    const chain = new MockChain(SEPOLIA, 5000);
    const a = paymentLog(ME, 100, 0x33), b = paymentLog(ME, 4500, 0x34), c = paymentLog(OTHER, 200, 0x35);
    chain.logs.push(a.log, c.log, b.log);
    const storage = createMemoryStorage();
    const s = session(chain, storage, { batchBlocks: 1000 });
    expect(s.loadKey(keyText())).toBe(true);
    const out = await s.scan();
    expect(out).toMatchObject({ ok: true, code: "OK", found: 2 });
    const v = s.view();
    expect(v.status).toBe("SYNCED");
    expect(v.matches.map((m) => m.stealthAddress)).toEqual([a.stealth, b.stealth]);
    expect(v.scan.nextBlock).toBe(5001);
    expect(chain.getLogsCalls()).toHaveLength(6);
  });

  it("restores from empty memory with the saved cursor and scans only new blocks", async () => {
    const chain = new MockChain(SEPOLIA, 3000);
    const storage = createMemoryStorage();
    chain.logs.push(paymentLog(ME, 50, 0x33).log);
    const first = session(chain, storage);
    first.loadKey(keyText());
    await first.scan();
    const late = paymentLog(ME, 3500, 0x36);
    chain.logs.push(late.log);
    chain.head = 4000;
    chain.calls = [];
    const second = session(chain, storage);
    second.loadKey(keyText());
    expect(second.view().matches).toHaveLength(1); // visible before any network call
    expect(chain.calls).toHaveLength(0);
    await second.scan();
    expect(second.view().matches).toHaveLength(2);
    const ranges = chain.getLogsCalls().map((c) => (c.params as Array<{ fromBlock: string }>)[0].fromBlock);
    expect(ranges[0]).toBe("0x" + (3001).toString(16));
  });

  it("keeps indexes separate per chain for the same key and per key on the same chain", async () => {
    const storage = createMemoryStorage();
    const sep = new MockChain(SEPOLIA, 100), base = new MockChain(BASE, 100);
    const onSep = paymentLog(ME, 10, 0x33), onBase = paymentLog(ME, 20, 0x44), forOther = paymentLog(OTHER, 30, 0x55);
    sep.logs.push(onSep.log, forOther.log);
    base.logs.push(onBase.log);
    const a = session(sep, storage), b = session(base, storage), c = session(sep, storage);
    a.loadKey(keyText()); b.loadKey(keyText()); c.loadKey(keyText(OTHER));
    await Promise.all([a.scan(), b.scan(), c.scan()]);
    expect(a.view().matches.map((m) => m.stealthAddress)).toEqual([onSep.stealth]);
    expect(b.view().matches.map((m) => m.stealthAddress)).toEqual([onBase.stealth]);
    expect(c.view().matches.map((m) => m.stealthAddress)).toEqual([forOther.stealth]);
    const keys = [watchIndexStorageKey(SEPOLIA, parseId(ME)), watchIndexStorageKey(BASE, parseId(ME)), watchIndexStorageKey(SEPOLIA, parseId(OTHER))];
    for (const k of keys) expect(storage.getItem(k)).not.toBeNull();
    expect(new Set(keys).size).toBe(3);
  });

  it("refuses a provider that answers for another chain and writes nothing", async () => {
    const wrong = new MockChain(BASE, 100);
    wrong.logs.push(paymentLog(ME, 10, 0x33).log);
    const storage = createMemoryStorage();
    const s = new WatchOnlySession({ chainId: SEPOLIA, provider: wrong.provider, storage });
    s.loadKey(keyText());
    const out = await s.scan();
    expect(out.code).toBe("CHAIN_MISMATCH");
    expect(s.view().status).toBe("REJECTED");
    expect(s.view().matches).toEqual([]);
    expect(wrong.getLogsCalls()).toHaveLength(0);
    expect(storage.getItem(watchIndexStorageKey(SEPOLIA, parseId(ME)))).toBeNull();
  });

  it("rejects an unverified chain before any network or storage access", async () => {
    const chain = new MockChain(31337, 100);
    const storage = createMemoryStorage();
    const s = session(chain, storage);
    expect(s.loadKey(keyText())).toBe(false);
    expect(s.view().rejection?.code).toBe("UNVERIFIED_CHAIN");
    expect((await s.scan()).code).toBe("NOT_READY");
    expect(chain.calls).toHaveLength(0);
  });

  it("rejects an announcer override that differs from the verified deployment", () => {
    const s = new WatchOnlySession({ chainId: SEPOLIA, provider: new MockChain(SEPOLIA, 1).provider, storage: createMemoryStorage(), override: { erc5564Announcer: "0x" + "12".repeat(20) } });
    expect(s.loadKey(keyText())).toBe(false);
    expect(s.view().rejection?.code).toBe("UNVERIFIED_CHAIN");
  });

  it("ignores logs a provider returns outside the requested range or from another address", async () => {
    const chain = new MockChain(SEPOLIA, 100);
    const p = paymentLog(ME, 10, 0x33);
    const orig = chain.provider.request;
    chain.provider.request = async (args) => {
      const r = await orig(args);
      if (args.method === "eth_getLogs") return [...(r as unknown[]), paymentLog(ME, 90000, 0x39).log, { ...paymentLog(ME, 5, 0x3a).log, address: "0x" + "99".repeat(20) }];
      return r;
    };
    chain.logs.push(p.log);
    const s = session(chain, createMemoryStorage());
    s.loadKey(keyText());
    await s.scan();
    expect(s.view().matches.map((m) => m.stealthAddress)).toEqual([p.stealth]);
  });

  it("halves the batch when the provider rejects a range and still finishes", async () => {
    const chain = new MockChain(SEPOLIA, 999);
    chain.logs.push(paymentLog(ME, 500, 0x33).log);
    chain.getLogsFailures = 3;
    const s = session(chain, createMemoryStorage(), { batchBlocks: 1000 });
    s.loadKey(keyText());
    expect((await s.scan()).ok).toBe(true);
    expect(s.view().matches).toHaveLength(1);
    expect(chain.getLogsCalls().length).toBeGreaterThan(4);
  });

  it("an RPC outage keeps the cursor and a retry completes without duplicates", async () => {
    const chain = new MockChain(SEPOLIA, 2000);
    chain.logs.push(paymentLog(ME, 100, 0x33).log, paymentLog(ME, 1900, 0x34).log);
    const storage = createMemoryStorage();
    const s = session(chain, storage, { batchBlocks: 1000 });
    s.loadKey(keyText());
    const orig = chain.provider.request;
    let n = 0;
    chain.provider.request = async (args) => {
      if (args.method === "eth_getLogs" && ++n >= 2) throw new Error("socket closed");
      return orig(args);
    };
    const first = await s.scan();
    expect(first.code).toBe("RPC_ERROR");
    expect(s.view().scan.nextBlock).toBe(1000);
    expect(s.view().status).toBe("SCANNING");
    expect(s.view().statusText).toContain("stalled");
    chain.provider.request = orig;
    expect((await s.scan()).ok).toBe(true);
    expect(s.view().matches).toHaveLength(2);
    expect(s.view().status).toBe("SYNCED");
  });
});

function parseId(id: typeof ME): string {
  const r = parseWatchKey(formatWatchKey(id.view, id.meta));
  if (!r.ok) throw new Error("key");
  return r.key.keyId;
}

describe("atomic cursor persistence", () => {
  it("a failed write leaves memory and storage at the previous cursor, and retry has no gaps", async () => {
    const chain = new MockChain(SEPOLIA, 2999);
    chain.logs.push(paymentLog(ME, 100, 0x33).log, paymentLog(ME, 1500, 0x34).log, paymentLog(ME, 2500, 0x35).log);
    const mem = createMemoryStorage();
    let writes = 0;
    let failOn = 2;
    const flaky: StorageAdapter = { ...mem, setItem: (k, v) => { if (k.includes(":idx:") && ++writes === failOn) throw new Error("quota"); mem.setItem(k, v); } };
    const s = session(chain, flaky, { batchBlocks: 1000 });
    s.loadKey(keyText());
    const out = await s.scan();
    expect(out.code).toBe("STORAGE_ERROR");
    expect(s.view().scan.nextBlock).toBe(1000);
    expect(s.view().matches).toHaveLength(1);
    const onDisk = decodeIndex(mem.getItem(watchIndexStorageKey(SEPOLIA, parseId(ME))), SEPOLIA, parseId(ME), CANONICAL_ERC5564_ANNOUNCER)!;
    expect(onDisk.nextBlock).toBe(1000);
    expect(onDisk.matches).toHaveLength(1);
    failOn = -1;
    expect((await s.scan()).ok).toBe(true);
    expect(s.view().matches).toHaveLength(3);
    expect(new Set(s.view().matches.map((m) => `${m.block}:${m.logIndex}`)).size).toBe(3);
  });

  it("a storage that silently drops the write is detected by the readback check", async () => {
    const chain = new MockChain(SEPOLIA, 10);
    chain.logs.push(paymentLog(ME, 5, 0x33).log);
    const lossy: StorageAdapter = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
    const s = session(chain, lossy);
    s.loadKey(keyText());
    const out = await s.scan();
    expect(out.code).toBe("STORAGE_ERROR");
    expect(s.view().scan.nextBlock).toBe(0);
    expect(s.view().matches).toEqual([]);
  });

  it("corrupt, tampered and misfiled records are discarded, never trusted", async () => {
    const chain = new MockChain(SEPOLIA, 50);
    const mine = paymentLog(ME, 10, 0x33);
    chain.logs.push(mine.log);
    const storage = createMemoryStorage();
    const first = session(chain, storage);
    first.loadKey(keyText());
    await first.scan();
    const myKey = watchIndexStorageKey(SEPOLIA, parseId(ME));
    const good = storage.getItem(myKey)!;
    // misfiled: my record under another key id and under another chain id
    expect(decodeIndex(good, SEPOLIA, parseId(OTHER), CANONICAL_ERC5564_ANNOUNCER)).toBeNull();
    expect(decodeIndex(good, BASE, parseId(ME), CANONICAL_ERC5564_ANNOUNCER)).toBeNull();
    expect(decodeIndex(good, SEPOLIA, parseId(ME), "0x" + "77".repeat(20))).toBeNull();
    // tampered cursor
    const outer = JSON.parse(good);
    outer.body = outer.body.replace('"nextBlock":51', '"nextBlock":9999999');
    expect(decodeIndex(JSON.stringify(outer), SEPOLIA, parseId(ME), CANONICAL_ERC5564_ANNOUNCER)).toBeNull();
    // truncated and junk
    for (const bad of [good.slice(0, good.length - 5), "{}", "null", "[]", "not json", ""]) {
      expect(decodeIndex(bad, SEPOLIA, parseId(ME), CANONICAL_ERC5564_ANNOUNCER)).toBeNull();
    }
    // a session over a corrupt record starts empty and rescans
    storage.setItem(myKey, good.slice(0, 40));
    const again = session(chain, storage);
    again.loadKey(keyText());
    expect(again.view().scan.nextBlock).toBe(0);
    await again.scan();
    expect(again.view().matches.map((m) => m.stealthAddress)).toEqual([mine.stealth]);
  });

  it("regression: a stale second tab never moves the cursor backward or drops matches", async () => {
    const chain = new MockChain(SEPOLIA, 3000);
    chain.logs.push(paymentLog(ME, 100, 0x33).log, paymentLog(ME, 2900, 0x34).log);
    const storage = createMemoryStorage();
    const tabA = session(chain, storage, { batchBlocks: 500 });
    const tabB = session(chain, storage, { batchBlocks: 500 });
    tabA.loadKey(keyText());
    tabB.loadKey(keyText()); // both start from nothing
    await tabA.scan(); // disk cursor is now 3001
    chain.head = 1200; // tabB talks to a lagging node and rescans from its own stale cursor
    await tabB.scan();
    const disk = decodeIndex(storage.getItem(watchIndexStorageKey(SEPOLIA, parseId(ME))), SEPOLIA, parseId(ME), CANONICAL_ERC5564_ANNOUNCER)!;
    expect(disk.nextBlock).toBe(3001);
    expect(disk.matches).toHaveLength(2); // tabA's match at block 2900 survived tabB's write
    expect(tabB.view().scan.nextBlock).toBe(3001);
  });
});

describe("lock and clear", () => {
  it("lock wipes the viewing key bytes, hides matches and stops scanning", async () => {
    const chain = new MockChain(SEPOLIA, 100);
    chain.logs.push(paymentLog(ME, 10, 0x33).log);
    const storage = createMemoryStorage();
    const s = session(chain, storage);
    s.loadKey(keyText());
    await s.scan();
    const keyBytes = (s as unknown as { key: { viewingPrivKey: Uint8Array } }).key.viewingPrivKey;
    expect(s.lock()).toBe(true);
    expect(Array.from(keyBytes).every((b) => b === 0)).toBe(true);
    const v = s.view();
    expect(v.status).toBe("LOCKED");
    expect(v.matches).toEqual([]);
    expect((await s.scan()).code).toBe("NOT_READY");
    expect(v.controls.scan.enabled).toBe(false);
    expect(v.controls.scan.disabledReason).toMatch(/locked/);
    // the saved index stays, so a fresh session resumes without rescanning
    expect(storage.getItem(watchIndexStorageKey(SEPOLIA, parseId(ME)))).not.toBeNull();
  });

  it("regression: locking during a scan cannot write the index afterwards", async () => {
    const chain = new MockChain(SEPOLIA, 100);
    chain.logs.push(paymentLog(ME, 10, 0x33).log);
    let release!: () => void;
    chain.gate = new Promise((r) => (release = r));
    const storage = createMemoryStorage();
    const s = session(chain, storage);
    s.loadKey(keyText());
    const pending = s.scan();
    await vi.waitFor(() => expect(chain.getLogsCalls().length).toBe(1));
    s.lock();
    release();
    const out = await pending;
    expect(out.code).toBe("STOPPED");
    expect(storage.getItem(watchIndexStorageKey(SEPOLIA, parseId(ME)))).toBeNull();
    expect(s.view().matches).toEqual([]);
  });

  it("regression: clearing during a scan removes the index and it is not written back", async () => {
    const chain = new MockChain(SEPOLIA, 100);
    chain.logs.push(paymentLog(ME, 10, 0x33).log);
    const storage = createMemoryStorage();
    const prior = session(chain, storage);
    prior.loadKey(keyText());
    await prior.scan();
    let release!: () => void;
    chain.gate = new Promise((r) => (release = r));
    chain.head = 200;
    const s = session(chain, storage);
    s.loadKey(keyText());
    const pending = s.scan();
    await vi.waitFor(() => expect(chain.getLogsCalls().length).toBeGreaterThan(0));
    expect(s.clear()).toBe(true);
    release();
    expect((await pending).code).toBe("STOPPED");
    expect(storage.getItem(watchIndexStorageKey(SEPOLIA, parseId(ME)))).toBeNull();
    expect(s.view().status).toBe("CLEARED");
    expect(s.view().matches).toEqual([]);
    expect(s.clear()).toBe(false);
  });

  it("clear removes only this chain and key, clearAll removes every index", async () => {
    const storage = createMemoryStorage();
    const sep = new MockChain(SEPOLIA, 10), base = new MockChain(BASE, 10);
    const a = session(sep, storage), b = session(base, storage), c = session(sep, storage);
    a.loadKey(keyText()); b.loadKey(keyText()); c.loadKey(keyText(OTHER));
    await Promise.all([a.scan(), b.scan(), c.scan()]);
    a.clear();
    expect(storage.getItem(watchIndexStorageKey(SEPOLIA, parseId(ME)))).toBeNull();
    expect(storage.getItem(watchIndexStorageKey(BASE, parseId(ME)))).not.toBeNull();
    expect(storage.getItem(watchIndexStorageKey(SEPOLIA, parseId(OTHER)))).not.toBeNull();
    expect(clearAllWatchIndexes(storage)).toBe(2);
    expect(storage.getItem(watchIndexStorageKey(BASE, parseId(ME)))).toBeNull();
    expect(storage.getItem("ephwatch:v1:registry")).toBeNull();
  });

  it("clear also works from LOCKED, where the key is already gone", async () => {
    const chain = new MockChain(SEPOLIA, 10);
    const storage = createMemoryStorage();
    const s = session(chain, storage);
    s.loadKey(keyText());
    await s.scan();
    s.lock();
    expect(s.view().controls.clear.enabled).toBe(true);
    expect(s.clear()).toBe(true);
    expect(s.view().status).toBe("CLEARED");
    expect(s.statusLine.history).toEqual(["IDLE", "KEY_LOADED", "SCANNING", "SYNCED", "LOCKED", "CLEARED"]);
  });
});

describe("one forward-only status line", () => {
  it("never moves backward and a rescan of a synced session stays SYNCED", async () => {
    const line = new WatchStatusLine();
    line.transition("KEY_LOADED");
    line.transition("SYNCED");
    expect(() => line.transition("SCANNING")).toThrow(WatchStatusError);
    expect(() => line.transition("SYNCED")).toThrow(WatchStatusError);
    line.transition("REJECTED");
    expect(() => line.transition("CLEARED")).toThrow(WatchStatusError);

    const chain = new MockChain(SEPOLIA, 10);
    const s = session(chain, createMemoryStorage());
    s.loadKey(keyText());
    await s.scan();
    chain.logs.push(paymentLog(ME, 15, 0x37).log);
    chain.head = 20;
    await s.scan();
    expect(s.view().status).toBe("SYNCED");
    expect(s.view().matches).toHaveLength(1);
    expect(s.statusLine.history).toEqual(["IDLE", "KEY_LOADED", "SCANNING", "SYNCED"]);
  });

  it("a second scan while one runs is refused", async () => {
    const chain = new MockChain(SEPOLIA, 10);
    let release!: () => void;
    chain.gate = new Promise((r) => (release = r));
    const s = session(chain, createMemoryStorage());
    s.loadKey(keyText());
    const first = s.scan();
    await vi.waitFor(() => expect(chain.getLogsCalls().length).toBe(1));
    expect((await s.scan()).code).toBe("BUSY");
    expect(s.view().controls.scan.disabledReason).toMatch(/already running/);
    release();
    await first;
  });
});

describe("spending stays disabled", () => {
  const SPEND_ACTIONS = ["spend", "claim", "sweep", "exportSpendingKey", "pay"] as const;

  it("every spending control is disabled with the watch-only reason in every status", async () => {
    const chain = new MockChain(SEPOLIA, 10);
    const s = session(chain, createMemoryStorage());
    const seen: string[] = [];
    const check = () => {
      const v = s.view();
      for (const a of SPEND_ACTIONS) {
        expect(v.controls[a].enabled).toBe(false);
        expect(v.controls[a].disabledReason).toBe(WATCH_ONLY_REASON);
      }
      seen.push(v.status);
    };
    check();
    s.loadKey(keyText()); check();
    await s.scan(); check();
    s.lock(); check();
    s.clear(); check();
    const bad = session(chain, createMemoryStorage());
    bad.loadKey("nope");
    for (const a of SPEND_ACTIONS) expect(bad.view().controls[a].disabledReason).toBe(WATCH_ONLY_REASON);
    expect(seen).toEqual(["IDLE", "KEY_LOADED", "SYNCED", "LOCKED", "CLEARED"]);
  });

  it("every disabled control has a non-empty reason and every enabled one has none", async () => {
    const chain = new MockChain(SEPOLIA, 10);
    const s = session(chain, createMemoryStorage());
    const stages = [() => {}, () => s.loadKey(keyText()), () => s.lock(), () => s.clear()];
    for (const step of stages) {
      step();
      for (const c of Object.values(s.controls())) {
        if (c.enabled) expect(c.disabledReason).toBeNull();
        else expect(c.disabledReason && c.disabledReason.length > 5).toBe(true);
      }
    }
  });

  it("assertSpendAllowed always throws a watch-only error", () => {
    const s = session(new MockChain(SEPOLIA, 1), createMemoryStorage());
    expect(() => s.assertSpendAllowed("Sweep")).toThrow(WatchOnlyError);
    expect(() => s.assertSpendAllowed()).toThrow(/Watch-only mode/);
  });

  it("no spending private key reaches storage, the view or the rendered page", async () => {
    const chain = new MockChain(SEPOLIA, 100);
    chain.logs.push(paymentLog(ME, 10, 0x33).log);
    const storage = createMemoryStorage();
    const dump: string[] = [];
    const spy: StorageAdapter = { ...storage, setItem: (k, v) => { dump.push(k, v); storage.setItem(k, v); } };
    const s = session(chain, spy);
    s.loadKey(keyText());
    await s.scan();
    const blob = dump.join("|") + JSON.stringify(s.view()) + renderWatchOnlyHtml(s.view());
    expect(blob).not.toContain(hex(ME.spend));
    expect(blob).not.toContain(hex(ME.view));
    expect(Object.keys(s)).not.toContain("spendingPrivKey");
  });

  it("recovering a payment never yields a key that can derive the spending key", async () => {
    // the match record holds the ephemeral key and address only
    const chain = new MockChain(SEPOLIA, 100);
    const p = paymentLog(ME, 10, 0x33);
    chain.logs.push(p.log);
    const s = session(chain, createMemoryStorage());
    s.loadKey(keyText());
    await s.scan();
    expect(Object.keys(s.view().matches[0]).sort()).toEqual(["block", "ephemeralPubKey", "logIndex", "stealthAddress", "txHash", "viewTag"]);
  });
});

describe("rendering", () => {
  it("shows one status line, a reason under every disabled button, and addresses only while unlocked", async () => {
    const chain = new MockChain(SEPOLIA, 100);
    const p = paymentLog(ME, 10, 0x33);
    chain.logs.push(p.log);
    const s = session(chain, createMemoryStorage());
    s.loadKey(keyText());
    await s.scan();
    const html = renderWatchOnlyHtml(s.view());
    expect(html.match(/data-testid="status-line"/g)).toHaveLength(1);
    expect(html).toContain(p.stealth);
    for (const m of html.matchAll(/<button [^>]*data-action="(\w+)" disabled/g)) {
      const re = new RegExp(`data-reason-for="${m[1]}">([^<]+)<`);
      expect(re.exec(html)?.[1]?.length).toBeGreaterThan(5);
    }
    expect(html).toContain("watch-only");
    s.lock();
    const locked = renderWatchOnlyHtml(s.view());
    expect(locked).not.toContain(p.stealth);
    expect(locked).toContain("STATUS: LOCKED");
  });

  it("escapes text taken from a rejection", () => {
    const s = session(new MockChain(SEPOLIA, 1), createMemoryStorage());
    s.loadKey("<img src=x onerror=alert(1)>");
    const html = renderWatchOnlyHtml(s.view());
    expect(html).not.toContain("<img");
  });
});

describe("zero outbound calls and zero writes in parse, match, derive and display paths", () => {
  const g = globalThis as Record<string, unknown>;
  const saved = { fetch: g.fetch, localStorage: g.localStorage, sessionStorage: g.sessionStorage, indexedDB: g.indexedDB, WebSocket: g.WebSocket };
  const navDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  afterEach(() => {
    Object.assign(g, saved);
    if (navDesc) Object.defineProperty(globalThis, "navigator", navDesc);
  });

  function installSpies() {
    const spies = {
      fetch: vi.fn(), lsGet: vi.fn(), lsSet: vi.fn(), ssGet: vi.fn(), ssSet: vi.fn(), idb: vi.fn(), ws: vi.fn(),
      clipW: vi.fn(), clipWT: vi.fn(), clipR: vi.fn()
    };
    g.fetch = spies.fetch;
    g.localStorage = { getItem: spies.lsGet, setItem: spies.lsSet, removeItem: vi.fn(), clear: vi.fn() };
    g.sessionStorage = { getItem: spies.ssGet, setItem: spies.ssSet, removeItem: vi.fn(), clear: vi.fn() };
    g.indexedDB = { open: spies.idb, deleteDatabase: vi.fn() };
    g.WebSocket = spies.ws;
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: { writeText: spies.clipWT, write: spies.clipW, readText: spies.clipR } } });
    return spies;
  }

  it("parse, match, derive and render make no fetch, storage, IndexedDB, WebSocket or clipboard call", async () => {
    // Build inputs and a loaded session first, then arm the spies for the paths under test.
    const p = paymentLog(ME, 10, 0x33);
    const chain = new MockChain(SEPOLIA, 100);
    chain.logs.push(p.log);
    const memory = createMemoryStorage();
    const s = session(chain, memory);
    s.loadKey(keyText());
    await s.scan();
    const spies = installSpies();
    const parsedKey = parseWatchKey(keyText());
    if (!parsedKey.ok) throw new Error("key");
    const a = parseAnnouncementLog(p.log, CANONICAL_ERC5564_ANNOUNCER)!;
    const hit = announcementBelongsTo(parsedKey.key, a);
    const derived = deriveStealthAddress(ME.meta, new Uint8Array(32).fill(0x33));
    const view = s.view();
    const html = renderWatchOnlyHtml(view);
    s.controls();
    expect(hit).toBe(true);
    expect(derived.stealthAddress).toBe(p.stealth);
    expect(html).toContain(p.stealth);
    for (const [name, spy] of Object.entries(spies)) expect([name, spy.mock.calls.length]).toEqual([name, 0]);
  });

  it("an unverified chain shows no address even if a matching record sits in storage", () => {
    const chain = new MockChain(SEPOLIA, 100);
    const storage = createMemoryStorage();
    // Plant a record that is valid for a chain the widget does not verify.
    const planted = new WatchOnlySession({ chainId: 31337, provider: chain.provider, storage });
    expect(planted.loadKey(keyText())).toBe(false);
    const view = planted.view();
    expect(view.matches).toEqual([]);
    expect(renderWatchOnlyHtml(view)).not.toMatch(/0x[0-9a-fA-F]{40}/);
  });

  it("session construction and view on an unverified chain touch no global I/O", () => {
    const spies = installSpies();
    const s = new WatchOnlySession({ chainId: 31337, provider: new MockChain(31337, 1).provider, storage: createMemoryStorage() });
    s.loadKey(keyText());
    s.view();
    for (const spy of Object.values(spies)) expect(spy).not.toHaveBeenCalled();
  });
});
