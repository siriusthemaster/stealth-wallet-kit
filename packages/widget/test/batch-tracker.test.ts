import { describe, expect, it } from "vitest";
import {
  BatchStatusError,
  BatchStatusLine,
  BatchTracker,
  BatchView,
  TreasuryPayoutSession,
  createMemoryStorage,
  isDefiniteSendRejection,
  mapCallsStatus,
  submitStealthPaymentWithEip5792,
  type BatchLockManager,
  type JsonRpcProvider,
  type StorageAdapter,
  type TreasuryPayment
} from "../src/index.js";

const FROM = "0x1111111111111111111111111111111111111111";
const KEY = "0xdigest-one";
const REQ = { version: "2.0.0", chainId: "0x1", from: FROM, atomicRequired: true, calls: [] };
const HASH = "0x" + "ab".repeat(32);

/** Exclusive in-process mutex standing in for navigator.locks across tabs. */
function sharedLock(): BatchLockManager {
  let tail: Promise<unknown> = Promise.resolve();
  return {
    run<T>(_name: string, fn: () => Promise<T>): Promise<T> {
      const next = tail.then(fn, fn);
      tail = next.catch(() => undefined);
      return next;
    }
  };
}

interface WalletOpts {
  sendCalls?: (n: number) => unknown | Promise<unknown>;
  status?: (n: number) => unknown | Promise<unknown>;
}

function wallet(opts: WalletOpts = {}) {
  const calls = { send: 0, status: 0, other: [] as string[] };
  const provider: JsonRpcProvider = {
    async request({ method }) {
      if (method === "wallet_sendCalls") {
        calls.send += 1;
        return opts.sendCalls ? opts.sendCalls(calls.send) : { id: "0xbatch1" };
      }
      if (method === "wallet_getCallsStatus") {
        calls.status += 1;
        return opts.status ? opts.status(calls.status) : { status: 200, receipts: [{ transactionHash: HASH, status: "0x1" }] };
      }
      calls.other.push(method);
      throw new Error("unexpected " + method);
    }
  };
  return { provider, calls };
}

function tab(storage: StorageAdapter, lock: BatchLockManager | undefined, id: string, now = () => 1_000) {
  return new BatchTracker({ storage, lock, tabId: id, now });
}

const submitArgs = (provider: JsonRpcProvider) => ({ key: KEY, chainId: 1, from: FROM, callCount: 2, provider, request: REQ });

describe("mapCallsStatus", () => {
  it("maps pending, confirmed, failed, partial and unknown", () => {
    expect(mapCallsStatus({ status: 100 }).kind).toBe("pending");
    expect(mapCallsStatus({ status: "PENDING" }).kind).toBe("pending");
    expect(mapCallsStatus({ status: 200, receipts: [{ transactionHash: HASH, status: "0x1" }] })).toMatchObject({ kind: "confirmed", txHashes: [HASH] });
    expect(mapCallsStatus({ status: 400 }).kind).toBe("failed");
    expect(mapCallsStatus({ status: 500 }).kind).toBe("failed");
    expect(mapCallsStatus({ status: 600, receipts: [{ transactionHash: HASH, status: "0x0" }] }).kind).toBe("partial");
    expect(mapCallsStatus({ status: 200, receipts: [{ transactionHash: HASH, status: "0x0" }] }).kind).toBe("partial");
  });
  it("treats everything unrecognised as unknown, never failed", () => {
    for (const raw of [null, undefined, "x", 42, {}, { status: 777 }, { status: "WEIRD" }, { status: null }]) {
      expect(mapCallsStatus(raw).kind).toBe("unknown");
    }
  });
  it("ignores malformed receipt hashes", () => {
    expect(mapCallsStatus({ status: 200, receipts: [{ transactionHash: "nothex" }, { transactionHash: HASH }, { transactionHash: HASH }] }).txHashes).toEqual([HASH]);
  });
});

describe("isDefiniteSendRejection", () => {
  it("is true only for explicit wallet refusals", () => {
    for (const code of [4001, 4100, 4200, -32601, 5700, 5710, 5760]) expect(isDefiniteSendRejection({ code })).toBe(true);
    for (const e of [new Error("timeout"), { code: -32603 }, { code: 5761 }, { code: "4001" }, null, undefined, "x"]) {
      expect(isDefiniteSendRejection(e)).toBe(false);
    }
  });
});

describe("two tabs", () => {
  it("submits once when two tabs submit the same batch concurrently (shared lock)", async () => {
    const storage = createMemoryStorage();
    const lock = sharedLock();
    const w = wallet({ sendCalls: async () => { await new Promise((r) => setTimeout(r, 5)); return { id: "0xbatch1" }; } });
    const a = tab(storage, lock, "tab-a");
    const b = tab(storage, lock, "tab-b");
    const [ra, rb] = await Promise.all([a.submit(submitArgs(w.provider)), b.submit(submitArgs(w.provider))]);
    expect(w.calls.send).toBe(1);
    expect([ra.ok, rb.ok].sort()).toEqual([false, true]);
    const loser = ra.ok ? rb : ra;
    expect(loser.ok).toBe(false);
    if (!loser.ok) {
      expect(loser.sent).toBe(false);
      expect(["IN_PROGRESS", "DUPLICATE_BATCH"]).toContain(loser.code);
    }
    expect(storage.getItem("stealth_wallet_kit:batches:v1")).not.toBeNull();
    expect(a.list()).toHaveLength(1);
  });

  it("submits once without any lock manager (synchronous claim)", async () => {
    const storage = createMemoryStorage();
    const w = wallet();
    const a = tab(storage, undefined, "tab-a");
    const b = tab(storage, undefined, "tab-b");
    const [ra, rb] = await Promise.all([a.submit(submitArgs(w.provider)), b.submit(submitArgs(w.provider))]);
    expect(w.calls.send).toBe(1);
    expect(ra.ok !== rb.ok).toBe(true);
  });

  it("backs off when a competing tab overwrites the claim before readback", async () => {
    const base = createMemoryStorage();
    let tamper = true;
    const storage: StorageAdapter = {
      getItem: (k) => base.getItem(k),
      removeItem: (k) => base.removeItem(k),
      setItem: (k, v) => {
        base.setItem(k, v);
        if (tamper) {
          tamper = false;
          const t = JSON.parse(v);
          t.records[KEY] = { ...t.records[KEY], owner: "tab-b", nonce: "claim-from-b" };
          base.setItem(k, JSON.stringify(t));
        }
      }
    };
    const w = wallet();
    const out = await tab(storage, undefined, "tab-a").submit(submitArgs(w.provider));
    expect(w.calls.send).toBe(0);
    expect(out.ok).toBe(false);
    if (!out.ok) expect(out.code).toBe("IN_PROGRESS");
  });

  it("a second tab sees the first tab's pending batch and refuses to resend", async () => {
    const storage = createMemoryStorage();
    const w = wallet();
    const a = tab(storage, sharedLock(), "tab-a");
    const b = tab(storage, sharedLock(), "tab-b");
    expect((await a.submit(submitArgs(w.provider))).ok).toBe(true);
    const second = await b.submit(submitArgs(w.provider));
    expect(second.ok).toBe(false);
    if (!second.ok) {
      expect(second.code).toBe("DUPLICATE_BATCH");
      expect(second.sent).toBe(false);
    }
    expect(w.calls.send).toBe(1);
  });

  it("a status written by one tab is visible to the other", async () => {
    const storage = createMemoryStorage();
    const w = wallet();
    const a = tab(storage, sharedLock(), "tab-a");
    const b = tab(storage, sharedLock(), "tab-b");
    await a.submit(submitArgs(w.provider));
    await a.refresh(KEY, w.provider);
    expect(b.get(KEY)?.state).toBe("CONFIRMED");
    expect(b.get(KEY)?.txHashes).toEqual([HASH]);
  });

  it("a live claim in another tab is IN_PROGRESS, a stale one becomes UNCERTAIN", async () => {
    const storage = createMemoryStorage();
    let t = 1_000;
    const now = () => t;
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const slow = wallet({ sendCalls: async () => { await gate; return { id: "0xbatch1" }; } });
    const a = tab(storage, sharedLock(), "tab-a", now);
    const b = tab(storage, sharedLock(), "tab-b", now);
    const pending = a.submit(submitArgs(slow.provider));
    await new Promise((r) => setTimeout(r, 1));
    const live = await b.submit(submitArgs(slow.provider));
    expect(!live.ok && live.code).toBe("IN_PROGRESS");
    t += 10 * 60_000; // lease long expired, tab A is presumed dead
    const stale = await tab(storage, sharedLock(), "tab-c", now).submit(submitArgs(slow.provider));
    expect(!stale.ok && stale.code).toBe("SUBMISSION_UNCERTAIN");
    release();
    await pending;
    expect(slow.calls.send).toBe(1);
  });
});

describe("reload", () => {
  it("restores confirmed and pending batches from storage in a new tracker", async () => {
    const storage = createMemoryStorage();
    const w = wallet({ sendCalls: (n) => ({ id: `0xbatch${n}` }), status: (n) => (n === 1 ? { status: 200, receipts: [{ transactionHash: HASH, status: "0x1" }] } : { status: 100 }) });
    const a = tab(storage, sharedLock(), "tab-a");
    await a.submit({ ...submitArgs(w.provider), key: "k-confirmed" });
    await a.refresh("k-confirmed", w.provider);
    await a.submit({ ...submitArgs(w.provider), key: "k-pending" });
    await a.refresh("k-pending", w.provider);

    const reloaded = tab(storage, sharedLock(), "tab-a-after-reload");
    const byKey = Object.fromEntries(reloaded.list().map((r) => [r.key, r]));
    expect(byKey["k-confirmed"]).toMatchObject({ state: "CONFIRMED", batchId: "0xbatch1", txHashes: [HASH] });
    expect(byKey["k-pending"]).toMatchObject({ state: "PENDING", batchId: "0xbatch2" });

    // The reloaded tab can keep polling the pending batch and refuses to resend either one.
    const sendsBefore = w.calls.send;
    for (const key of ["k-confirmed", "k-pending"]) {
      const again = await reloaded.submit({ ...submitArgs(w.provider), key });
      expect(again.ok).toBe(false);
    }
    expect(w.calls.send).toBe(sendsBefore);
    const done = wallet({ status: () => ({ status: 200, receipts: [{ transactionHash: HASH, status: "0x1" }] }) });
    expect((await reloaded.refresh("k-pending", done.provider))?.state).toBe("CONFIRMED");
  });

  it("a reload while the wallet prompt was open becomes UNCERTAIN and is never resent", async () => {
    const storage = createMemoryStorage();
    const hang = wallet({ sendCalls: () => new Promise(() => undefined) });
    void tab(storage, sharedLock(), "tab-a").submit(submitArgs(hang.provider)); // never resolves: page unloaded
    await new Promise((r) => setTimeout(r, 1));
    const fresh = wallet();
    const reloaded = tab(storage, sharedLock(), "tab-a-reloaded", () => 1_000 + 10 * 60_000);
    const out = await reloaded.submit(submitArgs(fresh.provider));
    expect(out.ok).toBe(false);
    if (!out.ok) expect(out.code).toBe("SUBMISSION_UNCERTAIN");
    expect(fresh.calls.send).toBe(0);
    expect(reloaded.get(KEY)?.state).toBe("UNCERTAIN");
  });

  it("a corrupt store refuses every submit instead of assuming nothing is pending", async () => {
    const storage = createMemoryStorage();
    storage.setItem("stealth_wallet_kit:batches:v1", "{not json");
    const w = wallet();
    const out = await tab(storage, undefined, "tab-a").submit(submitArgs(w.provider));
    expect(out.ok).toBe(false);
    if (!out.ok) expect(out.code).toBe("STORE_UNREADABLE");
    expect(w.calls.send).toBe(0);
  });

  it("a store that throws on read refuses to submit", async () => {
    const storage: StorageAdapter = { getItem: () => { throw new Error("denied"); }, setItem: () => undefined, removeItem: () => undefined };
    const w = wallet();
    const out = await tab(storage, undefined, "tab-a").submit(submitArgs(w.provider));
    expect(!out.ok && out.code).toBe("STORE_UNREADABLE");
    expect(w.calls.send).toBe(0);
  });

  it("a store that cannot be written refuses before calling the wallet", async () => {
    const base = createMemoryStorage();
    const storage: StorageAdapter = { getItem: (k) => base.getItem(k), removeItem: (k) => base.removeItem(k), setItem: () => { throw new Error("quota"); } };
    const w = wallet();
    const out = await tab(storage, undefined, "tab-a").submit(submitArgs(w.provider));
    expect(!out.ok && out.code).toBe("STORE_UNREADABLE");
    expect(w.calls.send).toBe(0);
  });

  it("persists no calls, addresses or keys", async () => {
    const storage = createMemoryStorage();
    const w = wallet();
    const req = { ...REQ, calls: [{ to: "0x2222222222222222222222222222222222222222", value: "0x1", data: "0xdeadbeef" }] };
    await tab(storage, undefined, "tab-a").submit({ ...submitArgs(w.provider), request: req });
    const raw = storage.getItem("stealth_wallet_kit:batches:v1") ?? "";
    expect(raw).not.toContain("2222222222222222222222222222222222222222");
    expect(raw).not.toContain("deadbeef");
  });
});

describe("unclear and unknown responses never cause a resend", () => {
  const unclear: Array<[string, WalletOpts]> = [
    ["timeout error", { sendCalls: () => { throw new Error("request timed out"); } }],
    ["internal error code", { sendCalls: () => { throw { code: -32603, message: "internal" }; } }],
    ["no id in response", { sendCalls: () => ({}) }],
    ["null response", { sendCalls: () => null }],
    ["empty id", { sendCalls: () => ({ id: "" }) }],
    ["non-numeric garbage", { sendCalls: () => 7 }]
  ];
  for (const [name, opts] of unclear) {
    it(`keeps an UNCERTAIN row and refuses resubmit after: ${name}`, async () => {
      const storage = createMemoryStorage();
      const w = wallet(opts);
      const a = tab(storage, undefined, "tab-a");
      const first = await a.submit(submitArgs(w.provider));
      expect(first.ok).toBe(false);
      if (!first.ok) {
        expect(first.code).toBe("SUBMISSION_UNCERTAIN");
        expect(first.sent).toBe(true);
      }
      expect(a.get(KEY)?.state).toBe("UNCERTAIN");
      const sends = w.calls.send;
      const retry = await a.submit(submitArgs(w.provider));
      const otherTab = await tab(storage, undefined, "tab-b").submit(submitArgs(w.provider));
      for (const r of [retry, otherTab]) {
        expect(r.ok).toBe(false);
        if (!r.ok) expect(r.code).toBe("SUBMISSION_UNCERTAIN");
      }
      expect(w.calls.send).toBe(sends);
    });
  }

  it("operator can attach a batch id, which then tracks to confirmed without any send", async () => {
    const storage = createMemoryStorage();
    const bad = wallet({ sendCalls: () => { throw new Error("timeout"); } });
    const a = tab(storage, undefined, "tab-a");
    await a.submit(submitArgs(bad.provider));
    const attached = await a.attachBatchId(KEY, "0xfound");
    expect(attached).toMatchObject({ state: "PENDING", batchId: "0xfound" });
    const ok = wallet();
    expect((await a.refresh(KEY, ok.provider))?.state).toBe("CONFIRMED");
    expect(ok.calls.send).toBe(0);
  });

  it("only an explicit operator confirmation clears an uncertain row, then a new submit is allowed", async () => {
    const storage = createMemoryStorage();
    const bad = wallet({ sendCalls: () => { throw new Error("timeout"); } });
    const a = tab(storage, undefined, "tab-a");
    await a.submit(submitArgs(bad.provider));
    expect(await a.discardUncertain(KEY)).toBe(true);
    expect(a.get(KEY)).toBeNull();
    const good = wallet();
    expect((await a.submit(submitArgs(good.provider))).ok).toBe(true);
    expect(good.calls.send).toBe(1);
  });

  it("discardUncertain and attachBatchId do nothing to pending or final rows", async () => {
    const storage = createMemoryStorage();
    const w = wallet();
    const a = tab(storage, undefined, "tab-a");
    await a.submit(submitArgs(w.provider));
    expect(await a.discardUncertain(KEY)).toBe(false);
    expect((await a.attachBatchId(KEY, "0xother"))?.batchId).toBe("0xbatch1");
  });

  it("unknown status answers keep the row tracked: null, junk, error and unknown id", async () => {
    const storage = createMemoryStorage();
    const a = tab(storage, undefined, "tab-a");
    const w = wallet({ status: (n) => [null, { status: 777 }, undefined][n - 1] });
    await a.submit(submitArgs(w.provider));
    for (let i = 0; i < 3; i++) {
      expect((await a.refresh(KEY, w.provider))?.state).toBe("UNKNOWN");
    }
    const throwing = wallet({ status: () => { throw new Error("rpc down"); } });
    expect((await a.refresh(KEY, throwing.provider))?.state).toBe("UNKNOWN");
    const unknownId = wallet({ status: () => { throw { code: 5730, message: "Unknown bundle id" }; } });
    const rec = await a.refresh(KEY, unknownId.provider);
    expect(rec?.state).toBe("UNKNOWN");
    expect(rec?.detail).toContain("5730");
    // UNKNOWN can still recover to a final state.
    const good = wallet();
    expect((await a.refresh(KEY, good.provider))?.state).toBe("CONFIRMED");
    expect(w.calls.send + throwing.calls.send + unknownId.calls.send + good.calls.send).toBe(1);
    const resend = await a.submit(submitArgs(good.provider));
    expect(resend.ok).toBe(false);
  });

  it("a final state is never overwritten by a later contradictory status", async () => {
    const storage = createMemoryStorage();
    const a = tab(storage, undefined, "tab-a");
    const w = wallet();
    await a.submit(submitArgs(w.provider));
    await a.refresh(KEY, w.provider);
    const pending = wallet({ status: () => ({ status: 100 }) });
    expect((await a.refresh(KEY, pending.provider))?.state).toBe("CONFIRMED");
    expect(pending.calls.status).toBe(0); // final rows are not even polled
    const failed = wallet({ status: () => ({ status: 500 }) });
    expect((await a.refresh(KEY, failed.provider))?.state).toBe("CONFIRMED");
  });

  it("waitForFinal times out as still tracked, not failed", async () => {
    const storage = createMemoryStorage();
    const a = tab(storage, undefined, "tab-a");
    const w = wallet({ status: () => ({ status: 100 }) });
    await a.submit(submitArgs(w.provider));
    const rec = await a.waitForFinal(KEY, w.provider, { pollIntervalMs: 0, maxPolls: 3 });
    expect(rec?.state).toBe("PENDING");
    expect(w.calls.status).toBe(3);
    expect((await a.submit(submitArgs(w.provider))).ok).toBe(false);
  });
});

describe("partial and failed batches", () => {
  it("partial (600) is final, keeps tx hashes and blocks resubmission", async () => {
    const storage = createMemoryStorage();
    const w = wallet({ status: () => ({ status: 600, receipts: [{ transactionHash: HASH, status: "0x1" }, { transactionHash: "0x" + "cd".repeat(32), status: "0x0" }] }) });
    const a = tab(storage, undefined, "tab-a");
    await a.submit(submitArgs(w.provider));
    const rec = await a.refresh(KEY, w.provider);
    expect(rec?.state).toBe("PARTIAL");
    expect(rec?.txHashes).toHaveLength(2);
    const again = await a.submit(submitArgs(w.provider));
    expect(again.ok).toBe(false);
    if (!again.ok) expect(again.code).toBe("DUPLICATE_BATCH");
    expect(w.calls.send).toBe(1);
  });

  it("failed (400/500) is final and allows a deliberate new attempt that bumps the attempt counter", async () => {
    for (const status of [400, 500]) {
      const storage = createMemoryStorage();
      const w = wallet({ status: () => ({ status }) });
      const a = tab(storage, undefined, "tab-a");
      await a.submit(submitArgs(w.provider));
      expect((await a.refresh(KEY, w.provider))?.state).toBe("FAILED");
      expect(a.guard(KEY)).toBeNull();
      const second = await a.submit(submitArgs(w.provider));
      expect(second.ok).toBe(true);
      expect(a.get(KEY)).toMatchObject({ state: "PENDING", attempt: 2 });
      expect(w.calls.send).toBe(2);
    }
  });

  it("two tabs retrying the same failed batch still send once", async () => {
    const storage = createMemoryStorage();
    const lock = sharedLock();
    const w = wallet({ status: () => ({ status: 500 }) });
    const a = tab(storage, lock, "tab-a");
    await a.submit(submitArgs(w.provider));
    await a.refresh(KEY, w.provider);
    const b = tab(storage, lock, "tab-b");
    await Promise.all([a.submit(submitArgs(w.provider)), b.submit(submitArgs(w.provider))]);
    expect(w.calls.send).toBe(2); // original plus exactly one retry
  });
});

describe("explicit rejection leaves no phantom pending row", () => {
  for (const code of [4001, 4100, 4200, -32601, 5710, 5760]) {
    it(`code ${code}`, async () => {
      const storage = createMemoryStorage();
      const w = wallet({ sendCalls: () => { throw { code, message: "no" }; } });
      const a = tab(storage, undefined, "tab-a");
      const out = await a.submit(submitArgs(w.provider));
      expect(out.ok).toBe(false);
      if (!out.ok) {
        expect(out.code).toBe("WALLET_REJECTED");
        expect(out.walletCode).toBe(code);
      }
      expect(a.list()).toEqual([]);
      expect(tab(storage, undefined, "tab-b").list()).toEqual([]);
      // and the same batch can be submitted afterwards
      const ok = wallet();
      expect((await a.submit(submitArgs(ok.provider))).ok).toBe(true);
    });
  }
});

describe("status line and controls", () => {
  it("is forward only and rejects backward moves", () => {
    const line = new BatchStatusLine();
    line.advance("CLAIMING", "c");
    line.advance("CONFIRMING", "p");
    line.advance("CONFIRMING", "p2");
    expect(line.message).toBe("p2");
    expect(() => line.advance("CLAIMING", "x")).toThrow(BatchStatusError);
    line.advance("CONFIRMED", "done");
    expect(() => line.advance("FAILED", "x")).toThrow(BatchStatusError);
    expect(line.transitions).toEqual(["IDLE", "CLAIMING", "CONFIRMING", "CONFIRMED"]);
  });

  it("every disabled control states why, across all record states", async () => {
    const storage = createMemoryStorage();
    const a = tab(storage, undefined, "tab-a");
    const view = new BatchView(a, KEY);
    const check = () => {
      const c = view.sync();
      for (const ctl of [c.submit, c.refresh, c.attachBatchId, c.confirmNotSent]) {
        if (!ctl.enabled) expect((ctl.disabledReason ?? "").length).toBeGreaterThan(5);
        else expect(ctl.disabledReason).toBeNull();
      }
      return c;
    };
    let c = check();
    expect(c.submit.enabled).toBe(true);
    expect(c.refresh.enabled).toBe(false);

    const w = wallet({ status: (n) => (n === 1 ? { status: 100 } : { status: 200, receipts: [{ transactionHash: HASH, status: "0x1" }] }) });
    await a.submit(submitArgs(w.provider));
    c = check();
    expect(c.status).toBe("CONFIRMING");
    expect(c.submit.enabled).toBe(false);
    expect(c.refresh.enabled).toBe(true);
    await a.refresh(KEY, w.provider);
    await a.refresh(KEY, w.provider);
    c = check();
    expect(c.status).toBe("CONFIRMED");
    expect(c.statusMessage).toContain(HASH);
    expect(view.line.transitions).toEqual(["IDLE", "CONFIRMING", "CONFIRMED"]);
  });

  it("uncertain rows show NEEDS_OPERATOR with resolve controls enabled and submit disabled", async () => {
    const storage = createMemoryStorage();
    const a = tab(storage, undefined, "tab-a");
    await a.submit(submitArgs(wallet({ sendCalls: () => { throw new Error("t"); } }).provider));
    const view = new BatchView(a, KEY);
    const c = view.sync();
    expect(c.status).toBe("NEEDS_OPERATOR");
    expect(c.submit.enabled).toBe(false);
    expect(c.submit.disabledReason).toContain("will not be resent");
    expect(c.attachBatchId.enabled).toBe(true);
    expect(c.confirmNotSent.enabled).toBe(true);
  });

  it("a view never moves backward even if storage briefly reads lower, and a corrupt store disables submit with a reason", async () => {
    const storage = createMemoryStorage();
    const a = tab(storage, undefined, "tab-a");
    const w = wallet();
    await a.submit(submitArgs(w.provider));
    await a.refresh(KEY, w.provider);
    const view = new BatchView(a, KEY);
    view.sync();
    expect(view.line.status).toBe("CONFIRMED");
    storage.setItem("stealth_wallet_kit:batches:v1", "garbage");
    const c = view.sync();
    expect(view.line.status).toBe("CONFIRMED");
    expect(c.submit.enabled).toBe(false);
    expect(c.submit.disabledReason).toContain("corrupt");
  });

  it("a retry after failure starts a new line for the new attempt", async () => {
    const storage = createMemoryStorage();
    const a = tab(storage, undefined, "tab-a");
    const w = wallet({ status: (n) => (n === 1 ? { status: 500 } : { status: 100 }) });
    const view = new BatchView(a, KEY);
    await a.submit(submitArgs(w.provider));
    await a.refresh(KEY, w.provider);
    expect(view.sync().status).toBe("FAILED");
    await a.submit(submitArgs(w.provider));
    expect(view.sync().status).toBe("CONFIRMING");
    expect(view.line.transitions).toEqual(["IDLE", "CONFIRMING"]);
  });
});

describe("treasury integration", () => {
  const FROMT = "0x1111111111111111111111111111111111111111";
  const pay = (i: number): TreasuryPayment => ({
    stealthAddress: "0x" + (0x1000 + i).toString(16).padStart(40, "0"),
    ephemeralPubKey: "0x02" + (i + 1).toString(16).padStart(64, "0"),
    viewTag: i,
    amountWei: BigInt(i + 1) * 1000n
  });
  const input = { chainId: 1, from: FROMT, payments: [pay(0), pay(1)] };

  function treasuryWallet(o: { send?: () => unknown; status?: (n: number) => unknown } = {}) {
    const counts = { send: 0, status: 0, tx: 0 };
    const provider: JsonRpcProvider = {
      async request({ method }) {
        switch (method) {
          case "wallet_getCapabilities": return { "0x1": { atomic: { status: "supported" } } };
          case "eth_accounts": return [FROMT];
          case "eth_chainId": return "0x1";
          case "wallet_sendCalls": counts.send += 1; return o.send ? o.send() : { id: "0xbatch1" };
          case "wallet_getCallsStatus": counts.status += 1; return o.status ? o.status(counts.status) : { status: 200, receipts: [{ transactionHash: HASH, status: "0x1" }] };
          case "eth_sendTransaction": counts.tx += 1; return HASH;
          default: throw new Error("unexpected " + method);
        }
      }
    };
    return { provider, counts };
  }

  async function prep(p: JsonRpcProvider, tracker: BatchTracker) {
    const r = await TreasuryPayoutSession.prepare(p, input, { tracker });
    if (!r.ok) throw new Error("prepare failed " + r.explanation);
    return r.session;
  }

  it("two tabs prepared on the same review: only one wallet_sendCalls happens", async () => {
    const storage = createMemoryStorage();
    const lock = sharedLock();
    const w = treasuryWallet({ send: () => ({ id: "0xbatch1" }) });
    const sa = await prep(w.provider, tab(storage, lock, "tab-a"));
    const sb = await prep(w.provider, tab(storage, lock, "tab-b"));
    const [ra, rb] = await Promise.all([
      sa.send({ approvedDigest: sa.review.digest, pollIntervalMs: 0 }),
      sb.send({ approvedDigest: sb.review.digest, pollIntervalMs: 0 })
    ]);
    expect(w.counts.send).toBe(1);
    expect(w.counts.tx).toBe(0);
    expect([ra.ok, rb.ok].sort()).toEqual([false, true]);
    const loser = ra.ok ? rb : ra;
    expect(!loser.ok && loser.code).toBe("DUPLICATE_BATCH");
    const loserSession = ra.ok ? sb : sa;
    expect(loserSession.line.status).toBe("BLOCKED");
    expect(loserSession.controls().send.enabled).toBe(false);
    expect(loserSession.controls().send.disabledReason).toBeTruthy();
  });

  it("after reload, prepare reports the tracked batch and does not offer a send", async () => {
    const storage = createMemoryStorage();
    const w = treasuryWallet();
    const s = await prep(w.provider, tab(storage, undefined, "tab-a"));
    expect((await s.send({ approvedDigest: s.review.digest, pollIntervalMs: 0 })).ok).toBe(true);
    const r = await TreasuryPayoutSession.prepare(w.provider, input, { tracker: tab(storage, undefined, "tab-reloaded") });
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.code).toBe("ALREADY_TRACKED");
      expect(r.tracked?.state).toBe("CONFIRMED");
    }
    expect(w.counts.send).toBe(1);
  });

  it("unclear wallet_sendCalls ends UNCERTAIN, with no sequential fallback and no resend", async () => {
    const storage = createMemoryStorage();
    const w = treasuryWallet({ send: () => { throw new Error("socket closed"); } });
    const tracker = tab(storage, undefined, "tab-a");
    const s = await prep(w.provider, tracker);
    const res = await s.send({ approvedDigest: s.review.digest });
    expect(!res.ok && res.code).toBe("SUBMISSION_UNCERTAIN");
    expect(s.line.status).toBe("UNCERTAIN");
    expect(s.controls().send.enabled).toBe(false);
    expect(s.controls().send.disabledReason).toContain("unclear");
    expect(w.counts.tx).toBe(0);
    const again = await TreasuryPayoutSession.prepare(w.provider, input, { tracker });
    expect(!again.ok && again.code).toBe("ALREADY_TRACKED");
    expect(w.counts.send).toBe(1);
  });

  it("explicit user rejection (4001) leaves no phantom row and the review can be sent again", async () => {
    const storage = createMemoryStorage();
    let reject = true;
    const w = treasuryWallet({ send: () => { if (reject) throw { code: 4001, message: "User rejected" }; return { id: "0xbatch1" }; } });
    const tracker = tab(storage, undefined, "tab-a");
    const s = await prep(w.provider, tracker);
    const res = await s.send({ approvedDigest: s.review.digest });
    expect(!res.ok && res.code).toBe("USER_REJECTED");
    expect(tracker.list()).toEqual([]);
    reject = false;
    const s2 = await prep(w.provider, tracker);
    expect((await s2.send({ approvedDigest: s2.review.digest, pollIntervalMs: 0 })).ok).toBe(true);
  });

  it("pending past the poll limit ends UNCONFIRMED (tracked, not failed) and blocks a rebuild", async () => {
    const storage = createMemoryStorage();
    const w = treasuryWallet({ status: () => ({ status: 100 }) });
    const tracker = tab(storage, undefined, "tab-a");
    const s = await prep(w.provider, tracker);
    const res = await s.send({ approvedDigest: s.review.digest, pollIntervalMs: 0, maxPolls: 2 });
    expect(!res.ok && res.code).toBe("UNCONFIRMED");
    expect(s.line.status).toBe("UNCONFIRMED");
    expect(s.controls().send.disabledReason).toContain("Do not resend");
    expect(tracker.get(s.review.digest)?.state).toBe("PENDING");
    expect((await TreasuryPayoutSession.prepare(w.provider, input, { tracker })).ok).toBe(false);
  });

  it("partial batch ends PARTIAL and a failed batch can be rebuilt deliberately", async () => {
    const storage = createMemoryStorage();
    const wp = treasuryWallet({ status: () => ({ status: 600, receipts: [{ transactionHash: HASH, status: "0x0" }] }) });
    const tracker = tab(storage, undefined, "tab-a");
    const s = await prep(wp.provider, tracker);
    const res = await s.send({ approvedDigest: s.review.digest, pollIntervalMs: 0 });
    expect(!res.ok && res.code).toBe("PARTIAL");
    expect(s.line.status).toBe("PARTIAL");
    expect((await TreasuryPayoutSession.prepare(wp.provider, input, { tracker })).ok).toBe(false);

    const storage2 = createMemoryStorage();
    const wf = treasuryWallet({ status: () => ({ status: 500 }) });
    const t2 = tab(storage2, undefined, "tab-a");
    const s2 = await prep(wf.provider, t2);
    const r2 = await s2.send({ approvedDigest: s2.review.digest, pollIntervalMs: 0 });
    expect(!r2.ok && r2.code).toBe("WALLET_FAILED");
    expect(s2.line.status).toBe("FAILED");
    expect((await TreasuryPayoutSession.prepare(wf.provider, input, { tracker: t2 })).ok).toBe(true);
  });

  it("without a tracker the D-312 behavior is unchanged", async () => {
    const w = treasuryWallet();
    const r = await TreasuryPayoutSession.prepare(w.provider, input);
    expect(r.ok).toBe(true);
    if (r.ok) expect((await r.session.send({ approvedDigest: r.session.review.digest, pollIntervalMs: 0 })).ok).toBe(true);
  });
});

describe("regression: sequential fallback never follows an accepted batch", () => {
  const params = {
    chainId: 1,
    from: FROM,
    stealthAddress: "0x2222222222222222222222222222222222222222",
    ephemeralPubKey: "0x02" + "11".repeat(32),
    viewTag: 1,
    amountWei: 1000n,
    pollIntervalMs: 0
  };
  for (const [name, err] of [
    ["method not found on status", { code: -32601, message: "Method not found" }],
    ["unsupported wording on status", new Error("unsupported by this wallet")]
  ] as const) {
    it(`does not send eth_sendTransaction when wallet_getCallsStatus fails with ${name}`, async () => {
      const seen: string[] = [];
      const provider: JsonRpcProvider = {
        async request({ method }) {
          seen.push(method);
          if (method === "wallet_getCapabilities") return { "0x1": { atomic: { status: "supported" } } };
          if (method === "wallet_sendCalls") return { id: "0xbatch1" };
          if (method === "wallet_getCallsStatus") throw err;
          if (method === "eth_sendTransaction") return HASH;
          throw new Error("unexpected " + method);
        }
      };
      await expect(submitStealthPaymentWithEip5792(provider, params)).rejects.toBeTruthy();
      expect(seen).not.toContain("eth_sendTransaction");
      expect(seen.filter((m) => m === "wallet_sendCalls")).toHaveLength(1);
    });
  }

  it("still falls back when wallet_sendCalls itself is refused as unsupported", async () => {
    const seen: string[] = [];
    const provider: JsonRpcProvider = {
      async request({ method }) {
        seen.push(method);
        if (method === "wallet_getCapabilities") return { "0x1": { atomic: { status: "supported" } } };
        if (method === "wallet_sendCalls") throw { code: -32601, message: "Method not found" };
        if (method === "eth_sendTransaction") return HASH;
        throw new Error("unexpected " + method);
      }
    };
    const res = await submitStealthPaymentWithEip5792(provider, params);
    expect(res.mode).toBe("sequential_fallback");
  });
});
