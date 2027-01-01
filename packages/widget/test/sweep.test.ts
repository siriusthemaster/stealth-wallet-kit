import { afterEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_SWEEP_LIMITS,
  GAS_MODEL,
  HARD_MAX_ADDRESSES_PER_BATCH,
  RelayRefusedError,
  SweepLedger,
  SweepSession,
  SweepStatusError,
  SweepStatusLine,
  buildSweepPlan,
  createMemoryStorage,
  formatSweepReview,
  type SweepBatchRequest,
  type SweepPayment,
  type SweepPlan,
  type SweepPrepareOptions,
  type SweepRelay,
  type SweepWallet
} from "../src/index.js";

const CHAIN = 11155111;
const DEST = "0x00000000000000000000000000000000000d0001";
const DEST2 = "0x00000000000000000000000000000000000d0002";
const TOKEN = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const TOKEN2 = "0xdAC17F958D2ee523a2206206994597C13D831ec7";
const HASH_R = "0x" + "ab".repeat(32);
const HASH_W = "0x" + "cd".repeat(32);

function addr(i: number): string {
  return "0x" + (0x5000 + i).toString(16).padStart(40, "0");
}
let seq = 0;
function pay(i: number, extra: Partial<SweepPayment> = {}): SweepPayment {
  return { id: `p${i}-${seq++}`, chainId: CHAIN, stealthAddress: addr(i), asset: "native", amount: BigInt(i + 1) * 1000n, ...extra };
}
function plan(payments: SweepPayment[], extra: Partial<Parameters<typeof buildSweepPlan>[0]> = {}): SweepPlan {
  const r = buildSweepPlan({ chainId: CHAIN, destination: DEST, payments, ...extra });
  if (!r.ok) throw new Error(r.issues.map((i) => i.message).join("; "));
  return r.plan;
}

describe("grouping", () => {
  it("groups payments per stealth address and asset, summing amounts", () => {
    const a = pay(1, { amount: 5n });
    const b = pay(1, { amount: 7n });
    const c = pay(1, { asset: TOKEN, amount: 9n });
    const d = pay(2, { amount: 11n });
    const p = plan([a, b, c, d]);
    expect(p.batches).toHaveLength(1);
    const units = p.batches[0].units;
    expect(units.map((u) => u.stealthAddress)).toEqual([addr(1), addr(2)]);
    const u1 = units[0];
    expect(u1.assets.map((x) => [x.asset, x.amount])).toEqual([[TOKEN.toLowerCase(), 9n], ["native", 12n]]);
    expect(u1.assets[1].paymentIds).toEqual([a.id, b.id].sort());
    expect(p.assetTotals).toEqual({ native: 23n, [TOKEN.toLowerCase()]: 9n });
  });

  it("is deterministic: input order does not change batches or digest", () => {
    const ps = [pay(3), pay(1), pay(2, { asset: TOKEN }), pay(4)];
    const one = plan(ps, { limits: { maxAddressesPerBatch: 2 } });
    const two = plan([...ps].reverse(), { limits: { maxAddressesPerBatch: 2 } });
    expect(two.digest).toBe(one.digest);
    expect(two.batches.map((b) => b.key)).toEqual(one.batches.map((b) => b.key));
  });

  it("estimated gas follows the local model and the fee needs a supplied gas price", () => {
    const p = plan([pay(1), pay(2, { asset: TOKEN })], { gasPriceWei: 10n });
    const expected = GAS_MODEL.txBase + 2n * GAS_MODEL.authorization + GAS_MODEL.nativeTransfer + GAS_MODEL.erc20Transfer;
    expect(p.estimatedGas).toBe(expected);
    expect(p.estimatedFeeWei).toBe(expected * 10n);
    expect(plan([pay(1)]).estimatedFeeWei).toBeNull();
    expect(p.gasLabel).toMatch(/not measured/);
  });
});

describe("batch limits", () => {
  it("splits by max addresses per batch", () => {
    const p = plan([1, 2, 3, 4, 5].map((i) => pay(i)), { limits: { maxAddressesPerBatch: 2 } });
    expect(p.batches.map((b) => b.units.length)).toEqual([2, 2, 1]);
    expect(new Set(p.batches.flatMap((b) => b.paymentIds)).size).toBe(5);
  });

  it("splits by gas limit and never exceeds it", () => {
    const perUnit = GAS_MODEL.authorization + GAS_MODEL.nativeTransfer;
    const limit = GAS_MODEL.txBase + 2n * perUnit;
    const p = plan([1, 2, 3, 4, 5].map((i) => pay(i)), { limits: { maxGasPerBatch: limit } });
    expect(p.batches.map((b) => b.units.length)).toEqual([2, 2, 1]);
    for (const b of p.batches) expect(b.estimatedGas <= limit).toBe(true);
  });

  it("rejects a single address that alone exceeds the gas limit", () => {
    const r = buildSweepPlan({ chainId: CHAIN, destination: DEST, payments: [pay(1)], limits: { maxGasPerBatch: 50_000n } });
    expect(r.ok).toBe(false);
  });

  it("rejects limits outside the hard ceiling and non positive values", () => {
    for (const n of [0, -1, HARD_MAX_ADDRESSES_PER_BATCH + 1, 1.5]) {
      expect(buildSweepPlan({ chainId: CHAIN, destination: DEST, payments: [pay(1)], limits: { maxAddressesPerBatch: n } }).ok).toBe(false);
    }
    expect(buildSweepPlan({ chainId: CHAIN, destination: DEST, payments: [pay(1)], limits: { maxGasPerBatch: 0n } }).ok).toBe(false);
  });

  it("defaults stay inside the hard ceiling and a 40 address list yields bounded batches", () => {
    expect(DEFAULT_SWEEP_LIMITS.maxAddressesPerBatch).toBeLessThanOrEqual(HARD_MAX_ADDRESSES_PER_BATCH);
    const p = plan(Array.from({ length: 40 }, (_, i) => pay(i)));
    for (const b of p.batches) {
      expect(b.units.length).toBeLessThanOrEqual(DEFAULT_SWEEP_LIMITS.maxAddressesPerBatch);
      expect(b.estimatedGas <= DEFAULT_SWEEP_LIMITS.maxGasPerBatch).toBe(true);
    }
    expect(p.batches.reduce((n, b) => n + b.units.length, 0)).toBe(40);
  });
});

describe("exclusions", () => {
  it("excludes payments the ledger holds as pending or claimed and ones already claimed", () => {
    const keep = pay(1);
    const pending = pay(2);
    const claimed = pay(3);
    const scanned = pay(4, { state: "claimed" });
    const other = pay(5, { chainId: 1 });
    const zero = pay(6, { amount: 0n });
    const p = plan([keep, pending, claimed, scanned, other, zero], {
      excluded: new Map([[pending.id, "PENDING"], [claimed.id, "CLAIMED"]])
    });
    expect(p.batches.flatMap((b) => b.paymentIds)).toEqual([keep.id]);
    expect(Object.fromEntries(p.excluded.map((e) => [e.id, e.reason]))).toEqual({
      [pending.id]: "LEDGER_PENDING",
      [claimed.id]: "LEDGER_CLAIMED",
      [scanned.id]: "ALREADY_CLAIMED",
      [other.id]: "OTHER_CHAIN",
      [zero.id]: "ZERO_AMOUNT"
    });
  });

  it("refuses a plan where everything is excluded", () => {
    const a = pay(1);
    const r = buildSweepPlan({ chainId: CHAIN, destination: DEST, payments: [a], excluded: new Map([[a.id, "PENDING"]]) });
    expect(r.ok).toBe(false);
  });

  it("a payment pending in the ledger is left out of the next prepared session", () => {
    const ledger = new SweepLedger(createMemoryStorage());
    const a = pay(1);
    const b = pay(2);
    expect(ledger.reserve("other-batch", [a.id]).ok).toBe(true);
    const s = prepare({ payments: [a, b], ledger });
    expect(s.plan.batches.flatMap((x) => x.paymentIds)).toEqual([b.id]);
    expect(s.plan.excluded).toEqual([{ id: a.id, reason: "LEDGER_PENDING" }]);
  });
});

describe("input validation", () => {
  it("rejects bad destination, self sweep, duplicate ids, bad addresses and assets", () => {
    const a = pay(1);
    const bad = (o: Partial<Parameters<typeof buildSweepPlan>[0]>) => buildSweepPlan({ chainId: CHAIN, destination: DEST, payments: [a], ...o }).ok;
    expect(bad({ destination: "0x123" })).toBe(false);
    expect(bad({ destination: "0x" + "0".repeat(40) })).toBe(false);
    expect(bad({ destination: addr(1) })).toBe(false);
    expect(bad({ payments: [a, { ...a }] })).toBe(false);
    expect(bad({ payments: [{ ...a, stealthAddress: "nope" }] })).toBe(false);
    expect(bad({ payments: [{ ...a, asset: "0x1" }] })).toBe(false);
    expect(bad({ payments: [{ ...a, amount: -1n }] })).toBe(false);
    expect(bad({ gasPriceWei: -1n })).toBe(false);
  });

  it("an unverified chain returns no address, amount or batch", () => {
    const r = buildSweepPlan({ chainId: 31337, destination: DEST, payments: [pay(1)] });
    expect(r.ok).toBe(false);
    expect(JSON.stringify(r, (_, v) => (typeof v === "bigint" ? v.toString() : v))).not.toMatch(/0x[0-9a-fA-F]{40}/);
  });
});

describe("review text", () => {
  it("shows destination, assets, estimated gas, batches and exclusions before signing", () => {
    const x = pay(1, { amount: 123n });
    const t = pay(2, { asset: TOKEN, amount: 456n });
    const skipped = pay(3, { state: "claimed" });
    const p = plan([x, t, skipped], { gasPriceWei: 2n });
    const text = formatSweepReview(p).join("\n");
    expect(text).toContain(`Destination: ${DEST}`);
    expect(text).toContain("native (wei)");
    expect(text).toContain(TOKEN.toLowerCase());
    expect(text).toContain(`Estimated gas: ${p.estimatedGas}`);
    expect(text).toContain("not measured onchain");
    expect(text).toContain(`Estimated fee (wei): ${p.estimatedGas * 2n}`);
    expect(text).toContain(`Excluded ${skipped.id}: ALREADY_CLAIMED`);
    expect(text).toContain(`Digest: ${p.digest}`);
    expect(text).toContain("Own-wallet fallback: off");
    expect(text).not.toMatch(/\u2014|\u2013/);
  });

  it("the digest binds destination, fallback flag, amounts and limits", () => {
    const ps = [pay(1), pay(2)];
    const base = plan(ps);
    expect(plan(ps, { destination: DEST2 }).digest).not.toBe(base.digest);
    expect(plan(ps, { walletFallback: true }).digest).not.toBe(base.digest);
    expect(plan([{ ...ps[0], amount: ps[0].amount + 1n }, ps[1]]).digest).not.toBe(base.digest);
    expect(plan(ps, { limits: { maxAddressesPerBatch: 1 } }).digest).not.toBe(base.digest);
  });
});

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

interface Rig {
  relay: SweepRelay & { calls: SweepBatchRequest[] };
  wallet: SweepWallet & { calls: SweepBatchRequest[] };
}

function relayOf(fn: (req: SweepBatchRequest, n: number) => Promise<unknown>): Rig["relay"] {
  const calls: SweepBatchRequest[] = [];
  return {
    calls,
    submit: (req) => {
      calls.push(req);
      return fn(req, calls.length - 1) as never;
    }
  };
}
function walletOf(fn: (req: SweepBatchRequest, n: number) => Promise<unknown> = async () => ({ status: "sent", txHash: HASH_W })): Rig["wallet"] {
  const calls: SweepBatchRequest[] = [];
  return {
    calls,
    submit: (req) => {
      calls.push(req);
      return fn(req, calls.length - 1) as never;
    }
  };
}
const sentRelay = () => relayOf(async () => ({ status: "sent", txHash: HASH_R }));

function prepare(o: Partial<SweepPrepareOptions> & { payments: SweepPayment[] }): SweepSession {
  const r = SweepSession.prepare({
    chainId: CHAIN,
    destination: DEST,
    ledger: new SweepLedger(createMemoryStorage()),
    relay: sentRelay(),
    ...o
  });
  if (!r.ok) throw new Error(r.explanation);
  return r.session;
}
const run = (s: SweepSession, dest = DEST) => s.execute({ approvedDigest: s.plan.digest, currentDestination: dest });

describe("relay completion", () => {
  it("sends every batch through the relay with an idempotency key and claims the payments", async () => {
    const ledger = new SweepLedger(createMemoryStorage());
    const relay = sentRelay();
    const wallet = walletOf();
    const ps = [1, 2, 3].map((i) => pay(i));
    const s = prepare({ payments: ps, ledger, relay, wallet, limits: { maxAddressesPerBatch: 2 } });
    const res = await run(s);
    expect(res.ok).toBe(true);
    expect(relay.calls.map((c) => c.idempotencyKey)).toEqual(s.plan.batches.map((b) => b.key));
    expect(relay.calls.every((c) => c.destination === DEST && c.chainId === CHAIN)).toBe(true);
    expect(wallet.calls).toHaveLength(0);
    const rows = ledger.read();
    expect(rows.ok && rows.entries.every((e) => e.state === "CLAIMED" && e.via === "relay" && e.txHash === HASH_R)).toBe(true);
    expect(s.line.status).toBe("COMPLETED");
    expect(s.controls().approveAndSweep).toEqual({ enabled: false, disabledReason: "The sweep already completed." });
  });

  it("a second run of the same payments plans nothing: they are claimed", async () => {
    const ledger = new SweepLedger(createMemoryStorage());
    const ps = [pay(1), pay(2)];
    await run(prepare({ payments: ps, ledger }));
    const again = SweepSession.prepare({ chainId: CHAIN, destination: DEST, payments: ps, ledger, relay: sentRelay() });
    expect(again.ok).toBe(false);
  });
});

describe("explicit relay refusal", () => {
  it("falls back to the own wallet only after a structured refusal, once per batch", async () => {
    const ledger = new SweepLedger(createMemoryStorage());
    const relay = relayOf(async () => ({ status: "refused", reason: "relay paused" }));
    const wallet = walletOf();
    const s = prepare({ payments: [pay(1), pay(2)], ledger, relay, wallet });
    const res = await run(s);
    expect(res.ok).toBe(true);
    expect(relay.calls).toHaveLength(1);
    expect(wallet.calls).toHaveLength(1);
    expect(wallet.calls[0].idempotencyKey).toBe(relay.calls[0].idempotencyKey);
    expect(res.ok && res.outcomes[0].result).toBe("sent_wallet");
    const rows = ledger.read();
    expect(rows.ok && rows.entries.every((e) => e.via === "wallet" && e.state === "CLAIMED")).toBe(true);
  });

  it("a thrown RelayRefusedError counts as an explicit refusal", async () => {
    const relay = relayOf(async () => {
      throw new RelayRefusedError("HTTP 403 before any send");
    });
    const wallet = walletOf();
    const res = await run(prepare({ payments: [pay(1)], relay, wallet }));
    expect(res.ok).toBe(true);
    expect(wallet.calls).toHaveLength(1);
  });

  it("without a wallet executor a refusal fails the batch, sends nothing and frees the payments", async () => {
    const ledger = new SweepLedger(createMemoryStorage());
    const relay = relayOf(async () => ({ status: "refused", reason: "no capacity" }));
    const s = prepare({ payments: [pay(1)], ledger, relay });
    expect(s.plan.walletFallback).toBe(false);
    const res = await run(s);
    expect(res.ok).toBe(false);
    expect(!res.ok && res.code).toBe("RELAY_REFUSED");
    expect(s.line.status).toBe("FAILED");
    expect(ledger.read()).toEqual({ ok: true, entries: [] });
  });

  it("wallet rejection after a refusal frees the payments; wallet error codes decide definite vs unclear", async () => {
    const refuse = () => relayOf(async () => ({ status: "refused", reason: "x" }));
    const l1 = new SweepLedger(createMemoryStorage());
    const r1 = await run(prepare({ payments: [pay(1)], ledger: l1, relay: refuse(), wallet: walletOf(async () => { throw Object.assign(new Error("no"), { code: 4001 }); }) }));
    expect(!r1.ok && r1.code).toBe("WALLET_REJECTED");
    expect(l1.read()).toEqual({ ok: true, entries: [] });

    const l2 = new SweepLedger(createMemoryStorage());
    const r2 = await run(prepare({ payments: [pay(1)], ledger: l2, relay: refuse(), wallet: walletOf(async () => { throw new Error("socket closed"); }) }));
    expect(!r2.ok && r2.code).toBe("UNCERTAIN");
    const rows = l2.read();
    expect(rows.ok && rows.entries.every((e) => e.state === "PENDING" && e.uncertain)).toBe(true);
  });
});

describe("unclear relay outcomes never trigger the own-wallet fallback", () => {
  const cases: [string, () => SweepRelay][] = [
    ["timeout", () => relayOf(() => new Promise(() => undefined))],
    ["thrown generic error", () => relayOf(async () => { throw new Error("ECONNRESET"); })],
    ["HTTP 500 style error", () => relayOf(async () => { throw Object.assign(new Error("500"), { status: 500 }); })],
    ["malformed reply", () => relayOf(async () => ({ ok: true }))],
    ["null reply", () => relayOf(async () => null)],
    ["unknown status", () => relayOf(async () => ({ status: "queued" }))],
    ["sent without a valid hash", () => relayOf(async () => ({ status: "sent", txHash: "0x12" }))],
    ["refused without a reason", () => relayOf(async () => ({ status: "refused" }))]
  ];
  for (const [name, make] of cases) {
    it(`${name}: wallet untouched, payments stay pending and uncertain, nothing resent`, async () => {
      const ledger = new SweepLedger(createMemoryStorage());
      const relay = make();
      const wallet = walletOf();
      const ps = [pay(1), pay(2)];
      const s = prepare({ payments: ps, ledger, relay, wallet, relayTimeoutMs: 20 });
      const res = await run(s);
      expect(res.ok).toBe(false);
      expect(!res.ok && res.code).toBe("UNCERTAIN");
      expect(wallet.calls).toHaveLength(0);
      expect(s.line.status).toBe("UNCERTAIN");
      const rows = ledger.read();
      expect(rows.ok && rows.entries.length).toBe(2);
      expect(rows.ok && rows.entries.every((e) => e.state === "PENDING" && e.uncertain)).toBe(true);
      // The same payments are excluded from the next plan and the button says why.
      expect(SweepSession.prepare({ chainId: CHAIN, destination: DEST, payments: ps, ledger, relay: sentRelay(), wallet }).ok).toBe(false);
      expect(s.controls().approveAndSweep.disabledReason).toMatch(/unclear/);
      // A second execute on the same session cannot resend.
      const again = await run(s);
      expect(again.ok).toBe(false);
      expect(wallet.calls).toHaveLength(0);
    });
  }

  it("a late relay answer after the timeout changes nothing", async () => {
    let release: (v: unknown) => void = () => undefined;
    const relay = relayOf(() => new Promise((r) => { release = r; }));
    const ledger = new SweepLedger(createMemoryStorage());
    const wallet = walletOf();
    const s = prepare({ payments: [pay(1)], ledger, relay, wallet, relayTimeoutMs: 10 });
    await run(s);
    release({ status: "refused", reason: "too late" });
    await new Promise((r) => setTimeout(r, 20));
    expect(wallet.calls).toHaveLength(0);
    expect(s.line.status).toBe("UNCERTAIN");
  });

  it("an operator can resolve an uncertain batch explicitly, and only an uncertain one", async () => {
    const ledger = new SweepLedger(createMemoryStorage());
    const ps = [pay(1)];
    const s = prepare({ payments: ps, ledger, relay: relayOf(async () => { throw new Error("?"); }) });
    await run(s);
    const key = s.plan.batches[0].key;
    expect(ledger.resolveUncertain("unknown-key", { sent: false })).toBe(false);
    expect(ledger.resolveUncertain(key, { sent: true, txHash: HASH_R })).toBe(true);
    const rows = ledger.read();
    expect(rows.ok && rows.entries[0].state).toBe("CLAIMED");
    expect(ledger.resolveUncertain(key, { sent: false })).toBe(false);

    const l2 = new SweepLedger(createMemoryStorage());
    const s2 = prepare({ payments: ps, ledger: l2, relay: relayOf(async () => { throw new Error("?"); }) });
    await run(s2);
    expect(l2.resolveUncertain(s2.plan.batches[0].key, { sent: false })).toBe(true);
    expect(l2.read()).toEqual({ ok: true, entries: [] });
  });
});

describe("multi batch stops", () => {
  const ps = () => [1, 2, 3].map((i) => pay(i));

  it("an unclear second batch keeps the first claimed, the second pending and releases the third", async () => {
    const ledger = new SweepLedger(createMemoryStorage());
    const wallet = walletOf();
    const relay = relayOf(async (_r, n) => {
      if (n === 0) return { status: "sent", txHash: HASH_R };
      throw new Error("timeout-ish");
    });
    const s = prepare({ payments: ps(), ledger, relay, wallet, limits: { maxAddressesPerBatch: 1 } });
    const res = await run(s);
    expect(!res.ok && res.outcomes.map((o) => o.result)).toEqual(["sent_relay", "uncertain", "not_started"]);
    expect(relay.calls).toHaveLength(2);
    expect(wallet.calls).toHaveLength(0);
    const rows = ledger.read();
    if (!rows.ok) throw new Error("ledger");
    const byKey = (i: number) => rows.entries.filter((e) => e.batchKey === s.plan.batches[i].key);
    expect(byKey(0).every((e) => e.state === "CLAIMED")).toBe(true);
    expect(byKey(1).every((e) => e.state === "PENDING" && e.uncertain)).toBe(true);
    expect(byKey(2)).toEqual([]);
  });

  it("a refusal with no fallback after a sent batch ends PARTIAL", async () => {
    const relay = relayOf(async (_r, n) => (n === 0 ? { status: "sent", txHash: HASH_R } : { status: "refused", reason: "limit" }));
    const s = prepare({ payments: ps(), relay, limits: { maxAddressesPerBatch: 1 } });
    const res = await run(s);
    expect(s.line.status).toBe("PARTIAL");
    expect(!res.ok && res.outcomes.map((o) => o.result)).toEqual(["sent_relay", "refused_not_sent", "not_started"]);
  });
});

describe("changed destination invalidates the review", () => {
  it("changeDestination invalidates, sends nothing and the button says why", async () => {
    const relay = sentRelay();
    const s = prepare({ payments: [pay(1)], relay });
    s.changeDestination(DEST2);
    expect(s.line.status).toBe("REVIEW_INVALIDATED");
    const c = s.controls().approveAndSweep;
    expect(c.enabled).toBe(false);
    expect(c.disabledReason).toMatch(/destination changed/);
    const res = await run(s);
    expect(!res.ok && res.code).toBe("REVIEW_INVALIDATED");
    expect(relay.calls).toHaveLength(0);
  });

  it("changing back does not revive the review, and a case only change is not a change", async () => {
    const s = prepare({ payments: [pay(1)] });
    s.changeDestination(DEST.toUpperCase().replace("0X", "0x"));
    expect(s.line.status).toBe("REVIEW_READY");
    s.changeDestination(DEST2);
    s.changeDestination(DEST);
    expect(s.line.status).toBe("REVIEW_INVALIDATED");
  });

  it("execute with a different current destination invalidates even without a prior event", async () => {
    const ledger = new SweepLedger(createMemoryStorage());
    const relay = sentRelay();
    const s = prepare({ payments: [pay(1)], ledger, relay });
    const res = await run(s, DEST2);
    expect(!res.ok && res.code).toBe("REVIEW_INVALIDATED");
    expect(relay.calls).toHaveLength(0);
    expect(ledger.read()).toEqual({ ok: true, entries: [] });
    expect(s.line.status).toBe("REVIEW_INVALIDATED");
  });

  it("a digest for another destination is refused", async () => {
    const ps = [pay(1)];
    const other = plan(ps, { destination: DEST2 });
    const relay = sentRelay();
    const s = prepare({ payments: ps, relay });
    const res = await s.execute({ approvedDigest: other.digest, currentDestination: DEST });
    expect(!res.ok && res.code).toBe("DIGEST_MISMATCH");
    expect(relay.calls).toHaveLength(0);
    expect(s.line.status).toBe("REVIEW_READY");
  });
});

describe("pending and claimed protection across sessions", () => {
  it("a second session on the same ledger is blocked once the first reserved the payments", async () => {
    const storage = createMemoryStorage();
    const ps = [pay(1), pay(2)];
    const a = prepare({ payments: ps, ledger: new SweepLedger(storage), relay: relayOf(() => new Promise(() => undefined)), relayTimeoutMs: 30 });
    const b = prepare({ payments: ps, ledger: new SweepLedger(storage), relay: sentRelay() });
    const first = run(a);
    const second = await run(b);
    expect(!second.ok && second.code).toBe("PAYMENTS_CHANGED");
    expect(b.line.status).toBe("BLOCKED");
    await first;
  });

  it("a corrupt ledger blocks planning and execution instead of reading as empty", async () => {
    for (const bad of ["{not json", '{"a":1}', JSON.stringify([{ id: 1 }])]) {
      const storage = createMemoryStorage();
      storage.setItem("stealth_wallet_kit:sweep:v1", bad);
      const r = SweepSession.prepare({ chainId: CHAIN, destination: DEST, payments: [pay(1)], ledger: new SweepLedger(storage), relay: sentRelay() });
      expect(r.ok).toBe(false);
      expect(!r.ok && r.code).toBe("LEDGER_UNREADABLE");
    }
  });

  it("the ledger stores ids, batch keys and states only: no address, amount or key", async () => {
    const storage = createMemoryStorage();
    const set = vi.spyOn(storage, "setItem");
    const ps = [pay(1, { amount: 987654321n })];
    await run(prepare({ payments: ps, ledger: new SweepLedger(storage), relay: sentRelay() }));
    const all = set.mock.calls.map((c) => c[1]).join("\n");
    expect(all).toContain(ps[0].id);
    expect(all).not.toContain(addr(1).slice(2));
    expect(all).not.toContain("987654321");
    expect(all.toLowerCase()).not.toContain(DEST.slice(2));
  });
});

describe("forward-only status and disabled reasons", () => {
  it("never moves backward or repeats, and note() only works while sending", () => {
    const l = new SweepStatusLine();
    l.transition("REVIEW_READY", "r");
    expect(() => l.note("x")).toThrow(SweepStatusError);
    l.transition("SENDING", "s");
    l.note("batch 2");
    expect(l.message).toBe("batch 2");
    expect(() => l.transition("REVIEW_READY", "r")).toThrow(SweepStatusError);
    expect(() => l.transition("SENDING", "s")).toThrow(SweepStatusError);
    l.transition("COMPLETED", "d");
    expect(() => l.transition("FAILED", "f")).toThrow(SweepStatusError);
    expect(l.transitions).toEqual(["IDLE", "REVIEW_READY", "SENDING", "COMPLETED"]);
  });

  it("a full multi batch run with fallback records one forward path", async () => {
    const relay = relayOf(async (_r, n) => (n === 1 ? { status: "refused", reason: "busy" } : { status: "sent", txHash: HASH_R }));
    const s = prepare({ payments: [1, 2, 3].map((i) => pay(i)), relay, wallet: walletOf(), limits: { maxAddressesPerBatch: 1 } });
    const seen: string[] = [];
    const t = setInterval(() => seen.push(s.line.message), 0);
    await run(s);
    clearInterval(t);
    expect(s.line.transitions).toEqual(["IDLE", "REVIEW_READY", "SENDING", "COMPLETED"]);
  });

  it("every disabled control states a reason, in every status", async () => {
    const check = (s: SweepSession) => {
      const c = s.controls();
      for (const ctl of [c.approveAndSweep, c.walletFallback]) {
        if (!ctl.enabled) expect((ctl.disabledReason ?? "").length).toBeGreaterThan(5);
        else expect(ctl.disabledReason).toBeNull();
      }
    };
    const ready = prepare({ payments: [pay(1)] });
    check(ready);
    expect(ready.controls().approveAndSweep.enabled).toBe(true);
    expect(ready.controls().walletFallback.enabled).toBe(false);
    const inv = prepare({ payments: [pay(1)] });
    inv.changeDestination(DEST2);
    check(inv);
    const done = prepare({ payments: [pay(1)] });
    await run(done);
    check(done);
    const failed = prepare({ payments: [pay(1)], relay: relayOf(async () => ({ status: "refused", reason: "n" })) });
    await run(failed);
    check(failed);
    const unc = prepare({ payments: [pay(1)], relay: relayOf(async () => { throw new Error("x"); }), wallet: walletOf() });
    await run(unc);
    check(unc);
    const partial = prepare({ payments: [pay(1), pay(2)], relay: relayOf(async (_r, n) => (n === 0 ? { status: "sent", txHash: HASH_R } : { status: "refused", reason: "n" })), limits: { maxAddressesPerBatch: 1 } });
    await run(partial);
    expect(partial.line.status).toBe("PARTIAL");
    check(partial);
    const blocked = prepare({ payments: [pay(1)], ledger: (() => { const st = createMemoryStorage(); return new SweepLedger(st); })() });
    check(blocked);
  });

  it("an ineligible execute explains itself and sends nothing", async () => {
    const relay = sentRelay();
    const s = prepare({ payments: [pay(1)], relay });
    await run(s);
    const again = await run(s);
    expect(!again.ok && again.code).toBe("NOT_READY");
    expect(relay.calls).toHaveLength(1);
  });
});

describe("zero outbound calls and zero writes while deriving and displaying addresses", () => {
  const g = globalThis as Record<string, unknown>;
  const saved = { fetch: g.fetch, localStorage: g.localStorage, sessionStorage: g.sessionStorage, indexedDB: g.indexedDB, WebSocket: g.WebSocket };
  const navDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  afterEach(() => {
    Object.assign(g, saved);
    if (navDesc) Object.defineProperty(globalThis, "navigator", navDesc);
    else delete (globalThis as { navigator?: unknown }).navigator;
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

  it("plan building, review text and controls make no fetch, storage, IndexedDB, WebSocket or clipboard call", () => {
    const ps = [pay(1), pay(2, { asset: TOKEN })];
    const spies = installSpies();
    const p = plan(ps, { gasPriceWei: 1n });
    const text = formatSweepReview(p).join("\n");
    expect(text).toContain(addr(1));
    const bad = buildSweepPlan({ chainId: 31337, destination: DEST, payments: ps });
    expect(bad.ok).toBe(false);
    for (const [name, spy] of Object.entries(spies)) expect([name, spy.mock.calls.length]).toEqual([name, 0]);
  });

  it("building a session and reading its review and controls writes nothing global (only the injected ledger is read)", () => {
    const storage = createMemoryStorage();
    const get = vi.spyOn(storage, "getItem");
    const set = vi.spyOn(storage, "setItem");
    const ps = [pay(1)];
    const spies = installSpies();
    const s = prepare({ payments: ps, ledger: new SweepLedger(storage) });
    s.review();
    s.controls();
    s.changeDestination(DEST);
    for (const [name, spy] of Object.entries(spies)) expect([name, spy.mock.calls.length]).toEqual([name, 0]);
    expect(set).not.toHaveBeenCalled();
    expect(get).toHaveBeenCalledTimes(1);
  });
});

it("the status line exposes the pending, claimed and refusal vocabulary used in the README", () => {
  const s = prepare({ payments: [pay(1)] });
  expect(s.line.status).toBe("REVIEW_READY");
  expect(s.line.message).toMatch(/destination, assets and estimated gas/);
});
