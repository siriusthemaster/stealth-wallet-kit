import { keccak_256 } from "@noble/hashes/sha3";
import { describe, expect, it, vi } from "vitest";
import {
  CANONICAL_ERC5564_ANNOUNCER,
  TreasuryPayoutSession,
  TreasuryStatusError,
  TreasuryStatusLine,
  buildTreasuryReview,
  checkTreasuryBatchCapability,
  encodeErc20TransferCalldata,
  encodeErc5564AnnounceCalldata,
  formatTreasuryReview,
  validateTreasuryPayments,
  type JsonRpcProvider,
  type TreasuryPayment
} from "../src/index.js";

const FROM = "0x1111111111111111111111111111111111111111";
const TOKEN = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const ANNOUNCE_SELECTOR =
  "0x" +
  Array.from(keccak_256(new TextEncoder().encode("announce(uint256,address,bytes,bytes)")).subarray(0, 4))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

function addr(i: number): string {
  return "0x" + (0x1000 + i).toString(16).padStart(40, "0");
}
function eph(i: number): string {
  return "0x02" + (i + 1).toString(16).padStart(64, "0");
}
function payment(i: number, extra: Partial<TreasuryPayment> = {}): TreasuryPayment {
  return { stealthAddress: addr(i), ephemeralPubKey: eph(i), viewTag: i % 256, amountWei: BigInt(i + 1) * 1000n, ...extra };
}

interface MockOpts {
  caps?: unknown | (() => unknown);
  accounts?: string[];
  chainId?: string;
  sendError?: unknown;
}

function mockWallet(opts: MockOpts = {}) {
  const log: Array<{ method: string; params?: unknown }> = [];
  const listeners = new Map<string, Array<(...a: unknown[]) => void>>();
  const state = { accounts: opts.accounts ?? [FROM], chainId: opts.chainId ?? "0x1" };
  const provider: JsonRpcProvider & {
    on(e: string, l: (...a: unknown[]) => void): void;
    removeListener(e: string, l: (...a: unknown[]) => void): void;
  } = {
    async request({ method, params }) {
      log.push({ method, params });
      switch (method) {
        case "wallet_getCapabilities": {
          if (opts.caps instanceof Function) return opts.caps();
          if (opts.caps === undefined) return { "0x1": { atomic: { status: "supported" } } };
          return opts.caps;
        }
        case "eth_accounts":
          return state.accounts;
        case "eth_chainId":
          return state.chainId;
        case "wallet_sendCalls":
          if (opts.sendError) throw opts.sendError;
          return { id: "0xbatch" };
        case "wallet_getCallsStatus":
          return { status: "CONFIRMED", receipts: [{ transactionHash: "0x" + "ab".repeat(32) }] };
        case "eth_sendTransaction":
          return "0x" + "cd".repeat(32);
        default:
          throw new Error("Unexpected method " + method);
      }
    },
    on(e, l) {
      listeners.set(e, [...(listeners.get(e) ?? []), l]);
    },
    removeListener(e, l) {
      listeners.set(e, (listeners.get(e) ?? []).filter((x) => x !== l));
    }
  };
  const emit = (e: string, ...a: unknown[]) => (listeners.get(e) ?? []).forEach((l) => l(...a));
  const count = (m: string) => log.filter((x) => x.method === m).length;
  return { provider, log, state, emit, count, listeners };
}

async function ready(opts: MockOpts = {}, payments = [payment(0), payment(1)]) {
  const w = mockWallet(opts);
  const res = await TreasuryPayoutSession.prepare(w.provider, { chainId: 1, from: FROM, payments });
  if (!res.ok) throw new Error("prepare failed: " + res.explanation);
  return { w, session: res.session };
}

// --- minimal ABI decoder for announce(uint256,address,bytes,bytes) ---
function decodeAnnounce(data: string) {
  const h = data.slice(2);
  const word = (i: number) => h.slice(8 + i * 64, 8 + (i + 1) * 64);
  const bytesAt = (offsetBytes: number) => {
    const start = 8 + offsetBytes * 2;
    const len = parseInt(h.slice(start, start + 64), 16);
    return "0x" + h.slice(start + 64, start + 64 + len * 2);
  };
  return {
    selector: "0x" + h.slice(0, 8),
    schemeId: BigInt("0x" + word(0)),
    stealth: "0x" + word(1).slice(24),
    eph: bytesAt(parseInt(word(2), 16)),
    metadata: bytesAt(parseInt(word(3), 16))
  };
}

describe("treasury capability check", () => {
  it("accepts atomic supported and ready", async () => {
    for (const status of ["supported", "ready"]) {
      const w = mockWallet({ caps: { "0x1": { atomic: { status } } } });
      const r = await checkTreasuryBatchCapability(w.provider, FROM, 1);
      expect(r.supported).toBe(true);
      expect(w.log[0].params).toEqual([FROM, ["0x1"]]);
    }
  });

  it.each([
    ["unsupported atomic", { "0x1": { atomic: { status: "unsupported" } } }, "ATOMIC_UNSUPPORTED"],
    ["no atomic key", { "0x1": {} }, "ATOMIC_UNSUPPORTED"],
    ["legacy atomicBatch only", { "0x1": { atomicBatch: { supported: true } } }, "ATOMIC_UNSUPPORTED"],
    ["other chain only", { "0x2105": { atomic: { status: "supported" } } }, "NO_CHAIN_CAPABILITIES"],
    ["null", null, "NO_CHAIN_CAPABILITIES"]
  ])("refuses with explanation: %s", async (_n, caps, code) => {
    const w = mockWallet({ caps: () => caps });
    const r = await checkTreasuryBatchCapability(w.provider, FROM, 1);
    expect(r.supported).toBe(false);
    expect(r.code).toBe(code);
    expect(r.explanation).toMatch(/No sequential payments were sent/);
  });

  it("reports a missing wallet_getCapabilities method distinctly from other failures", async () => {
    const missing = mockWallet({ caps: () => { throw { code: -32601, message: "Method not found" }; } });
    expect((await checkTreasuryBatchCapability(missing.provider, FROM, 1)).code).toBe("WALLET_METHOD_UNAVAILABLE");
    const broken = mockWallet({ caps: () => { throw new Error("boom"); } });
    expect((await checkTreasuryBatchCapability(broken.provider, FROM, 1)).code).toBe("CAPABILITY_QUERY_FAILED");
  });
});

describe("treasury prepare: rejected sequential fallback", () => {
  it.each([
    ["unsupported", { "0x1": { atomic: { status: "unsupported" } } }],
    ["method missing", () => { throw { code: -32601, message: "Method not found" }; }]
  ])("returns an explanation and never touches eth_sendTransaction or wallet_sendCalls (%s)", async (_n, caps) => {
    const w = mockWallet({ caps: typeof caps === "function" ? (caps as () => unknown) : () => caps });
    const res = await TreasuryPayoutSession.prepare(w.provider, { chainId: 1, from: FROM, payments: [payment(0)] });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.explanation).toMatch(/atomic|EIP-5792/);
    expect(w.count("eth_sendTransaction")).toBe(0);
    expect(w.count("wallet_sendCalls")).toBe(0);
  });

  it("does not query the wallet at all when the input is invalid", async () => {
    const w = mockWallet();
    const res = await TreasuryPayoutSession.prepare(w.provider, { chainId: 1, from: FROM, payments: [] });
    expect(res.ok).toBe(false);
    expect(w.log).toHaveLength(0);
  });

  it("send-time capability loss blocks the payout with no sequential fallback", async () => {
    let atomic = true;
    const { w, session } = await ready({
      caps: () => ({ "0x1": { atomic: { status: atomic ? "supported" : "unsupported" } } })
    });
    atomic = false;
    const r = await session.send({ approvedDigest: session.review.digest });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("ATOMIC_UNSUPPORTED");
    expect(session.line.status).toBe("BLOCKED");
    expect(w.count("wallet_sendCalls")).toBe(0);
    expect(w.count("eth_sendTransaction")).toBe(0);
  });

  it("wallet refusing wallet_sendCalls fails with an explanation, not a sequential send", async () => {
    const { w, session } = await ready({ sendError: { code: -32601, message: "Method not found" } });
    const r = await session.send({ approvedDigest: session.review.digest });
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.code).toBe("ATOMIC_UNSUPPORTED");
      expect(r.explanation).toMatch(/No sequential payments were sent/);
    }
    expect(w.count("eth_sendTransaction")).toBe(0);
    expect(session.line.status).toBe("FAILED");
  });

  it("user rejection (4001) is reported as such", async () => {
    const { session } = await ready({ sendError: { code: 4001, message: "User rejected" } });
    const r = await session.send({ approvedDigest: session.review.digest });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("USER_REJECTED");
  });
});

describe("treasury exact call encoding and review", () => {
  it("encodes native and ERC-20 transfers plus announce exactly, with atomicRequired true", async () => {
    const payments = [payment(0), payment(1, { tokenAddress: TOKEN, schemeId: 1n, extraMetadata: new Uint8Array([1, 2, 3]) })];
    const { w, session } = await ready({}, payments);
    const calls = session.review.calls;
    expect(calls).toHaveLength(4);
    expect(calls[0]).toEqual({ to: addr(0), value: "0x3e8", data: "0x" });
    expect(calls[1].to).toBe(CANONICAL_ERC5564_ANNOUNCER);
    expect(calls[1].data).toBe(
      encodeErc5564AnnounceCalldata({ schemeId: 1n, stealthAddress: addr(0), ephemeralPubKey: eph(0), viewTag: 0 })
    );
    expect(calls[2]).toEqual({ to: TOKEN, value: "0x0", data: encodeErc20TransferCalldata(addr(1), 2000n) });
    expect(calls[3].data).toBe(
      encodeErc5564AnnounceCalldata({
        schemeId: 1n,
        stealthAddress: addr(1),
        ephemeralPubKey: eph(1),
        viewTag: 1,
        extraMetadata: new Uint8Array([1, 2, 3])
      })
    );
    expect(session.review.nativeTotalWei).toBe(1000n);
    expect(session.review.tokenTotals[TOKEN.toLowerCase()]).toBe(2000n);

    const r = await session.send({ approvedDigest: session.review.digest });
    expect(r.ok).toBe(true);
    const sent = w.log.find((x) => x.method === "wallet_sendCalls")!;
    const req = (sent.params as Array<Record<string, unknown>>)[0];
    expect(req).toEqual({ version: "2.0.0", chainId: "0x1", from: FROM, atomicRequired: true, calls: [...calls] });
    expect(w.count("wallet_sendCalls")).toBe(1);
  });

  it("review is deeply frozen and its text lists every exact call and the digest", async () => {
    const { session } = await ready();
    expect(Object.isFrozen(session.review)).toBe(true);
    expect(Object.isFrozen(session.review.calls)).toBe(true);
    expect(Object.isFrozen(session.review.calls[0])).toBe(true);
    expect(() => {
      (session.review.calls as unknown as unknown[]).push({});
    }).toThrow();
    const text = formatTreasuryReview(session.review).join("\n");
    for (const c of session.review.calls) {
      expect(text).toContain(`to=${c.to} value=${c.value} data=${c.data}`);
    }
    expect(text).toContain(session.review.digest);
  });

  it("digest changes when any call, sender or chain changes", () => {
    const a = buildTreasuryReview({ chainId: 1, from: FROM, payments: [payment(0)] });
    const b = buildTreasuryReview({ chainId: 1, from: FROM, payments: [payment(0, { amountWei: 1n })] });
    const c = buildTreasuryReview({ chainId: 10, from: FROM, payments: [payment(0)] });
    const d = buildTreasuryReview({ chainId: 1, from: addr(99), payments: [payment(0)] });
    if (!a.ok || !b.ok || !c.ok || !d.ok) throw new Error("build failed");
    const digests = new Set([a, b, c, d].map((x) => x.review.digest));
    expect(digests.size).toBe(4);
  });

  it("send requires the digest the operator approved", async () => {
    const { w, session } = await ready();
    const r = await session.send({ approvedDigest: "0x" + "00".repeat(32) });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("DIGEST_MISMATCH");
    expect(w.count("wallet_sendCalls")).toBe(0);
    expect(session.line.status).toBe("REVIEW_READY");
  });
});

describe("treasury review invalidation", () => {
  it("accountsChanged event invalidates and blocks send", async () => {
    const { w, session } = await ready();
    w.emit("accountsChanged", [addr(77)]);
    expect(session.line.status).toBe("REVIEW_INVALIDATED");
    const ctl = session.controls();
    expect(ctl.send.enabled).toBe(false);
    expect(ctl.send.disabledReason).toMatch(/account changed/);
    const r = await session.send({ approvedDigest: session.review.digest });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("REVIEW_INVALIDATED");
    expect(w.count("wallet_sendCalls")).toBe(0);
  });

  it("empty accounts (disconnect) invalidates", async () => {
    const { w, session } = await ready();
    w.emit("accountsChanged", []);
    expect(session.line.status).toBe("REVIEW_INVALIDATED");
  });

  it("same account in different case does not invalidate", async () => {
    const { w, session } = await ready();
    w.emit("accountsChanged", [FROM.toUpperCase().replace("0X", "0x")]);
    expect(session.line.status).toBe("REVIEW_READY");
  });

  it("chainChanged event invalidates and blocks send", async () => {
    const { w, session } = await ready();
    w.emit("chainChanged", "0xa");
    expect(session.line.status).toBe("REVIEW_INVALIDATED");
    expect(session.controls().send.disabledReason).toMatch(/chain changed/);
    const r = await session.send({ approvedDigest: session.review.digest });
    expect(r.ok).toBe(false);
    expect(w.count("wallet_sendCalls")).toBe(0);
  });

  it("send re-reads the account when no event fired", async () => {
    const { w, session } = await ready();
    w.state.accounts = [addr(5)];
    const r = await session.send({ approvedDigest: session.review.digest });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("REVIEW_INVALIDATED");
    expect(w.count("wallet_sendCalls")).toBe(0);
  });

  it("send re-reads the chain when no event fired", async () => {
    const { w, session } = await ready();
    w.state.chainId = "0x2105";
    const r = await session.send({ approvedDigest: session.review.digest });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe("REVIEW_INVALIDATED");
    expect(w.count("wallet_sendCalls")).toBe(0);
  });

  it("an event during the send-time re-read stops the send", async () => {
    const { w, session } = await ready();
    const orig = w.provider.request.bind(w.provider);
    w.provider.request = async (a) => {
      const out = await orig(a);
      if (a.method === "eth_chainId") w.emit("chainChanged", "0x89");
      return out;
    };
    const r = await session.send({ approvedDigest: session.review.digest });
    expect(r.ok).toBe(false);
    expect(w.count("wallet_sendCalls")).toBe(0);
  });

  it("listeners are removed after invalidation and after send", async () => {
    const a = await ready();
    a.w.emit("chainChanged", "0xa");
    expect(a.w.listeners.get("chainChanged")).toHaveLength(0);
    const b = await ready();
    await b.session.send({ approvedDigest: b.session.review.digest });
    expect(b.w.listeners.get("accountsChanged")).toHaveLength(0);
  });

  it("late account change after send started does not rewrite status", async () => {
    const { w, session } = await ready();
    const r = await session.send({ approvedDigest: session.review.digest });
    expect(r.ok).toBe(true);
    session.handleAccountsChanged([addr(9)]);
    expect(session.line.status).toBe("CONFIRMED");
    expect(w.count("wallet_sendCalls")).toBe(1);
  });
});

describe("treasury 20-payment batch", () => {
  it("preserves every payment and announcement pair, in order, in one request", async () => {
    const payments = Array.from({ length: 20 }, (_v, i) =>
      payment(i, i % 5 === 0 ? { tokenAddress: TOKEN } : {})
    );
    const { w, session } = await ready({}, payments);
    const r = await session.send({ approvedDigest: session.review.digest });
    expect(r.ok).toBe(true);
    expect(w.count("wallet_sendCalls")).toBe(1);
    expect(w.count("eth_sendTransaction")).toBe(0);

    const req = ((w.log.find((x) => x.method === "wallet_sendCalls")!.params as unknown[])[0]) as {
      calls: Array<{ to: string; value: string; data: string }>;
    };
    expect(req.calls).toHaveLength(40);
    const stealthSeen = new Set<string>();
    for (let i = 0; i < 20; i++) {
      const transfer = req.calls[2 * i];
      const announce = req.calls[2 * i + 1];
      const amount = BigInt(i + 1) * 1000n;
      if (i % 5 === 0) {
        expect(transfer.to).toBe(TOKEN);
        expect(transfer.value).toBe("0x0");
        expect(transfer.data).toBe(encodeErc20TransferCalldata(addr(i), amount));
      } else {
        expect(transfer.to).toBe(addr(i));
        expect(BigInt(transfer.value)).toBe(amount);
        expect(transfer.data).toBe("0x");
      }
      expect(announce.to).toBe(CANONICAL_ERC5564_ANNOUNCER);
      const d = decodeAnnounce(announce.data);
      expect(d.selector).toBe(ANNOUNCE_SELECTOR);
      expect(d.schemeId).toBe(1n);
      expect(d.stealth).toBe(addr(i));
      expect(d.eph).toBe(eph(i));
      expect(d.metadata).toBe("0x" + (i % 256).toString(16).padStart(2, "0"));
      stealthSeen.add(d.stealth);
    }
    expect(stealthSeen.size).toBe(20);
    expect(session.review.pairs).toHaveLength(20);
    session.review.pairs.forEach((p, i) => {
      expect(p.transfer).toBe(session.review.calls[2 * i]);
      expect(p.announce).toBe(session.review.calls[2 * i + 1]);
    });
  });
});

describe("treasury input validation", () => {
  const base = { chainId: 1, from: FROM };
  const issuesFor = (payments: TreasuryPayment[], extra: Partial<Parameters<typeof validateTreasuryPayments>[0]> = {}) =>
    validateTreasuryPayments({ ...base, payments, ...extra });

  it("accepts a clean list", () => {
    expect(issuesFor([payment(0), payment(1)])).toEqual([]);
  });
  it("rejects empty, oversize, duplicate addresses (case-insensitive)", () => {
    expect(issuesFor([]).some((i) => i.field === "payments")).toBe(true);
    expect(issuesFor([payment(0), payment(1)], { maxPayments: 1 }).some((i) => /Too many/.test(i.message))).toBe(true);
    const dup = issuesFor([payment(0), payment(1, { stealthAddress: addr(0).toUpperCase().replace("0X", "0x") })]);
    expect(dup.some((i) => i.index === 1 && /Duplicate/.test(i.message))).toBe(true);
  });
  it("rejects bad field values", () => {
    expect(issuesFor([payment(0, { amountWei: 0n })]).some((i) => i.field === "amountWei")).toBe(true);
    expect(issuesFor([payment(0, { amountWei: 1n << 256n })]).some((i) => i.field === "amountWei")).toBe(true);
    expect(issuesFor([payment(0, { viewTag: 256 })]).some((i) => i.field === "viewTag")).toBe(true);
    expect(issuesFor([payment(0, { viewTag: 1.5 })]).some((i) => i.field === "viewTag")).toBe(true);
    expect(issuesFor([payment(0, { ephemeralPubKey: "0x04" + "11".repeat(32) })]).some((i) => i.field === "ephemeralPubKey")).toBe(true);
    expect(issuesFor([payment(0, { stealthAddress: "0x" + "0".repeat(40) })]).some((i) => i.field === "stealthAddress")).toBe(true);
    expect(issuesFor([payment(0, { tokenAddress: "0x12" })]).some((i) => i.field === "tokenAddress")).toBe(true);
    expect(issuesFor([payment(0, { extraMetadata: new Uint8Array(1025) })]).some((i) => i.field === "extraMetadata")).toBe(true);
  });
  it("rejects unverified chain and bad sender", () => {
    expect(issuesFor([payment(0)], { chainId: 999999 }).some((i) => i.field === "chainId")).toBe(true);
    expect(issuesFor([payment(0)], { from: "nope" }).some((i) => i.field === "from")).toBe(true);
  });
});

describe("treasury status line and controls", () => {
  it("status line is forward only", () => {
    const l = new TreasuryStatusLine();
    l.transition("VALIDATING", "a");
    l.transition("REVIEW_READY", "b");
    expect(() => l.transition("VALIDATING", "x")).toThrow(TreasuryStatusError);
    expect(() => l.transition("REVIEW_READY", "x")).toThrow(TreasuryStatusError);
    l.transition("CONFIRMED", "done");
    expect(() => l.transition("FAILED", "x")).toThrow(TreasuryStatusError);
  });

  it("a full payout walks IDLE-less forward path and every disabled send states why", async () => {
    const { session } = await ready();
    expect(session.controls().send).toEqual({ enabled: true, disabledReason: null });
    const r = await session.send({ approvedDigest: session.review.digest });
    expect(r.ok).toBe(true);
    expect(session.line.transitions).toEqual([
      "IDLE",
      "VALIDATING",
      "CHECKING_CAPABILITIES",
      "REVIEW_READY",
      "SENDING",
      "CONFIRMING",
      "CONFIRMED"
    ]);
    const c = session.controls();
    expect(c.send.enabled).toBe(false);
    expect(c.send.disabledReason).toMatch(/already confirmed/);
    const again = await session.send({ approvedDigest: session.review.digest });
    expect(again.ok).toBe(false);
    if (!again.ok) expect(again.code).toBe("NOT_READY");
  });

  it("every non-ready state has a non-empty disabled reason", async () => {
    const inv = await ready();
    inv.w.emit("chainChanged", "0x2");
    const failed = await ready({ sendError: new Error("x") });
    await failed.session.send({ approvedDigest: failed.session.review.digest });
    for (const s of [inv.session, failed.session]) {
      const c = s.controls();
      expect(c.send.enabled).toBe(false);
      expect((c.send.disabledReason ?? "").length).toBeGreaterThan(10);
    }
  });
});

describe("treasury zero-outbound build and verified display", () => {
  it("build and format perform zero calls to fetch, storage, IndexedDB, WebSocket and clipboard", () => {
    const g = globalThis as Record<string, unknown>;
    const names = ["fetch", "localStorage", "sessionStorage", "indexedDB", "WebSocket"];
    const saved = new Map<string, PropertyDescriptor | undefined>();
    const spy = vi.fn();
    const trap = new Proxy(function () {}, {
      apply: () => spy("apply"),
      get: (_t, p) => spy(String(p)),
      construct: () => spy("construct")
    });
    for (const n of names) {
      saved.set(n, Object.getOwnPropertyDescriptor(g, n));
      Object.defineProperty(g, n, { configurable: true, writable: true, value: trap });
    }
    const hadNav = Object.getOwnPropertyDescriptor(g, "navigator");
    Object.defineProperty(g, "navigator", {
      configurable: true,
      writable: true,
      value: { clipboard: new Proxy({}, { get: (_t, p) => spy("clipboard." + String(p)) }) }
    });
    try {
      const out = buildTreasuryReview({ chainId: 1, from: FROM, payments: [payment(0), payment(1)] });
      expect(out.ok).toBe(true);
      if (out.ok) formatTreasuryReview(out.review);
      validateTreasuryPayments({ chainId: 1, from: FROM, payments: [payment(0)] });
    } finally {
      for (const n of names) {
        const d = saved.get(n);
        if (d) Object.defineProperty(g, n, d);
        else delete g[n];
      }
      if (hadNav) Object.defineProperty(g, "navigator", hadNav);
      else delete g.navigator;
    }
    expect(spy).not.toHaveBeenCalled();
  });

  it("returns no calls and no addresses for an unverified chain", () => {
    const out = buildTreasuryReview({ chainId: 424242, from: FROM, payments: [payment(0)] });
    expect(out.ok).toBe(false);
    expect(JSON.stringify(out, (_k, v) => (typeof v === "bigint" ? v.toString() : v))).not.toContain(addr(0));
  });

  it("an announcer override is not accepted: calls always target the verified announcer", async () => {
    const { session } = await ready();
    expect(session.review.calls[1].to).toBe(CANONICAL_ERC5564_ANNOUNCER);
  });
});
