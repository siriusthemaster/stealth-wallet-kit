import { extractBatchId } from "./eip5792.js";
import type { StorageAdapter } from "./flow.js";
import type { JsonRpcProvider } from "./rpc.js";

/**
 * Persistent EIP-5792 batch tracking.
 *
 * Guarantees, in order of importance:
 *  1. One batch key is submitted at most once across tabs and reloads.
 *  2. After an unclear wallet_sendCalls outcome the batch is never resent
 *     automatically. Only an explicit operator action clears it.
 *  3. A definite wallet refusal leaves no row behind.
 *  4. wallet_getCallsStatus answers are mapped to pending, confirmed, failed,
 *     partial or unknown, and a final state is never overwritten.
 *
 * The store holds only a batch key, chain, sender, call count, wallet batch id,
 * state and tx hashes. It never stores calls, stealth addresses or keys.
 */

export type BatchState =
  | "CLAIMING"
  | "UNCERTAIN"
  | "PENDING"
  | "UNKNOWN"
  | "PARTIAL"
  | "FAILED"
  | "CONFIRMED";

export interface BatchRecord {
  readonly v: 1;
  readonly key: string;
  readonly chainId: number;
  readonly from: string;
  readonly callCount: number;
  readonly state: BatchState;
  readonly attempt: number;
  /** Per-page-load id of the tab that claimed the submission. */
  readonly owner: string;
  readonly nonce: string;
  readonly claimedAt: number;
  readonly leaseUntil: number;
  readonly updatedAt: number;
  readonly batchId?: string;
  readonly txHashes?: readonly string[];
  readonly detail?: string;
}

export const FINAL_BATCH_STATES: readonly BatchState[] = ["CONFIRMED", "PARTIAL", "FAILED"];
const POLLABLE: readonly BatchState[] = ["PENDING", "UNKNOWN"];

export interface BatchLockManager {
  run<T>(name: string, fn: () => Promise<T>): Promise<T>;
}

/** Uses navigator.locks (Web Locks API) when present, otherwise runs directly. */
export function defaultBatchLock(): BatchLockManager {
  return {
    run(name, fn) {
      const locks = (globalThis as { navigator?: { locks?: { request(n: string, cb: () => Promise<unknown>): Promise<unknown> } } })
        .navigator?.locks;
      if (locks) return locks.request(name, fn) as Promise<never>;
      return fn();
    }
  };
}

// ---------------------------------------------------------------------------
// wallet_getCallsStatus mapping
// ---------------------------------------------------------------------------

export type CallsStatusKind = "pending" | "confirmed" | "failed" | "partial" | "unknown";

export interface MappedCallsStatus {
  readonly kind: CallsStatusKind;
  readonly txHashes: readonly string[];
  readonly detail: string;
}

/**
 * Maps a wallet_getCallsStatus result. EIP-5792 codes: 100 pending, 200 confirmed,
 * 400 not included onchain, 500 reverted completely, 600 partially reverted.
 * Legacy string statuses are accepted. Anything else is "unknown", never failed.
 */
export function mapCallsStatus(raw: unknown): MappedCallsStatus {
  if (!raw || typeof raw !== "object") {
    return { kind: "unknown", txHashes: [], detail: "The wallet returned no status object." };
  }
  const obj = raw as { status?: unknown; receipts?: unknown };
  const receipts = Array.isArray(obj.receipts) ? (obj.receipts as Array<{ transactionHash?: unknown; status?: unknown }>) : [];
  const hashes: string[] = [];
  for (const r of receipts) {
    const h = r?.transactionHash;
    if (typeof h === "string" && /^0x[0-9a-fA-F]+$/.test(h) && !hashes.includes(h)) hashes.push(h);
  }
  const reverted = receipts.some((r) => r?.status === "0x0" || r?.status === 0);

  let code: number | string | undefined;
  if (typeof obj.status === "number") code = obj.status;
  else if (typeof obj.status === "string") {
    code = /^\d+$/.test(obj.status) ? Number(obj.status) : obj.status.toUpperCase();
  }
  switch (code) {
    case 100:
    case "PENDING":
      return { kind: "pending", txHashes: hashes, detail: "Pending." };
    case 200:
    case "CONFIRMED":
      if (reverted) {
        return { kind: "partial", txHashes: hashes, detail: "Confirmed status with a reverted receipt; treated as partial." };
      }
      return { kind: "confirmed", txHashes: hashes, detail: "Confirmed." };
    case 400:
      return { kind: "failed", txHashes: hashes, detail: "Wallet reports the batch was not included onchain (400)." };
    case 500:
    case "FAILED":
      return { kind: "failed", txHashes: hashes, detail: "Wallet reports the batch failed (500)." };
    case 600:
      return { kind: "partial", txHashes: hashes, detail: "Wallet reports a partial revert (600). Check every call onchain." };
    default:
      return { kind: "unknown", txHashes: hashes, detail: `Unrecognised wallet status ${JSON.stringify(obj.status ?? null)}.` };
  }
}

/** Errors that mean the wallet definitely did not take the batch. Everything else is unclear. */
export function isDefiniteSendRejection(err: unknown): boolean {
  const code = (err as { code?: unknown } | null)?.code;
  if (typeof code !== "number") return false;
  if (code === 4001 || code === 4100 || code === 4200 || code === -32601) return true;
  return code >= 5700 && code <= 5760;
}

// ---------------------------------------------------------------------------
// Tracker
// ---------------------------------------------------------------------------

export interface BatchTrackerOptions {
  readonly storage: StorageAdapter;
  readonly lock?: BatchLockManager;
  readonly tabId?: string;
  readonly now?: () => number;
  /** How long another tab's CLAIMING row counts as live. Default 120000. */
  readonly leaseMs?: number;
  readonly storageKey?: string;
}

export interface BatchSubmitParams {
  readonly key: string;
  readonly chainId: number;
  readonly from: string;
  readonly callCount: number;
  readonly provider: JsonRpcProvider;
  /** Exact params[0] for wallet_sendCalls. */
  readonly request: unknown;
}

export type BatchSubmitCode =
  | "DUPLICATE_BATCH"
  | "IN_PROGRESS"
  | "SUBMISSION_UNCERTAIN"
  | "STORE_UNREADABLE"
  | "WALLET_REJECTED";

export type BatchSubmitResult =
  | { readonly ok: true; readonly batchId: string; readonly record: BatchRecord }
  | {
      readonly ok: false;
      readonly code: BatchSubmitCode;
      readonly explanation: string;
      /** True when wallet_sendCalls was actually invoked by this call. */
      readonly sent: boolean;
      readonly record?: BatchRecord;
      /** Wallet error code for WALLET_REJECTED. */
      readonly walletCode?: number;
    };

interface Table {
  readonly records: Record<string, BatchRecord>;
}

class StoreUnreadable extends Error {}

let tabCounter = 0;
function newId(prefix: string): string {
  tabCounter += 1;
  const c = (globalThis as { crypto?: { randomUUID?: () => string } }).crypto;
  const rnd = c?.randomUUID ? c.randomUUID() : `${Date.now().toString(36)}-${tabCounter}`;
  return `${prefix}-${rnd}`;
}

const NO_RESEND = "It will not be resent.";

export class BatchTracker {
  readonly tabId: string;
  private readonly storage: StorageAdapter;
  private readonly lock: BatchLockManager;
  private readonly now: () => number;
  private readonly leaseMs: number;
  private readonly storageKey: string;
  private readonly inFlight = new Set<string>();

  constructor(opts: BatchTrackerOptions) {
    this.storage = opts.storage;
    this.lock = opts.lock ?? defaultBatchLock();
    this.tabId = opts.tabId ?? newId("tab");
    this.now = opts.now ?? (() => Date.now());
    this.leaseMs = opts.leaseMs ?? 120_000;
    this.storageKey = opts.storageKey ?? "stealth_wallet_kit:batches:v1";
  }

  // ----- storage -----

  private readTable(): Table {
    let raw: string | null;
    try {
      raw = this.storage.getItem(this.storageKey);
    } catch (e) {
      throw new StoreUnreadable(`Batch store could not be read: ${(e as Error).message}`);
    }
    if (raw === null) return { records: {} };
    try {
      const parsed = JSON.parse(raw) as Table;
      if (!parsed || typeof parsed !== "object" || typeof parsed.records !== "object" || parsed.records === null) {
        throw new Error("bad shape");
      }
      return parsed;
    } catch {
      throw new StoreUnreadable("Batch store is corrupt, so pending batches cannot be ruled out.");
    }
  }

  private writeTable(t: Table): void {
    this.storage.setItem(this.storageKey, JSON.stringify(t));
  }

  private async mutate<T>(fn: (t: { records: Record<string, BatchRecord> }) => T): Promise<T> {
    return this.lock.run(`${this.storageKey}:mutex`, async () => {
      const t = { records: { ...this.readTable().records } };
      const out = fn(t);
      this.writeTable(t);
      return out;
    });
  }

  // ----- reads -----

  /** Every persisted record, as another tab or a previous page load left it. */
  list(): BatchRecord[] {
    return Object.values(this.readTable().records).sort((a, b) => a.claimedAt - b.claimedAt);
  }

  get(key: string): BatchRecord | null {
    return this.readTable().records[key] ?? null;
  }

  /** Why a submit of this key would be refused right now, or null when allowed. */
  guard(key: string): { code: BatchSubmitCode; explanation: string; record?: BatchRecord } | null {
    let rec: BatchRecord | null;
    try {
      rec = this.get(key);
    } catch (e) {
      return { code: "STORE_UNREADABLE", explanation: `${(e as Error).message} Nothing was sent.` };
    }
    return rec ? this.refusalFor(rec) : null;
  }

  private refusalFor(rec: BatchRecord): { code: BatchSubmitCode; explanation: string; record: BatchRecord } | null {
    const id = rec.batchId ? ` (batch ${rec.batchId})` : "";
    switch (rec.state) {
      case "FAILED":
        return null;
      case "CLAIMING":
        if (this.inFlight.has(rec.key) || (rec.owner !== this.tabId && rec.leaseUntil > this.now())) {
          return {
            code: "IN_PROGRESS",
            explanation: `This batch is being submitted ${rec.owner === this.tabId ? "in this tab" : "in another tab"}. ${NO_RESEND}`,
            record: rec
          };
        }
        return {
          code: "SUBMISSION_UNCERTAIN",
          explanation: `A previous submission of this batch never reported back, so the wallet may have it. ${NO_RESEND} Check the wallet, then attach its batch id or confirm it was not sent.`,
          record: rec
        };
      case "UNCERTAIN":
        return {
          code: "SUBMISSION_UNCERTAIN",
          explanation: `A previous submission of this batch had an unclear outcome${rec.detail ? ` (${rec.detail})` : ""}. ${NO_RESEND} Check the wallet, then attach its batch id or confirm it was not sent.`,
          record: rec
        };
      default:
        return {
          code: "DUPLICATE_BATCH",
          explanation: `This batch was already submitted${id} and is ${rec.state.toLowerCase()}. ${NO_RESEND}`,
          record: rec
        };
    }
  }

  // ----- submit -----

  async submit(p: BatchSubmitParams): Promise<BatchSubmitResult> {
    const nonce = newId("claim");
    let claimRefusal: ReturnType<BatchTracker["guard"]> = null;
    let claimed = false;
    try {
      await this.mutate((t) => {
        const existing = t.records[p.key];
        if (existing) {
          claimRefusal = this.refusalFor(existing);
          if (claimRefusal === null) {
            // FAILED: allow a fresh attempt.
          } else {
            // A stale claim (dead tab, reload) is recorded as UNCERTAIN so it is never retried silently.
            if (existing.state === "CLAIMING" && claimRefusal.code === "SUBMISSION_UNCERTAIN") {
              const marked: BatchRecord = {
                ...existing,
                state: "UNCERTAIN",
                detail: "claiming tab ended before the wallet answered",
                updatedAt: this.now()
              };
              t.records[p.key] = marked;
              claimRefusal = { ...claimRefusal, record: marked };
            }
            return;
          }
        }
        const nowMs = this.now();
        t.records[p.key] = {
          v: 1,
          key: p.key,
          chainId: p.chainId,
          from: p.from.toLowerCase(),
          callCount: p.callCount,
          state: "CLAIMING",
          attempt: (existing?.attempt ?? 0) + 1,
          owner: this.tabId,
          nonce,
          claimedAt: nowMs,
          leaseUntil: nowMs + this.leaseMs,
          updatedAt: nowMs
        };
        claimed = true;
      });
      // Read back: without a real lock a concurrent writer may have won the claim.
      if (claimed && this.get(p.key)?.nonce !== nonce) claimed = false;
      if (!claimed && !claimRefusal) {
        claimRefusal = { code: "IN_PROGRESS", explanation: `Another tab claimed this batch first. ${NO_RESEND}` };
      }
    } catch (e) {
      if (e instanceof StoreUnreadable) {
        return { ok: false, code: "STORE_UNREADABLE", explanation: `${e.message} Nothing was sent.`, sent: false };
      }
      return {
        ok: false,
        code: "STORE_UNREADABLE",
        explanation: `The batch store could not be written (${(e as Error).message}). Nothing was sent.`,
        sent: false
      };
    }
    if (!claimed) {
      const r = claimRefusal as unknown as { code: BatchSubmitCode; explanation: string; record?: BatchRecord };
      return { ok: false, code: r.code, explanation: r.explanation, sent: false, record: r.record };
    }

    this.inFlight.add(p.key);
    try {
      let res: unknown;
      try {
        res = await p.provider.request({ method: "wallet_sendCalls", params: [p.request] });
      } catch (err) {
        if (isDefiniteSendRejection(err)) {
          await this.mutate((t) => {
            if (t.records[p.key]?.nonce === nonce) delete t.records[p.key];
          });
          const code = (err as { code?: number }).code;
          return {
            ok: false,
            code: "WALLET_REJECTED",
            explanation: `The wallet refused the batch (code ${String(code)}). Nothing was sent and no pending row was kept.`,
            sent: true,
            walletCode: code
          };
        }
        return await this.markUncertain(p.key, nonce, `wallet_sendCalls error: ${(err as Error)?.message ?? "unknown"}`);
      }
      let batchId: string;
      try {
        batchId = extractBatchId(res);
      } catch {
        return await this.markUncertain(p.key, nonce, "wallet_sendCalls returned no batch id");
      }
      if (batchId.length === 0) return await this.markUncertain(p.key, nonce, "wallet_sendCalls returned an empty batch id");
      let record: BatchRecord | undefined;
      try {
        await this.mutate((t) => {
          const cur = t.records[p.key];
          if (cur && cur.nonce === nonce) {
            record = { ...cur, state: "PENDING", batchId, updatedAt: this.now() };
            t.records[p.key] = record;
          }
        });
      } catch {
        // Row stays CLAIMING (becomes UNCERTAIN after reload), which is safe: it is never resent.
      }
      return {
        ok: true,
        batchId,
        record: record ?? ({ v: 1, key: p.key, chainId: p.chainId, from: p.from.toLowerCase(), callCount: p.callCount, state: "PENDING", attempt: 1, owner: this.tabId, nonce, claimedAt: this.now(), leaseUntil: 0, updatedAt: this.now(), batchId } as BatchRecord)
      };
    } finally {
      this.inFlight.delete(p.key);
    }
  }

  private async markUncertain(key: string, nonce: string, detail: string): Promise<BatchSubmitResult> {
    let record: BatchRecord | undefined;
    try {
      await this.mutate((t) => {
        const cur = t.records[key];
        if (cur && cur.nonce === nonce) {
          record = { ...cur, state: "UNCERTAIN", detail, updatedAt: this.now() };
          t.records[key] = record;
        }
      });
    } catch {
      // Still CLAIMING in storage; treated as uncertain on the next read.
    }
    return {
      ok: false,
      code: "SUBMISSION_UNCERTAIN",
      explanation: `The wallet outcome is unclear (${detail}). ${NO_RESEND} Check the wallet, then attach its batch id or confirm it was not sent.`,
      sent: true,
      record
    };
  }

  // ----- status polling -----

  /** One wallet_getCallsStatus poll. Never sends anything. Final states are never changed. */
  async refresh(key: string, provider: JsonRpcProvider): Promise<BatchRecord | null> {
    const rec = this.get(key);
    if (!rec || !rec.batchId || !POLLABLE.includes(rec.state)) return rec;
    let obs: MappedCallsStatus;
    try {
      obs = mapCallsStatus(await provider.request({ method: "wallet_getCallsStatus", params: [rec.batchId] }));
    } catch (err) {
      const code = (err as { code?: number } | null)?.code;
      obs = {
        kind: "unknown",
        txHashes: [],
        detail: code === 5730 ? "Wallet does not know this batch id (5730)." : `Status query failed: ${(err as Error)?.message ?? "unknown"}`
      };
    }
    return this.mutate((t) => {
      const cur = t.records[key];
      if (!cur || cur.batchId !== rec.batchId || !POLLABLE.includes(cur.state)) return cur ?? null;
      const state: BatchState =
        obs.kind === "pending" ? "PENDING"
        : obs.kind === "confirmed" ? "CONFIRMED"
        : obs.kind === "failed" ? "FAILED"
        : obs.kind === "partial" ? "PARTIAL"
        : "UNKNOWN";
      const next: BatchRecord = {
        ...cur,
        state,
        detail: obs.detail,
        txHashes: obs.txHashes.length > 0 ? obs.txHashes : cur.txHashes,
        updatedAt: this.now()
      };
      t.records[key] = next;
      return next;
    });
  }

  /** Polls until a final state or maxPolls. A timeout leaves the row tracked, never failed. */
  async waitForFinal(
    key: string,
    provider: JsonRpcProvider,
    opts: { pollIntervalMs?: number; maxPolls?: number } = {}
  ): Promise<BatchRecord | null> {
    const interval = opts.pollIntervalMs ?? 50;
    const max = opts.maxPolls ?? 40;
    let rec = this.get(key);
    for (let i = 0; i < max; i++) {
      rec = await this.refresh(key, provider);
      if (!rec || FINAL_BATCH_STATES.includes(rec.state)) return rec;
      if (interval > 0) await new Promise((r) => setTimeout(r, interval));
    }
    return rec;
  }

  // ----- explicit operator resolution of an unclear submission -----

  /** Operator found the wallet batch id: continue tracking it. Never sends. */
  async attachBatchId(key: string, batchId: string): Promise<BatchRecord | null> {
    if (typeof batchId !== "string" || batchId.length === 0) throw new Error("A batch id is required.");
    return this.mutate((t) => {
      const cur = t.records[key];
      if (!cur || (cur.state !== "UNCERTAIN" && cur.state !== "CLAIMING")) return cur ?? null;
      const next: BatchRecord = { ...cur, state: "PENDING", batchId, detail: "batch id attached by operator", updatedAt: this.now() };
      t.records[key] = next;
      return next;
    });
  }

  /** Operator attests the wallet did not take the batch. Removes the row so a new submit is allowed. */
  async discardUncertain(key: string): Promise<boolean> {
    return this.mutate((t) => {
      const cur = t.records[key];
      if (!cur || (cur.state !== "UNCERTAIN" && cur.state !== "CLAIMING")) return false;
      delete t.records[key];
      return true;
    });
  }
}

// ---------------------------------------------------------------------------
// Forward-only status line and controls for UI
// ---------------------------------------------------------------------------

export type BatchViewStatus =
  | "IDLE"
  | "CLAIMING"
  | "CONFIRMING"
  | "CONFIRMED"
  | "PARTIAL"
  | "FAILED"
  | "NEEDS_OPERATOR";

const VIEW_RANK: Readonly<Record<BatchViewStatus, number>> = Object.freeze({
  IDLE: 0,
  CLAIMING: 1,
  CONFIRMING: 2,
  CONFIRMED: 3,
  PARTIAL: 3,
  FAILED: 3,
  NEEDS_OPERATOR: 3
});

export class BatchStatusError extends Error {
  constructor(from: BatchViewStatus, to: BatchViewStatus) {
    super(`Illegal backward or repeated batch status transition ${from} -> ${to}.`);
    this.name = "BatchStatusError";
  }
}

export class BatchStatusLine {
  private current: BatchViewStatus = "IDLE";
  private readonly log: BatchViewStatus[] = ["IDLE"];
  private msg = "No batch tracked.";
  get status(): BatchViewStatus {
    return this.current;
  }
  get message(): string {
    return this.msg;
  }
  get transitions(): readonly BatchViewStatus[] {
    return this.log;
  }
  /** Same status only updates the message. Moving to a lower or equal-rank different status throws. */
  advance(next: BatchViewStatus, message: string): void {
    if (next === this.current) {
      this.msg = message;
      return;
    }
    if (VIEW_RANK[next] <= VIEW_RANK[this.current]) throw new BatchStatusError(this.current, next);
    this.current = next;
    this.msg = message;
    this.log.push(next);
  }
}

export interface BatchControl {
  readonly enabled: boolean;
  /** Always set when enabled is false. */
  readonly disabledReason: string | null;
}

export interface BatchViewControls {
  readonly status: BatchViewStatus;
  readonly statusMessage: string;
  readonly submit: BatchControl;
  readonly refresh: BatchControl;
  readonly attachBatchId: BatchControl;
  readonly confirmNotSent: BatchControl;
}

function ctl(enabled: boolean, reason: string): BatchControl {
  return enabled ? { enabled: true, disabledReason: null } : { enabled: false, disabledReason: reason };
}

/**
 * One view per batch key and attempt. sync() reads storage (so it reflects other
 * tabs and reloads) and moves the single status line forward only.
 */
export class BatchView {
  private lineRef = new BatchStatusLine();
  private attempt = 0;
  private rec: BatchRecord | null = null;
  private storeProblem: string | null = null;

  constructor(
    private readonly tracker: BatchTracker,
    readonly key: string
  ) {}

  get line(): BatchStatusLine {
    return this.lineRef;
  }
  get record(): BatchRecord | null {
    return this.rec;
  }

  sync(): BatchViewControls {
    try {
      this.rec = this.tracker.get(this.key);
      this.storeProblem = null;
    } catch (e) {
      this.rec = null;
      this.storeProblem = (e as Error).message;
    }
    const rec = this.rec;
    if (rec && rec.attempt !== this.attempt) {
      if (this.attempt !== 0 && this.lineRef.status !== "IDLE") this.lineRef = new BatchStatusLine();
      this.attempt = rec.attempt;
    }
    if (rec) {
      const tx = rec.txHashes && rec.txHashes.length > 0 ? ` Transactions: ${rec.txHashes.join(", ")}.` : "";
      const id = rec.batchId ? ` Batch ${rec.batchId}.` : "";
      switch (rec.state) {
        case "CLAIMING":
          this.safeAdvance("CLAIMING", "Waiting for the wallet to answer.");
          break;
        case "PENDING":
          this.safeAdvance("CONFIRMING", `Pending.${id}`);
          break;
        case "UNKNOWN":
          this.safeAdvance("CONFIRMING", `The wallet status is unknown, still tracking and not resending.${id}`);
          break;
        case "CONFIRMED":
          this.safeAdvance("CONFIRMED", `Confirmed.${id}${tx}`);
          break;
        case "PARTIAL":
          this.safeAdvance("PARTIAL", `Partially executed. Check every call onchain before doing anything else.${id}${tx}`);
          break;
        case "FAILED":
          this.safeAdvance("FAILED", `Failed. ${rec.detail ?? ""}${id}`.trim());
          break;
        case "UNCERTAIN":
          this.safeAdvance("NEEDS_OPERATOR", "Outcome unclear. Check the wallet, then attach its batch id or confirm it was not sent.");
          break;
      }
    }
    return this.controls();
  }

  private safeAdvance(next: BatchViewStatus, message: string): void {
    try {
      this.lineRef.advance(next, message);
    } catch (e) {
      if (!(e instanceof BatchStatusError)) throw e;
      // A lower-rank storage reading never moves the line back.
    }
  }

  controls(): BatchViewControls {
    const rec = this.rec;
    const guard = this.storeProblem
      ? { code: "STORE_UNREADABLE" as const, explanation: `${this.storeProblem} Nothing was sent.` }
      : rec
        ? this.tracker.guard(this.key)
        : null;
    const submit = guard
      ? ctl(false, guard.explanation)
      : ctl(true, "");
    const state = rec?.state;
    return {
      status: this.lineRef.status,
      statusMessage: this.lineRef.message,
      submit,
      refresh: ctl(
        state !== undefined && POLLABLE.includes(state),
        !rec
          ? "No batch has been submitted yet."
          : state === "CLAIMING" || state === "UNCERTAIN"
            ? "The wallet has not given a batch id to check."
            : "The batch already reached a final state."
      ),
      attachBatchId: ctl(
        state === "UNCERTAIN" || (state === "CLAIMING" && guard?.code === "SUBMISSION_UNCERTAIN"),
        "Only an unclear submission can have a batch id attached."
      ),
      confirmNotSent: ctl(
        state === "UNCERTAIN" || (state === "CLAIMING" && guard?.code === "SUBMISSION_UNCERTAIN"),
        "Only an unclear submission can be confirmed as not sent."
      )
    };
  }
}
