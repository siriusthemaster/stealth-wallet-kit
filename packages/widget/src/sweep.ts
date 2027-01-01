import { keccak_256 } from "@noble/hashes/sha3";
import { isValidNonZeroAddress, verifyChainAndDeploymentConfig } from "./config.js";
import { isDefiniteSendRejection } from "./batch-tracker.js";
import type { StorageAdapter } from "./flow.js";
import { bytesToHex } from "./stealth.js";

/**
 * Reviewed multi-payment sweep planner.
 *
 * Groups discovered stealth payments into bounded batches for the EIP-7702 receive flow, shows the
 * destination, the assets and an estimated local gas figure before anything is signed, completes
 * through a relay, and falls back to the operator's own wallet ONLY when the relay explicitly
 * reported that it did not send. An unclear relay answer (timeout, thrown error, malformed or
 * unknown reply) never triggers the fallback: the payments stay pending until an operator resolves
 * them. The planner and the review text are pure: no fetch, storage, IndexedDB, WebSocket or
 * clipboard. Only {@link SweepLedger} and {@link SweepSession.execute} touch storage or executors,
 * and both receive them as arguments.
 */

// ---------------------------------------------------------------------------
// Inputs and limits
// ---------------------------------------------------------------------------

export const NATIVE_ASSET = "native";

export interface SweepPayment {
  /** Opaque unique id of the discovered payment, for example chain, tx hash and log index. */
  readonly id: string;
  readonly chainId: number;
  readonly stealthAddress: string;
  /** "native" or an ERC-20 token address. */
  readonly asset: string;
  /** Base units (wei for native). */
  readonly amount: bigint;
  /** State the scanner already knows. "claimed" payments are excluded. */
  readonly state?: "seen" | "claimed";
}

export interface SweepLimits {
  /** Maximum distinct stealth addresses (EIP-7702 authorizations) per batch. */
  readonly maxAddressesPerBatch: number;
  /** Maximum estimated gas per batch. */
  readonly maxGasPerBatch: bigint;
}

export const DEFAULT_SWEEP_LIMITS: SweepLimits = Object.freeze({
  maxAddressesPerBatch: 10,
  maxGasPerBatch: 1_500_000n
});
/** Hard ceiling no caller option can exceed. */
export const HARD_MAX_ADDRESSES_PER_BATCH = 25;

/**
 * Local gas model. Fixed constants, NOT measured on chain: an upper-bound style estimate so an
 * operator sees an order of magnitude before signing. Real cost depends on the node, the token and
 * the delegate contract.
 */
export const GAS_MODEL = Object.freeze({
  /** Base cost of the sweep transaction. */
  txBase: 21_000n,
  /** One EIP-7702 authorization tuple (PER_EMPTY_ACCOUNT_COST). */
  authorization: 25_000n,
  /** Moving the native balance out of one address. */
  nativeTransfer: 30_000n,
  /** Moving one ERC-20 balance out of one address. */
  erc20Transfer: 65_000n
});
export const GAS_ESTIMATE_LABEL = "ESTIMATE from fixed local constants, not measured onchain";

export interface SweepInput {
  readonly chainId: number;
  readonly destination: string;
  readonly payments: readonly SweepPayment[];
  /** Payment ids the ledger already holds as pending or claimed. */
  readonly excluded?: ReadonlyMap<string, "PENDING" | "CLAIMED">;
  readonly limits?: Partial<SweepLimits>;
  readonly gasPriceWei?: bigint;
  /** Operator allows the own-wallet fallback after an explicit relay refusal. Part of the digest. */
  readonly walletFallback?: boolean;
}

export interface SweepIssue {
  readonly field: string;
  readonly message: string;
}

export interface SweepExclusion {
  readonly id: string;
  readonly reason:
    | "ALREADY_CLAIMED"
    | "LEDGER_PENDING"
    | "LEDGER_CLAIMED"
    | "OTHER_CHAIN"
    | "ZERO_AMOUNT";
}

// ---------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------

export interface SweepAsset {
  readonly asset: string;
  readonly amount: bigint;
  readonly paymentIds: readonly string[];
  readonly gas: bigint;
}

export interface SweepUnit {
  readonly stealthAddress: string;
  readonly assets: readonly SweepAsset[];
  readonly gas: bigint;
}

export interface SweepBatch {
  readonly index: number;
  /** Digest of this batch alone. Relays use it as an idempotency key. */
  readonly key: string;
  readonly units: readonly SweepUnit[];
  readonly paymentIds: readonly string[];
  readonly assetTotals: Readonly<Record<string, bigint>>;
  readonly estimatedGas: bigint;
}

export interface SweepPlan {
  readonly chainId: number;
  readonly chainName: string;
  readonly destination: string;
  readonly walletFallback: boolean;
  readonly limits: SweepLimits;
  readonly batches: readonly SweepBatch[];
  readonly excluded: readonly SweepExclusion[];
  readonly assetTotals: Readonly<Record<string, bigint>>;
  readonly estimatedGas: bigint;
  /** estimatedGas times gasPriceWei, or null when no gas price was supplied. */
  readonly estimatedFeeWei: bigint | null;
  readonly gasLabel: string;
  /** keccak256 over everything shown. The operator approves this digest. */
  readonly digest: string;
}

export type SweepBuildResult =
  | { readonly ok: true; readonly plan: SweepPlan }
  | { readonly ok: false; readonly issues: readonly SweepIssue[] };

const HEX_ADDR = /^0x[0-9a-fA-F]{40}$/;

function assetGas(asset: string): bigint {
  return asset === NATIVE_ASSET ? GAS_MODEL.nativeTransfer : GAS_MODEL.erc20Transfer;
}

function sha(lines: string[]): string {
  return bytesToHex(keccak_256(new TextEncoder().encode(lines.join("\n"))));
}

function resolveLimits(partial: Partial<SweepLimits> | undefined, issues: SweepIssue[]): SweepLimits {
  const addr = partial?.maxAddressesPerBatch ?? DEFAULT_SWEEP_LIMITS.maxAddressesPerBatch;
  const gas = partial?.maxGasPerBatch ?? DEFAULT_SWEEP_LIMITS.maxGasPerBatch;
  if (!Number.isInteger(addr) || addr < 1 || addr > HARD_MAX_ADDRESSES_PER_BATCH) {
    issues.push({ field: "limits.maxAddressesPerBatch", message: `Addresses per batch must be an integer from 1 to ${HARD_MAX_ADDRESSES_PER_BATCH}.` });
  }
  if (typeof gas !== "bigint" || gas <= 0n) {
    issues.push({ field: "limits.maxGasPerBatch", message: "Gas limit per batch must be a positive bigint." });
  }
  return { maxAddressesPerBatch: addr, maxGasPerBatch: gas };
}

/**
 * Pure builder. Returns no address, amount or call unless the chain and deployment config verified
 * and every input checked out. Performs no I/O of any kind.
 */
export function buildSweepPlan(input: SweepInput): SweepBuildResult {
  const issues: SweepIssue[] = [];
  const chain = verifyChainAndDeploymentConfig(input.chainId);
  if (!chain.ok || !chain.config) {
    return { ok: false, issues: [{ field: "chainId", message: chain.reason ?? "Chain verification failed." }] };
  }
  const limits = resolveLimits(input.limits, issues);
  if (!isValidNonZeroAddress(input.destination)) {
    issues.push({ field: "destination", message: "Destination must be a non-zero 20-byte hex address." });
  }
  if (input.gasPriceWei !== undefined && (typeof input.gasPriceWei !== "bigint" || input.gasPriceWei < 0n)) {
    issues.push({ field: "gasPriceWei", message: "Gas price must be a non-negative bigint." });
  }

  const seen = new Set<string>();
  const excluded: SweepExclusion[] = [];
  const kept: SweepPayment[] = [];
  input.payments.forEach((p, i) => {
    const f = `payments[${i}]`;
    if (typeof p.id !== "string" || p.id.length === 0) {
      issues.push({ field: `${f}.id`, message: "Payment id must be a non-empty string." });
      return;
    }
    if (seen.has(p.id)) {
      issues.push({ field: `${f}.id`, message: `Duplicate payment id ${p.id}.` });
      return;
    }
    seen.add(p.id);
    if (!HEX_ADDR.test(p.stealthAddress) || !isValidNonZeroAddress(p.stealthAddress)) {
      issues.push({ field: `${f}.stealthAddress`, message: "Stealth address must be a non-zero 20-byte hex address." });
      return;
    }
    if (p.asset !== NATIVE_ASSET && !isValidNonZeroAddress(p.asset)) {
      issues.push({ field: `${f}.asset`, message: 'Asset must be "native" or a non-zero token address.' });
      return;
    }
    if (typeof p.amount !== "bigint" || p.amount < 0n || p.amount >= 1n << 256n) {
      issues.push({ field: `${f}.amount`, message: "Amount must be a bigint from 0 to 2^256-1." });
      return;
    }
    if (p.chainId !== input.chainId) {
      excluded.push({ id: p.id, reason: "OTHER_CHAIN" });
      return;
    }
    if (p.state === "claimed") {
      excluded.push({ id: p.id, reason: "ALREADY_CLAIMED" });
      return;
    }
    const led = input.excluded?.get(p.id);
    if (led === "PENDING") {
      excluded.push({ id: p.id, reason: "LEDGER_PENDING" });
      return;
    }
    if (led === "CLAIMED") {
      excluded.push({ id: p.id, reason: "LEDGER_CLAIMED" });
      return;
    }
    if (p.amount === 0n) {
      excluded.push({ id: p.id, reason: "ZERO_AMOUNT" });
      return;
    }
    kept.push(p);
  });

  if (isValidNonZeroAddress(input.destination)) {
    const dest = input.destination.toLowerCase();
    for (const p of kept) {
      if (p.stealthAddress.toLowerCase() === dest) {
        issues.push({ field: "destination", message: "Destination equals a source stealth address; sweeping to itself is refused." });
        break;
      }
    }
  }
  if (issues.length === 0 && kept.length === 0) {
    issues.push({ field: "payments", message: "Nothing to sweep: every payment was excluded or the list is empty." });
  }
  if (issues.length > 0) return { ok: false, issues };

  // Group by stealth address (one EIP-7702 authorization each), then by asset.
  const byAddr = new Map<string, Map<string, SweepPayment[]>>();
  for (const p of kept) {
    const a = p.stealthAddress.toLowerCase();
    const assets = byAddr.get(a) ?? new Map<string, SweepPayment[]>();
    const k = p.asset === NATIVE_ASSET ? NATIVE_ASSET : p.asset.toLowerCase();
    assets.set(k, [...(assets.get(k) ?? []), p]);
    byAddr.set(a, assets);
  }
  const units: SweepUnit[] = [...byAddr.keys()].sort().map((addr) => {
    const assets: SweepAsset[] = [...byAddr.get(addr)!.entries()]
      .sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0))
      .map(([asset, ps]) => ({
        asset,
        amount: ps.reduce((s, p) => s + p.amount, 0n),
        paymentIds: Object.freeze(ps.map((p) => p.id).sort()),
        gas: assetGas(asset)
      }));
    const gas = GAS_MODEL.authorization + assets.reduce((s, a) => s + a.gas, 0n);
    return Object.freeze({ stealthAddress: addr, assets: Object.freeze(assets.map((a) => Object.freeze(a))), gas });
  });

  for (const u of units) {
    if (GAS_MODEL.txBase + u.gas > limits.maxGasPerBatch) {
      return {
        ok: false,
        issues: [{ field: "limits.maxGasPerBatch", message: "One stealth address alone exceeds the gas limit per batch. Raise the limit or sweep its assets separately." }]
      };
    }
  }

  // Greedy bounded chunking in deterministic address order.
  const chunks: SweepUnit[][] = [];
  let cur: SweepUnit[] = [];
  let curGas = GAS_MODEL.txBase;
  for (const u of units) {
    if (cur.length > 0 && (cur.length >= limits.maxAddressesPerBatch || curGas + u.gas > limits.maxGasPerBatch)) {
      chunks.push(cur);
      cur = [];
      curGas = GAS_MODEL.txBase;
    }
    cur.push(u);
    curGas += u.gas;
  }
  if (cur.length > 0) chunks.push(cur);

  const dest = input.destination;
  const batches: SweepBatch[] = chunks.map((us, index) => {
    const totals: Record<string, bigint> = {};
    const ids: string[] = [];
    for (const u of us) {
      for (const a of u.assets) {
        totals[a.asset] = (totals[a.asset] ?? 0n) + a.amount;
        ids.push(...a.paymentIds);
      }
    }
    const gas = us.reduce<bigint>((s, u) => s + u.gas, GAS_MODEL.txBase);
    const key = sha([
      "stealth-wallet-kit/sweep-batch/v1",
      String(input.chainId),
      dest.toLowerCase(),
      ...us.flatMap((u) => u.assets.map((a) => `${u.stealthAddress}|${a.asset}|${a.amount}|${a.paymentIds.join(",")}`))
    ]);
    return Object.freeze({
      index,
      key,
      units: Object.freeze(us),
      paymentIds: Object.freeze(ids.sort()),
      assetTotals: Object.freeze(totals),
      estimatedGas: gas
    });
  });

  const totals: Record<string, bigint> = {};
  for (const b of batches) for (const [k, v] of Object.entries(b.assetTotals)) totals[k] = (totals[k] ?? 0n) + v;
  const gas = batches.reduce((s, b) => s + b.estimatedGas, 0n);
  const walletFallback = input.walletFallback === true;
  const digest = sha([
    "stealth-wallet-kit/sweep/v1",
    String(input.chainId),
    dest.toLowerCase(),
    `fallback=${walletFallback}`,
    `limits=${limits.maxAddressesPerBatch}/${limits.maxGasPerBatch}`,
    ...batches.map((b) => `${b.key}|${b.estimatedGas}`)
  ]);
  const plan: SweepPlan = Object.freeze({
    chainId: input.chainId,
    chainName: chain.config.chainName,
    destination: dest,
    walletFallback,
    limits: Object.freeze(limits),
    batches: Object.freeze(batches),
    excluded: Object.freeze(excluded),
    assetTotals: Object.freeze(totals),
    estimatedGas: gas,
    estimatedFeeWei: input.gasPriceWei === undefined ? null : gas * input.gasPriceWei,
    gasLabel: GAS_ESTIMATE_LABEL,
    digest
  });
  return { ok: true, plan };
}

/** Plain-text lines the operator reads before approving: destination, assets, gas, exclusions. */
export function formatSweepReview(plan: SweepPlan): string[] {
  const lines = [
    `Chain: ${plan.chainName} (${plan.chainId})`,
    `Destination: ${plan.destination}`,
    `Batches: ${plan.batches.length} (at most ${plan.limits.maxAddressesPerBatch} addresses and ${plan.limits.maxGasPerBatch} gas each)`
  ];
  for (const [asset, total] of Object.entries(plan.assetTotals)) {
    lines.push(`Asset ${asset === NATIVE_ASSET ? "native (wei)" : asset} total (base units): ${total}`);
  }
  lines.push(`Estimated gas: ${plan.estimatedGas} (${plan.gasLabel})`);
  lines.push(
    plan.estimatedFeeWei === null ? "Estimated fee: not shown, no gas price supplied" : `Estimated fee (wei): ${plan.estimatedFeeWei}`
  );
  lines.push(
    plan.walletFallback
      ? "Own-wallet fallback: allowed only if the relay explicitly reports it did not send"
      : "Own-wallet fallback: off"
  );
  for (const b of plan.batches) {
    lines.push(`Batch ${b.index + 1}: ${b.units.length} addresses, estimated gas ${b.estimatedGas}, key ${b.key}`);
    for (const u of b.units) {
      for (const a of u.assets) {
        lines.push(`  ${u.stealthAddress} ${a.asset === NATIVE_ASSET ? "native" : a.asset} ${a.amount} -> ${plan.destination}`);
      }
    }
  }
  for (const e of plan.excluded) lines.push(`Excluded ${e.id}: ${e.reason}`);
  lines.push(`Digest: ${plan.digest}`);
  return lines;
}

// ---------------------------------------------------------------------------
// Ledger (pending and claimed, persisted, ids only)
// ---------------------------------------------------------------------------

export type SweepLedgerState = "PENDING" | "CLAIMED";

export interface SweepLedgerEntry {
  readonly id: string;
  readonly state: SweepLedgerState;
  readonly batchKey: string;
  /** true when a relay answer was unclear: the payments may or may not have moved. */
  readonly uncertain: boolean;
  readonly via?: "relay" | "wallet";
  readonly txHash?: string;
  readonly updatedAt: number;
}

export const DEFAULT_SWEEP_LEDGER_KEY = "stealth_wallet_kit:sweep:v1";

export type LedgerRead =
  | { readonly ok: true; readonly entries: readonly SweepLedgerEntry[] }
  | { readonly ok: false; readonly reason: string };

/**
 * Stores payment ids, batch keys, states and tx hashes. It never stores addresses, amounts or keys.
 * A corrupt record is reported, never silently treated as empty, because an empty ledger would let
 * an already pending payment be swept twice.
 */
export class SweepLedger {
  constructor(
    private readonly storage: StorageAdapter,
    private readonly storageKey: string = DEFAULT_SWEEP_LEDGER_KEY,
    private readonly now: () => number = Date.now
  ) {}

  read(): LedgerRead {
    const raw = this.storage.getItem(this.storageKey);
    if (raw === null) return { ok: true, entries: [] };
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return { ok: false, reason: "The sweep ledger is not valid JSON." };
    }
    if (!Array.isArray(parsed)) return { ok: false, reason: "The sweep ledger is not a list." };
    const out: SweepLedgerEntry[] = [];
    for (const e of parsed) {
      const r = e as Partial<SweepLedgerEntry> | null;
      if (
        !r || typeof r.id !== "string" || typeof r.batchKey !== "string" || typeof r.uncertain !== "boolean" ||
        (r.state !== "PENDING" && r.state !== "CLAIMED") || typeof r.updatedAt !== "number"
      ) {
        return { ok: false, reason: "The sweep ledger holds a malformed row." };
      }
      out.push(r as SweepLedgerEntry);
    }
    return { ok: true, entries: out };
  }

  /** Map for {@link SweepInput.excluded}. Null when the ledger is unreadable. */
  exclusions(): Map<string, SweepLedgerState> | null {
    const r = this.read();
    if (!r.ok) return null;
    return new Map(r.entries.map((e) => [e.id, e.state]));
  }

  private write(entries: readonly SweepLedgerEntry[]): void {
    this.storage.setItem(this.storageKey, JSON.stringify(entries));
  }

  /** All or nothing: refuses when any id is already present. */
  reserve(batchKey: string, ids: readonly string[]): { ok: true } | { ok: false; reason: string; conflicts: readonly string[] } {
    const r = this.read();
    if (!r.ok) return { ok: false, reason: r.reason, conflicts: [] };
    const have = new Set(r.entries.map((e) => e.id));
    const conflicts = ids.filter((id) => have.has(id));
    if (conflicts.length > 0) return { ok: false, reason: "Some payments are already pending or claimed.", conflicts };
    const t = this.now();
    this.write([...r.entries, ...ids.map((id): SweepLedgerEntry => ({ id, state: "PENDING", batchKey, uncertain: false, updatedAt: t }))]);
    return { ok: true };
  }

  /** Definite not-sent: removes the rows of the batch. */
  release(batchKey: string): void {
    const r = this.read();
    if (!r.ok) return;
    this.write(r.entries.filter((e) => e.batchKey !== batchKey));
  }

  markUncertain(batchKey: string): void {
    const r = this.read();
    if (!r.ok) return;
    this.write(r.entries.map((e) => (e.batchKey === batchKey && e.state === "PENDING" ? { ...e, uncertain: true, updatedAt: this.now() } : e)));
  }

  claim(batchKey: string, via: "relay" | "wallet", txHash: string): void {
    const r = this.read();
    if (!r.ok) return;
    this.write(
      r.entries.map((e) => (e.batchKey === batchKey ? { ...e, state: "CLAIMED" as const, uncertain: false, via, txHash, updatedAt: this.now() } : e))
    );
  }

  /** Explicit operator decision about an uncertain batch. Only uncertain batches can be resolved. */
  resolveUncertain(batchKey: string, outcome: { sent: false } | { sent: true; txHash: string }): boolean {
    const r = this.read();
    if (!r.ok) return false;
    const rows = r.entries.filter((e) => e.batchKey === batchKey);
    if (rows.length === 0 || !rows.every((e) => e.uncertain && e.state === "PENDING")) return false;
    if (outcome.sent) this.claim(batchKey, "relay", outcome.txHash);
    else this.release(batchKey);
    return true;
  }
}

// ---------------------------------------------------------------------------
// Executors
// ---------------------------------------------------------------------------

export interface SweepBatchRequest {
  readonly chainId: number;
  readonly destination: string;
  readonly idempotencyKey: string;
  readonly units: readonly { readonly stealthAddress: string; readonly assets: readonly { readonly asset: string; readonly amount: bigint }[] }[];
}

export type SweepSubmitReply =
  | { readonly status: "sent"; readonly txHash: string }
  | { readonly status: "refused"; readonly reason: string };

/** Throw this from a relay adapter when the relay explicitly refused (for example HTTP 4xx before any send). */
export class RelayRefusedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RelayRefusedError";
  }
}

export interface SweepRelay {
  submit(request: SweepBatchRequest): Promise<SweepSubmitReply>;
}

export interface SweepWallet {
  submit(request: SweepBatchRequest): Promise<{ readonly status: "sent"; readonly txHash: string }>;
}

class RelayTimeoutError extends Error {
  constructor(ms: number) {
    super(`The relay did not answer within ${ms} ms.`);
    this.name = "RelayTimeoutError";
  }
}

const TX_HASH = /^0x[0-9a-fA-F]{64}$/;

type RelayVerdict =
  | { readonly kind: "sent"; readonly txHash: string }
  | { readonly kind: "refused"; readonly reason: string }
  | { readonly kind: "unclear"; readonly reason: string };

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new RelayTimeoutError(ms)), ms);
    p.then(
      (v) => {
        clearTimeout(t);
        resolve(v);
      },
      (e) => {
        clearTimeout(t);
        reject(e);
      }
    );
  });
}

/** Only an explicit refusal is "refused". Everything not clearly sent or refused is unclear. */
async function askRelay(relay: SweepRelay, req: SweepBatchRequest, timeoutMs: number): Promise<RelayVerdict> {
  try {
    const reply = (await withTimeout(Promise.resolve().then(() => relay.submit(req)), timeoutMs)) as unknown;
    const r = reply as { status?: unknown; txHash?: unknown; reason?: unknown } | null;
    if (r && r.status === "sent" && typeof r.txHash === "string" && TX_HASH.test(r.txHash)) {
      return { kind: "sent", txHash: r.txHash };
    }
    if (r && r.status === "refused" && typeof r.reason === "string") {
      return { kind: "refused", reason: r.reason };
    }
    return { kind: "unclear", reason: "The relay reply was not a clear sent or refused answer." };
  } catch (err) {
    if (err instanceof RelayRefusedError) return { kind: "refused", reason: err.message };
    if (err instanceof RelayTimeoutError) return { kind: "unclear", reason: err.message };
    return { kind: "unclear", reason: `The relay failed without saying whether it sent: ${(err as Error)?.message ?? "unknown error"}.` };
  }
}

// ---------------------------------------------------------------------------
// Forward-only status line
// ---------------------------------------------------------------------------

export type SweepStatus =
  | "IDLE"
  | "REVIEW_READY"
  | "SENDING"
  | "COMPLETED"
  | "FAILED"
  | "PARTIAL"
  | "UNCERTAIN"
  | "BLOCKED"
  | "REVIEW_INVALIDATED";

const SWEEP_RANK: Readonly<Record<SweepStatus, number>> = Object.freeze({
  IDLE: 0,
  REVIEW_READY: 1,
  SENDING: 2,
  COMPLETED: 3,
  FAILED: 3,
  PARTIAL: 3,
  UNCERTAIN: 3,
  BLOCKED: 3,
  REVIEW_INVALIDATED: 3
});

export class SweepStatusError extends Error {
  constructor(from: SweepStatus, to: SweepStatus) {
    super(`Illegal backward or repeated sweep status transition ${from} -> ${to}.`);
    this.name = "SweepStatusError";
  }
}

/** One line, forward only. Within SENDING only the message changes (batch progress, fallback notice). */
export class SweepStatusLine {
  private current: SweepStatus = "IDLE";
  private readonly log: SweepStatus[] = ["IDLE"];
  private msg = "Idle.";

  get status(): SweepStatus {
    return this.current;
  }
  get message(): string {
    return this.msg;
  }
  get transitions(): readonly SweepStatus[] {
    return this.log;
  }
  transition(next: SweepStatus, message: string): void {
    if (SWEEP_RANK[next] <= SWEEP_RANK[this.current]) throw new SweepStatusError(this.current, next);
    this.current = next;
    this.msg = message;
    this.log.push(next);
  }
  note(message: string): void {
    if (this.current !== "SENDING") throw new SweepStatusError(this.current, this.current);
    this.msg = message;
  }
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

export interface SweepControl {
  readonly enabled: boolean;
  /** Always set when enabled is false. */
  readonly disabledReason: string | null;
}

export interface SweepControls {
  readonly status: SweepStatus;
  readonly statusMessage: string;
  readonly approveAndSweep: SweepControl;
  readonly walletFallback: SweepControl;
}

export type SweepBatchOutcome =
  | { readonly index: number; readonly result: "sent_relay" | "sent_wallet"; readonly txHash: string }
  | { readonly index: number; readonly result: "refused_not_sent"; readonly reason: string }
  | { readonly index: number; readonly result: "uncertain"; readonly reason: string }
  | { readonly index: number; readonly result: "wallet_rejected" | "wallet_failed"; readonly reason: string }
  | { readonly index: number; readonly result: "not_started" };

export type SweepExecuteResult =
  | { readonly ok: true; readonly outcomes: readonly SweepBatchOutcome[] }
  | {
      readonly ok: false;
      readonly code:
        | "NOT_READY"
        | "REVIEW_INVALIDATED"
        | "DIGEST_MISMATCH"
        | "LEDGER_UNREADABLE"
        | "PAYMENTS_CHANGED"
        | "RELAY_REFUSED"
        | "WALLET_REJECTED"
        | "WALLET_FAILED"
        | "UNCERTAIN";
      readonly explanation: string;
      readonly outcomes: readonly SweepBatchOutcome[];
    };

export type SweepPrepareResult =
  | { readonly ok: true; readonly session: SweepSession }
  | { readonly ok: false; readonly code: "INVALID_INPUT" | "LEDGER_UNREADABLE"; readonly explanation: string; readonly issues: readonly SweepIssue[] };

export interface SweepPrepareOptions extends Omit<SweepInput, "excluded" | "walletFallback"> {
  readonly ledger: SweepLedger;
  readonly relay: SweepRelay;
  /** Own-wallet executor. Its presence turns the fallback on (and puts it in the digest). */
  readonly wallet?: SweepWallet;
  readonly relayTimeoutMs?: number;
}

export interface SweepExecuteOptions {
  /** Digest the operator saw. Must equal plan.digest. */
  readonly approvedDigest: string;
  /** Destination as the UI shows it right now. A change since the review invalidates it. */
  readonly currentDestination: string;
}

export const DEFAULT_RELAY_TIMEOUT_MS = 15_000;

export class SweepSession {
  readonly line = new SweepStatusLine();
  private invalidReason: string | null = null;
  private lastOutcomes: readonly SweepBatchOutcome[] = [];

  private constructor(
    readonly plan: SweepPlan,
    private readonly ledger: SweepLedger,
    private readonly relay: SweepRelay,
    private readonly wallet: SweepWallet | undefined,
    private readonly relayTimeoutMs: number
  ) {}

  static prepare(options: SweepPrepareOptions): SweepPrepareResult {
    const excluded = options.ledger.exclusions();
    if (excluded === null) {
      const r = options.ledger.read();
      return {
        ok: false,
        code: "LEDGER_UNREADABLE",
        explanation: `${r.ok ? "Ledger unreadable." : r.reason} Nothing was planned, to avoid sweeping a pending payment twice.`,
        issues: []
      };
    }
    const built = buildSweepPlan({
      chainId: options.chainId,
      destination: options.destination,
      payments: options.payments,
      limits: options.limits,
      gasPriceWei: options.gasPriceWei,
      excluded,
      walletFallback: options.wallet !== undefined
    });
    if (!built.ok) {
      return { ok: false, code: "INVALID_INPUT", explanation: `Sweep rejected: ${built.issues.map((i) => i.message).join(" ")}`, issues: built.issues };
    }
    const s = new SweepSession(built.plan, options.ledger, options.relay, options.wallet, options.relayTimeoutMs ?? DEFAULT_RELAY_TIMEOUT_MS);
    s.line.transition("REVIEW_READY", "Review the destination, assets and estimated gas, then approve the digest.");
    return { ok: true, session: s };
  }

  review(): string[] {
    return formatSweepReview(this.plan);
  }

  get outcomes(): readonly SweepBatchOutcome[] {
    return this.lastOutcomes;
  }

  controls(): SweepControls {
    const status = this.line.status;
    let reason: string | null = null;
    switch (status) {
      case "REVIEW_READY":
        break;
      case "REVIEW_INVALIDATED":
        reason = `Review invalidated: ${this.invalidReason ?? "state changed"}. Build a new review.`;
        break;
      case "SENDING":
        reason = "The sweep is already running.";
        break;
      case "COMPLETED":
        reason = "The sweep already completed.";
        break;
      case "FAILED":
        reason = "The sweep failed. Build a new review to retry.";
        break;
      case "PARTIAL":
        reason = "Some batches were sent and the run stopped. Build a new review for what remains.";
        break;
      case "UNCERTAIN":
        reason = "A relay answer was unclear. Those payments stay pending and are not resent. Resolve them explicitly.";
        break;
      case "BLOCKED":
        reason = this.line.message;
        break;
      default:
        reason = "Review is not ready yet.";
    }
    const fb: SweepControl = !this.wallet
      ? { enabled: false, disabledReason: "No own-wallet executor is configured, so there is no fallback." }
      : status !== "REVIEW_READY"
        ? { enabled: false, disabledReason: "The fallback runs only inside an approved sweep, and only after the relay explicitly reports it did not send." }
        : { enabled: false, disabledReason: "The fallback cannot be started by hand. It runs only after the relay explicitly reports it did not send." };
    return {
      status,
      statusMessage: this.line.message,
      approveAndSweep: { enabled: reason === null, disabledReason: reason },
      walletFallback: fb
    };
  }

  invalidate(reason: string): void {
    if (this.line.status !== "REVIEW_READY") return;
    this.invalidReason = reason;
    this.line.transition("REVIEW_INVALIDATED", `Review invalidated: ${reason}.`);
  }

  /** The UI calls this when the operator edits the destination. Any change invalidates the review. */
  changeDestination(next: string): void {
    if (next.toLowerCase() !== this.plan.destination.toLowerCase()) this.invalidate("the destination changed");
  }

  async execute(opts: SweepExecuteOptions): Promise<SweepExecuteResult> {
    const none = (): SweepBatchOutcome[] => this.plan.batches.map((b) => ({ index: b.index, result: "not_started" as const }));
    if (this.line.status === "REVIEW_INVALIDATED") {
      return { ok: false, code: "REVIEW_INVALIDATED", explanation: this.controls().approveAndSweep.disabledReason ?? "Review invalidated.", outcomes: none() };
    }
    if (this.line.status !== "REVIEW_READY") {
      return { ok: false, code: "NOT_READY", explanation: this.controls().approveAndSweep.disabledReason ?? "Not ready.", outcomes: none() };
    }
    if (typeof opts.currentDestination !== "string" || opts.currentDestination.toLowerCase() !== this.plan.destination.toLowerCase()) {
      this.invalidate("the destination changed");
      return { ok: false, code: "REVIEW_INVALIDATED", explanation: this.controls().approveAndSweep.disabledReason ?? "Review invalidated.", outcomes: none() };
    }
    if (opts.approvedDigest !== this.plan.digest) {
      return { ok: false, code: "DIGEST_MISMATCH", explanation: "The approved digest does not match the reviewed plan. Nothing was sent.", outcomes: none() };
    }

    // Reserve every batch up front, all or nothing, so another tab cannot take part of this plan.
    const reserved: string[] = [];
    for (const b of this.plan.batches) {
      const r = this.ledger.reserve(b.key, b.paymentIds);
      if (!r.ok) {
        for (const k of reserved) this.ledger.release(k);
        const explanation = r.conflicts.length > 0
          ? "Some payments became pending or claimed since the review. Nothing was sent. Build a new review."
          : `${r.reason} Nothing was sent.`;
        this.line.transition("BLOCKED", explanation);
        return { ok: false, code: r.conflicts.length > 0 ? "PAYMENTS_CHANGED" : "LEDGER_UNREADABLE", explanation, outcomes: none() };
      }
      reserved.push(b.key);
    }

    this.line.transition("SENDING", `Sweeping batch 1 of ${this.plan.batches.length}.`);
    const outcomes: SweepBatchOutcome[] = none();
    const releaseFrom = (from: number) => {
      for (let j = from; j < this.plan.batches.length; j++) this.ledger.release(this.plan.batches[j].key);
    };
    const done = (): number => outcomes.filter((o) => o.result === "sent_relay" || o.result === "sent_wallet").length;
    const stop = (
      i: number,
      status: "FAILED" | "UNCERTAIN",
      code: "RELAY_REFUSED" | "WALLET_REJECTED" | "WALLET_FAILED" | "UNCERTAIN",
      explanation: string
    ): SweepExecuteResult => {
      // Batches after the stopping one never started: definite not-sent, so release them.
      releaseFrom(i + 1);
      const sent = done();
      const final = status === "FAILED" && sent > 0 ? "PARTIAL" : status;
      const text = sent > 0 ? `${explanation} ${sent} earlier batch(es) were sent and are not repeated.` : explanation;
      this.line.transition(final, text);
      this.lastOutcomes = outcomes;
      return { ok: false, code, explanation: text, outcomes };
    };

    for (const b of this.plan.batches) {
      const i = b.index;
      if (i > 0) this.line.note(`Sweeping batch ${i + 1} of ${this.plan.batches.length}.`);
      const req: SweepBatchRequest = Object.freeze({
        chainId: this.plan.chainId,
        destination: this.plan.destination,
        idempotencyKey: b.key,
        units: Object.freeze(
          b.units.map((u) =>
            Object.freeze({ stealthAddress: u.stealthAddress, assets: Object.freeze(u.assets.map((a) => Object.freeze({ asset: a.asset, amount: a.amount }))) })
          )
        )
      });
      const verdict = await askRelay(this.relay, req, this.relayTimeoutMs);
      if (verdict.kind === "sent") {
        this.ledger.claim(b.key, "relay", verdict.txHash);
        outcomes[i] = { index: i, result: "sent_relay", txHash: verdict.txHash };
        continue;
      }
      if (verdict.kind === "unclear") {
        // Never fall back: the relay may have sent. Stays PENDING and flagged until an operator resolves it.
        this.ledger.markUncertain(b.key);
        outcomes[i] = { index: i, result: "uncertain", reason: verdict.reason };
        return stop(i, "UNCERTAIN", "UNCERTAIN", `${verdict.reason} Batch ${i + 1} stays pending and was NOT retried or sent from your wallet.`);
      }
      // Explicit refusal: the relay says it did not send.
      this.ledger.release(b.key);
      if (!this.plan.walletFallback || !this.wallet) {
        outcomes[i] = { index: i, result: "refused_not_sent", reason: verdict.reason };
        // Release already done for this batch; stop() releases the rest.
        return stop(i, "FAILED", "RELAY_REFUSED", `The relay refused batch ${i + 1}: ${verdict.reason}. Nothing was sent for it.`);
      }
      // Re-reserve for the own-wallet attempt (so a second tab still cannot take them).
      const again = this.ledger.reserve(b.key, b.paymentIds);
      if (!again.ok) {
        outcomes[i] = { index: i, result: "refused_not_sent", reason: verdict.reason };
        return stop(i, "FAILED", "RELAY_REFUSED", `The relay refused batch ${i + 1} and the payments changed before the fallback. Nothing was sent for it.`);
      }
      this.line.note(`The relay did not send batch ${i + 1} (${verdict.reason}). Using your own wallet for it.`);
      try {
        const w = await this.wallet.submit(req);
        if (!w || w.status !== "sent" || typeof w.txHash !== "string" || !TX_HASH.test(w.txHash)) {
          throw new Error("The wallet reply was not a clear sent answer.");
        }
        this.ledger.claim(b.key, "wallet", w.txHash);
        outcomes[i] = { index: i, result: "sent_wallet", txHash: w.txHash };
      } catch (err) {
        if (isDefiniteSendRejection(err)) {
          this.ledger.release(b.key);
          const user = (err as { code?: number }).code === 4001;
          const reason = (err as Error)?.message ?? "wallet rejected";
          outcomes[i] = { index: i, result: "wallet_rejected", reason };
          return stop(i, "FAILED", user ? "WALLET_REJECTED" : "WALLET_FAILED", user ? `The wallet rejected batch ${i + 1}. Nothing was sent for it.` : `The wallet refused batch ${i + 1}: ${reason}. Nothing was sent for it.`);
        }
        this.ledger.markUncertain(b.key);
        const reason = (err as Error)?.message ?? "unknown wallet error";
        outcomes[i] = { index: i, result: "uncertain", reason };
        return stop(i, "UNCERTAIN", "UNCERTAIN", `The wallet outcome for batch ${i + 1} is unclear (${reason}). It stays pending and is not resent.`);
      }
    }

    this.line.transition("COMPLETED", `All ${this.plan.batches.length} batch(es) were reported sent. Receipts are not verified by this module.`);
    this.lastOutcomes = outcomes;
    return { ok: true, outcomes };
  }
}
