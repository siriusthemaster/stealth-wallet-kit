import { keccak_256 } from "@noble/hashes/sha3";
import { verifyChainAndDeploymentConfig, isValidNonZeroAddress } from "./config.js";
import {
  buildStealthPaymentCalls,
  extractBatchId,
  isUnsupportedRpcMethodError,
  pollCallsStatus,
  type CallItem
} from "./eip5792.js";
import { type BatchRecord, type BatchTracker } from "./batch-tracker.js";
import type { JsonRpcProvider } from "./rpc.js";
import { bytesToHex } from "./stealth.js";

/**
 * Private treasury payout adapter.
 *
 * Takes a list of stealth payments, validates it, checks wallet capabilities,
 * builds ONE atomic EIP-5792 wallet_sendCalls request (transfer + ERC-5564
 * announce per payment), lets the operator review the exact calls, and sends
 * only the reviewed request. It never falls back to sequential transactions.
 */

export interface TreasuryPayment {
  readonly stealthAddress: string;
  readonly ephemeralPubKey: string;
  readonly viewTag: number;
  readonly amountWei: bigint;
  readonly tokenAddress?: string;
  readonly schemeId?: bigint;
  readonly extraMetadata?: Uint8Array;
}

export interface TreasuryPaymentInput {
  readonly chainId: number;
  readonly from: string;
  readonly payments: readonly TreasuryPayment[];
  readonly maxPayments?: number;
}

export interface TreasuryValidationIssue {
  readonly index: number | null;
  readonly field: string;
  readonly message: string;
}

export const DEFAULT_MAX_TREASURY_PAYMENTS = 100;
const UINT256_MAX = (1n << 256n) - 1n;
const MAX_EXTRA_METADATA_BYTES = 1024;
const COMPRESSED_PUBKEY_RE = /^0x0[23][0-9a-fA-F]{64}$/;

export function validateTreasuryPayments(input: TreasuryPaymentInput): TreasuryValidationIssue[] {
  const issues: TreasuryValidationIssue[] = [];
  const max = input.maxPayments ?? DEFAULT_MAX_TREASURY_PAYMENTS;
  const chain = verifyChainAndDeploymentConfig(input.chainId);
  if (!chain.ok) {
    issues.push({ index: null, field: "chainId", message: chain.reason ?? "Chain verification failed." });
  }
  if (!isValidNonZeroAddress(input.from)) {
    issues.push({ index: null, field: "from", message: "Sender must be a non-zero 20-byte hex address." });
  }
  if (!Array.isArray(input.payments) || input.payments.length === 0) {
    issues.push({ index: null, field: "payments", message: "At least one payment is required." });
    return issues;
  }
  if (input.payments.length > max) {
    issues.push({
      index: null,
      field: "payments",
      message: `Too many payments: ${input.payments.length} exceeds the limit of ${max}.`
    });
  }
  const seen = new Map<string, number>();
  input.payments.forEach((p, i) => {
    if (!isValidNonZeroAddress(p.stealthAddress)) {
      issues.push({ index: i, field: "stealthAddress", message: "Not a non-zero 20-byte hex address." });
    } else {
      const key = p.stealthAddress.toLowerCase();
      const first = seen.get(key);
      if (first !== undefined) {
        issues.push({ index: i, field: "stealthAddress", message: `Duplicate of payment ${first}.` });
      } else {
        seen.set(key, i);
      }
    }
    if (typeof p.ephemeralPubKey !== "string" || !COMPRESSED_PUBKEY_RE.test(p.ephemeralPubKey)) {
      issues.push({
        index: i,
        field: "ephemeralPubKey",
        message: "Must be a 33-byte compressed secp256k1 key (0x02 or 0x03 prefix)."
      });
    }
    if (!Number.isInteger(p.viewTag) || p.viewTag < 0 || p.viewTag > 255) {
      issues.push({ index: i, field: "viewTag", message: "Must be an integer from 0 to 255." });
    }
    if (typeof p.amountWei !== "bigint" || p.amountWei <= 0n || p.amountWei > UINT256_MAX) {
      issues.push({ index: i, field: "amountWei", message: "Must be a positive bigint that fits uint256." });
    }
    if (p.tokenAddress !== undefined && !isValidNonZeroAddress(p.tokenAddress)) {
      issues.push({ index: i, field: "tokenAddress", message: "Not a non-zero 20-byte hex address." });
    }
    if (p.schemeId !== undefined && (typeof p.schemeId !== "bigint" || p.schemeId < 0n || p.schemeId > UINT256_MAX)) {
      issues.push({ index: i, field: "schemeId", message: "Must be a non-negative bigint that fits uint256." });
    }
    if (p.extraMetadata !== undefined && p.extraMetadata.length > MAX_EXTRA_METADATA_BYTES) {
      issues.push({
        index: i,
        field: "extraMetadata",
        message: `Exceeds ${MAX_EXTRA_METADATA_BYTES} bytes.`
      });
    }
  });
  return issues;
}

// ---------------------------------------------------------------------------
// Capability check
// ---------------------------------------------------------------------------

export type TreasuryCapabilityCode =
  | "OK"
  | "WALLET_METHOD_UNAVAILABLE"
  | "CAPABILITY_QUERY_FAILED"
  | "NO_CHAIN_CAPABILITIES"
  | "ATOMIC_UNSUPPORTED";

export interface TreasuryCapabilityResult {
  readonly supported: boolean;
  readonly code: TreasuryCapabilityCode;
  readonly explanation: string;
}

const NO_SEQUENTIAL = "No sequential payments were sent, so no partial payout can occur.";

/**
 * Queries wallet_getCapabilities and accepts only the standard
 * `atomic.status` of "supported" or "ready". Anything else is a clear refusal.
 */
export async function checkTreasuryBatchCapability(
  provider: JsonRpcProvider,
  from: string,
  chainId: number
): Promise<TreasuryCapabilityResult> {
  const chainHex = "0x" + chainId.toString(16);
  let caps: unknown;
  try {
    caps = await provider.request({ method: "wallet_getCapabilities", params: [from, [chainHex]] });
  } catch (err) {
    if (isUnsupportedRpcMethodError(err)) {
      return {
        supported: false,
        code: "WALLET_METHOD_UNAVAILABLE",
        explanation: `This wallet does not implement wallet_getCapabilities (EIP-5792), so atomic batching cannot be confirmed. ${NO_SEQUENTIAL}`
      };
    }
    return {
      supported: false,
      code: "CAPABILITY_QUERY_FAILED",
      explanation: `The wallet capability query failed, so atomic batching cannot be confirmed. ${NO_SEQUENTIAL}`
    };
  }
  const byChain = caps && typeof caps === "object" ? (caps as Record<string, unknown>) : null;
  const chainCaps = byChain ? (byChain[chainHex] ?? byChain[chainHex.toLowerCase()]) : undefined;
  if (!chainCaps || typeof chainCaps !== "object") {
    return {
      supported: false,
      code: "NO_CHAIN_CAPABILITIES",
      explanation: `The wallet reported no capabilities for chain ${chainId}. ${NO_SEQUENTIAL}`
    };
  }
  const atomic = (chainCaps as { atomic?: { status?: unknown } }).atomic;
  if (atomic && (atomic.status === "supported" || atomic.status === "ready")) {
    return { supported: true, code: "OK", explanation: `Atomic batching is ${String(atomic.status)}.` };
  }
  return {
    supported: false,
    code: "ATOMIC_UNSUPPORTED",
    explanation: `The wallet does not support atomic batching on chain ${chainId}, which a private treasury payout needs. ${NO_SEQUENTIAL}`
  };
}

// ---------------------------------------------------------------------------
// Review (pure, no provider, no I/O)
// ---------------------------------------------------------------------------

export interface TreasuryReviewPair {
  readonly index: number;
  readonly transfer: CallItem;
  readonly announce: CallItem;
}

export interface TreasuryReview {
  readonly chainId: number;
  readonly chainName: string;
  readonly from: string;
  readonly calls: readonly CallItem[];
  readonly pairs: readonly TreasuryReviewPair[];
  /** Exact params[0] of the wallet_sendCalls request that send() will submit. */
  readonly request: Readonly<{
    version: string;
    chainId: string;
    from: string;
    atomicRequired: true;
    calls: readonly CallItem[];
  }>;
  readonly nativeTotalWei: bigint;
  readonly tokenTotals: Readonly<Record<string, bigint>>;
  /** keccak256 over chain, sender and every call. The operator approves this digest. */
  readonly digest: string;
}

function freezeCall(c: CallItem): CallItem {
  return Object.freeze({ to: c.to, value: c.value ?? "0x0", data: c.data ?? "0x" });
}

export function computeReviewDigest(chainId: number, from: string, calls: readonly CallItem[]): string {
  const canonical = [
    "stealth-wallet-kit/treasury/v1",
    String(chainId),
    from.toLowerCase(),
    ...calls.map((c) => `${c.to.toLowerCase()}|${c.value ?? "0x0"}|${(c.data ?? "0x").toLowerCase()}`)
  ].join("\n");
  return bytesToHex(keccak_256(new TextEncoder().encode(canonical)));
}

export type TreasuryBuildResult =
  | { readonly ok: true; readonly review: TreasuryReview }
  | { readonly ok: false; readonly issues: readonly TreasuryValidationIssue[] };

/**
 * Pure builder. Validates first and returns no address or call unless the
 * chain and deployment config verified. Performs no fetch, storage, IndexedDB,
 * WebSocket or clipboard access and does not touch a provider.
 */
export function buildTreasuryReview(input: TreasuryPaymentInput): TreasuryBuildResult {
  const issues = validateTreasuryPayments(input);
  if (issues.length > 0) return { ok: false, issues };
  const chain = verifyChainAndDeploymentConfig(input.chainId);
  if (!chain.ok || !chain.config) {
    return { ok: false, issues: [{ index: null, field: "chainId", message: chain.reason ?? "Chain verification failed." }] };
  }

  const calls: CallItem[] = [];
  const pairs: TreasuryReviewPair[] = [];
  let nativeTotal = 0n;
  const tokenTotals: Record<string, bigint> = {};

  input.payments.forEach((p, index) => {
    const [transfer, announce] = buildStealthPaymentCalls({
      chainId: input.chainId,
      from: input.from,
      stealthAddress: p.stealthAddress,
      ephemeralPubKey: p.ephemeralPubKey,
      viewTag: p.viewTag,
      schemeId: p.schemeId,
      amountWei: p.amountWei,
      tokenAddress: p.tokenAddress,
      extraMetadata: p.extraMetadata
    });
    const t = freezeCall(transfer);
    const a = freezeCall(announce);
    calls.push(t, a);
    pairs.push(Object.freeze({ index, transfer: t, announce: a }));
    if (p.tokenAddress) {
      const key = p.tokenAddress.toLowerCase();
      tokenTotals[key] = (tokenTotals[key] ?? 0n) + p.amountWei;
    } else {
      nativeTotal += p.amountWei;
    }
  });

  const frozenCalls = Object.freeze(calls);
  const review: TreasuryReview = Object.freeze({
    chainId: input.chainId,
    chainName: chain.config.chainName,
    from: input.from,
    calls: frozenCalls,
    pairs: Object.freeze(pairs),
    request: Object.freeze({
      version: "2.0.0",
      chainId: "0x" + input.chainId.toString(16),
      from: input.from,
      atomicRequired: true as const,
      calls: frozenCalls
    }),
    nativeTotalWei: nativeTotal,
    tokenTotals: Object.freeze(tokenTotals),
    digest: computeReviewDigest(input.chainId, input.from, frozenCalls)
  });
  return { ok: true, review };
}

/** Plain-text lines an operator reads before approving. Contains the exact calls. */
export function formatTreasuryReview(review: TreasuryReview): string[] {
  const lines = [
    `Chain: ${review.chainName} (${review.chainId})`,
    `From: ${review.from}`,
    `Calls: ${review.calls.length} in one atomic batch (${review.pairs.length} payments)`,
    `Native total (wei): ${review.nativeTotalWei.toString()}`
  ];
  for (const [token, total] of Object.entries(review.tokenTotals)) {
    lines.push(`Token ${token} total (base units): ${total.toString()}`);
  }
  review.calls.forEach((c, i) => {
    lines.push(`#${i} to=${c.to} value=${c.value ?? "0x0"} data=${c.data ?? "0x"}`);
  });
  lines.push(`Digest: ${review.digest}`);
  return lines;
}

// ---------------------------------------------------------------------------
// Forward-only status line
// ---------------------------------------------------------------------------

export type TreasuryStatus =
  | "IDLE"
  | "VALIDATING"
  | "CHECKING_CAPABILITIES"
  | "REVIEW_READY"
  | "SENDING"
  | "CONFIRMING"
  | "CONFIRMED"
  | "FAILED"
  | "BLOCKED"
  | "REVIEW_INVALIDATED"
  | "PARTIAL"
  | "UNCERTAIN"
  | "UNCONFIRMED";

const RANK: Readonly<Record<TreasuryStatus, number>> = Object.freeze({
  IDLE: 0,
  VALIDATING: 1,
  CHECKING_CAPABILITIES: 2,
  REVIEW_READY: 3,
  SENDING: 4,
  CONFIRMING: 5,
  CONFIRMED: 6,
  FAILED: 6,
  BLOCKED: 6,
  REVIEW_INVALIDATED: 6,
  PARTIAL: 6,
  UNCERTAIN: 6,
  UNCONFIRMED: 6
});

export class TreasuryStatusError extends Error {
  constructor(from: TreasuryStatus, to: TreasuryStatus) {
    super(`Illegal backward or repeated treasury status transition ${from} -> ${to}.`);
    this.name = "TreasuryStatusError";
  }
}

export class TreasuryStatusLine {
  private current: TreasuryStatus = "IDLE";
  private readonly log: TreasuryStatus[] = ["IDLE"];
  private msg = "Idle.";

  get status(): TreasuryStatus {
    return this.current;
  }
  get message(): string {
    return this.msg;
  }
  get transitions(): readonly TreasuryStatus[] {
    return this.log;
  }
  transition(next: TreasuryStatus, message: string): void {
    if (RANK[next] <= RANK[this.current]) throw new TreasuryStatusError(this.current, next);
    this.current = next;
    this.msg = message;
    this.log.push(next);
  }
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

export interface TreasuryControlState {
  readonly enabled: boolean;
  /** Always set when enabled is false. */
  readonly disabledReason: string | null;
}

export interface TreasuryControls {
  readonly status: TreasuryStatus;
  readonly statusMessage: string;
  readonly send: TreasuryControlState;
}

export type TreasuryPrepareResult =
  | { readonly ok: true; readonly session: TreasuryPayoutSession }
  | {
      readonly ok: false;
      readonly code: "INVALID_INPUT" | "ALREADY_TRACKED" | TreasuryCapabilityCode;
      readonly explanation: string;
      readonly issues: readonly TreasuryValidationIssue[];
      /** Set for ALREADY_TRACKED: the persisted record of the same batch. */
      readonly tracked?: BatchRecord;
    };

export type TreasurySendResult =
  | { readonly ok: true; readonly batchId: string; readonly txHashes: readonly string[]; readonly calls: readonly CallItem[] }
  | {
      readonly ok: false;
      readonly code:
        | "NOT_READY"
        | "REVIEW_INVALIDATED"
        | "DIGEST_MISMATCH"
        | "ATOMIC_UNSUPPORTED"
        | "USER_REJECTED"
        | "WALLET_FAILED"
        | "DUPLICATE_BATCH"
        | "SUBMISSION_UNCERTAIN"
        | "PARTIAL"
        | "UNCONFIRMED";
      readonly explanation: string;
    };

interface EventfulProvider extends JsonRpcProvider {
  on?(event: string, listener: (...args: unknown[]) => void): unknown;
  removeListener?(event: string, listener: (...args: unknown[]) => void): unknown;
}

export interface TreasurySendOptions {
  /** Digest the operator saw in the review. Must equal review.digest. */
  readonly approvedDigest: string;
  readonly pollIntervalMs?: number;
  readonly maxPolls?: number;
}

export interface TreasuryPrepareOptions {
  /**
   * Persistent batch tracker. When set, send() goes through it: one submission
   * per batch across tabs and reloads, and no resend after an unclear answer.
   */
  readonly tracker?: BatchTracker;
}

export class TreasuryPayoutSession {
  readonly review: TreasuryReview;
  readonly line = new TreasuryStatusLine();
  private invalidReason: string | null = null;
  private readonly provider: EventfulProvider;
  private readonly onAccounts = (accounts: unknown) => this.handleAccountsChanged(accounts);
  private readonly onChain = (chainId: unknown) => this.handleChainChanged(chainId);

  private readonly tracker: BatchTracker | undefined;

  private constructor(provider: JsonRpcProvider, review: TreasuryReview, tracker?: BatchTracker) {
    this.provider = provider as EventfulProvider;
    this.review = review;
    this.tracker = tracker;
    this.provider.on?.("accountsChanged", this.onAccounts);
    this.provider.on?.("chainChanged", this.onChain);
  }

  /**
   * Validates, checks wallet capabilities, then builds the review. The
   * payout is offered (ok: true) only when atomic batching is supported.
   */
  static async prepare(
    provider: JsonRpcProvider,
    input: TreasuryPaymentInput,
    options: TreasuryPrepareOptions = {}
  ): Promise<TreasuryPrepareResult> {
    const built = buildTreasuryReview(input);
    if (!built.ok) {
      return {
        ok: false,
        code: "INVALID_INPUT",
        explanation: `Payment list rejected: ${built.issues.map((i) => i.message).join(" ")}`,
        issues: built.issues
      };
    }
    if (options.tracker) {
      const g = options.tracker.guard(built.review.digest);
      if (g) {
        return {
          ok: false,
          code: "ALREADY_TRACKED",
          explanation: `${g.explanation} Nothing was sent.`,
          issues: [],
          tracked: g.record
        };
      }
    }
    const cap = await checkTreasuryBatchCapability(provider, input.from, input.chainId);
    if (!cap.supported) {
      return { ok: false, code: cap.code, explanation: cap.explanation, issues: [] };
    }
    const session = new TreasuryPayoutSession(provider, built.review, options.tracker);
    session.line.transition("VALIDATING", "Validating payments.");
    session.line.transition("CHECKING_CAPABILITIES", "Checking wallet capabilities.");
    session.line.transition("REVIEW_READY", "Review the exact calls, then approve the digest to send.");
    return { ok: true, session };
  }

  controls(): TreasuryControls {
    const status = this.line.status;
    let reason: string | null = null;
    switch (status) {
      case "REVIEW_READY":
        reason = null;
        break;
      case "REVIEW_INVALIDATED":
        reason = `Review invalidated: ${this.invalidReason ?? "wallet state changed"}. Build a new review.`;
        break;
      case "SENDING":
      case "CONFIRMING":
        reason = "Payout already submitted to the wallet.";
        break;
      case "CONFIRMED":
        reason = "Payout already confirmed.";
        break;
      case "FAILED":
        reason = "Payout failed. Build a new review to retry.";
        break;
      case "PARTIAL":
        reason = "Payout partially executed. Check every call onchain; do not resend.";
        break;
      case "UNCERTAIN":
        reason = "The wallet outcome is unclear. Check the wallet; the batch will not be resent.";
        break;
      case "UNCONFIRMED":
        reason = "The batch is still tracked and not final. Do not resend; refresh its status instead.";
        break;
      case "BLOCKED":
        reason = this.line.message;
        break;
      default:
        reason = "Review is not ready yet.";
    }
    return {
      status,
      statusMessage: this.line.message,
      send: { enabled: reason === null, disabledReason: reason }
    };
  }

  invalidate(reason: string): void {
    if (this.line.status !== "REVIEW_READY") return;
    this.invalidReason = reason;
    this.line.transition("REVIEW_INVALIDATED", `Review invalidated: ${reason}.`);
    this.dispose();
  }

  handleAccountsChanged(accounts: unknown): void {
    const first = Array.isArray(accounts) ? accounts[0] : undefined;
    if (typeof first !== "string" || first.toLowerCase() !== this.review.from.toLowerCase()) {
      this.invalidate("the connected account changed");
    }
  }

  handleChainChanged(chainId: unknown): void {
    const n = typeof chainId === "string" ? Number(chainId) : typeof chainId === "number" ? chainId : NaN;
    if (n !== this.review.chainId) this.invalidate("the connected chain changed");
  }

  dispose(): void {
    this.provider.removeListener?.("accountsChanged", this.onAccounts);
    this.provider.removeListener?.("chainChanged", this.onChain);
  }

  async send(opts: TreasurySendOptions): Promise<TreasurySendResult> {
    if (this.line.status === "REVIEW_INVALIDATED") {
      return { ok: false, code: "REVIEW_INVALIDATED", explanation: this.controls().send.disabledReason ?? "Review invalidated." };
    }
    if (this.line.status !== "REVIEW_READY") {
      return { ok: false, code: "NOT_READY", explanation: this.controls().send.disabledReason ?? "Not ready." };
    }
    if (opts.approvedDigest !== this.review.digest) {
      return {
        ok: false,
        code: "DIGEST_MISMATCH",
        explanation: "The approved digest does not match the reviewed calls. Nothing was sent."
      };
    }

    // Re-read wallet state at send time; events can be missed or never fire.
    try {
      const accounts = await this.provider.request({ method: "eth_accounts" });
      const chain = await this.provider.request({ method: "eth_chainId" });
      this.handleAccountsChanged(accounts);
      this.handleChainChanged(chain);
    } catch {
      this.invalidate("wallet state could not be re-read");
    }
    if (this.line.status !== "REVIEW_READY") {
      return { ok: false, code: "REVIEW_INVALIDATED", explanation: this.controls().send.disabledReason ?? "Review invalidated." };
    }

    const cap = await checkTreasuryBatchCapability(this.provider, this.review.from, this.review.chainId);
    if (this.line.status !== "REVIEW_READY") {
      return { ok: false, code: "REVIEW_INVALIDATED", explanation: this.controls().send.disabledReason ?? "Review invalidated." };
    }
    if (!cap.supported) {
      this.line.transition("BLOCKED", cap.explanation);
      this.dispose();
      return { ok: false, code: "ATOMIC_UNSUPPORTED", explanation: cap.explanation };
    }

    this.line.transition("SENDING", "Waiting for wallet approval.");
    this.dispose();
    if (this.tracker) return this.sendTracked(this.tracker, opts);
    let batchId: string;
    try {
      const res = await this.provider.request({ method: "wallet_sendCalls", params: [this.review.request] });
      batchId = extractBatchId(res);
    } catch (err) {
      const code = (err as { code?: number } | null)?.code;
      if (code === 4001) {
        const explanation = "The wallet rejected the request. Nothing was sent.";
        this.line.transition("FAILED", explanation);
        return { ok: false, code: "USER_REJECTED", explanation };
      }
      if (isUnsupportedRpcMethodError(err)) {
        const explanation = `The wallet refused wallet_sendCalls as an atomic batch. ${NO_SEQUENTIAL}`;
        this.line.transition("FAILED", explanation);
        return { ok: false, code: "ATOMIC_UNSUPPORTED", explanation };
      }
      const explanation = `wallet_sendCalls failed: ${(err as Error)?.message ?? "unknown error"}. ${NO_SEQUENTIAL}`;
      this.line.transition("FAILED", explanation);
      return { ok: false, code: "WALLET_FAILED", explanation };
    }

    this.line.transition("CONFIRMING", `Batch ${batchId} submitted, waiting for confirmation.`);
    try {
      const txHashes = await pollCallsStatus(this.provider, batchId, opts.pollIntervalMs ?? 50, opts.maxPolls ?? 40);
      this.line.transition("CONFIRMED", `Batch ${batchId} confirmed.`);
      return { ok: true, batchId, txHashes, calls: this.review.calls };
    } catch (err) {
      const explanation = `Batch ${batchId} did not confirm: ${(err as Error).message}`;
      this.line.transition("FAILED", explanation);
      return { ok: false, code: "WALLET_FAILED", explanation };
    }
  }
  private async sendTracked(tracker: BatchTracker, opts: TreasurySendOptions): Promise<TreasurySendResult> {
    const key = this.review.digest;
    const out = await tracker.submit({
      key,
      chainId: this.review.chainId,
      from: this.review.from,
      callCount: this.review.calls.length,
      provider: this.provider,
      request: this.review.request
    });
    if (!out.ok) {
      if (out.code === "WALLET_REJECTED") {
        const user = out.walletCode === 4001;
        const explanation = user ? "The wallet rejected the request. Nothing was sent." : out.explanation;
        this.line.transition("FAILED", explanation);
        return { ok: false, code: user ? "USER_REJECTED" : "ATOMIC_UNSUPPORTED", explanation };
      }
      if (out.code === "SUBMISSION_UNCERTAIN") {
        this.line.transition("UNCERTAIN", out.explanation);
        return { ok: false, code: "SUBMISSION_UNCERTAIN", explanation: out.explanation };
      }
      this.line.transition("BLOCKED", out.explanation);
      return { ok: false, code: "DUPLICATE_BATCH", explanation: out.explanation };
    }
    const batchId = out.batchId;
    this.line.transition("CONFIRMING", `Batch ${batchId} submitted, waiting for confirmation.`);
    const rec = await tracker.waitForFinal(key, this.provider, {
      pollIntervalMs: opts.pollIntervalMs ?? 50,
      maxPolls: opts.maxPolls ?? 40
    });
    if (rec && rec.state === "CONFIRMED") {
      this.line.transition("CONFIRMED", `Batch ${batchId} confirmed.`);
      return { ok: true, batchId, txHashes: rec.txHashes ?? [], calls: this.review.calls };
    }
    if (rec && rec.state === "PARTIAL") {
      const explanation = `Batch ${batchId} was only partially executed. Check every call onchain; it will not be resent.`;
      this.line.transition("PARTIAL", explanation);
      return { ok: false, code: "PARTIAL", explanation };
    }
    if (rec && rec.state === "FAILED") {
      const explanation = `Batch ${batchId} failed: ${rec.detail ?? "wallet reported failure"}.`;
      this.line.transition("FAILED", explanation);
      return { ok: false, code: "WALLET_FAILED", explanation };
    }
    const explanation = `Batch ${batchId} is not final yet (${rec?.state ?? "missing"}). It stays tracked and will not be resent.`;
    this.line.transition("UNCONFIRMED", explanation);
    return { ok: false, code: "UNCONFIRMED", explanation };
  }

}
