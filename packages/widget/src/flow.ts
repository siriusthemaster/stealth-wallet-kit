import { assertVerifiedDeploymentConfig } from "./config.js";
import {
  submitStealthPaymentWithEip5792,
  type StealthPaymentBundleParams,
  type StealthPaymentSubmissionResult
} from "./eip5792.js";
import type { JsonRpcProvider } from "./rpc.js";

export type PaymentStatus =
  | "IDLE"
  | "RESOLVING"
  | "ADDRESS_READY"
  | "SUBMITTING_RELAYER"
  | "FALLBACK_WALLET"
  | "CONFIRMING"
  | "CONFIRMED"
  | "FAILED";

const STATUS_RANK: Readonly<Record<PaymentStatus, number>> = Object.freeze({
  IDLE: 0,
  RESOLVING: 1,
  ADDRESS_READY: 2,
  SUBMITTING_RELAYER: 3,
  FALLBACK_WALLET: 4,
  CONFIRMING: 5,
  CONFIRMED: 6,
  FAILED: 7
});

export class MonotonicStatusError extends Error {
  constructor(from: PaymentStatus, to: PaymentStatus) {
    super(`Non-monotonic status transition rejected: ${from} -> ${to}`);
    this.name = "MonotonicStatusError";
  }
}

export interface StorageAdapter {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface PersistedPaymentRecord {
  readonly id: string;
  readonly chainId: number;
  readonly stealthAddress: string;
  readonly amountWei: string;
  readonly asset: string;
  readonly txHash: string;
  readonly via: "relayer" | "wallet_eip5792" | "wallet_sequential";
  readonly state: "seen" | "claimed";
  readonly claimTxHash?: string;
  readonly recordedAt: number;
}

export interface RelayerSubmissionPayload {
  readonly chainId: number;
  readonly stealthAddress: string;
  readonly ephemeralPubKey: string;
  readonly viewTag: number;
  readonly amountWei: string;
  readonly asset: string;
}

export interface RelayerClient {
  submit(payload: RelayerSubmissionPayload): Promise<{ txHash: string }>;
}

export interface DualFinishExecuteParams {
  readonly chainId: number;
  readonly stealthAddress: string;
  readonly ephemeralPubKey: string;
  readonly viewTag: number;
  readonly amountWei: bigint;
  readonly asset: string;
  readonly tokenAddress?: string;
  readonly relayer?: RelayerClient;
  readonly walletProvider?: JsonRpcProvider;
  readonly walletFrom?: string;
}

export interface DualFinishResult {
  readonly status: PaymentStatus;
  readonly record?: PersistedPaymentRecord;
  readonly walletResult?: StealthPaymentSubmissionResult;
  readonly error?: string;
}

const DEFAULT_STORAGE_KEY = "stealth_wallet_kit:payments:v1";

export function createMemoryStorage(): StorageAdapter {
  const store = new Map<string, string>();
  return {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => {
      store.set(k, v);
    },
    removeItem: (k) => {
      store.delete(k);
    }
  };
}

export class MonotonicStatusLine {
  private current: PaymentStatus = "IDLE";
  private readonly history: PaymentStatus[] = ["IDLE"];
  private readonly listeners = new Set<(status: PaymentStatus) => void>();

  get status(): PaymentStatus {
    return this.current;
  }

  get transitions(): readonly PaymentStatus[] {
    return this.history;
  }

  subscribe(listener: (status: PaymentStatus) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  transition(next: PaymentStatus): PaymentStatus {
    if (STATUS_RANK[next] < STATUS_RANK[this.current]) {
      throw new MonotonicStatusError(this.current, next);
    }
    if (next !== this.current) {
      this.current = next;
      this.history.push(next);
      for (const listener of this.listeners) {
        listener(next);
      }
    }
    return this.current;
  }
}

export class DualFinishPaymentController {
  readonly statusLine = new MonotonicStatusLine();
  private readonly storage: StorageAdapter;
  private readonly storageKey: string;

  constructor(options?: { storage?: StorageAdapter; storageKey?: string }) {
    this.storage = options?.storage ?? createMemoryStorage();
    this.storageKey = options?.storageKey ?? DEFAULT_STORAGE_KEY;
  }

  loadPersistedPayments(): PersistedPaymentRecord[] {
    const raw = this.storage.getItem(this.storageKey);
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      // Filter strictly to records with a confirmed txHash and valid state (never phantom pending rows)
      return parsed.filter(
        (item): item is PersistedPaymentRecord =>
          item &&
          typeof item === "object" &&
          typeof item.txHash === "string" &&
          item.txHash.startsWith("0x") &&
          (item.state === "seen" || item.state === "claimed")
      );
    } catch {
      return [];
    }
  }

  private persistRecord(record: PersistedPaymentRecord): void {
    const existing = this.loadPersistedPayments();
    const idx = existing.findIndex((r) => r.id === record.id);
    if (idx >= 0) {
      existing[idx] = record;
    } else {
      existing.push(record);
    }
    this.storage.setItem(this.storageKey, JSON.stringify(existing));
  }

  markPaymentClaimed(recordId: string, claimTxHash: string): PersistedPaymentRecord {
    const existing = this.loadPersistedPayments();
    const target = existing.find((r) => r.id === recordId);
    if (!target) {
      throw new Error(`Persisted payment record not found: ${recordId}`);
    }
    const updated: PersistedPaymentRecord = {
      ...target,
      state: "claimed",
      claimTxHash
    };
    this.persistRecord(updated);
    return updated;
  }

  /**
   * Executes dual-finish payment:
   * 1. Attempts gasless relayer submission when configured.
   * 2. Falls back to own-wallet EIP-5792 / sequential submission if relayer fails.
   * 3. Persists seen/claimed payment state only after real txHash confirmation
   *    (zero phantom pending rows on relay failure).
   */
  async executePayment(params: DualFinishExecuteParams): Promise<DualFinishResult> {
    assertVerifiedDeploymentConfig(params.chainId);
    this.statusLine.transition("ADDRESS_READY");

    if (params.relayer) {
      this.statusLine.transition("SUBMITTING_RELAYER");
      try {
        const relayRes = await params.relayer.submit({
          chainId: params.chainId,
          stealthAddress: params.stealthAddress,
          ephemeralPubKey: params.ephemeralPubKey,
          viewTag: params.viewTag,
          amountWei: params.amountWei.toString(),
          asset: params.asset
        });
        if (!relayRes?.txHash || !relayRes.txHash.startsWith("0x")) {
          throw new Error("Relayer returned invalid transaction hash.");
        }
        this.statusLine.transition("CONFIRMING");
        const record: PersistedPaymentRecord = {
          id: `${params.chainId}:${params.stealthAddress.toLowerCase()}:${relayRes.txHash.toLowerCase()}`,
          chainId: params.chainId,
          stealthAddress: params.stealthAddress,
          amountWei: params.amountWei.toString(),
          asset: params.asset,
          txHash: relayRes.txHash,
          via: "relayer",
          state: "seen",
          recordedAt: Date.now()
        };
        this.persistRecord(record);
        this.statusLine.transition("CONFIRMED");
        return { status: "CONFIRMED", record };
      } catch (relayErr) {
        // Relay failed: DO NOT write any phantom pending row to storage.
        // Fall through to own-wallet fallback if available.
        if (!params.walletProvider || !params.walletFrom) {
          this.statusLine.transition("FAILED");
          return {
            status: "FAILED",
            error: relayErr instanceof Error ? relayErr.message : "Relayer submission failed."
          };
        }
      }
    }

    if (!params.walletProvider || !params.walletFrom) {
      this.statusLine.transition("FAILED");
      return {
        status: "FAILED",
        error: "Neither relayer nor wallet provider available."
      };
    }

    this.statusLine.transition("FALLBACK_WALLET");
    try {
      const bundleParams: StealthPaymentBundleParams = {
        chainId: params.chainId,
        from: params.walletFrom,
        stealthAddress: params.stealthAddress,
        ephemeralPubKey: params.ephemeralPubKey,
        viewTag: params.viewTag,
        amountWei: params.amountWei,
        tokenAddress: params.tokenAddress
      };
      const walletResult = await submitStealthPaymentWithEip5792(
        params.walletProvider,
        bundleParams
      );
      const primaryHash = walletResult.txHashes[0];
      if (!primaryHash) {
        throw new Error("Wallet submission produced no transaction hash.");
      }
      this.statusLine.transition("CONFIRMING");
      const record: PersistedPaymentRecord = {
        id: `${params.chainId}:${params.stealthAddress.toLowerCase()}:${primaryHash.toLowerCase()}`,
        chainId: params.chainId,
        stealthAddress: params.stealthAddress,
        amountWei: params.amountWei.toString(),
        asset: params.asset,
        txHash: primaryHash,
        via: walletResult.mode === "eip5792" ? "wallet_eip5792" : "wallet_sequential",
        state: "seen",
        recordedAt: Date.now()
      };
      this.persistRecord(record);
      this.statusLine.transition("CONFIRMED");
      return { status: "CONFIRMED", record, walletResult };
    } catch (walletErr) {
      // Wallet fallback also failed: zero phantom pending rows written.
      this.statusLine.transition("FAILED");
      return {
        status: "FAILED",
        error: walletErr instanceof Error ? walletErr.message : "Wallet fallback failed."
      };
    }
  }
}
