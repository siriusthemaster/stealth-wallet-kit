/**
 * Reusable wallet adapter interface and error normalisation.
 *
 * An adapter wraps one wallet integration style behind a small, uniform
 * surface: connect, chain change, disconnect and user rejection. Adapters
 * shipped with the test suite are LOCAL COMPATIBILITY TESTS only. They model
 * the connection behaviour of an injected-provider wallet and of a QR
 * air-gapped signer with in-memory fakes. They are not production
 * integrations and make no claim about any real wallet product.
 *
 * Design rules:
 *  - request() is refused unless the adapter is connected.
 *  - A user rejection is always surfaced as WalletAdapterError code
 *    "USER_REJECTED" with numeric `code` 4001, so callers that already test
 *    for 4001 keep working.
 *  - A chain change or disconnect is announced exactly once to subscribers.
 *  - No network, storage or clipboard access happens in this module.
 */
import type { JsonRpcProvider } from "./rpc.js";

export type WalletAdapterErrorCode =
  | "USER_REJECTED"
  | "NOT_CONNECTED"
  | "ALREADY_CONNECTING"
  | "CHAIN_UNSUPPORTED"
  | "UNAVAILABLE"
  | "WALLET_FAILED";

export class WalletAdapterError extends Error {
  /** EIP-1193 style numeric code, 4001 for user rejection. */
  readonly code: number;
  constructor(readonly kind: WalletAdapterErrorCode, message: string, code?: number) {
    super(message);
    this.name = "WalletAdapterError";
    this.code = code ?? defaultNumericCode(kind);
  }
}

function defaultNumericCode(kind: WalletAdapterErrorCode): number {
  switch (kind) {
    case "USER_REJECTED":
      return 4001;
    case "NOT_CONNECTED":
      return 4100;
    case "CHAIN_UNSUPPORTED":
      return 4902;
    case "UNAVAILABLE":
      return 4900;
    default:
      return -32603;
  }
}

/** Maps the rejection shapes wallets are known to use onto one code. */
export function isUserRejection(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const e = err as { code?: unknown; name?: unknown; message?: unknown };
  if (e.code === 4001 || e.code === "ACTION_REJECTED" || e.code === "USER_REJECTED") return true;
  if (e.name === "UserRejectedRequestError" || e.name === "UserCancelled") return true;
  return typeof e.message === "string" && /\b(user (rejected|denied|cancell?ed)|request rejected)\b/i.test(e.message);
}

export function normalizeWalletError(err: unknown): WalletAdapterError {
  if (err instanceof WalletAdapterError) return err;
  if (isUserRejection(err)) return new WalletAdapterError("USER_REJECTED", "The user rejected the request.");
  const code = (err as { code?: unknown } | null)?.code;
  if (code === 4902) return new WalletAdapterError("CHAIN_UNSUPPORTED", "The wallet does not know this chain.");
  if (code === 4900 || code === 4901) return new WalletAdapterError("UNAVAILABLE", "The wallet is disconnected from the chain.");
  if (code === 4100) return new WalletAdapterError("NOT_CONNECTED", "The wallet has not authorised this account.");
  const message = err instanceof Error ? err.message : "Wallet request failed.";
  return new WalletAdapterError("WALLET_FAILED", message);
}

export type WalletAdapterState =
  | { readonly status: "disconnected" }
  | { readonly status: "connecting" }
  | { readonly status: "connected"; readonly accounts: readonly string[]; readonly chainId: number };

export type WalletAdapterEvent =
  | { readonly type: "connect"; readonly accounts: readonly string[]; readonly chainId: number }
  | { readonly type: "chainChanged"; readonly chainId: number }
  | { readonly type: "accountsChanged"; readonly accounts: readonly string[] }
  | { readonly type: "disconnect"; readonly reason: "user" | "wallet" };

export interface WalletAdapter extends JsonRpcProvider {
  /** Always the literal below: these adapters are local compatibility tests. */
  readonly label: "local-compatibility-test";
  readonly id: string;
  readonly state: WalletAdapterState;
  connect(options?: { readonly chainId?: number }): Promise<{ readonly accounts: readonly string[]; readonly chainId: number }>;
  disconnect(): Promise<void>;
  switchChain(chainId: number): Promise<void>;
  subscribe(listener: (event: WalletAdapterEvent) => void): () => void;
}

/**
 * What a concrete wallet style must supply. The base class owns state,
 * ordering, event fan-out and error normalisation, so every style gets the
 * same observable behaviour from the same conformance suite.
 */
export interface WalletTransport {
  /** Ask the wallet for accounts and its current chain. May reject. */
  open(options: { readonly chainId?: number }): Promise<{ accounts: readonly string[]; chainId: number }>;
  /** Forget the session. Must not throw for an already closed session. */
  close(): Promise<void>;
  /** Ask the wallet to move to a chain. Resolves with the chain id now active. */
  setChain(chainId: number): Promise<number>;
  send(args: { method: string; params?: readonly unknown[] | Record<string, unknown> }): Promise<unknown>;
  /** Wallet initiated notifications. Returns an unsubscribe function. */
  onWalletEvent(listener: (event: WalletTransportEvent) => void): () => void;
}

export type WalletTransportEvent =
  | { readonly type: "chainChanged"; readonly chainId: number }
  | { readonly type: "accountsChanged"; readonly accounts: readonly string[] }
  | { readonly type: "disconnect" };

export class TransportWalletAdapter implements WalletAdapter {
  readonly label = "local-compatibility-test" as const;
  private current: WalletAdapterState = { status: "disconnected" };
  private readonly listeners = new Set<(event: WalletAdapterEvent) => void>();
  private offTransport: (() => void) | null = null;

  constructor(readonly id: string, private readonly transport: WalletTransport) {}

  get state(): WalletAdapterState {
    return this.current;
  }

  async connect(options: { readonly chainId?: number } = {}) {
    if (this.current.status === "connecting") throw new WalletAdapterError("ALREADY_CONNECTING", "A connection is already in progress.");
    if (this.current.status === "connected") return { accounts: this.current.accounts, chainId: this.current.chainId };
    this.current = { status: "connecting" };
    try {
      const res = await this.transport.open(options);
      if (res.accounts.length === 0) throw new WalletAdapterError("WALLET_FAILED", "The wallet returned no accounts.");
      if (options.chainId !== undefined && res.chainId !== options.chainId) {
        await this.transport.close().catch(() => undefined);
        throw new WalletAdapterError("CHAIN_UNSUPPORTED", `Expected chain ${options.chainId}, wallet is on ${res.chainId}.`);
      }
      this.current = { status: "connected", accounts: [...res.accounts], chainId: res.chainId };
      this.offTransport = this.transport.onWalletEvent((e) => this.onTransport(e));
      this.emit({ type: "connect", accounts: [...res.accounts], chainId: res.chainId });
      return { accounts: [...res.accounts], chainId: res.chainId };
    } catch (err) {
      this.current = { status: "disconnected" };
      throw normalizeWalletError(err);
    }
  }

  async disconnect(): Promise<void> {
    if (this.current.status !== "connected") {
      this.current = { status: "disconnected" };
      return;
    }
    this.teardown();
    try {
      await this.transport.close();
    } finally {
      this.emit({ type: "disconnect", reason: "user" });
    }
  }

  async switchChain(chainId: number): Promise<void> {
    const cur = this.requireConnected();
    if (cur.chainId === chainId) return;
    let active: number;
    try {
      active = await this.transport.setChain(chainId);
    } catch (err) {
      throw normalizeWalletError(err);
    }
    // The wallet may also emit chainChanged. Announce once per real change.
    this.applyChain(active);
  }

  async request(args: { method: string; params?: readonly unknown[] | Record<string, unknown> }): Promise<unknown> {
    this.requireConnected();
    try {
      return await this.transport.send(args);
    } catch (err) {
      throw normalizeWalletError(err);
    }
  }

  subscribe(listener: (event: WalletAdapterEvent) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private requireConnected(): Extract<WalletAdapterState, { status: "connected" }> {
    if (this.current.status !== "connected") throw new WalletAdapterError("NOT_CONNECTED", "Connect a wallet first.");
    return this.current;
  }

  private onTransport(e: WalletTransportEvent): void {
    if (this.current.status !== "connected") return;
    if (e.type === "chainChanged") this.applyChain(e.chainId);
    else if (e.type === "accountsChanged") {
      if (e.accounts.length === 0) return this.walletDisconnect();
      this.current = { ...this.current, accounts: [...e.accounts] };
      this.emit({ type: "accountsChanged", accounts: [...e.accounts] });
    } else this.walletDisconnect();
  }

  private applyChain(chainId: number): void {
    if (this.current.status !== "connected" || this.current.chainId === chainId) return;
    this.current = { ...this.current, chainId };
    this.emit({ type: "chainChanged", chainId });
  }

  private walletDisconnect(): void {
    this.teardown();
    this.emit({ type: "disconnect", reason: "wallet" });
  }

  private teardown(): void {
    this.offTransport?.();
    this.offTransport = null;
    this.current = { status: "disconnected" };
  }

  private emit(event: WalletAdapterEvent): void {
    for (const l of [...this.listeners]) {
      try {
        l(event);
      } catch {
        // A faulty subscriber must not break the others.
      }
    }
  }
}
