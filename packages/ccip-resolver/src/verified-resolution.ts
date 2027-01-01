import { keccak_256 } from "@noble/hashes/sha3";
import { verifyChainAndDeploymentConfig } from "../../widget/src/config.js";
import {
  ERC5564_SCHEME_ID_SECP256K1,
  bytesToHex,
  deriveVerifiedStealthAddress,
  parseStealthMetaAddress,
  toChecksumAddress,
  type VerifiedDerivedStealthAddress
} from "../../widget/src/stealth.js";
import { encodeResolveCallData, verifyGatewayResponse } from "./eip712.js";

/**
 * Verified multi-chain stealth meta-address resolution.
 *
 * A result is only returned or displayed after the chain and deployment config verified.
 * Every cached result is bound to chain id, resolver address, scheme id, ENS name and the
 * authorized signer set, and is re-verified (signature, request binding, expiry) on every read.
 * A cached result is usable offline only until min(gateway expiry, fetchedAt + maxValiditySeconds).
 */

export type ResolutionStatus =
  | "IDLE"
  | "VERIFYING_CONFIG"
  | "LOOKING_UP"
  | "VERIFIED"
  | "BLOCKED"
  | "FAILED";

const STATUS_RANK: Readonly<Record<ResolutionStatus, number>> = Object.freeze({
  IDLE: 0,
  VERIFYING_CONFIG: 1,
  LOOKING_UP: 2,
  VERIFIED: 3,
  BLOCKED: 3,
  FAILED: 3
});

/** One forward-only status line per resolution attempt. Terminal states never change. */
export class ResolutionStatusLine {
  private current: ResolutionStatus = "IDLE";
  private readonly seen: ResolutionStatus[] = ["IDLE"];

  get status(): ResolutionStatus {
    return this.current;
  }

  get history(): readonly ResolutionStatus[] {
    return this.seen;
  }

  transition(next: ResolutionStatus): void {
    if (STATUS_RANK[this.current] === 3 || STATUS_RANK[next] <= STATUS_RANK[this.current]) {
      throw new Error(`Non-monotonic resolution status rejected: ${this.current} -> ${next}`);
    }
    this.current = next;
    this.seen.push(next);
  }
}

export type ResolutionFailureCode =
  | "UNVERIFIED_CHAIN"
  | "CHAIN_MISMATCH"
  | "RESOLVER_MISMATCH"
  | "INVALID_NAME"
  | "NO_GATEWAYS"
  | "GATEWAY_FAILED"
  | "VERIFICATION_FAILED"
  | "STALE_RESPONSE"
  | "CACHE_EXPIRED";

export interface VerifiedResolution {
  readonly ensName: string;
  readonly metaAddress: string;
  readonly chainId: number;
  readonly resolverAddress: string;
  readonly schemeId: bigint;
  readonly signer: string;
  readonly expires: bigint;
  readonly validUntil: number;
  readonly fetchedAt: number;
  readonly source: "gateway" | "cache";
}

export type ResolutionOutcome =
  | {
      readonly ok: true;
      readonly resolution: VerifiedResolution;
      readonly status: ResolutionStatus;
      readonly history: readonly ResolutionStatus[];
      readonly note?: string;
    }
  | {
      readonly ok: false;
      readonly code: ResolutionFailureCode;
      readonly reason: string;
      readonly status: ResolutionStatus;
      readonly history: readonly ResolutionStatus[];
    };

export interface ResolutionStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface ChainEventSource {
  on?(event: string, listener: (...args: unknown[]) => void): unknown;
  removeListener?(event: string, listener: (...args: unknown[]) => void): unknown;
}

export type ResolutionRefreshEvent =
  | { readonly type: "chainChanged"; readonly chainId: number | string }
  | { readonly type: "resolverChanged"; readonly resolverAddress: string }
  | { readonly type: "signersChanged"; readonly authorizedSigners: readonly string[] }
  | { readonly type: "refresh"; readonly ensName?: string };

export interface VerifiedResolverOptions {
  readonly chainId: number;
  readonly resolverAddress: string;
  readonly authorizedSigners: readonly string[];
  readonly gatewayUrls: readonly string[];
  readonly schemeId?: bigint;
  readonly storage?: ResolutionStorage;
  readonly fetchImpl?: typeof fetch;
  readonly nowSeconds?: () => number;
  /** Hard cap on how long any response is trusted, counted from fetch time. Default 900. */
  readonly maxValiditySeconds?: number;
  /** Cache size bound, 1 to 256. Default 32. */
  readonly maxEntries?: number;
  /** A forced refresh within this many seconds of the last fetch of the same name reuses the cache. Default 5. */
  readonly refreshCooldownSeconds?: number;
  readonly gatewayTimeoutMs?: number;
}

interface CacheEntry {
  readonly v: 1;
  readonly ensName: string;
  readonly chainId: number;
  readonly resolver: string;
  readonly schemeId: string;
  readonly signerSetHash: string;
  readonly fetchedAt: number;
  readonly responseHex: string;
}

const HEX_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const MAX_ENTRIES_CEILING = 256;
const MAX_NAME_LENGTH = 253;
const MAX_RESPONSE_HEX_LENGTH = 4096;
const CLOCK_SKEW_SECONDS = 60;
const KEY_PREFIX = "stealth_wallet_kit:ens-meta:v1";

function fail(
  line: ResolutionStatusLine,
  status: "BLOCKED" | "FAILED",
  code: ResolutionFailureCode,
  reason: string
): ResolutionOutcome {
  line.transition(status);
  return { ok: false, code, reason, status: line.status, history: [...line.history] };
}

function normalizeName(name: string): string | null {
  const n = typeof name === "string" ? name.trim().toLowerCase().replace(/\.$/, "") : "";
  if (!n || n.length > MAX_NAME_LENGTH) return null;
  const labels = n.split(".");
  if (labels.length < 2) return null;
  for (const l of labels) {
    if (l.length === 0 || l.length > 63 || !/^[a-z0-9_-]+$/.test(l)) return null;
  }
  return n;
}

function signerSetHash(signers: readonly string[]): string {
  const sorted = [...new Set(signers.map((s) => toChecksumAddress(s)))].sort();
  return bytesToHex(keccak_256(new TextEncoder().encode(sorted.join(","))));
}

function parseChainId(value: number | string): number | null {
  if (typeof value === "number") return Number.isInteger(value) && value > 0 ? value : null;
  if (typeof value !== "string") return null;
  const n = /^0x[0-9a-fA-F]+$/.test(value) ? parseInt(value, 16) : /^\d+$/.test(value) ? Number(value) : NaN;
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

export class VerifiedMetaAddressResolver {
  readonly chainId: number;
  readonly resolverAddress: string;
  readonly schemeId: bigint;
  private authorizedSigners: readonly string[];
  private signerHash: string;
  private readonly gatewayUrls: readonly string[];
  private readonly storage: ResolutionStorage;
  private readonly fetchImpl: () => typeof fetch;
  private readonly nowSeconds: () => number;
  private readonly maxValiditySeconds: number;
  private readonly maxEntries: number;
  private readonly refreshCooldownSeconds: number;
  private readonly gatewayTimeoutMs: number;
  private readonly storageKey: string;
  private blockedReason: string | null = null;
  /** Bumped by every invalidation. A lookup that started under an older epoch is never cached or returned. */
  private epoch = 0;

  constructor(options: VerifiedResolverOptions) {
    if (!Number.isInteger(options.chainId) || options.chainId <= 0) {
      throw new Error("chainId must be a positive integer.");
    }
    if (!HEX_ADDRESS_RE.test(options.resolverAddress)) {
      throw new Error("resolverAddress must be a 20-byte hex address.");
    }
    const scheme = options.schemeId ?? ERC5564_SCHEME_ID_SECP256K1;
    if (scheme !== ERC5564_SCHEME_ID_SECP256K1) {
      throw new Error("Only ERC-5564 schemeId 1 (secp256k1) meta-addresses are resolved here.");
    }
    if (options.authorizedSigners.length === 0) {
      throw new Error("At least one authorized signer is required.");
    }
    this.chainId = options.chainId;
    this.resolverAddress = options.resolverAddress.toLowerCase();
    this.schemeId = scheme;
    this.authorizedSigners = [...options.authorizedSigners];
    this.signerHash = signerSetHash(this.authorizedSigners);
    this.gatewayUrls = [...options.gatewayUrls];
    this.storage = options.storage ?? memoryStorage();
    this.fetchImpl = () => options.fetchImpl ?? globalThis.fetch;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.maxValiditySeconds = Math.max(1, Math.floor(options.maxValiditySeconds ?? 900));
    this.maxEntries = Math.min(MAX_ENTRIES_CEILING, Math.max(1, Math.floor(options.maxEntries ?? 32)));
    this.refreshCooldownSeconds = Math.max(0, Math.floor(options.refreshCooldownSeconds ?? 5));
    this.gatewayTimeoutMs = Math.max(1, Math.floor(options.gatewayTimeoutMs ?? 5000));
    this.storageKey = `${KEY_PREFIX}:${this.chainId}:${this.resolverAddress}:${this.schemeId}`;
  }

  /** Why resolution is blocked after a refresh event, or null. */
  get blocked(): string | null {
    return this.blockedReason;
  }

  /** Resolve with the network when needed. A valid cache entry is served when the network fails. */
  async resolve(ensName: string, opts?: { forceRefresh?: boolean }): Promise<ResolutionOutcome> {
    const line = new ResolutionStatusLine();
    line.transition("VERIFYING_CONFIG");
    const gate = this.gate(line, ensName);
    if (!gate.ok) return gate.outcome;
    const name = gate.name;

    const now = this.nowSeconds();
    const cached = this.readEntry(name, now);
    if (cached) {
      const recent = now - cached.fetchedAt < this.refreshCooldownSeconds;
      if (!opts?.forceRefresh || recent) {
        line.transition("LOOKING_UP");
        line.transition("VERIFIED");
        return { ok: true, resolution: cached, status: line.status, history: [...line.history] };
      }
    }

    line.transition("LOOKING_UP");
    if (this.gatewayUrls.length === 0) {
      if (cached) return this.served(line, cached, "No gateway configured; using verified cache.");
      return fail(line, "FAILED", "NO_GATEWAYS", "At least one CCIP-Read gateway URL is required.");
    }

    const startEpoch = this.epoch;
    const lookup = await this.fetchFromGateways(name);
    if (this.epoch !== startEpoch) {
      // A chain, resolver, signer or refresh event arrived while the lookup was in flight.
      if (this.blockedReason) return fail(line, "BLOCKED", "CHAIN_MISMATCH", this.blockedReason);
      return fail(line, "FAILED", "STALE_RESPONSE", "Resolution was superseded by a refresh event; retry.");
    }
    if (lookup.kind === "ok") {
      this.writeEntry(name, lookup.entry);
      line.transition("VERIFIED");
      const res = this.toResolution(lookup.entry, "gateway", lookup.verified);
      return { ok: true, resolution: res, status: line.status, history: [...line.history] };
    }
    if (lookup.kind === "rejected") {
      return fail(line, "FAILED", "VERIFICATION_FAILED", lookup.reason);
    }
    // Transport failure only: a still-valid verified cache entry may be served.
    if (cached) {
      return this.served(line, cached, `Gateway unreachable (${lookup.reason}); using verified cache.`);
    }
    const expired = this.hadEntry(name);
    return fail(
      line,
      "FAILED",
      expired ? "CACHE_EXPIRED" : "GATEWAY_FAILED",
      expired ? `Cached result expired and the gateway failed: ${lookup.reason}` : lookup.reason
    );
  }

  /** Offline read: no network and no writes. Returns a result only if it still verifies and is within validity. */
  peekCached(ensName: string): ResolutionOutcome {
    const line = new ResolutionStatusLine();
    line.transition("VERIFYING_CONFIG");
    const gate = this.gate(line, ensName);
    if (!gate.ok) return gate.outcome;
    line.transition("LOOKING_UP");
    const cached = this.readEntry(gate.name, this.nowSeconds());
    if (!cached) {
      return fail(line, "FAILED", "CACHE_EXPIRED", "No verified cached result within its validity window.");
    }
    line.transition("VERIFIED");
    return { ok: true, resolution: cached, status: line.status, history: [...line.history] };
  }

  /**
   * Resolve then derive the display address. Nothing is displayed unless the chain and
   * deployment config verified and the result belongs to this chain and resolver.
   */
  async resolveForDisplay(
    ensName: string,
    options?: { ephemeralPrivKey?: Uint8Array; forceRefresh?: boolean }
  ): Promise<
    | { readonly ok: true; readonly outcome: ResolutionOutcome & { ok: true }; readonly address: VerifiedDerivedStealthAddress }
    | { readonly ok: false; readonly outcome: ResolutionOutcome & { ok: false } }
  > {
    const outcome = await this.resolve(ensName, { forceRefresh: options?.forceRefresh });
    if (!outcome.ok) return { ok: false, outcome };
    try {
      const address = deriveAddressForDisplay(outcome.resolution, this.chainId, this.resolverAddress, options?.ephemeralPrivKey);
      return { ok: true, outcome, address };
    } catch (err) {
      const line = new ResolutionStatusLine();
      line.transition("VERIFYING_CONFIG");
      const failed = fail(
        line,
        "BLOCKED",
        "VERIFICATION_FAILED",
        err instanceof Error ? err.message : "Display verification failed."
      ) as ResolutionOutcome & { ok: false };
      return { ok: false, outcome: failed };
    }
  }

  /** Bounded invalidation on refresh events. Never touches the network. */
  handleRefreshEvent(event: ResolutionRefreshEvent): void {
    switch (event.type) {
      case "chainChanged": {
        const id = parseChainId(event.chainId);
        if (id === null || id !== this.chainId) {
          this.clearAll();
          this.blockedReason =
            id === null
              ? "Wallet reported an unreadable chain id; cached addresses cleared."
              : `Wallet is on chain ${id}; this resolver is bound to chain ${this.chainId}. Cached addresses cleared.`;
        } else {
          this.blockedReason = null;
        }
        return;
      }
      case "resolverChanged": {
        if (!HEX_ADDRESS_RE.test(event.resolverAddress) || event.resolverAddress.toLowerCase() !== this.resolverAddress) {
          this.clearAll();
          this.blockedReason = "The ENS resolver changed to an address this configuration does not trust. Cached addresses cleared.";
        }
        return;
      }
      case "signersChanged": {
        if (event.authorizedSigners.length === 0) {
          this.clearAll();
          this.blockedReason = "No authorized gateway signer remains. Cached addresses cleared.";
          return;
        }
        this.epoch += 1;
        this.authorizedSigners = [...event.authorizedSigners];
        this.signerHash = signerSetHash(this.authorizedSigners);
        this.clearAll();
        return;
      }
      case "refresh": {
        if (event.ensName === undefined) {
          this.clearAll();
          return;
        }
        const name = normalizeName(event.ensName);
        this.epoch += 1;
        if (name) this.removeEntry(name);
        return;
      }
    }
  }

  /** Subscribe to wallet chainChanged. Returns a detach function. */
  attachChainEvents(source: ChainEventSource): () => void {
    const listener = (chainId: unknown) =>
      this.handleRefreshEvent({ type: "chainChanged", chainId: chainId as number | string });
    source.on?.("chainChanged", listener);
    return () => {
      source.removeListener?.("chainChanged", listener);
    };
  }

  private gate(
    line: ResolutionStatusLine,
    ensName: string
  ): { ok: true; name: string } | { ok: false; outcome: ResolutionOutcome } {
    const check = verifyChainAndDeploymentConfig(this.chainId);
    if (!check.ok) {
      return {
        ok: false,
        outcome: fail(line, "BLOCKED", "UNVERIFIED_CHAIN", check.reason ?? "Unverified chain or deployment config.")
      };
    }
    if (this.blockedReason) {
      return { ok: false, outcome: fail(line, "BLOCKED", "CHAIN_MISMATCH", this.blockedReason) };
    }
    const name = normalizeName(ensName);
    if (!name) {
      return { ok: false, outcome: fail(line, "FAILED", "INVALID_NAME", "Invalid ENS name.") };
    }
    return { ok: true, name };
  }

  private served(line: ResolutionStatusLine, res: VerifiedResolution, note: string): ResolutionOutcome {
    line.transition("VERIFIED");
    return { ok: true, resolution: res, status: line.status, history: [...line.history], note };
  }

  private async fetchFromGateways(
    name: string
  ): Promise<
    | { kind: "ok"; entry: CacheEntry; verified: { metaAddress: string; expires: bigint; signer: string } }
    | { kind: "rejected"; reason: string }
    | { kind: "transport"; reason: string }
  > {
    const callData = encodeResolveCallData(name, new Uint8Array(0));
    let transport = "All CCIP-Read gateways failed.";
    let rejection: string | null = null;
    for (const template of this.gatewayUrls) {
      const url = template.replace("{sender}", this.resolverAddress).replace("{data}", callData);
      const isPost = !template.includes("{data}");
      let json: { data?: unknown };
      try {
        const ctl = typeof AbortController === "function" ? new AbortController() : null;
        const timer = ctl ? setTimeout(() => ctl.abort(), this.gatewayTimeoutMs) : null;
        try {
          const res = await this.fetchImpl()(
            url,
            isPost
              ? {
                  method: "POST",
                  headers: { "Content-Type": "application/json", Accept: "application/json" },
                  body: JSON.stringify({ sender: this.resolverAddress, data: callData }),
                  signal: ctl?.signal
                }
              : { method: "GET", headers: { Accept: "application/json" }, signal: ctl?.signal }
          );
          if (!res.ok) {
            transport = `Gateway returned HTTP ${res.status}.`;
            continue;
          }
          json = (await res.json()) as { data?: unknown };
        } finally {
          if (timer) clearTimeout(timer);
        }
      } catch (err) {
        transport = err instanceof Error ? err.message : String(err);
        continue;
      }
      const data = json?.data;
      if (typeof data !== "string" || !/^0x([0-9a-fA-F]{2})+$/.test(data) || data.length > MAX_RESPONSE_HEX_LENGTH) {
        rejection = "Gateway returned a malformed response.";
        continue;
      }
      const now = this.nowSeconds();
      try {
        const verified = verifyGatewayResponse({
          chainId: this.chainId,
          resolverAddress: this.resolverAddress,
          extraDataHex: callData,
          responseHex: data,
          authorizedSigners: this.authorizedSigners,
          nowSeconds: now,
          maxValiditySeconds: this.maxValiditySeconds
        });
        const parsed = parseStealthMetaAddress(verified.metaAddress);
        void parsed;
        const entry: CacheEntry = {
          v: 1,
          ensName: name,
          chainId: this.chainId,
          resolver: this.resolverAddress,
          schemeId: this.schemeId.toString(),
          signerSetHash: this.signerHash,
          fetchedAt: now,
          responseHex: data
        };
        return { kind: "ok", entry, verified };
      } catch (err) {
        rejection = err instanceof Error ? err.message : String(err);
      }
    }
    return rejection !== null ? { kind: "rejected", reason: rejection } : { kind: "transport", reason: transport };
  }

  private toResolution(
    entry: CacheEntry,
    source: "gateway" | "cache",
    v: { metaAddress: string; expires: bigint; signer: string }
  ): VerifiedResolution {
    const validUntil = Math.min(Number(v.expires), entry.fetchedAt + this.maxValiditySeconds);
    return {
      ensName: entry.ensName,
      metaAddress: v.metaAddress,
      chainId: this.chainId,
      resolverAddress: this.resolverAddress,
      schemeId: this.schemeId,
      signer: v.signer,
      expires: v.expires,
      validUntil,
      fetchedAt: entry.fetchedAt,
      source
    };
  }

  /** Full re-verification of a stored entry. Returns null for anything that does not hold. */
  private validateEntry(entry: unknown, expectName: string | null, now: number): VerifiedResolution | null {
    if (!entry || typeof entry !== "object") return null;
    const e = entry as Partial<CacheEntry>;
    if (
      e.v !== 1 ||
      typeof e.ensName !== "string" ||
      typeof e.resolver !== "string" ||
      typeof e.schemeId !== "string" ||
      typeof e.signerSetHash !== "string" ||
      typeof e.responseHex !== "string" ||
      typeof e.fetchedAt !== "number" ||
      !Number.isFinite(e.fetchedAt)
    ) {
      return null;
    }
    if (e.chainId !== this.chainId) return null;
    if (e.resolver !== this.resolverAddress) return null;
    if (e.schemeId !== this.schemeId.toString()) return null;
    if (e.signerSetHash !== this.signerHash) return null;
    if (expectName !== null && e.ensName !== expectName) return null;
    if (normalizeName(e.ensName) !== e.ensName) return null;
    if (e.responseHex.length > MAX_RESPONSE_HEX_LENGTH) return null;
    if (e.fetchedAt > now + CLOCK_SKEW_SECONDS) return null;
    if (now >= e.fetchedAt + this.maxValiditySeconds) return null;
    try {
      const verified = verifyGatewayResponse({
        chainId: this.chainId,
        resolverAddress: this.resolverAddress,
        extraDataHex: encodeResolveCallData(e.ensName, new Uint8Array(0)),
        responseHex: e.responseHex,
        authorizedSigners: this.authorizedSigners,
        nowSeconds: now
      });
      parseStealthMetaAddress(verified.metaAddress);
      return this.toResolution(e as CacheEntry, "cache", verified);
    } catch {
      return null;
    }
  }

  private load(): CacheEntry[] {
    let raw: string | null;
    try {
      raw = this.storage.getItem(this.storageKey);
    } catch {
      return [];
    }
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw) as { v?: number; entries?: unknown };
      if (parsed?.v !== 1 || !Array.isArray(parsed.entries)) return [];
      return parsed.entries.slice(0, this.maxEntries) as CacheEntry[];
    } catch {
      return [];
    }
  }

  private save(entries: CacheEntry[]): void {
    try {
      if (entries.length === 0) {
        this.storage.removeItem(this.storageKey);
      } else {
        this.storage.setItem(this.storageKey, JSON.stringify({ v: 1, entries }));
      }
    } catch {
      // A failing store only costs offline reuse; the verified result is still returned.
    }
  }

  private readEntry(name: string, now: number): VerifiedResolution | null {
    for (const e of this.load()) {
      if (e && e.ensName === name) {
        const ok = this.validateEntry(e, name, now);
        if (ok) return ok;
      }
    }
    return null;
  }

  private hadEntry(name: string): boolean {
    return this.load().some((e) => e && e.ensName === name);
  }

  private writeEntry(name: string, entry: CacheEntry): void {
    const now = this.nowSeconds();
    const kept = this.load().filter(
      (e) => e && e.ensName !== name && this.validateEntry(e, null, now) !== null
    );
    kept.push(entry);
    while (kept.length > this.maxEntries) kept.shift();
    this.save(kept);
  }

  private removeEntry(name: string): void {
    this.save(this.load().filter((e) => e && e.ensName !== name));
  }

  private clearAll(): void {
    this.epoch += 1;
    try {
      this.storage.removeItem(this.storageKey);
    } catch {
      // nothing else to clear
    }
  }
}

function memoryStorage(): ResolutionStorage {
  const m = new Map<string, string>();
  return {
    getItem: (k) => m.get(k) ?? null,
    setItem: (k, v) => void m.set(k, v),
    removeItem: (k) => void m.delete(k)
  };
}

/**
 * Pure display derivation. It refuses a resolution that belongs to another chain, another
 * resolver or another scheme, then requires chain and deployment verification before deriving.
 * Zero fetch, storage, IndexedDB, WebSocket and clipboard use.
 */
export function deriveAddressForDisplay(
  resolution: VerifiedResolution,
  chainId: number,
  resolverAddress: string,
  ephemeralPrivKey?: Uint8Array
): VerifiedDerivedStealthAddress {
  if (resolution.chainId !== chainId) {
    throw new Error(`Resolution is bound to chain ${resolution.chainId}, not chain ${chainId}.`);
  }
  if (resolution.resolverAddress.toLowerCase() !== resolverAddress.toLowerCase()) {
    throw new Error("Resolution belongs to a different resolver.");
  }
  if (resolution.schemeId !== ERC5564_SCHEME_ID_SECP256K1) {
    throw new Error("Resolution scheme is not ERC-5564 schemeId 1.");
  }
  return deriveVerifiedStealthAddress(resolution.metaAddress, chainId, { ephemeralPrivKey });
}
