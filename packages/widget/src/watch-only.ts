import * as secp from "@noble/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { verifyChainAndDeploymentConfig, type DeploymentConfig } from "./config.js";
import type { StorageAdapter } from "./flow.js";
import type { JsonRpcProvider } from "./rpc.js";
import {
  bytesToHex,
  checkStealthAnnouncement,
  hexToBytes,
  parseStealthMetaAddress,
  toChecksumAddress
} from "./stealth.js";

/**
 * Watch-only mode for ERC-5564 scheme 1 (secp256k1).
 *
 * The session holds the viewing private key and the spending PUBLIC key only. It can find and list
 * payments. It has no code path that derives, returns or signs with a spending key.
 */

export const WATCH_ONLY_REASON =
  "Watch-only mode: this session holds a viewing key only, so it cannot spend, claim, sweep or export spending keys.";

export const WATCH_KEY_PREFIX = "ephwatch1:";
export const DEFAULT_SCAN_BATCH_BLOCKS = 2000;

const INDEX_VERSION = 1;
const REGISTRY_KEY = "ephwatch:v1:registry";
const ANNOUNCEMENT_TOPIC0 =
  "0x" + bytesToHexNo0x(keccak_256(new TextEncoder().encode("Announcement(uint256,address,address,bytes,bytes)")));
const SCHEME1_TOPIC = "0x" + "00".repeat(31) + "01";
const WATCH_KEY_RE = /^ephwatch1:(?:0x)?([0-9a-fA-F]{64}):(st:eth:0x[0-9a-fA-F]{132})$/;

function bytesToHexNo0x(b: Uint8Array): string {
  return bytesToHex(b).slice(2);
}

// ---------------------------------------------------------------------------------------------
// Key parsing
// ---------------------------------------------------------------------------------------------

export type WatchKeyRejectCode =
  | "BAD_FORMAT"
  | "BAD_VIEWING_KEY"
  | "VIEWING_KEY_MISMATCH"
  | "SPENDING_KEY_SUPPLIED";

export interface WatchKey {
  readonly viewingPrivKey: Uint8Array;
  readonly spendingPubKey: Uint8Array;
  /** Public identifier of this viewing identity. Derived from public keys only. */
  readonly keyId: string;
}

export type ParseWatchKeyResult =
  | { readonly ok: true; readonly key: WatchKey }
  | { readonly ok: false; readonly code: WatchKeyRejectCode; readonly reason: string };

export function watchKeyIdFor(viewingPubKey: Uint8Array, spendingPubKey: Uint8Array): string {
  const material = new Uint8Array(viewingPubKey.length + spendingPubKey.length);
  material.set(viewingPubKey, 0);
  material.set(spendingPubKey, viewingPubKey.length);
  return bytesToHexNo0x(keccak_256(material)).slice(0, 16);
}

/** Text form: `ephwatch1:<64 hex viewing private key>:<st:eth meta-address>`. */
export function formatWatchKey(viewingPrivKey: Uint8Array, metaAddress: string): string {
  return `${WATCH_KEY_PREFIX}${bytesToHexNo0x(viewingPrivKey)}:${metaAddress}`;
}

/**
 * Parse a watch key. The meta-address must carry the viewing public key that matches the private
 * key. A key that equals the spending public key is refused, so a pasted spending key never lands
 * in a watch-only session.
 */
export function parseWatchKey(input: string): ParseWatchKeyResult {
  const match = typeof input === "string" ? WATCH_KEY_RE.exec(input.trim()) : null;
  if (!match) {
    return {
      ok: false,
      code: "BAD_FORMAT",
      reason: "Expected ephwatch1:<64 hex viewing key>:st:eth:0x<132 hex meta-address>."
    };
  }
  const viewingPrivKey = hexToBytes(match[1]);
  let parsed;
  try {
    parsed = parseStealthMetaAddress(match[2]);
  } catch {
    return { ok: false, code: "BAD_FORMAT", reason: "Meta-address is not a valid ERC-5564 meta-address." };
  }
  let viewPub: Uint8Array;
  try {
    viewPub = secp.getPublicKey(viewingPrivKey, true);
  } catch {
    return { ok: false, code: "BAD_VIEWING_KEY", reason: "Viewing key is not a valid secp256k1 private key." };
  }
  if (bytesToHex(viewPub) === bytesToHex(parsed.spendingPubKey)) {
    viewingPrivKey.fill(0);
    return {
      ok: false,
      code: "SPENDING_KEY_SUPPLIED",
      reason: "The key matches the spending public key. Watch-only mode accepts a viewing key only."
    };
  }
  if (bytesToHex(viewPub) !== bytesToHex(parsed.viewingPubKey)) {
    viewingPrivKey.fill(0);
    return {
      ok: false,
      code: "VIEWING_KEY_MISMATCH",
      reason: "The viewing key does not match the viewing public key in the meta-address."
    };
  }
  const spendingPubKey = Uint8Array.from(parsed.spendingPubKey);
  return { ok: true, key: { viewingPrivKey, spendingPubKey, keyId: watchKeyIdFor(viewPub, spendingPubKey) } };
}

// ---------------------------------------------------------------------------------------------
// Announcement log parsing and matching (pure, no I/O)
// ---------------------------------------------------------------------------------------------

export interface RawLog {
  readonly address?: string;
  readonly topics?: readonly string[];
  readonly data?: string;
  readonly blockNumber?: string;
  readonly logIndex?: string;
  readonly transactionHash?: string;
  readonly removed?: boolean;
}

export interface ParsedAnnouncement {
  readonly schemeId: bigint;
  readonly stealthAddress: string;
  readonly ephemeralPubKey: string;
  readonly viewTag: number;
  readonly block: number;
  readonly logIndex: number;
  readonly txHash: string;
}

function readWord(b: Uint8Array, at: number): bigint | null {
  if (at < 0 || at + 32 > b.length) return null;
  let v = 0n;
  for (let i = 0; i < 32; i++) v = (v << 8n) | BigInt(b[at + i]);
  return v;
}

function readBytesField(b: Uint8Array, offsetWord: bigint | null): Uint8Array | null {
  if (offsetWord === null || offsetWord > BigInt(b.length)) return null;
  const off = Number(offsetWord);
  const len = readWord(b, off);
  if (len === null || len > BigInt(b.length)) return null;
  const n = Number(len);
  if (off + 32 + n > b.length) return null;
  return b.subarray(off + 32, off + 32 + n);
}

/** Returns null for anything malformed. Never throws. */
export function parseAnnouncementLog(log: RawLog, announcer: string): ParsedAnnouncement | null {
  try {
    if (!log || log.removed === true) return null;
    if (typeof log.address !== "string" || log.address.toLowerCase() !== announcer.toLowerCase()) return null;
    const t = log.topics;
    if (!Array.isArray(t) || t.length !== 4) return null;
    if (String(t[0]).toLowerCase() !== ANNOUNCEMENT_TOPIC0) return null;
    if (String(t[1]).toLowerCase() !== SCHEME1_TOPIC) return null;
    const addrTopic = String(t[2]).toLowerCase();
    if (!/^0x0{24}[0-9a-f]{40}$/.test(addrTopic)) return null;
    if (typeof log.data !== "string" || typeof log.blockNumber !== "string" || typeof log.logIndex !== "string") return null;
    const data = hexToBytes(log.data);
    const eph = readBytesField(data, readWord(data, 0));
    const meta = readBytesField(data, readWord(data, 32));
    if (!eph || !meta || eph.length !== 33 || meta.length < 1) return null;
    const block = Number(BigInt(log.blockNumber));
    const logIndex = Number(BigInt(log.logIndex));
    if (!Number.isSafeInteger(block) || !Number.isSafeInteger(logIndex) || block < 0 || logIndex < 0) return null;
    const txHash = typeof log.transactionHash === "string" && /^0x[0-9a-fA-F]{64}$/.test(log.transactionHash)
      ? log.transactionHash.toLowerCase()
      : "";
    return {
      schemeId: 1n,
      stealthAddress: toChecksumAddress("0x" + addrTopic.slice(26)),
      ephemeralPubKey: bytesToHex(eph),
      viewTag: meta[0],
      block,
      logIndex,
      txHash
    };
  } catch {
    return null;
  }
}

/** Pure check against one viewing identity. Zero I/O. Never throws. */
export function announcementBelongsTo(key: WatchKey, a: ParsedAnnouncement): boolean {
  try {
    return checkStealthAnnouncement({
      stealthAddress: a.stealthAddress,
      ephemeralPubKey: a.ephemeralPubKey,
      viewTag: a.viewTag,
      viewingPrivKey: key.viewingPrivKey,
      spendingPubKey: key.spendingPubKey
    });
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------
// Persistent scan index, one record per (chain, viewing key)
// ---------------------------------------------------------------------------------------------

export interface WatchMatch {
  readonly stealthAddress: string;
  readonly ephemeralPubKey: string;
  readonly viewTag: number;
  readonly block: number;
  readonly logIndex: number;
  readonly txHash: string;
}

export interface WatchIndex {
  readonly chainId: number;
  readonly keyId: string;
  readonly announcer: string;
  /** First block that has not been scanned yet. Advances in the same write as the matches. */
  readonly nextBlock: number;
  readonly matches: readonly WatchMatch[];
}

export function watchIndexStorageKey(chainId: number, keyId: string): string {
  return `ephwatch:v1:idx:${chainId}:${keyId}`;
}

function matchId(m: { block: number; logIndex: number }): string {
  return `${m.block}:${m.logIndex}`;
}

function compareMatches(a: WatchMatch, b: WatchMatch): number {
  return a.block - b.block || a.logIndex - b.logIndex;
}

function checksum(body: string): string {
  return bytesToHexNo0x(keccak_256(new TextEncoder().encode(body))).slice(0, 16);
}

function encodeIndex(index: WatchIndex): string {
  const body = JSON.stringify({
    v: INDEX_VERSION,
    chainId: index.chainId,
    keyId: index.keyId,
    announcer: index.announcer.toLowerCase(),
    nextBlock: index.nextBlock,
    matches: index.matches
  });
  return JSON.stringify({ body, sum: checksum(body) });
}

function isMatch(m: unknown): m is WatchMatch {
  if (!m || typeof m !== "object") return false;
  const x = m as Record<string, unknown>;
  return (
    typeof x.stealthAddress === "string" && /^0x[0-9a-fA-F]{40}$/.test(x.stealthAddress) &&
    typeof x.ephemeralPubKey === "string" && /^0x[0-9a-fA-F]{66}$/.test(x.ephemeralPubKey) &&
    Number.isInteger(x.viewTag) && (x.viewTag as number) >= 0 && (x.viewTag as number) <= 255 &&
    Number.isSafeInteger(x.block) && (x.block as number) >= 0 &&
    Number.isSafeInteger(x.logIndex) && (x.logIndex as number) >= 0 &&
    typeof x.txHash === "string"
  );
}

/** Returns null for anything missing, corrupt, tampered, or filed under another chain or key. */
export function decodeIndex(raw: string | null, chainId: number, keyId: string, announcer: string): WatchIndex | null {
  if (!raw) return null;
  try {
    const outer = JSON.parse(raw) as { body?: unknown; sum?: unknown };
    if (typeof outer.body !== "string" || outer.sum !== checksum(outer.body)) return null;
    const b = JSON.parse(outer.body) as Record<string, unknown>;
    if (b.v !== INDEX_VERSION || b.chainId !== chainId || b.keyId !== keyId) return null;
    if (typeof b.announcer !== "string" || b.announcer.toLowerCase() !== announcer.toLowerCase()) return null;
    if (!Number.isSafeInteger(b.nextBlock) || (b.nextBlock as number) < 0) return null;
    if (!Array.isArray(b.matches) || !b.matches.every(isMatch)) return null;
    return {
      chainId,
      keyId,
      announcer,
      nextBlock: b.nextBlock as number,
      matches: [...(b.matches as WatchMatch[])].sort(compareMatches)
    };
  } catch {
    return null;
  }
}

function readRegistry(storage: StorageAdapter): string[] {
  try {
    const parsed = JSON.parse(storage.getItem(REGISTRY_KEY) ?? "[]");
    return Array.isArray(parsed) ? parsed.filter((k): k is string => typeof k === "string") : [];
  } catch {
    return [];
  }
}

function writeRegistry(storage: StorageAdapter, keys: string[]): void {
  if (keys.length === 0) storage.removeItem(REGISTRY_KEY);
  else storage.setItem(REGISTRY_KEY, JSON.stringify([...new Set(keys)].sort()));
}

/** Removes every watch-only index this module wrote to `storage`, for every chain and key. */
export function clearAllWatchIndexes(storage: StorageAdapter): number {
  const keys = readRegistry(storage);
  for (const k of keys) storage.removeItem(k);
  writeRegistry(storage, []);
  return keys.length;
}

// ---------------------------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------------------------

/** One forward-only status line. A rescan of a synced session refreshes in place and never goes backward. */
export type WatchStatus = "IDLE" | "KEY_LOADED" | "SCANNING" | "SYNCED" | "LOCKED" | "CLEARED" | "REJECTED";

const RANK: Readonly<Record<WatchStatus, number>> = Object.freeze({
  IDLE: 0,
  KEY_LOADED: 1,
  SCANNING: 2,
  SYNCED: 3,
  LOCKED: 4,
  CLEARED: 5,
  REJECTED: 6
});

export class WatchStatusError extends Error {
  constructor(from: WatchStatus, to: WatchStatus) {
    super(`Non-forward watch status transition rejected: ${from} -> ${to}`);
    this.name = "WatchStatusError";
  }
}

export class WatchStatusLine {
  private current: WatchStatus = "IDLE";
  private readonly seen: WatchStatus[] = ["IDLE"];
  get status(): WatchStatus {
    return this.current;
  }
  get history(): readonly WatchStatus[] {
    return this.seen;
  }
  transition(next: WatchStatus): void {
    if (this.current === "REJECTED" || RANK[next] <= RANK[this.current]) {
      throw new WatchStatusError(this.current, next);
    }
    this.current = next;
    this.seen.push(next);
  }
}

/** Thrown by `assertSpendAllowed`. There is no code path that returns spending material. */
export class WatchOnlyError extends Error {
  readonly code = "WATCH_ONLY";
  constructor(action: string) {
    super(`${action}: ${WATCH_ONLY_REASON}`);
    this.name = "WatchOnlyError";
  }
}

export type WatchRejectCode =
  | WatchKeyRejectCode
  | "UNVERIFIED_CHAIN"
  | "CHAIN_MISMATCH";

export interface WatchControl {
  readonly enabled: boolean;
  /** Always non-empty when `enabled` is false, always null when it is true. */
  readonly disabledReason: string | null;
}

export interface WatchControls {
  readonly loadKey: WatchControl;
  readonly scan: WatchControl;
  readonly lock: WatchControl;
  readonly clear: WatchControl;
  readonly spend: WatchControl;
  readonly claim: WatchControl;
  readonly sweep: WatchControl;
  readonly exportSpendingKey: WatchControl;
  readonly pay: WatchControl;
}

export interface WatchView {
  readonly watchOnly: true;
  readonly status: WatchStatus;
  readonly statusText: string;
  readonly chainId: number;
  readonly rejection: { readonly code: WatchRejectCode; readonly reason: string } | null;
  readonly scan: {
    readonly busy: boolean;
    readonly nextBlock: number;
    readonly head: number | null;
    readonly error: string | null;
  };
  /** Empty unless the chain and deployment config verified and the session is unlocked. */
  readonly matches: readonly WatchMatch[];
  readonly controls: WatchControls;
}

export interface WatchSessionOptions {
  readonly chainId: number;
  readonly provider: JsonRpcProvider;
  readonly storage: StorageAdapter;
  readonly startBlock?: number;
  readonly batchBlocks?: number;
  /** Blocks held back from the head to ride out shallow reorgs. Default 0. */
  readonly confirmations?: number;
  readonly override?: Partial<Pick<DeploymentConfig, "erc5564Announcer" | "erc6538Registry">>;
}

export interface ScanOutcome {
  readonly ok: boolean;
  readonly code: "OK" | "BUSY" | "NOT_READY" | "STOPPED" | "CHAIN_MISMATCH" | "RPC_ERROR" | "STORAGE_ERROR";
  readonly reason?: string;
  readonly found: number;
}

const ON: WatchControl = Object.freeze({ enabled: true, disabledReason: null });
const off = (reason: string): WatchControl => Object.freeze({ enabled: false, disabledReason: reason });

const hex = (n: number): string => "0x" + n.toString(16);

export class WatchOnlySession {
  readonly statusLine = new WatchStatusLine();
  private key: WatchKey | null = null;
  private keyId: string | null = null;
  private index: WatchIndex | null = null;
  private rejection: { code: WatchRejectCode; reason: string } | null = null;
  private busy = false;
  private head: number | null = null;
  private scanError: string | null = null;
  private cleared = false;
  private readonly config: ReturnType<typeof verifyChainAndDeploymentConfig>;

  constructor(private readonly options: WatchSessionOptions) {
    this.config = verifyChainAndDeploymentConfig(options.chainId, options.override);
  }

  get status(): WatchStatus {
    return this.statusLine.status;
  }

  private get announcer(): string {
    return this.config.config!.erc5564Announcer;
  }

  private get storageKey(): string | null {
    return this.keyId ? watchIndexStorageKey(this.options.chainId, this.keyId) : null;
  }

  private reject(code: WatchRejectCode, reason: string): void {
    this.rejection = { code, reason };
    this.index = null;
    this.wipeKey();
    this.statusLine.transition("REJECTED");
  }

  private wipeKey(): void {
    if (this.key) {
      this.key.viewingPrivKey.fill(0);
      this.key = null;
    }
  }

  /** Load a watch key and any saved index for this chain and key. Nothing is fetched. */
  loadKey(text: string): boolean {
    if (this.status !== "IDLE") return false;
    if (!this.config.ok) {
      this.reject("UNVERIFIED_CHAIN", this.config.reason ?? "Chain and deployment verification failed.");
      return false;
    }
    const parsed = parseWatchKey(text);
    if (!parsed.ok) {
      this.reject(parsed.code, parsed.reason);
      return false;
    }
    this.key = parsed.key;
    this.keyId = parsed.key.keyId;
    const saved = decodeIndex(
      this.options.storage.getItem(watchIndexStorageKey(this.options.chainId, parsed.key.keyId)),
      this.options.chainId,
      parsed.key.keyId,
      this.announcer
    );
    this.index = saved ?? {
      chainId: this.options.chainId,
      keyId: parsed.key.keyId,
      announcer: this.announcer,
      nextBlock: Math.max(0, Math.floor(this.options.startBlock ?? 0)),
      matches: []
    };
    this.statusLine.transition("KEY_LOADED");
    return true;
  }

  private stopped(): boolean {
    const s = this.status;
    return s === "LOCKED" || s === "CLEARED" || s === "REJECTED";
  }

  /** One synchronous read-merge-write. Cursor and matches move together or not at all. */
  private commit(nextBlock: number, found: WatchMatch[]): boolean {
    if (this.stopped() || !this.index || !this.storageKey) return false;
    const storage = this.options.storage;
    const stored = decodeIndex(storage.getItem(this.storageKey), this.options.chainId, this.index.keyId, this.announcer);
    const byId = new Map<string, WatchMatch>();
    for (const m of [...(stored?.matches ?? []), ...this.index.matches, ...found]) byId.set(matchId(m), m);
    const merged: WatchIndex = {
      ...this.index,
      nextBlock: Math.max(nextBlock, stored?.nextBlock ?? 0, this.index.nextBlock),
      matches: [...byId.values()].sort(compareMatches)
    };
    const encoded = encodeIndex(merged);
    // Registry first: a listed key with no record is harmless, a record missing from the registry is not.
    const registry = readRegistry(storage);
    if (!registry.includes(this.storageKey)) writeRegistry(storage, [...registry, this.storageKey]);
    storage.setItem(this.storageKey, encoded);
    if (storage.getItem(this.storageKey) !== encoded) {
      throw new Error("Storage readback did not match the written index.");
    }
    this.index = merged;
    return true;
  }

  async scan(): Promise<ScanOutcome> {
    if (this.busy) return { ok: false, code: "BUSY", reason: "A scan is already running.", found: 0 };
    const s = this.status;
    if (!this.key || !this.index || (s !== "KEY_LOADED" && s !== "SCANNING" && s !== "SYNCED")) {
      return { ok: false, code: "NOT_READY", reason: "Load a watch key first.", found: 0 };
    }
    this.busy = true;
    this.scanError = null;
    if (s === "KEY_LOADED") this.statusLine.transition("SCANNING");
    let found = 0;
    try {
      const provider = this.options.provider;
      const chain = BigInt((await provider.request({ method: "eth_chainId" })) as string);
      if (this.stopped()) return { ok: false, code: "STOPPED", reason: "Session was locked or cleared.", found };
      if (chain !== BigInt(this.options.chainId)) {
        const reason = `Provider reports chain ${chain}, expected ${this.options.chainId}.`;
        this.reject("CHAIN_MISMATCH", reason);
        return { ok: false, code: "CHAIN_MISMATCH", reason, found };
      }
      const rawHead = BigInt((await provider.request({ method: "eth_blockNumber" })) as string);
      if (this.stopped()) return { ok: false, code: "STOPPED", reason: "Session was locked or cleared.", found };
      const head = Number(rawHead) - Math.max(0, Math.floor(this.options.confirmations ?? 0));
      this.head = head;
      let size = Math.max(1, Math.floor(this.options.batchBlocks ?? DEFAULT_SCAN_BATCH_BLOCKS));
      let from = this.index.nextBlock;
      while (from <= head) {
        const to = Math.min(from + size - 1, head);
        let logs: unknown;
        try {
          logs = await provider.request({
            method: "eth_getLogs",
            params: [{ address: this.announcer, topics: [ANNOUNCEMENT_TOPIC0, SCHEME1_TOPIC], fromBlock: hex(from), toBlock: hex(to) }]
          });
        } catch (err) {
          if (size > 1) {
            size = Math.max(1, Math.floor(size / 2));
            continue;
          }
          throw err;
        }
        if (this.stopped() || !this.key) return { ok: false, code: "STOPPED", reason: "Session was locked or cleared.", found };
        const fresh: WatchMatch[] = [];
        for (const log of Array.isArray(logs) ? (logs as RawLog[]) : []) {
          const a = parseAnnouncementLog(log, this.announcer);
          if (!a || a.block < from || a.block > to) continue;
          if (announcementBelongsTo(this.key, a)) {
            fresh.push({ stealthAddress: a.stealthAddress, ephemeralPubKey: a.ephemeralPubKey, viewTag: a.viewTag, block: a.block, logIndex: a.logIndex, txHash: a.txHash });
          }
        }
        const before = this.index.matches.length;
        try {
          if (!this.commit(to + 1, fresh)) return { ok: false, code: "STOPPED", reason: "Session was locked or cleared.", found };
        } catch (err) {
          this.scanError = err instanceof Error ? err.message : "Storage write failed.";
          return { ok: false, code: "STORAGE_ERROR", reason: this.scanError, found };
        }
        found += this.index.matches.length - before;
        from = to + 1;
      }
      if (this.status === "SCANNING") this.statusLine.transition("SYNCED");
      return { ok: true, code: "OK", found };
    } catch (err) {
      this.scanError = err instanceof Error ? err.message : "Scan failed.";
      return { ok: false, code: "RPC_ERROR", reason: this.scanError, found };
    } finally {
      this.busy = false;
    }
  }

  /** Wipes the viewing key from memory and hides matches. The saved index stays on disk. */
  lock(): boolean {
    const s = this.status;
    if (s !== "KEY_LOADED" && s !== "SCANNING" && s !== "SYNCED") return false;
    this.wipeKey();
    this.statusLine.transition("LOCKED");
    return true;
  }

  /** Removes this chain and key index from storage and forgets the key. Other indexes stay. */
  clear(): boolean {
    if (!this.storageKey || this.cleared) return false;
    const storage = this.options.storage;
    storage.removeItem(this.storageKey);
    const registry = readRegistry(storage).filter((k) => k !== this.storageKey);
    writeRegistry(storage, registry);
    this.cleared = true;
    this.wipeKey();
    this.index = null;
    if (this.status !== "REJECTED") this.statusLine.transition("CLEARED");
    return true;
  }

  /** Always throws. Present so UI code has one place to call before any spending action. */
  assertSpendAllowed(action = "Spend"): never {
    throw new WatchOnlyError(action);
  }

  view(): WatchView {
    const status = this.status;
    const show = this.config.ok && (status === "KEY_LOADED" || status === "SCANNING" || status === "SYNCED");
    const rej = this.rejection;
    let statusText: string = status;
    if (rej) statusText = `REJECTED: ${rej.code}: ${rej.reason}`;
    else if (this.scanError && (status === "SCANNING" || status === "SYNCED")) {
      statusText = `${status} (stalled, cursor kept): ${this.scanError}`;
    }
    return {
      watchOnly: true,
      status,
      statusText,
      chainId: this.options.chainId,
      rejection: rej,
      scan: { busy: this.busy, nextBlock: this.index?.nextBlock ?? 0, head: this.head, error: this.scanError },
      matches: show && this.index ? [...this.index.matches] : [],
      controls: this.controls()
    };
  }

  controls(): WatchControls {
    const s = this.status;
    const rejected = s === "REJECTED";
    const closed = s === "LOCKED" || s === "CLEARED";
    const dead = rejected ? "Session was rejected. Start a new session." : closed ? `Session is ${s.toLowerCase()}. Start a new session.` : null;
    const locked = (what: string) => off(dead ?? `${what} needs a loaded watch key.`);
    return {
      loadKey: s === "IDLE" ? ON : off("A session already exists. Start a new session to load another key."),
      scan: this.busy
        ? off("A scan is already running.")
        : s === "KEY_LOADED" || s === "SCANNING" || s === "SYNCED" ? ON : locked("Scanning"),
      lock: s === "KEY_LOADED" || s === "SCANNING" || s === "SYNCED" ? ON : off(dead ?? "Nothing is loaded to lock."),
      clear: this.keyId && !this.cleared ? ON : off(this.cleared ? "Saved data was already cleared." : "No key was loaded, so nothing is saved."),
      spend: off(WATCH_ONLY_REASON),
      claim: off(WATCH_ONLY_REASON),
      sweep: off(WATCH_ONLY_REASON),
      exportSpendingKey: off(WATCH_ONLY_REASON),
      pay: off(WATCH_ONLY_REASON)
    };
  }
}

// ---------------------------------------------------------------------------------------------
// Rendering (pure string builder, no I/O)
// ---------------------------------------------------------------------------------------------

function escapeHtml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/** One status line, every disabled button with its reason, addresses only when the view allows them. */
export function renderWatchOnlyHtml(view: WatchView): string {
  const btn = (action: string, label: string, c: WatchControl): string =>
    `<button type="button" data-action="${action}" ${c.enabled ? "" : `disabled title="${escapeHtml(c.disabledReason ?? "")}"`}>${escapeHtml(label)}</button>` +
    `<div class="reason" data-reason-for="${action}">${c.enabled ? "" : escapeHtml(c.disabledReason ?? "")}</div>`;
  const rows = view.matches.length
    ? view.matches
        .map((m) => `<div class="mono" data-testid="watch-match">${escapeHtml(m.stealthAddress)} (block ${m.block})</div>`)
        .join("")
    : `<div class="mono" data-testid="watch-match-empty">No payments shown.</div>`;
  const c = view.controls;
  return [
    `<div class="status" data-testid="status-line">${escapeHtml("STATUS: " + view.statusText)}</div>`,
    `<div class="badge" data-testid="watch-only-badge">watch-only, chain ${escapeHtml(String(view.chainId))}</div>`,
    rows,
    btn("scan", "Scan", c.scan),
    btn("lock", "Lock", c.lock),
    btn("clear", "Clear saved data", c.clear),
    btn("spend", "Spend", c.spend),
    btn("claim", "Claim", c.claim),
    btn("sweep", "Sweep", c.sweep),
    btn("exportSpendingKey", "Export spending key", c.exportSpendingKey),
    btn("pay", "Pay", c.pay)
  ].join("\n");
}
