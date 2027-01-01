/**
 * Encrypted local contact book for stealth meta-addresses.
 *
 * - Contacts are stored only as one AES-256-GCM envelope. The key is derived from wallet key material
 *   with HKDF-SHA256 and a random per-envelope salt, so the same keys restore the same book anywhere.
 * - The envelope header is authenticated (AAD). A changed version, salt, nonce, or ciphertext fails closed.
 * - Import is all or nothing: one malformed contact rejects the whole file.
 * - Reading contacts for display needs a verified chain and deployment config, and performs no network
 *   access, no storage write, and no clipboard access.
 * - The export file alone is useless without the keys, and the keys alone cannot recreate the contacts:
 *   a restore needs both.
 */
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { keccak_256 } from "@noble/hashes/sha3";
import { verifyChainAndDeploymentConfig } from "./config.js";
import { HYBRID_SUITES, decodeHybridMetaAddress, type HybridSuiteName } from "./hybrid.js";
import { bytesToHex, hexToBytes, parseStealthMetaAddress } from "./stealth.js";
import type { StorageAdapter } from "./flow.js";

export const CONTACT_BOOK_VERSION = 1;
export const CONTACT_BOOK_KIND = "stealth-contact-book";
export const DEFAULT_CONTACT_BOOK_KEY = "stealth-wallet-kit:contacts:v1";
export const MAX_CONTACTS = 1000;
export const MAX_LABEL_LENGTH = 64;
export const MAX_CONTACT_FILE_BYTES = 2_000_000;

export type ContactScheme = "erc5564" | HybridSuiteName;

export interface Contact {
  readonly id: string;
  readonly label: string;
  readonly scheme: ContactScheme;
  /** Normalized `st:eth:0x...` with lowercase hex. */
  readonly metaAddress: string;
  readonly addedAt: number;
}

export type ContactErrorCode =
  | "KEYS_INVALID"
  | "LABEL_INVALID"
  | "MALFORMED_ADDRESS"
  | "DUPLICATE_ADDRESS"
  | "BOOK_FULL"
  | "FILE_TOO_LARGE"
  | "FILE_MALFORMED"
  | "FILE_UNSUPPORTED"
  | "AUTH_FAILED"
  | "CONTACT_INVALID"
  | "CHAIN_NOT_VERIFIED"
  | "STORAGE_CORRUPT";

export class ContactBookError extends Error {
  constructor(
    readonly code: ContactErrorCode,
    message: string
  ) {
    super(message);
    this.name = "ContactBookError";
  }
}

/** Copy into a plain ArrayBuffer-backed view, which WebCrypto typings require. */
const buf = (u: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(u);

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

function subtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new ContactBookError("KEYS_INVALID", "WebCrypto is not available.");
  return s;
}

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
function unb64(s: unknown, field: string, exactLen?: number): Uint8Array {
  if (typeof s !== "string" || s.length % 4 !== 0 || !B64_RE.test(s)) {
    throw new ContactBookError("FILE_MALFORMED", `Field ${field} is not valid base64.`);
  }
  const out = Uint8Array.from(atob(s), (ch) => ch.charCodeAt(0));
  if (exactLen !== undefined && out.length !== exactLen) {
    throw new ContactBookError("FILE_MALFORMED", `Field ${field} has the wrong length.`);
  }
  return out;
}

/** Classify and normalize a meta-address. Throws MALFORMED_ADDRESS. Never returns partial data. */
export function normalizeMetaAddress(input: string): { metaAddress: string; scheme: ContactScheme } {
  if (typeof input !== "string") throw new ContactBookError("MALFORMED_ADDRESS", "Meta-address must be text.");
  const text = input.trim();
  if (!/^st:eth:0x[0-9a-fA-F]+$/.test(text)) {
    throw new ContactBookError("MALFORMED_ADDRESS", "Expected st:eth:0x followed by hex.");
  }
  const hex = text.slice("st:eth:0x".length);
  if (hex.length % 2 !== 0) throw new ContactBookError("MALFORMED_ADDRESS", "Odd number of hex digits.");
  const lower = `st:eth:0x${hex.toLowerCase()}`;
  const bytes = hexToBytes(hex);
  try {
    if (bytes.length === 66) {
      parseStealthMetaAddress(lower);
      return { metaAddress: lower, scheme: "erc5564" };
    }
    for (const name of ["mlkem768", "mlkem1024"] as const) {
      const s = HYBRID_SUITES[name];
      if (bytes.length === s.metaAddressLength) {
        decodeHybridMetaAddress(bytes, s);
        return { metaAddress: lower, scheme: name };
      }
    }
  } catch (e) {
    throw new ContactBookError("MALFORMED_ADDRESS", `Meta-address failed validation: ${(e as Error).message}`);
  }
  throw new ContactBookError("MALFORMED_ADDRESS", "Meta-address length matches no supported scheme.");
}

function contactId(metaAddress: string): string {
  return bytesToHex(keccak_256(enc.encode(metaAddress)).slice(0, 16)).slice(2);
}

function normalizeLabel(label: unknown): string {
  if (typeof label !== "string") throw new ContactBookError("LABEL_INVALID", "Label must be text.");
  const t = label.normalize("NFC").trim();
  // eslint-disable-next-line no-control-regex
  if (t.length === 0 || t.length > MAX_LABEL_LENGTH || /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(t)) {
    throw new ContactBookError("LABEL_INVALID", `Label must be 1 to ${MAX_LABEL_LENGTH} printable characters.`);
  }
  return t;
}

/** Derive the book key material from wallet keys alone. Pass spending and viewing keys, or the hybrid seed. */
export function contactBookKeyMaterial(...secrets: Uint8Array[]): Uint8Array {
  if (secrets.length === 0 || secrets.some((s) => !(s instanceof Uint8Array) || s.length < 32)) {
    throw new ContactBookError("KEYS_INVALID", "Wallet key material must be one or more byte strings of at least 32 bytes.");
  }
  const parts = secrets.flatMap((s) => [Uint8Array.of(s.length >> 8, s.length & 0xff), s]);
  const joined = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    joined.set(p, at);
    at += p.length;
  }
  return hkdf(sha256, joined, enc.encode("stealth-wallet-kit/contact-book/root"), enc.encode("v1"), 32);
}

interface Envelope {
  v: number;
  kind: string;
  salt: string;
  iv: string;
  ct: string;
}

function aad(v: number, salt: Uint8Array, iv: Uint8Array): Uint8Array {
  return enc.encode(`${CONTACT_BOOK_KIND}|${v}|${b64(salt)}|${b64(iv)}`);
}

async function aesKey(root: Uint8Array, salt: Uint8Array, usage: "encrypt" | "decrypt"): Promise<CryptoKey> {
  const raw = hkdf(sha256, root, salt, enc.encode("aes-256-gcm"), 32);
  return subtle().importKey("raw", buf(raw), "AES-GCM", false, [usage]);
}

async function seal(root: Uint8Array, contacts: readonly Contact[]): Promise<string> {
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await aesKey(root, salt, "encrypt");
  const plain = enc.encode(JSON.stringify({ contacts }));
  const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv: buf(iv), additionalData: buf(aad(CONTACT_BOOK_VERSION, salt, iv)) }, key, buf(plain)));
  const env: Envelope = { v: CONTACT_BOOK_VERSION, kind: CONTACT_BOOK_KIND, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
  return JSON.stringify(env);
}

function validateContacts(value: unknown): Contact[] {
  if (typeof value !== "object" || value === null || !Array.isArray((value as { contacts?: unknown }).contacts)) {
    throw new ContactBookError("CONTACT_INVALID", "Decrypted content has no contact list.");
  }
  const raw = (value as { contacts: unknown[] }).contacts;
  if (raw.length > MAX_CONTACTS) throw new ContactBookError("CONTACT_INVALID", "Too many contacts.");
  const seen = new Set<string>();
  return raw.map((c, i) => {
    if (typeof c !== "object" || c === null) throw new ContactBookError("CONTACT_INVALID", `Contact ${i} is not an object.`);
    const o = c as Record<string, unknown>;
    let norm;
    let label;
    try {
      norm = normalizeMetaAddress(o.metaAddress as string);
      label = normalizeLabel(o.label);
    } catch (e) {
      throw new ContactBookError("CONTACT_INVALID", `Contact ${i} rejected: ${(e as Error).message}`);
    }
    // The stored form must already be canonical, and the derived fields must match, else the file was edited.
    if (norm.metaAddress !== o.metaAddress || o.scheme !== norm.scheme || o.id !== contactId(norm.metaAddress) || label !== o.label) {
      throw new ContactBookError("CONTACT_INVALID", `Contact ${i} is not in canonical form.`);
    }
    if (typeof o.addedAt !== "number" || !Number.isSafeInteger(o.addedAt) || o.addedAt < 0) {
      throw new ContactBookError("CONTACT_INVALID", `Contact ${i} has an invalid timestamp.`);
    }
    if (seen.has(norm.metaAddress)) throw new ContactBookError("CONTACT_INVALID", `Contact ${i} repeats an address.`);
    seen.add(norm.metaAddress);
    return Object.freeze({ id: o.id as string, label, scheme: norm.scheme, metaAddress: norm.metaAddress, addedAt: o.addedAt });
  });
}

async function open(root: Uint8Array, text: string, maxBytes: number): Promise<Contact[]> {
  if (typeof text !== "string" || text.length > maxBytes) throw new ContactBookError("FILE_TOO_LARGE", "Contact file is too large.");
  let env: unknown;
  try {
    env = JSON.parse(text);
  } catch {
    throw new ContactBookError("FILE_MALFORMED", "Contact file is not JSON.");
  }
  if (typeof env !== "object" || env === null || Array.isArray(env)) throw new ContactBookError("FILE_MALFORMED", "Contact file is not an object.");
  const e = env as Record<string, unknown>;
  const keys = Object.keys(e).sort().join(",");
  if (keys !== "ct,iv,kind,salt,v") throw new ContactBookError("FILE_MALFORMED", "Contact file has unexpected fields.");
  if (e.kind !== CONTACT_BOOK_KIND) throw new ContactBookError("FILE_MALFORMED", "Not a contact book file.");
  if (e.v !== CONTACT_BOOK_VERSION) throw new ContactBookError("FILE_UNSUPPORTED", "Unsupported contact book version.");
  const salt = unb64(e.salt, "salt", 16);
  const iv = unb64(e.iv, "iv", 12);
  const ct = unb64(e.ct, "ct");
  if (ct.length < 16) throw new ContactBookError("FILE_MALFORMED", "Ciphertext is too short.");
  let plain: Uint8Array;
  try {
    const key = await aesKey(root, salt, "decrypt");
    plain = new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: buf(iv), additionalData: buf(aad(CONTACT_BOOK_VERSION, salt, iv)) }, key, buf(ct)));
  } catch {
    throw new ContactBookError("AUTH_FAILED", "Contact file failed authentication: wrong keys or the file was changed.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(dec.decode(plain));
  } catch {
    throw new ContactBookError("CONTACT_INVALID", "Decrypted content is not valid JSON.");
  }
  return validateContacts(parsed);
}

export interface ImportReport {
  readonly added: readonly Contact[];
  /** Same address already present. Existing label wins. */
  readonly duplicates: readonly { readonly existing: Contact; readonly incoming: Contact }[];
  /** Different address but a label already used (case insensitive). Added, flagged for review. */
  readonly labelCollisions: readonly { readonly existing: Contact; readonly incoming: Contact }[];
}

export interface ContactBookOptions {
  readonly keyMaterial: Uint8Array;
  readonly storage: StorageAdapter;
  readonly storageKey?: string;
  readonly now?: () => number;
}

export class ContactBook {
  private readonly root: Uint8Array;
  private readonly storage: StorageAdapter;
  private readonly storageKey: string;
  private readonly now: () => number;
  private contacts: Contact[] = [];
  private loaded = false;

  constructor(options: ContactBookOptions) {
    if (!(options.keyMaterial instanceof Uint8Array) || options.keyMaterial.length !== 32) {
      throw new ContactBookError("KEYS_INVALID", "Use contactBookKeyMaterial() to build the 32 byte key material.");
    }
    this.root = options.keyMaterial.slice();
    this.storage = options.storage;
    this.storageKey = options.storageKey ?? DEFAULT_CONTACT_BOOK_KEY;
    this.now = options.now ?? (() => Math.floor(Date.now() / 1000));
  }

  /** Read and decrypt the stored book. An empty store is an empty book. Wrong keys or tampering throw. */
  async load(): Promise<void> {
    const stored = this.storage.getItem(this.storageKey);
    if (stored === null) {
      this.contacts = [];
    } else {
      try {
        this.contacts = await open(this.root, stored, MAX_CONTACT_FILE_BYTES);
      } catch (e) {
        if (e instanceof ContactBookError && e.code !== "AUTH_FAILED") throw new ContactBookError("STORAGE_CORRUPT", e.message);
        throw e;
      }
    }
    this.loaded = true;
  }

  private requireLoaded(): void {
    if (!this.loaded) throw new ContactBookError("STORAGE_CORRUPT", "Call load() first.");
  }

  private async persist(next: Contact[]): Promise<void> {
    const sealed = await seal(this.root, next);
    this.storage.setItem(this.storageKey, sealed);
    this.contacts = next;
  }

  /** Check an address without storing it. Duplicates are reported, not thrown. */
  check(metaAddress: string): { scheme: ContactScheme; metaAddress: string; duplicateOf: Contact | null } {
    this.requireLoaded();
    const n = normalizeMetaAddress(metaAddress);
    return { ...n, duplicateOf: this.contacts.find((c) => c.metaAddress === n.metaAddress) ?? null };
  }

  async add(label: string, metaAddress: string): Promise<Contact> {
    this.requireLoaded();
    const n = normalizeMetaAddress(metaAddress);
    const clean = normalizeLabel(label);
    const dup = this.contacts.find((c) => c.metaAddress === n.metaAddress);
    if (dup) throw new ContactBookError("DUPLICATE_ADDRESS", `Already saved as "${dup.label}".`);
    if (this.contacts.length >= MAX_CONTACTS) throw new ContactBookError("BOOK_FULL", "Contact book is full.");
    const contact: Contact = Object.freeze({ id: contactId(n.metaAddress), label: clean, scheme: n.scheme, metaAddress: n.metaAddress, addedAt: this.now() });
    await this.persist([...this.contacts, contact]);
    return contact;
  }

  async remove(id: string): Promise<boolean> {
    this.requireLoaded();
    const next = this.contacts.filter((c) => c.id !== id);
    if (next.length === this.contacts.length) return false;
    await this.persist(next);
    return true;
  }

  /**
   * Display path. Pure read: no network, no storage access, no clipboard. Refuses unless the chain
   * and deployment config verify, so an address is never shown for an unverified chain.
   */
  list(chainId: number): readonly Contact[] {
    this.requireLoaded();
    const v = verifyChainAndDeploymentConfig(chainId);
    if (!v.ok) throw new ContactBookError("CHAIN_NOT_VERIFIED", v.reason ?? "Chain not verified.");
    return [...this.contacts];
  }

  /** Number of contacts, safe to show without a verified chain because it reveals no address. */
  get size(): number {
    this.requireLoaded();
    return this.contacts.length;
  }

  /** Encrypted backup text. Does not touch storage. */
  async exportBackup(): Promise<string> {
    this.requireLoaded();
    return seal(this.root, this.contacts);
  }

  /** Merge a backup. All or nothing: any failure leaves the book and storage unchanged. */
  async importBackup(text: string): Promise<ImportReport> {
    this.requireLoaded();
    const incoming = await open(this.root, text, MAX_CONTACT_FILE_BYTES);
    const added: Contact[] = [];
    const duplicates: { existing: Contact; incoming: Contact }[] = [];
    const labelCollisions: { existing: Contact; incoming: Contact }[] = [];
    const next = [...this.contacts];
    for (const c of incoming) {
      const same = next.find((e) => e.metaAddress === c.metaAddress);
      if (same) {
        duplicates.push({ existing: same, incoming: c });
        continue;
      }
      const clash = next.find((e) => e.label.toLowerCase() === c.label.toLowerCase());
      if (clash) labelCollisions.push({ existing: clash, incoming: c });
      next.push(c);
      added.push(c);
    }
    if (next.length > MAX_CONTACTS) throw new ContactBookError("BOOK_FULL", "Import would exceed the contact limit.");
    if (added.length > 0) await this.persist(next);
    return { added, duplicates, labelCollisions };
  }
}
