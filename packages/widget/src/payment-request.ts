import * as secp from "@noble/secp256k1";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";
import { keccak_256 } from "@noble/hashes/sha3";
import { randomBytes } from "@noble/hashes/utils";
import { assertVerifiedDeploymentConfig, isValidNonZeroAddress, verifyChainAndDeploymentConfig, type DeploymentConfig } from "./config.js";
import {
  HYBRID_SUITES,
  decodeHybridMetaAddress,
  deriveHybridStealthAddress,
  type HybridSuite,
  type HybridTestRandomness
} from "./hybrid.js";
import {
  bytesToHex,
  deriveStealthAddress,
  hexToBytes,
  parseStealthMetaAddress,
  toChecksumAddress
} from "./stealth.js";

secp.etc.hmacSha256Sync = (k, ...m) => hmac(sha256, k, secp.etc.concatBytes(...m));

/**
 * Signed private payment requests.
 *
 * A request carries the recipient meta-address, asset, amount, expiry and chain. The recipient
 * signs it with the spending key that is already inside the meta-address, so verification needs
 * no network, no registry and no QR code. Every check runs before any address is derived, and a
 * derived address can only come from a request object that `verifyPaymentRequest` produced.
 *
 * The signature is classical secp256k1 ECDSA. It authenticates the request, it does not protect it
 * against a quantum attacker who can forge ECDSA.
 */

export type RequestScheme = "erc5564" | "mlkem768" | "mlkem1024";
export const DEFAULT_REQUEST_SCHEME: RequestScheme = "mlkem1024";
export const REQUEST_VERSION = 1;
export const REQUEST_TEXT_PREFIX = "ephreq1:";
export const REQUEST_DOMAIN = "ephemeral-pay/payment-request/v1";
export const MAX_REQUEST_TEXT_LENGTH = 16384;
export const DEFAULT_MAX_LIFETIME_SECONDS = 30 * 24 * 60 * 60;
export const DEFAULT_CLOCK_SKEW_SECONDS = 300;

export const REQUEST_SCHEME_IDS: Readonly<Record<RequestScheme, number>> = Object.freeze({
  erc5564: 1,
  mlkem768: HYBRID_SUITES.mlkem768.schemeId,
  mlkem1024: HYBRID_SUITES.mlkem1024.schemeId
});

export interface PaymentRequestFields {
  readonly version: 1;
  /** 16 random bytes, lowercase hex. Makes two otherwise equal requests distinct. */
  readonly id: string;
  readonly scheme: RequestScheme;
  /** Canonical lowercase `st:eth:0x...`. */
  readonly metaAddress: string;
  readonly chainId: number;
  /** `ETH` or an EIP-55 checksummed ERC-20 address. */
  readonly asset: string;
  readonly decimals: number;
  /** Integer in base units, decimal string, greater than zero. */
  readonly amount: string;
  /** Unix seconds. */
  readonly issuedAt: number;
  /** Unix seconds. The request is dead at `now >= expiry`. */
  readonly expiry: number;
}

export interface PaymentRequestEnvelope extends PaymentRequestFields {
  /** 64-byte compact ECDSA signature by the meta-address spending key, hex. */
  readonly signature: string;
}

export type RequestRejectCode =
  | "TOO_LARGE"
  | "MALFORMED"
  | "UNSUPPORTED_VERSION"
  | "BAD_FIELD"
  | "BAD_META"
  | "SCHEME_MISMATCH"
  | "SCHEME_NOT_ALLOWED"
  | "UNVERIFIED_CHAIN"
  | "WRONG_CHAIN"
  | "BAD_LIFETIME"
  | "NOT_YET_VALID"
  | "EXPIRED"
  | "BAD_SIGNATURE";

export interface VerifiedPaymentRequest extends PaymentRequestFields {
  readonly signature: string;
  readonly schemeId: number;
  /** false for ML-KEM-1024: the schemeId is not registered by ERC-8441. */
  readonly schemeRegistered: boolean;
  readonly deployment: DeploymentConfig;
  readonly verifiedAt: number;
}

export type VerifyRequestResult =
  | { readonly ok: true; readonly request: VerifiedPaymentRequest }
  | { readonly ok: false; readonly code: RequestRejectCode; readonly reason: string };

export interface VerifyRequestOptions {
  /** Unix seconds. Defaults to the system clock. */
  readonly now?: number;
  /** The chain the widget or wallet is on. A request for another chain is rejected. */
  readonly expectedChainId?: number;
  readonly allowedSchemes?: readonly RequestScheme[];
  readonly maxLifetimeSeconds?: number;
  readonly clockSkewSeconds?: number;
}

const FIELD_KEYS = [
  "version", "id", "scheme", "metaAddress", "chainId", "asset", "decimals", "amount", "issuedAt", "expiry"
] as const;
const ENVELOPE_KEYS = new Set<string>([...FIELD_KEYS, "signature"]);
const SCHEMES = new Set<string>(["erc5564", "mlkem768", "mlkem1024"]);
const MAX_UINT256 = (1n << 256n) - 1n;
const MAX_TIME = 1n << 40n;
const ASSET_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

const verifiedRequests = new WeakSet<object>();

function reject(code: RequestRejectCode, reason: string): VerifyRequestResult {
  return { ok: false, code, reason };
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

/** Canonical metaAddress form: `st:eth:0x` plus lowercase hex. */
function canonicalMeta(raw: string): string | null {
  const m = /^st:eth:0x([0-9a-fA-F]+)$/.exec(raw);
  return m ? `st:eth:0x${m[1].toLowerCase()}` : null;
}

export function signingDigest(f: PaymentRequestFields): Uint8Array {
  const payload = JSON.stringify([
    REQUEST_DOMAIN, f.version, f.id, f.scheme, f.metaAddress, f.chainId, f.asset, f.decimals, f.amount, f.issuedAt, f.expiry
  ]);
  return keccak_256(new TextEncoder().encode(payload));
}

function suiteOf(scheme: RequestScheme): HybridSuite | null {
  return scheme === "erc5564" ? null : HYBRID_SUITES[scheme];
}

/** Spending public key (first 33 bytes of every supported meta-address). */
function metaSpendingKey(scheme: RequestScheme, metaAddress: string): Uint8Array {
  const suite = suiteOf(scheme);
  if (!suite) return parseStealthMetaAddress(metaAddress).spendingPubKey;
  return decodeHybridMetaAddress(hexToBytes(metaAddress.slice("st:eth:".length)), suite).spendingPubKey;
}

/** Validates `metaAddress` for `scheme`. Throws with a short reason. */
function checkMeta(scheme: RequestScheme, metaAddress: string): void {
  const suite = suiteOf(scheme);
  if (!suite) {
    const hexLen = metaAddress.length - "st:eth:0x".length;
    if (hexLen !== 132) throw new Error("An ERC-5564 meta-address is 66 bytes.");
    parseStealthMetaAddress(metaAddress);
    return;
  }
  const hexLen = metaAddress.length - "st:eth:0x".length;
  if (hexLen !== suite.metaAddressLength * 2) {
    throw new Error(`A ${suite.kemName} meta-address is ${suite.metaAddressLength} bytes.`);
  }
  decodeHybridMetaAddress(hexToBytes(metaAddress.slice("st:eth:".length)), suite);
}

export function formatRequestAmount(amount: string, decimals: number): string {
  if (decimals === 0) return amount;
  const padded = amount.padStart(decimals + 1, "0");
  const whole = padded.slice(0, padded.length - decimals);
  const frac = padded.slice(padded.length - decimals).replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole;
}

function base64UrlEncode(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(body: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(body)) throw new Error("not base64url");
  const std = body.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(std + "=".repeat((4 - (std.length % 4)) % 4));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

/** Wire form for the copy button: one line, no whitespace, no QR needed. */
export function serializePaymentRequest(envelope: PaymentRequestEnvelope): string {
  return REQUEST_TEXT_PREFIX + base64UrlEncode(JSON.stringify(orderedEnvelope(envelope)));
}

function orderedEnvelope(e: PaymentRequestEnvelope): Record<string, unknown> {
  return {
    version: e.version, id: e.id, scheme: e.scheme, metaAddress: e.metaAddress, chainId: e.chainId,
    asset: e.asset, decimals: e.decimals, amount: e.amount, issuedAt: e.issuedAt, expiry: e.expiry,
    signature: e.signature
  };
}

export interface PaymentRequestFile {
  readonly filename: string;
  readonly mime: "application/json";
  readonly content: string;
}

/** File form for download: pretty JSON, `.ephreq.json`. */
export function paymentRequestToFile(envelope: PaymentRequestEnvelope): PaymentRequestFile {
  return {
    filename: `ephemeral-pay-request-${envelope.id.slice(0, 8)}.ephreq.json`,
    mime: "application/json",
    content: JSON.stringify(orderedEnvelope(envelope), null, 2) + "\n"
  };
}

export interface CreatePaymentRequestParams {
  readonly scheme?: RequestScheme;
  /** `st:eth:0x...` meta-address for `scheme`. */
  readonly metaAddress: string;
  /** spending_sk matching the meta-address. Used for signing only, never stored. */
  readonly spendingKey: Uint8Array;
  readonly chainId: number;
  readonly asset?: string;
  readonly decimals?: number;
  readonly amount: string;
  readonly ttlSeconds?: number;
  readonly now?: number;
  readonly id?: string;
}

/** Build and sign a request. Throws on any invalid input, so a bad request is never produced. */
export function createPaymentRequest(p: CreatePaymentRequestParams): PaymentRequestEnvelope {
  const scheme = p.scheme ?? DEFAULT_REQUEST_SCHEME;
  const now = p.now ?? nowSeconds();
  const asset = p.asset ?? "ETH";
  const ttl = p.ttlSeconds ?? 3600;
  const meta = canonicalMeta(p.metaAddress.trim());
  if (!meta) throw new Error("metaAddress must be st:eth:0x followed by hex.");
  const fields: PaymentRequestFields = {
    version: REQUEST_VERSION,
    id: p.id ?? bytesToHex(randomBytes(16)).slice(2),
    scheme,
    metaAddress: meta,
    chainId: p.chainId,
    asset: asset === "ETH" ? "ETH" : ASSET_ADDRESS_RE.test(asset) ? toChecksumAddress(asset) : asset,
    decimals: p.decimals ?? 18,
    amount: p.amount,
    issuedAt: now,
    expiry: now + ttl
  };
  const problem = fieldProblem(fields);
  if (problem) throw new Error(problem.reason);
  const chain = verifyChainAndDeploymentConfig(fields.chainId);
  if (!chain.ok) throw new Error(chain.reason ?? "Unverified chain.");
  if (ttl > DEFAULT_MAX_LIFETIME_SECONDS) throw new Error("ttlSeconds exceeds the 30 day maximum.");
  checkMeta(scheme, meta);
  const spendPub = metaSpendingKey(scheme, meta);
  if (bytesToHex(secp.getPublicKey(p.spendingKey, true)) !== bytesToHex(spendPub)) {
    throw new Error("spendingKey does not match the meta-address.");
  }
  const sig = secp.sign(signingDigest(fields), p.spendingKey, { lowS: true });
  return Object.freeze({ ...fields, signature: bytesToHex(sig.toCompactRawBytes()) });
}

function fieldProblem(f: PaymentRequestFields): { code: RequestRejectCode; reason: string } | null {
  const bad = (reason: string) => ({ code: "BAD_FIELD" as const, reason });
  if (f.version !== REQUEST_VERSION) return { code: "UNSUPPORTED_VERSION", reason: `Unsupported request version ${String(f.version)}.` };
  if (typeof f.id !== "string" || !/^[0-9a-f]{32}$/.test(f.id)) return bad("id must be 32 lowercase hex characters.");
  if (typeof f.scheme !== "string" || !SCHEMES.has(f.scheme)) return bad("scheme is not supported.");
  if (typeof f.metaAddress !== "string") return bad("metaAddress must be a string.");
  if (!Number.isSafeInteger(f.chainId) || f.chainId <= 0) return bad("chainId must be a positive integer.");
  if (!Number.isSafeInteger(f.decimals) || f.decimals < 0 || f.decimals > 36) return bad("decimals must be an integer from 0 to 36.");
  if (typeof f.asset !== "string") return bad("asset must be a string.");
  if (f.asset === "ETH") {
    if (f.decimals !== 18) return bad("ETH uses 18 decimals.");
  } else if (!ASSET_ADDRESS_RE.test(f.asset) || toChecksumAddress(f.asset) !== f.asset || !isValidNonZeroAddress(f.asset)) {
    return bad("asset must be ETH or an EIP-55 checksummed non-zero token address.");
  }
  if (typeof f.amount !== "string" || !/^[1-9][0-9]{0,77}$/.test(f.amount) || BigInt(f.amount) > MAX_UINT256) {
    return bad("amount must be a positive integer in base units that fits in uint256.");
  }
  for (const k of ["issuedAt", "expiry"] as const) {
    const v = f[k];
    if (!Number.isSafeInteger(v) || v <= 0 || BigInt(v) >= MAX_TIME) return bad(`${k} must be a positive unix time in seconds.`);
  }
  return null;
}

/** Turn pasted text or file text into a parsed (not yet trusted) object. */
function parseText(text: string): { ok: true; value: unknown } | { ok: false; reason: string } {
  const t = text.trim();
  try {
    if (t.startsWith(REQUEST_TEXT_PREFIX)) return { ok: true, value: JSON.parse(base64UrlDecode(t.slice(REQUEST_TEXT_PREFIX.length))) };
    if (t.startsWith("{")) return { ok: true, value: JSON.parse(t) };
  } catch {
    return { ok: false, reason: "Request text is not valid." };
  }
  return { ok: false, reason: `Request must start with ${REQUEST_TEXT_PREFIX} or be a JSON file.` };
}

/**
 * Verify a request completely, locally, without I/O. Never throws. Only an `ok` result carries a
 * request object that {@link derivePaymentRequestAddress} accepts.
 */
export function verifyPaymentRequest(text: string, options: VerifyRequestOptions = {}): VerifyRequestResult {
  if (typeof text !== "string") return reject("MALFORMED", "Request must be text.");
  if (text.length > MAX_REQUEST_TEXT_LENGTH) return reject("TOO_LARGE", `Request is larger than ${MAX_REQUEST_TEXT_LENGTH} characters.`);
  const parsed = parseText(text);
  if (!parsed.ok) return reject("MALFORMED", parsed.reason);
  const raw = parsed.value;
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return reject("MALFORMED", "Request must be an object.");
  const keys = Object.keys(raw);
  if (keys.length !== ENVELOPE_KEYS.size || keys.some((k) => !ENVELOPE_KEYS.has(k))) {
    return reject("MALFORMED", "Request has missing or unknown fields.");
  }
  const o = raw as Record<string, unknown>;
  const fields = Object.fromEntries(FIELD_KEYS.map((k) => [k, o[k]])) as unknown as PaymentRequestFields;
  const signature = o.signature;
  if (typeof signature !== "string" || !/^0x[0-9a-f]{128}$/.test(signature)) {
    return reject("BAD_FIELD", "signature must be 64 bytes of lowercase hex.");
  }
  const problem = fieldProblem(fields);
  if (problem) return reject(problem.code, problem.reason);

  const allowed = options.allowedSchemes;
  if (allowed && !allowed.includes(fields.scheme)) return reject("SCHEME_NOT_ALLOWED", `Scheme ${fields.scheme} is not allowed here.`);

  const meta = canonicalMeta(fields.metaAddress);
  if (!meta || meta !== fields.metaAddress) return reject("BAD_META", "metaAddress must be lowercase st:eth:0x hex.");
  const suite = suiteOf(fields.scheme);
  const expectedHex = suite ? suite.metaAddressLength * 2 : 132;
  if (meta.length - "st:eth:0x".length !== expectedHex) {
    return reject("SCHEME_MISMATCH", `metaAddress length does not match scheme ${fields.scheme}.`);
  }
  try {
    checkMeta(fields.scheme, meta);
  } catch (err) {
    return reject("BAD_META", err instanceof Error ? err.message : "Invalid meta-address.");
  }

  const chain = verifyChainAndDeploymentConfig(fields.chainId);
  if (!chain.ok || !chain.config) return reject("UNVERIFIED_CHAIN", chain.reason ?? "Unverified chain or deployment config.");
  if (options.expectedChainId !== undefined && options.expectedChainId !== fields.chainId) {
    return reject("WRONG_CHAIN", `Request is for chain ${fields.chainId}, this widget is on chain ${options.expectedChainId}.`);
  }

  const now = options.now ?? nowSeconds();
  const maxLifetime = options.maxLifetimeSeconds ?? DEFAULT_MAX_LIFETIME_SECONDS;
  const skew = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
  if (fields.expiry <= fields.issuedAt || fields.expiry - fields.issuedAt > maxLifetime) {
    return reject("BAD_LIFETIME", "Request lifetime is not positive or is longer than allowed.");
  }
  if (fields.issuedAt > now + skew) return reject("NOT_YET_VALID", "Request was issued in the future.");
  if (now >= fields.expiry) return reject("EXPIRED", "Request has expired.");

  let ok = false;
  try {
    ok = secp.verify(hexToBytes(signature), signingDigest(fields), metaSpendingKey(fields.scheme, meta), { lowS: true });
  } catch {
    ok = false;
  }
  if (!ok) return reject("BAD_SIGNATURE", "Signature does not match the meta-address spending key.");

  const request: VerifiedPaymentRequest = Object.freeze({
    ...fields,
    signature,
    schemeId: REQUEST_SCHEME_IDS[fields.scheme],
    schemeRegistered: suite ? suite.registered : true,
    deployment: chain.config,
    verifiedAt: now
  });
  verifiedRequests.add(request);
  return { ok: true, request };
}

export function isVerifiedPaymentRequest(value: unknown): value is VerifiedPaymentRequest {
  return typeof value === "object" && value !== null && verifiedRequests.has(value);
}

/** Re-serialize a verified request so it can be forwarded. */
export function verifiedRequestToText(request: VerifiedPaymentRequest): string {
  return serializePaymentRequest(request);
}

export interface RequestPaymentAddress {
  readonly requestId: string;
  readonly scheme: RequestScheme;
  readonly schemeId: number;
  readonly chainId: number;
  readonly asset: string;
  readonly decimals: number;
  readonly amount: string;
  readonly stealthAddress: string;
  readonly ephemeralPubKey: string;
  readonly viewTag: number;
  readonly viewTagHex: string;
  readonly deployment: DeploymentConfig;
}

export interface DeriveRequestAddressOptions {
  readonly now?: number;
  /** ERC-5564 only: fixed ephemeral key for tests. */
  readonly ephemeralPrivKey?: Uint8Array;
  /** Hybrid only: fixed randomness for tests. */
  readonly testing?: HybridTestRandomness;
}

/**
 * Derive a fresh payment address from a verified request. Re-checks expiry and the chain and
 * deployment config right before deriving, so a request that expired after verification, or an
 * object that did not come from `verifyPaymentRequest`, never yields an address. Zero I/O.
 */
export function derivePaymentRequestAddress(
  request: VerifiedPaymentRequest,
  options: DeriveRequestAddressOptions = {}
): RequestPaymentAddress {
  if (!isVerifiedPaymentRequest(request)) throw new Error("Request was not produced by verifyPaymentRequest.");
  const now = options.now ?? nowSeconds();
  if (now >= request.expiry) throw new Error("Request has expired.");
  const deployment = assertVerifiedDeploymentConfig(request.chainId);
  const suite = suiteOf(request.scheme);
  const common = {
    requestId: request.id, scheme: request.scheme, chainId: request.chainId, asset: request.asset,
    decimals: request.decimals, amount: request.amount, deployment
  };
  if (!suite) {
    const d = deriveStealthAddress(request.metaAddress, options.ephemeralPrivKey);
    return { ...common, schemeId: d.schemeId === 1n ? 1 : Number(d.schemeId), stealthAddress: d.stealthAddress, ephemeralPubKey: d.ephemeralPubKey, viewTag: d.viewTag, viewTagHex: d.viewTagHex };
  }
  const d = deriveHybridStealthAddress(hexToBytes(request.metaAddress.slice("st:eth:".length)), suite, options.testing);
  return { ...common, schemeId: d.schemeId, stealthAddress: d.stealthAddress, ephemeralPubKey: d.ephemeralPubKey, viewTag: d.viewTag, viewTagHex: d.viewTagHex };
}

export const MAX_REQUEST_FILE_BYTES = MAX_REQUEST_TEXT_LENGTH;

export interface RequestFileLike {
  readonly name?: string;
  readonly size: number;
  text(): Promise<string>;
}

/** Read a request file. Size is checked before reading. Returns text for {@link verifyPaymentRequest}. */
export async function readRequestFile(file: RequestFileLike): Promise<{ ok: true; text: string } | { ok: false; code: RequestRejectCode; reason: string }> {
  if (!Number.isFinite(file.size) || file.size <= 0) return { ok: false, code: "MALFORMED", reason: "File is empty." };
  if (file.size > MAX_REQUEST_FILE_BYTES) return { ok: false, code: "TOO_LARGE", reason: `File is larger than ${MAX_REQUEST_FILE_BYTES} bytes.` };
  try {
    return { ok: true, text: await file.text() };
  } catch {
    return { ok: false, code: "MALFORMED", reason: "File could not be read." };
  }
}
