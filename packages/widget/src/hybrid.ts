import * as secp from "@noble/secp256k1";
import { sha256 } from "@noble/hashes/sha256";
import { sha3_256 } from "@noble/hashes/sha3";
import { randomBytes } from "@noble/hashes/utils";
import { ml_kem1024, ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { bytesToHex, hexToBytes, publicKeyToAddress } from "./stealth.js";

/**
 * Hybrid secp256k1 + ML-KEM stealth derivation for ERC-8441 style meta-addresses.
 *
 * ML-KEM-768 is ERC-8441 schemeId 3. ML-KEM-1024 has NO registered schemeId; the id below is the
 * experimental one used by the erc8441-ts reference tests and must be treated as provisional.
 * Everything here is pure and offline: no fetch, no storage, no clipboard, no sockets.
 */

export type HybridSuiteName = "mlkem768" | "mlkem1024";

export interface HybridSuite {
  readonly name: HybridSuiteName;
  readonly kemName: "ML-KEM-768" | "ML-KEM-1024";
  readonly schemeId: number;
  /** false when the schemeId is not registered by ERC-8441 (ML-KEM-1024). */
  readonly registered: boolean;
  readonly keygenName: string;
  readonly combinerDomain: string;
  readonly ekLength: number;
  readonly ctLength: number;
  readonly metaAddressLength: number;
  readonly ephemeralPubKeyLength: number;
  readonly keygenSeedLength: number;
  readonly trackingKeyLength: number;
}

const POINT = 33;
const SCALAR = 32;
const KEM_SEED = 64;
const DS_OFFSET = "pq-stealth/offset/v1";
const DS_VIEW_TAG = "pq-stealth/view-tag/v1";
const enc = new TextEncoder();

function suite(
  name: HybridSuiteName,
  kemName: HybridSuite["kemName"],
  schemeId: number,
  registered: boolean,
  keygenName: string,
  combinerDomain: string,
  ekLength: number,
  ctLength: number
): HybridSuite {
  return Object.freeze({
    name,
    kemName,
    schemeId,
    registered,
    keygenName,
    combinerDomain,
    ekLength,
    ctLength,
    metaAddressLength: 2 * POINT + ekLength,
    ephemeralPubKeyLength: POINT + ctLength,
    keygenSeedLength: 2 * SCALAR + KEM_SEED,
    trackingKeyLength: SCALAR + KEM_SEED
  });
}

export const SUITE_MLKEM768: HybridSuite = suite(
  "mlkem768", "ML-KEM-768", 3, true,
  "schemeId 3 (direct KEM, hybrid)", "pq-stealth/hybrid-payment/v1", 1184, 1088
);
export const SUITE_MLKEM1024: HybridSuite = suite(
  "mlkem1024", "ML-KEM-1024", 0xfff1, false,
  "experimental (direct KEM, hybrid, ML-KEM-1024)", "pq-stealth/hybrid-payment/v1/ML-KEM-1024", 1568, 1568
);

export const HYBRID_SUITES: Readonly<Record<HybridSuiteName, HybridSuite>> = Object.freeze({
  mlkem768: SUITE_MLKEM768,
  mlkem1024: SUITE_MLKEM1024
});

const Q = 3329;

/** FIPS 203 section 7.2 encapsulation key check: length and every 12-bit coefficient below q. */
export function isValidEncapsulationKey(ek: Uint8Array, s: HybridSuite): boolean {
  if (!(ek instanceof Uint8Array) || ek.length !== s.ekLength) return false;
  const polyBytes = s.ekLength - 32;
  for (let i = 0; i < polyBytes; i += 3) {
    const b0 = ek[i];
    const b1 = ek[i + 1];
    const b2 = ek[i + 2];
    if ((b0 | ((b1 & 0x0f) << 8)) >= Q || ((b1 >> 4) | (b2 << 4)) >= Q) return false;
  }
  return true;
}

function kemOf(s: HybridSuite) {
  return s.name === "mlkem768" ? ml_kem768 : ml_kem1024;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function bytesToBigInt(b: Uint8Array): bigint {
  let acc = 0n;
  for (const x of b) acc = (acc << 8n) | BigInt(x);
  return acc;
}

function bigIntTo32(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let t = v;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(t & 0xffn);
    t >>= 8n;
  }
  return out;
}

function isValidScalar(b: Uint8Array): boolean {
  if (b.length !== SCALAR) return false;
  const v = bytesToBigInt(b);
  return v > 0n && v < secp.CURVE.n;
}

function isCompressedPoint(b: Uint8Array): boolean {
  if (b.length !== POINT || (b[0] !== 2 && b[0] !== 3)) return false;
  try {
    secp.ProjectivePoint.fromHex(b);
    return true;
  } catch {
    return false;
  }
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export interface HybridMetaAddress {
  readonly suite: HybridSuite;
  readonly spendingPubKey: Uint8Array;
  readonly viewingPubKey: Uint8Array;
  readonly encapsulationKey: Uint8Array;
}

/** Decode and validate raw meta-address bytes: length, both points on the curve, FIPS 203 ek check. */
export function decodeHybridMetaAddress(bytes: Uint8Array, s: HybridSuite): HybridMetaAddress {
  if (!(bytes instanceof Uint8Array) || bytes.length !== s.metaAddressLength) {
    throw new Error(`A ${s.kemName} meta-address is ${s.metaAddressLength} bytes.`);
  }
  const spendingPubKey = bytes.slice(0, POINT);
  const viewingPubKey = bytes.slice(POINT, 2 * POINT);
  const encapsulationKey = bytes.slice(2 * POINT);
  if (!isCompressedPoint(spendingPubKey)) throw new Error("Spending public key is not a compressed secp256k1 point.");
  if (!isCompressedPoint(viewingPubKey)) throw new Error("Viewing public key is not a compressed secp256k1 point.");
  if (!isValidEncapsulationKey(encapsulationKey, s)) throw new Error(`Encapsulation key fails the ${s.kemName} FIPS 203 check.`);
  return { suite: s, spendingPubKey, viewingPubKey, encapsulationKey };
}

/** `st:eth:0x` text form for a hybrid meta-address. */
export function hybridMetaAddressToUri(meta: Uint8Array): string {
  return `st:eth:${bytesToHex(meta)}`;
}

export interface HybridKeys {
  readonly suite: HybridSuite;
  readonly metaAddress: Uint8Array;
  /** spending_sk, 32 bytes. Never leaves the owner. */
  readonly spendingKey: Uint8Array;
  /** viewing_ec(32) || d(32) || z(32). */
  readonly trackingKey: Uint8Array;
}

/** Deterministic key generation from `spending_seed(32) || viewing_ec_seed(32) || d(32) || z(32)`. */
export function generateHybridKeys(seed: Uint8Array, s: HybridSuite): HybridKeys {
  if (!(seed instanceof Uint8Array) || seed.length !== s.keygenSeedLength) {
    throw new Error(`Keygen seed must be ${s.keygenSeedLength} bytes.`);
  }
  const spendingSeed = seed.slice(0, SCALAR);
  const viewingSeed = seed.slice(SCALAR, 2 * SCALAR);
  const kemSeed = seed.slice(2 * SCALAR);
  if (!isValidScalar(spendingSeed) || !isValidScalar(viewingSeed)) {
    throw new Error("Spending and viewing seeds must be valid secp256k1 scalars.");
  }
  if (equal(spendingSeed, viewingSeed) || equal(spendingSeed, kemSeed.slice(0, 32)) || equal(spendingSeed, kemSeed.slice(32))) {
    throw new Error("Spending seed must differ from the viewing seed, d and z.");
  }
  const { publicKey } = kemOf(s).keygen(kemSeed);
  const metaAddress = concat(secp.getPublicKey(spendingSeed, true), secp.getPublicKey(viewingSeed, true), publicKey);
  return { suite: s, metaAddress, spendingKey: spendingSeed, trackingKey: concat(viewingSeed, kemSeed) };
}

export function combineSharedSecret(
  s: HybridSuite,
  p: { ssEc: Uint8Array; ssPq: Uint8Array; epk: Uint8Array; ct: Uint8Array; viewingPubKey: Uint8Array; encapsulationKey: Uint8Array }
): Uint8Array {
  return sha3_256(concat(enc.encode(s.combinerDomain), p.ssEc, p.ssPq, p.epk, p.ct, p.viewingPubKey, p.encapsulationKey));
}

/** H(ss) per ERC-8441 section 1: null when outside 1..n-1 (never reduced). */
function offsetFromSecret(ss: Uint8Array): bigint | null {
  const v = bytesToBigInt(sha256(concat(enc.encode(DS_OFFSET), ss)));
  return v > 0n && v < secp.CURVE.n ? v : null;
}

function viewTagOf(ss: Uint8Array): number {
  return sha256(concat(enc.encode(DS_VIEW_TAG), ss))[0];
}

function addressFromOffset(spendingPubKey: Uint8Array, offset: bigint): string | null {
  const point = secp.ProjectivePoint.fromHex(spendingPubKey).add(secp.ProjectivePoint.BASE.multiply(offset));
  return point.equals(secp.ProjectivePoint.ZERO) ? null : publicKeyToAddress(point.toRawBytes(false));
}

export interface HybridDerivedAddress {
  readonly schemeId: number;
  readonly stealthAddress: string;
  /** epk(33) || ct, hex. */
  readonly ephemeralPubKey: string;
  readonly viewTag: number;
  readonly viewTagHex: string;
}

export interface HybridTestRandomness {
  readonly ephemeralSecretKey: Uint8Array;
  readonly encapsulationRandomness: Uint8Array;
}

/**
 * Sender side. Fresh randomness per call unless `testing` is passed. Pure: zero I/O.
 * `metaBytes` must already have passed {@link decodeHybridMetaAddress} rules (re-checked here).
 */
export function deriveHybridStealthAddress(
  metaBytes: Uint8Array,
  s: HybridSuite,
  testing?: HybridTestRandomness
): HybridDerivedAddress {
  const meta = decodeHybridMetaAddress(metaBytes, s);
  const once = (esk: Uint8Array, m: Uint8Array | undefined): HybridDerivedAddress | null => {
    const epk = secp.getPublicKey(esk, true);
    const { cipherText, sharedSecret } = kemOf(s).encapsulate(meta.encapsulationKey, m);
    const ssEc = secp.getSharedSecret(esk, meta.viewingPubKey, true).slice(1);
    const ss = combineSharedSecret(s, {
      ssEc, ssPq: sharedSecret, epk, ct: cipherText, viewingPubKey: meta.viewingPubKey, encapsulationKey: meta.encapsulationKey
    });
    const offset = offsetFromSecret(ss);
    if (offset === null) return null;
    const stealthAddress = addressFromOffset(meta.spendingPubKey, offset);
    if (stealthAddress === null) return null;
    const viewTag = viewTagOf(ss);
    return {
      schemeId: s.schemeId,
      stealthAddress,
      ephemeralPubKey: bytesToHex(concat(epk, cipherText)),
      viewTag,
      viewTagHex: "0x" + viewTag.toString(16).padStart(2, "0")
    };
  };
  if (testing) {
    if (!isValidScalar(testing.ephemeralSecretKey)) throw new Error("Ephemeral secret key is not a valid scalar.");
    if (testing.encapsulationRandomness.length !== 32) throw new Error("Encapsulation randomness must be 32 bytes.");
    const fixed = once(testing.ephemeralSecretKey, testing.encapsulationRandomness);
    if (!fixed) throw new Error("H(ss) failed its range check for the supplied randomness.");
    return fixed;
  }
  for (let draw = 0; draw < 8; draw++) {
    let esk = randomBytes(32);
    for (let i = 0; i < 64 && !isValidScalar(esk); i++) esk = randomBytes(32);
    if (!isValidScalar(esk)) throw new Error("No valid ephemeral scalar drawn.");
    const out = once(esk, undefined);
    if (out) return out;
  }
  throw new Error("No usable randomness after repeated draws.");
}

function recoverSharedSecret(
  s: HybridSuite,
  trackingKey: Uint8Array,
  meta: HybridMetaAddress,
  ephemeralPubKey: string
): Uint8Array | null {
  if (trackingKey.length !== s.trackingKeyLength) return null;
  let eph: Uint8Array;
  try {
    eph = hexToBytes(ephemeralPubKey);
  } catch {
    return null;
  }
  if (eph.length !== s.ephemeralPubKeyLength) return null;
  const epk = eph.slice(0, POINT);
  const ct = eph.slice(POINT);
  if (!isCompressedPoint(epk)) return null;
  const viewingKey = trackingKey.slice(0, SCALAR);
  const kemSeed = trackingKey.slice(SCALAR);
  if (!isValidScalar(viewingKey)) return null;
  const { secretKey } = kemOf(s).keygen(kemSeed);
  const ssPq = kemOf(s).decapsulate(ct, secretKey);
  const ssEc = secp.getSharedSecret(viewingKey, epk, true).slice(1);
  return combineSharedSecret(s, {
    ssEc, ssPq, epk, ct, viewingPubKey: meta.viewingPubKey, encapsulationKey: meta.encapsulationKey
  });
}

/** Receiver side: does this announcement pay a stealth address owned by `metaBytes`/`trackingKey`? */
export function checkHybridAnnouncement(p: {
  suite: HybridSuite;
  metaAddress: Uint8Array;
  trackingKey: Uint8Array;
  stealthAddress: string;
  ephemeralPubKey: string;
  viewTag: number;
}): boolean {
  let meta: HybridMetaAddress;
  try {
    meta = decodeHybridMetaAddress(p.metaAddress, p.suite);
  } catch {
    return false;
  }
  const ss = recoverSharedSecret(p.suite, p.trackingKey, meta, p.ephemeralPubKey);
  if (!ss || viewTagOf(ss) !== p.viewTag) return false;
  const offset = offsetFromSecret(ss);
  if (offset === null) return false;
  const candidate = addressFromOffset(meta.spendingPubKey, offset);
  return candidate !== null && candidate.toLowerCase() === p.stealthAddress.toLowerCase();
}

/** stealth_sk = (spending_sk + H(ss)) mod n. Throws when the announcement does not belong to the keys. */
export function computeHybridStealthPrivateKey(p: {
  suite: HybridSuite;
  metaAddress: Uint8Array;
  spendingKey: Uint8Array;
  trackingKey: Uint8Array;
  ephemeralPubKey: string;
}): Uint8Array {
  const meta = decodeHybridMetaAddress(p.metaAddress, p.suite);
  const ss = recoverSharedSecret(p.suite, p.trackingKey, meta, p.ephemeralPubKey);
  if (!ss) throw new Error("Announcement is malformed for this suite.");
  const offset = offsetFromSecret(ss);
  if (offset === null) throw new Error("H(ss) failed its range check.");
  const key = (bytesToBigInt(p.spendingKey) + offset) % secp.CURVE.n;
  if (key === 0n) throw new Error("Degenerate stealth private key.");
  return bigIntTo32(key);
}
