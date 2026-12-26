import * as secp from "@noble/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { assertVerifiedDeploymentConfig, type DeploymentConfig } from "./config.js";

export const ERC5564_SCHEME_ID_SECP256K1 = 1n;

export interface ParsedStealthMetaAddress {
  readonly prefix: "st:eth";
  readonly spendingPubKey: Uint8Array;
  readonly viewingPubKey: Uint8Array;
  readonly raw: string;
}

export interface DerivedStealthAddress {
  readonly schemeId: bigint;
  readonly stealthAddress: string;
  readonly ephemeralPubKey: string;
  readonly viewTag: number;
  readonly viewTagHex: string;
}

export interface VerifiedDerivedStealthAddress extends DerivedStealthAddress {
  readonly chainId: number;
  readonly deployment: DeploymentConfig;
}

const META_ADDRESS_RE = /^st:eth:0x([0-9a-fA-F]{132})$/;

export function bytesToHex(bytes: Uint8Array): string {
  let out = "0x";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string.");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function toChecksumAddress(addressHex: string): string {
  const lower = addressHex.toLowerCase().replace(/^0x/, "");
  if (lower.length !== 40 || !/^[0-9a-f]{40}$/.test(lower)) {
    throw new Error("Invalid 20-byte address.");
  }
  const hashBytes = keccak_256(new TextEncoder().encode(lower));
  let hashHex = "";
  for (let i = 0; i < hashBytes.length; i++) {
    hashHex += hashBytes[i].toString(16).padStart(2, "0");
  }
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    out += parseInt(hashHex[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

export function publicKeyToAddress(uncompressedPubKey: Uint8Array): string {
  if (uncompressedPubKey.length !== 65 || uncompressedPubKey[0] !== 0x04) {
    throw new Error("Expected 65-byte uncompressed secp256k1 public key.");
  }
  const hash = keccak_256(uncompressedPubKey.subarray(1));
  const addrBytes = hash.subarray(12);
  return toChecksumAddress(bytesToHex(addrBytes));
}

export function generateStealthMetaAddress(
  spendingPrivKey: Uint8Array,
  viewingPrivKey: Uint8Array
): string {
  const spendPub = secp.getPublicKey(spendingPrivKey, true);
  const viewPub = secp.getPublicKey(viewingPrivKey, true);
  return `st:eth:0x${bytesToHex(spendPub).slice(2)}${bytesToHex(viewPub).slice(2)}`;
}

export function parseStealthMetaAddress(metaAddress: string): ParsedStealthMetaAddress {
  const match = META_ADDRESS_RE.exec(metaAddress.trim());
  if (!match) {
    throw new Error("Invalid ERC-5564 stealth meta-address format. Expected st:eth:0x<132 hex chars>.");
  }
  const payload = hexToBytes(match[1]);
  const spendingPubKey = payload.subarray(0, 33);
  const viewingPubKey = payload.subarray(33, 66);
  // Validate both points lie on secp256k1
  secp.ProjectivePoint.fromHex(spendingPubKey);
  secp.ProjectivePoint.fromHex(viewingPubKey);
  return {
    prefix: "st:eth",
    spendingPubKey,
    viewingPubKey,
    raw: metaAddress.trim()
  };
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (let i = 0; i < bytes.length; i++) {
    acc = (acc << 8n) | BigInt(bytes[i]);
  }
  return acc;
}

function bigIntToBytes32(value: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let v = value;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/**
 * Pure offline ERC-5564 stealth address derivation (schemeId = 1, secp256k1).
 * Performs zero network calls, zero storage reads/writes, and zero clipboard access.
 */
export function deriveStealthAddress(
  metaAddress: string,
  ephemeralPrivKey?: Uint8Array
): DerivedStealthAddress {
  const parsed = parseStealthMetaAddress(metaAddress);
  const ephPriv = ephemeralPrivKey ?? secp.utils.randomPrivateKey();
  if (ephPriv.length !== 32) {
    throw new Error("Ephemeral private key must be 32 bytes.");
  }
  const ephPub = secp.getPublicKey(ephPriv, true);
  // Shared secret point S = ephPriv * P_view (compressed 33 bytes)
  const sharedSecretCompressed = secp.getSharedSecret(ephPriv, parsed.viewingPubKey, true);
  const sharedHash = keccak_256(sharedSecretCompressed);
  const viewTag = sharedHash[0];
  const scalar = bytesToBigInt(sharedHash) % secp.CURVE.n;
  if (scalar === 0n) {
    throw new Error("Degenerate shared secret scalar.");
  }
  const spendPoint = secp.ProjectivePoint.fromHex(parsed.spendingPubKey);
  const tweakPoint = secp.ProjectivePoint.BASE.multiply(scalar);
  const stealthPoint = spendPoint.add(tweakPoint);
  const stealthAddress = publicKeyToAddress(stealthPoint.toRawBytes(false));

  return {
    schemeId: ERC5564_SCHEME_ID_SECP256K1,
    stealthAddress,
    ephemeralPubKey: bytesToHex(ephPub),
    viewTag,
    viewTagHex: "0x" + viewTag.toString(16).padStart(2, "0")
  };
}

/**
 * Enforces chain and deployment config verification before deriving or returning
 * a stealth receive address for display.
 */
export function deriveVerifiedStealthAddress(
  metaAddress: string,
  chainId: number,
  options?: {
    ephemeralPrivKey?: Uint8Array;
    override?: Partial<Pick<DeploymentConfig, "erc5564Announcer" | "erc6538Registry">>;
  }
): VerifiedDerivedStealthAddress {
  const deployment = assertVerifiedDeploymentConfig(chainId, options?.override);
  const derived = deriveStealthAddress(metaAddress, options?.ephemeralPrivKey);
  return {
    ...derived,
    chainId,
    deployment
  };
}

export function checkStealthAnnouncement(params: {
  stealthAddress: string;
  ephemeralPubKey: string;
  viewTag: number;
  viewingPrivKey: Uint8Array;
  spendingPubKey: Uint8Array;
}): boolean {
  const ephPubBytes = hexToBytes(params.ephemeralPubKey);
  const sharedSecretCompressed = secp.getSharedSecret(params.viewingPrivKey, ephPubBytes, true);
  const sharedHash = keccak_256(sharedSecretCompressed);
  if (sharedHash[0] !== params.viewTag) {
    return false;
  }
  const scalar = bytesToBigInt(sharedHash) % secp.CURVE.n;
  if (scalar === 0n) {
    return false;
  }
  const spendPoint = secp.ProjectivePoint.fromHex(params.spendingPubKey);
  const stealthPoint = spendPoint.add(secp.ProjectivePoint.BASE.multiply(scalar));
  const candidate = publicKeyToAddress(stealthPoint.toRawBytes(false));
  return candidate.toLowerCase() === params.stealthAddress.toLowerCase();
}

export function computeStealthPrivateKey(params: {
  spendingPrivKey: Uint8Array;
  viewingPrivKey: Uint8Array;
  ephemeralPubKey: string;
}): Uint8Array {
  const ephPubBytes = hexToBytes(params.ephemeralPubKey);
  const sharedSecretCompressed = secp.getSharedSecret(params.viewingPrivKey, ephPubBytes, true);
  const sharedHash = keccak_256(sharedSecretCompressed);
  const scalar = bytesToBigInt(sharedHash) % secp.CURVE.n;
  const spendScalar = bytesToBigInt(params.spendingPrivKey);
  const stealthPriv = (spendScalar + scalar) % secp.CURVE.n;
  if (stealthPriv === 0n) {
    throw new Error("Degenerate stealth private key.");
  }
  return bigIntToBytes32(stealthPriv);
}
