import * as secp from "@noble/secp256k1";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";
import { keccak_256 } from "@noble/hashes/sha3";
import {
  bytesToHex,
  hexToBytes,
  publicKeyToAddress,
  toChecksumAddress
} from "../../widget/src/stealth.js";

// Configure synchronous RFC 6979 HMAC-SHA256 for @noble/secp256k1
secp.etc.hmacSha256Sync = (k, ...m) => hmac(sha256, k, secp.etc.concatBytes(...m));

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const EIP712_DOMAIN_TYPEHASH = keccak_256(
  textEncoder.encode(
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
  )
);
export const DOMAIN_NAME_HASH = keccak_256(textEncoder.encode("StealthOffchainResolver"));
export const DOMAIN_VERSION_HASH = keccak_256(textEncoder.encode("1"));
export const STEALTH_RESOLUTION_TYPEHASH = keccak_256(
  textEncoder.encode(
    "StealthResolution(address resolver,bytes32 requestHash,uint64 expires,bytes32 resultHash)"
  )
);

export const RESOLVE_SELECTOR = bytesToHex(
  keccak_256(textEncoder.encode("resolve(bytes,bytes)")).subarray(0, 4)
);
export const RESOLVE_WITH_PROOF_SELECTOR = bytesToHex(
  keccak_256(textEncoder.encode("resolveWithProof(bytes,bytes)")).subarray(0, 4)
);
export const TEXT_SELECTOR = bytesToHex(
  keccak_256(textEncoder.encode("text(bytes32,string)")).subarray(0, 4)
);

function padWord32(bytes: Uint8Array): Uint8Array {
  if (bytes.length > 32) throw new Error("Value exceeds 32 bytes.");
  const out = new Uint8Array(32);
  out.set(bytes, 32 - bytes.length);
  return out;
}

function uint256ToWord(value: bigint): Uint8Array {
  if (value < 0n) throw new Error("uint256 cannot be negative.");
  const out = new Uint8Array(32);
  let v = value;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function wordToUint256(word: Uint8Array): bigint {
  let acc = 0n;
  for (let i = 0; i < 32; i++) {
    acc = (acc << 8n) | BigInt(word[i]);
  }
  return acc;
}

function addressToWord(address: string): Uint8Array {
  return padWord32(hexToBytes(address));
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function padRight32(bytes: Uint8Array): Uint8Array {
  const rem = bytes.length % 32;
  if (rem === 0) return bytes;
  const out = new Uint8Array(bytes.length + (32 - rem));
  out.set(bytes);
  return out;
}

export function abiEncodeBytes(bytes: Uint8Array): Uint8Array {
  return concatBytes(uint256ToWord(32n), uint256ToWord(BigInt(bytes.length)), padRight32(bytes));
}

export function abiEncodeString(value: string): Uint8Array {
  return abiEncodeBytes(textEncoder.encode(value));
}

export function abiDecodeString(encoded: Uint8Array): string {
  if (encoded.length < 64) throw new Error("ABI string payload too short.");
  const offset = Number(wordToUint256(encoded.subarray(0, 32)));
  const len = Number(wordToUint256(encoded.subarray(offset, offset + 32)));
  const data = encoded.subarray(offset + 32, offset + 32 + len);
  return textDecoder.decode(data);
}

export function dnsEncodeName(ensName: string): Uint8Array {
  const trimmed = ensName.trim().toLowerCase().replace(/\.$/, "");
  if (!trimmed) return new Uint8Array([0]);
  const labels = trimmed.split(".");
  const chunks: Uint8Array[] = [];
  for (const label of labels) {
    const labelBytes = textEncoder.encode(label);
    if (labelBytes.length === 0 || labelBytes.length > 63) {
      throw new Error(`Invalid DNS label in ENS name: ${ensName}`);
    }
    chunks.push(new Uint8Array([labelBytes.length]), labelBytes);
  }
  chunks.push(new Uint8Array([0]));
  return concatBytes(...chunks);
}

export function dnsDecodeName(dnsBytes: Uint8Array): string {
  const labels: string[] = [];
  let i = 0;
  while (i < dnsBytes.length) {
    const len = dnsBytes[i];
    if (len === 0) break;
    i += 1;
    if (i + len > dnsBytes.length) {
      throw new Error("Truncated DNS-encoded ENS name.");
    }
    labels.push(textDecoder.decode(dnsBytes.subarray(i, i + len)));
    i += len;
  }
  return labels.join(".");
}

export function encodeResolveCallData(ensName: string, innerData: Uint8Array): string {
  const nameBytes = dnsEncodeName(ensName);
  const nameTail = concatBytes(uint256ToWord(BigInt(nameBytes.length)), padRight32(nameBytes));
  const dataTail = concatBytes(uint256ToWord(BigInt(innerData.length)), padRight32(innerData));
  const headSize = 64n;
  const body = concatBytes(
    uint256ToWord(headSize),
    uint256ToWord(headSize + BigInt(nameTail.length)),
    nameTail,
    dataTail
  );
  return RESOLVE_SELECTOR + bytesToHex(body).slice(2);
}

export function decodeResolveCallData(callDataHex: string): { ensName: string; innerData: Uint8Array } {
  const raw = hexToBytes(callDataHex);
  if (raw.length < 4 + 64) {
    throw new Error("resolve() callData too short.");
  }
  const sel = bytesToHex(raw.subarray(0, 4));
  if (sel.toLowerCase() !== RESOLVE_SELECTOR.toLowerCase()) {
    throw new Error(`Unexpected selector: ${sel}`);
  }
  const body = raw.subarray(4);
  const nameOffset = Number(wordToUint256(body.subarray(0, 32)));
  const dataOffset = Number(wordToUint256(body.subarray(32, 64)));
  const nameLen = Number(wordToUint256(body.subarray(nameOffset, nameOffset + 32)));
  const dataLen = Number(wordToUint256(body.subarray(dataOffset, dataOffset + 32)));
  const nameBytes = body.subarray(nameOffset + 32, nameOffset + 32 + nameLen);
  const innerData = body.subarray(dataOffset + 32, dataOffset + 32 + dataLen);
  return {
    ensName: dnsDecodeName(nameBytes),
    innerData
  };
}

export function computeDomainSeparator(chainId: number, resolverAddress: string): Uint8Array {
  return keccak_256(
    concatBytes(
      EIP712_DOMAIN_TYPEHASH,
      DOMAIN_NAME_HASH,
      DOMAIN_VERSION_HASH,
      uint256ToWord(BigInt(chainId)),
      addressToWord(resolverAddress)
    )
  );
}

export function computeResolutionDigest(params: {
  chainId: number;
  resolverAddress: string;
  extraData: Uint8Array;
  expires: bigint;
  result: Uint8Array;
}): Uint8Array {
  const requestHash = keccak_256(params.extraData);
  const resultHash = keccak_256(params.result);
  const structHash = keccak_256(
    concatBytes(
      STEALTH_RESOLUTION_TYPEHASH,
      addressToWord(params.resolverAddress),
      requestHash,
      uint256ToWord(params.expires),
      resultHash
    )
  );
  const domainSep = computeDomainSeparator(params.chainId, params.resolverAddress);
  return keccak_256(concatBytes(new Uint8Array([0x19, 0x01]), domainSep, structHash));
}

export function signDigestEip712(digest: Uint8Array, privateKey: Uint8Array): Uint8Array {
  const sig = secp.sign(digest, privateKey, { lowS: true });
  const compact = sig.toCompactRawBytes(); // 64 bytes: r (32) || s (32)
  const v = 27 + sig.recovery;
  const out = new Uint8Array(65);
  out.set(compact, 0);
  out[64] = v;
  return out;
}

export function recoverSignerFromDigest(digest: Uint8Array, signature: Uint8Array): string {
  if (signature.length !== 65) {
    throw new Error("Invalid signature length: expected 65 bytes.");
  }
  const v = signature[64];
  if (v !== 27 && v !== 28) {
    throw new Error("Invalid signature v value: expected 27 or 28.");
  }
  const sig = secp.Signature.fromCompact(signature.subarray(0, 64)).addRecoveryBit(v - 27);
  if (sig.hasHighS()) {
    throw new Error("High-s malleable signature rejected.");
  }
  const pubPoint = sig.recoverPublicKey(digest);
  return publicKeyToAddress(pubPoint.toRawBytes(false));
}

export function abiEncodeGatewayResponse(
  result: Uint8Array,
  expires: bigint,
  signature: Uint8Array
): string {
  const resultTail = concatBytes(uint256ToWord(BigInt(result.length)), padRight32(result));
  const sigTail = concatBytes(uint256ToWord(BigInt(signature.length)), padRight32(signature));
  const headSize = 96n; // 3 words: offset(result), expires, offset(signature)
  const body = concatBytes(
    uint256ToWord(headSize),
    uint256ToWord(expires),
    uint256ToWord(headSize + BigInt(resultTail.length)),
    resultTail,
    sigTail
  );
  return bytesToHex(body);
}

const UINT64_MAX = (1n << 64n) - 1n;

function readWordAsSafeInt(body: Uint8Array, at: number, what: string): number {
  if (at < 0 || at + 32 > body.length) {
    throw new Error(`Gateway response ${what} is out of bounds.`);
  }
  const v = wordToUint256(body.subarray(at, at + 32));
  if (v > BigInt(body.length)) {
    throw new Error(`Gateway response ${what} is out of bounds.`);
  }
  return Number(v);
}

function readDynamicBytes(body: Uint8Array, offset: number, what: string): Uint8Array {
  const len = readWordAsSafeInt(body, offset, `${what} length`);
  const start = offset + 32;
  if (start + len > body.length) {
    throw new Error(`Gateway response ${what} is truncated.`);
  }
  return body.subarray(start, start + len);
}

export function abiDecodeGatewayResponse(responseHex: string): {
  result: Uint8Array;
  expires: bigint;
  signature: Uint8Array;
} {
  const body = hexToBytes(responseHex);
  if (body.length < 96) {
    throw new Error("Gateway response payload too short.");
  }
  const resultOffset = readWordAsSafeInt(body, 0, "result offset");
  const expires = wordToUint256(body.subarray(32, 64));
  if (expires > UINT64_MAX) {
    throw new Error("Gateway response expiry exceeds uint64.");
  }
  const sigOffset = readWordAsSafeInt(body, 64, "signature offset");
  const result = readDynamicBytes(body, resultOffset, "result");
  const signature = readDynamicBytes(body, sigOffset, "signature");
  return { result, expires, signature };
}

export function verifyGatewayResponse(params: {
  chainId: number;
  resolverAddress: string;
  extraDataHex: string;
  responseHex: string;
  authorizedSigners: readonly string[];
  nowSeconds?: number;
  /** When set, a response valid for longer than this many seconds from now is refused. */
  maxValiditySeconds?: number;
}): { metaAddress: string; expires: bigint; signer: string } {
  const { result, expires, signature } = abiDecodeGatewayResponse(params.responseHex);
  const now = BigInt(params.nowSeconds ?? Math.floor(Date.now() / 1000));
  if (now > expires) {
    throw new Error(`Gateway signature expired at ${expires.toString()} (now=${now.toString()}).`);
  }
  if (params.maxValiditySeconds !== undefined && expires - now > BigInt(params.maxValiditySeconds)) {
    throw new Error(
      `Gateway response validity exceeds the allowed ${params.maxValiditySeconds} seconds.`
    );
  }
  const digest = computeResolutionDigest({
    chainId: params.chainId,
    resolverAddress: params.resolverAddress,
    extraData: hexToBytes(params.extraDataHex),
    expires,
    result
  });
  const recovered = recoverSignerFromDigest(digest, signature);
  const allowed = new Set(params.authorizedSigners.map((a) => toChecksumAddress(a)));
  if (!allowed.has(recovered)) {
    throw new Error(`Unauthorized gateway signer: ${recovered}`);
  }
  const metaAddress = abiDecodeString(result);
  return { metaAddress, expires, signer: recovered };
}
