import { keccak_256 } from "@noble/hashes/sha3";
import { assertVerifiedDeploymentConfig } from "./config.js";
import type { JsonRpcProvider } from "./rpc.js";
import { bytesToHex, hexToBytes } from "./stealth.js";

export interface CallItem {
  readonly to: string;
  readonly value?: string;
  readonly data?: string;
}

export interface StealthPaymentBundleParams {
  readonly chainId: number;
  readonly from: string;
  readonly stealthAddress: string;
  readonly ephemeralPubKey: string;
  readonly viewTag: number;
  readonly schemeId?: bigint;
  readonly amountWei: bigint;
  readonly tokenAddress?: string;
  readonly extraMetadata?: Uint8Array;
  readonly pollIntervalMs?: number;
  readonly maxPolls?: number;
}

export interface StealthPaymentSubmissionResult {
  readonly mode: "eip5792" | "sequential_fallback";
  readonly batchId?: string;
  readonly txHashes: readonly string[];
  readonly calls: readonly CallItem[];
}

function selectorOf(signature: string): string {
  const hash = keccak_256(new TextEncoder().encode(signature));
  return bytesToHex(hash.subarray(0, 4));
}

function padHex32(hexNoPrefix: string): string {
  return hexNoPrefix.toLowerCase().padStart(64, "0");
}

function encodeUint256(value: bigint): string {
  if (value < 0n) throw new Error("uint256 cannot be negative.");
  return padHex32(value.toString(16));
}

function encodeAddress(addr: string): string {
  const clean = addr.toLowerCase().replace(/^0x/, "");
  if (clean.length !== 40 || !/^[0-9a-f]{40}$/.test(clean)) {
    throw new Error(`Invalid address: ${addr}`);
  }
  return padHex32(clean);
}

function encodeDynamicBytes(bytes: Uint8Array): string {
  const lenWord = encodeUint256(BigInt(bytes.length));
  const rawHex = bytesToHex(bytes).slice(2);
  const paddedLen = Math.ceil(rawHex.length / 64) * 64;
  return lenWord + rawHex.padEnd(paddedLen, "0");
}

/**
 * ABI-encodes ERC-5564 announce(uint256 schemeId, address stealthAddress, bytes ephemeralPubKey, bytes metadata).
 */
export function encodeErc5564AnnounceCalldata(params: {
  schemeId: bigint;
  stealthAddress: string;
  ephemeralPubKey: string;
  viewTag: number;
  extraMetadata?: Uint8Array;
}): string {
  const sel = selectorOf("announce(uint256,address,bytes,bytes)");
  const ephBytes = hexToBytes(params.ephemeralPubKey);
  const extra = params.extraMetadata ?? new Uint8Array(0);
  const metadata = new Uint8Array(1 + extra.length);
  metadata[0] = params.viewTag & 0xff;
  metadata.set(extra, 1);

  const headSize = 4 * 32; // 4 static head words = 128 bytes
  const encEph = encodeDynamicBytes(ephBytes);
  const encMeta = encodeDynamicBytes(metadata);
  const ephOffset = BigInt(headSize);
  const metaOffset = BigInt(headSize + encEph.length / 2);

  return (
    sel +
    encodeUint256(params.schemeId) +
    encodeAddress(params.stealthAddress) +
    encodeUint256(ephOffset) +
    encodeUint256(metaOffset) +
    encEph +
    encMeta
  );
}

/**
 * ABI-encodes ERC-20 transfer(address to, uint256 amount).
 */
export function encodeErc20TransferCalldata(to: string, amount: bigint): string {
  const sel = selectorOf("transfer(address,uint256)");
  return sel + encodeAddress(to) + encodeUint256(amount);
}

export function buildStealthPaymentCalls(params: StealthPaymentBundleParams): CallItem[] {
  const deployment = assertVerifiedDeploymentConfig(params.chainId);
  const schemeId = params.schemeId ?? 1n;

  const transferCall: CallItem = params.tokenAddress
    ? {
        to: params.tokenAddress,
        value: "0x0",
        data: encodeErc20TransferCalldata(params.stealthAddress, params.amountWei)
      }
    : {
        to: params.stealthAddress,
        value: "0x" + params.amountWei.toString(16),
        data: "0x"
      };

  const announceCall: CallItem = {
    to: deployment.erc5564Announcer,
    value: "0x0",
    data: encodeErc5564AnnounceCalldata({
      schemeId,
      stealthAddress: params.stealthAddress,
      ephemeralPubKey: params.ephemeralPubKey,
      viewTag: params.viewTag,
      extraMetadata: params.extraMetadata
    })
  };

  return [transferCall, announceCall];
}

export async function supportsEip5792AtomicBatch(
  provider: JsonRpcProvider,
  from: string,
  chainId: number
): Promise<boolean> {
  const chainHex = "0x" + chainId.toString(16);
  try {
    const caps = (await provider.request({
      method: "wallet_getCapabilities",
      params: [from, [chainHex]]
    })) as Record<string, Record<string, unknown>> | null | undefined;
    if (!caps || typeof caps !== "object") {
      return false;
    }
    const chainCaps = caps[chainHex] ?? caps[chainHex.toLowerCase()];
    if (!chainCaps || typeof chainCaps !== "object") {
      return false;
    }
    const atomic = chainCaps.atomic as { status?: string } | undefined;
    if (atomic && (atomic.status === "supported" || atomic.status === "ready")) {
      return true;
    }
    const atomicBatch = chainCaps.atomicBatch as { supported?: boolean } | undefined;
    if (atomicBatch?.supported === true) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function isUnsupportedRpcMethodError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const e = err as { code?: number; message?: string };
  if (e.code === -32601 || e.code === 4200) return true;
  const msg = (e.message ?? "").toLowerCase();
  return msg.includes("method not found") || msg.includes("unsupported") || msg.includes("wallet_sendcalls");
}

export function extractBatchId(raw: unknown): string {
  if (typeof raw === "string") return raw;
  if (raw && typeof raw === "object" && typeof (raw as { id?: unknown }).id === "string") {
    return (raw as { id: string }).id;
  }
  throw new Error("Unexpected wallet_sendCalls response shape.");
}

export async function pollCallsStatus(
  provider: JsonRpcProvider,
  batchId: string,
  pollIntervalMs: number,
  maxPolls: number
): Promise<string[]> {
  for (let i = 0; i < maxPolls; i++) {
    const status = (await provider.request({
      method: "wallet_getCallsStatus",
      params: [batchId]
    })) as {
      status?: string | number;
      receipts?: Array<{ transactionHash?: string }>;
    };
    const isConfirmed = status?.status === "CONFIRMED" || status?.status === 200;
    if (isConfirmed) {
      const hashes = (status.receipts ?? [])
        .map((r) => r.transactionHash)
        .filter((h): h is string => typeof h === "string" && h.startsWith("0x"));
      return hashes;
    }
    const isFailed =
      status?.status === "FAILED" ||
      (typeof status?.status === "number" && status.status >= 400);
    if (isFailed) {
      throw new Error(`EIP-5792 batch ${batchId} failed with status ${String(status.status)}.`);
    }
    if (pollIntervalMs > 0) {
      await new Promise((r) => setTimeout(r, pollIntervalMs));
    }
  }
  throw new Error(`Timed out waiting for EIP-5792 batch ${batchId}.`);
}

/**
 * Bundles ETH/ERC-20 transfer + ERC-5564 announce() into a single EIP-5792
 * wallet_sendCalls batch when supported, with automatic graceful fallback to
 * sequential eth_sendTransaction calls otherwise.
 */
export async function submitStealthPaymentWithEip5792(
  provider: JsonRpcProvider,
  params: StealthPaymentBundleParams
): Promise<StealthPaymentSubmissionResult> {
  const calls = buildStealthPaymentCalls(params);
  const chainHex = "0x" + params.chainId.toString(16);
  const hasEip5792 = await supportsEip5792AtomicBatch(provider, params.from, params.chainId);

  if (hasEip5792) {
    let batchId: string | undefined;
    try {
      const sendRes = await provider.request({
        method: "wallet_sendCalls",
        params: [
          {
            version: "2.0.0",
            chainId: chainHex,
            from: params.from,
            atomicRequired: false,
            calls
          }
        ]
      });
      batchId = extractBatchId(sendRes);
    } catch (err) {
      if (!isUnsupportedRpcMethodError(err)) {
        throw err;
      }
      // Only a refusal of wallet_sendCalls itself may fall through to sequential sends.
    }
    if (batchId !== undefined) {
      // The batch is already with the wallet. Any error from here on must surface
      // and must never trigger the sequential path, or the payment would be sent twice.
      const txHashes = await pollCallsStatus(
        provider,
        batchId,
        params.pollIntervalMs ?? 50,
        params.maxPolls ?? 40
      );
      return { mode: "eip5792", batchId, txHashes, calls };
    }
  }

  const txHashes: string[] = [];
  for (const call of calls) {
    const hash = await provider.request({
      method: "eth_sendTransaction",
      params: [
        {
          from: params.from,
          to: call.to,
          value: call.value ?? "0x0",
          data: call.data ?? "0x"
        }
      ]
    });
    if (typeof hash !== "string" || !hash.startsWith("0x")) {
      throw new Error("eth_sendTransaction did not return a valid transaction hash.");
    }
    txHashes.push(hash);
  }

  return {
    mode: "sequential_fallback",
    txHashes,
    calls
  };
}
