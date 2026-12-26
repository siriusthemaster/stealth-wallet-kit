import { assertVerifiedDeploymentConfig } from "./config.js";
import { toChecksumAddress } from "./stealth.js";

export interface JsonRpcProvider {
  request(args: { method: string; params?: readonly unknown[] | Record<string, unknown> }): Promise<unknown>;
}

export type AccountCodeKind = "eoa" | "eip7702_delegated_eoa" | "contract";

export interface AccountCodeInspection {
  readonly address: string;
  readonly kind: AccountCodeKind;
  readonly isEoaLike: boolean;
  readonly delegationTarget?: string;
  readonly bytecodeBytes: number;
}

const EIP7702_PREFIX = "0xef0100";
const EIP7702_DESIGNATOR_HEX_LENGTH = 48; // "0x" + 6 chars ("ef0100") + 40 chars (20-byte target)

/**
 * Classifies an account using eth_getCode while explicitly preserving
 * EIP-7702 delegated EOAs (bytecode prefix 0xef0100 + 20-byte target) as EOA-like.
 */
export async function inspectAccountCode(
  provider: JsonRpcProvider,
  address: string,
  blockTag = "latest"
): Promise<AccountCodeInspection> {
  const rawCode = await provider.request({
    method: "eth_getCode",
    params: [address, blockTag]
  });
  const code = typeof rawCode === "string" ? rawCode.toLowerCase() : "0x";
  if (code === "0x" || code === "0x0" || code === "") {
    return {
      address: toChecksumAddress(address),
      kind: "eoa",
      isEoaLike: true,
      bytecodeBytes: 0
    };
  }
  if (
    code.startsWith(EIP7702_PREFIX) &&
    code.length === EIP7702_DESIGNATOR_HEX_LENGTH &&
    /^0x[0-9a-f]+$/.test(code)
  ) {
    const delegationTarget = toChecksumAddress("0x" + code.slice(EIP7702_PREFIX.length));
    return {
      address: toChecksumAddress(address),
      kind: "eip7702_delegated_eoa",
      isEoaLike: true,
      delegationTarget,
      bytecodeBytes: 23
    };
  }
  const byteLen = code.startsWith("0x") ? Math.floor((code.length - 2) / 2) : 0;
  return {
    address: toChecksumAddress(address),
    kind: "contract",
    isEoaLike: false,
    bytecodeBytes: byteLen
  };
}

export type ExplorerOutcomeCode =
  | "OK"
  | "FALLBACK_ROUTESCAN_ON_403"
  | "FALLBACK_ROUTESCAN_ON_ERROR"
  | "ERROR";

export interface ExplorerTelemetry {
  readonly provider: "blockscout" | "routescan";
  readonly latencyMs: number;
  readonly outcomeCode: ExplorerOutcomeCode;
  readonly httpStatus: number;
}

export interface ExplorerFetchResult<T = unknown> {
  readonly data: T;
  readonly telemetry: ExplorerTelemetry;
}

/**
 * Queries Blockscout first and automatically falls back to Routescan on HTTP 403
 * (or network failure). Emits separated latency and outcome-code telemetry without
 * logging addresses, keys, or query parameters.
 */
export async function fetchExplorerApi<T = unknown>(
  chainId: number,
  queryParams: Record<string, string>,
  options?: {
    fetchImpl?: typeof fetch;
    onTelemetry?: (telemetry: ExplorerTelemetry) => void;
  }
): Promise<ExplorerFetchResult<T>> {
  const deployment = assertVerifiedDeploymentConfig(chainId);
  const fetchFn = options?.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== "function") {
    throw new Error("No fetch implementation available.");
  }

  const qs = new URLSearchParams(queryParams).toString();
  const blockscoutUrl = `${deployment.blockscoutApiUrl}?${qs}`;
  const routescanUrl = `${deployment.routescanApiUrl}?${qs}`;

  const startMs = Date.now();
  let primaryStatus = 0;
  let fellBackBecause403 = false;

  try {
    const res = await fetchFn(blockscoutUrl, {
      method: "GET",
      headers: { Accept: "application/json" }
    });
    primaryStatus = res.status;
    if (res.ok) {
      const data = (await res.json()) as T;
      const telemetry: ExplorerTelemetry = {
        provider: "blockscout",
        latencyMs: Math.max(0, Date.now() - startMs),
        outcomeCode: "OK",
        httpStatus: res.status
      };
      options?.onTelemetry?.(telemetry);
      return { data, telemetry };
    }
    if (res.status === 403) {
      fellBackBecause403 = true;
    } else if (res.status < 500 && res.status !== 429) {
      const telemetry: ExplorerTelemetry = {
        provider: "blockscout",
        latencyMs: Math.max(0, Date.now() - startMs),
        outcomeCode: "ERROR",
        httpStatus: res.status
      };
      options?.onTelemetry?.(telemetry);
      throw new Error(`Explorer request failed with HTTP ${res.status}.`);
    }
  } catch (err) {
    if (!fellBackBecause403 && primaryStatus > 0 && primaryStatus < 500 && primaryStatus !== 429) {
      throw err;
    }
  }

  // Fallback to Routescan
  const fallbackStartMs = Date.now();
  const fallbackRes = await fetchFn(routescanUrl, {
    method: "GET",
    headers: { Accept: "application/json" }
  });
  if (!fallbackRes.ok) {
    const telemetry: ExplorerTelemetry = {
      provider: "routescan",
      latencyMs: Math.max(0, Date.now() - fallbackStartMs),
      outcomeCode: "ERROR",
      httpStatus: fallbackRes.status
    };
    options?.onTelemetry?.(telemetry);
    throw new Error(`Routescan fallback failed with HTTP ${fallbackRes.status}.`);
  }
  const data = (await fallbackRes.json()) as T;
  const telemetry: ExplorerTelemetry = {
    provider: "routescan",
    latencyMs: Math.max(0, Date.now() - fallbackStartMs),
    outcomeCode: fellBackBecause403 ? "FALLBACK_ROUTESCAN_ON_403" : "FALLBACK_ROUTESCAN_ON_ERROR",
    httpStatus: fallbackRes.status
  };
  options?.onTelemetry?.(telemetry);
  return { data, telemetry };
}
