import { parseStealthMetaAddress } from "../../widget/src/stealth.js";
import { encodeResolveCallData, verifyGatewayResponse } from "./eip712.js";

export interface OffchainLookupParams {
  readonly sender: string;
  readonly urls: readonly string[];
  readonly callData: string;
  readonly extraData: string;
}

export interface CcipResolutionResult {
  readonly ensName: string;
  readonly metaAddress: string;
  readonly expires: bigint;
  readonly signer: string;
  readonly gatewayUrl: string;
  readonly responseHex: string;
}

export interface StealthCcipClientOptions {
  readonly chainId: number;
  readonly resolverAddress: string;
  readonly authorizedSigners: readonly string[];
  readonly fetchImpl?: typeof fetch;
  readonly nowSeconds?: () => number;
}

function expandGatewayUrl(template: string, sender: string, data: string): string {
  return template.replace("{sender}", sender.toLowerCase()).replace("{data}", data);
}

export class StealthCcipClient {
  private readonly chainId: number;
  private readonly resolverAddress: string;
  private readonly authorizedSigners: readonly string[];
  private readonly fetchImpl: typeof fetch;
  private readonly nowSeconds: () => number;

  constructor(options: StealthCcipClientOptions) {
    this.chainId = options.chainId;
    this.resolverAddress = options.resolverAddress;
    this.authorizedSigners = options.authorizedSigners;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  buildLookupRequest(ensName: string, urls: readonly string[]): OffchainLookupParams {
    const callData = encodeResolveCallData(ensName, new Uint8Array(0));
    return {
      sender: this.resolverAddress,
      urls,
      callData,
      extraData: callData
    };
  }

  /**
   * Resolves an ENS name to a verified st:eth:... stealth meta-address via
   * EIP-3668 CCIP-Read gateways with failover and strict EIP-712 + TTL verification.
   */
  async resolveStealthMetaAddress(
    ensName: string,
    gatewayUrls: readonly string[]
  ): Promise<CcipResolutionResult> {
    if (gatewayUrls.length === 0) {
      throw new Error("At least one CCIP-Read gateway URL is required.");
    }
    const lookup = this.buildLookupRequest(ensName, gatewayUrls);
    let lastError: Error | null = null;

    for (const template of lookup.urls) {
      const url = expandGatewayUrl(template, lookup.sender, lookup.callData);
      const isPost = !template.includes("{data}");
      try {
        const res = await this.fetchImpl(
          url,
          isPost
            ? {
                method: "POST",
                headers: { "Content-Type": "application/json", Accept: "application/json" },
                body: JSON.stringify({ sender: lookup.sender, data: lookup.callData })
              }
            : { method: "GET", headers: { Accept: "application/json" } }
        );
        if (!res.ok) {
          lastError = new Error(`Gateway ${url} returned HTTP ${res.status}.`);
          continue;
        }
        const json = (await res.json()) as { data?: string };
        if (!json?.data || !json.data.startsWith("0x")) {
          lastError = new Error(`Gateway ${url} returned malformed response.`);
          continue;
        }

        const verified = verifyGatewayResponse({
          chainId: this.chainId,
          resolverAddress: this.resolverAddress,
          extraDataHex: lookup.extraData,
          responseHex: json.data,
          authorizedSigners: this.authorizedSigners,
          nowSeconds: this.nowSeconds()
        });

        // Validate ERC-5564 stealth meta-address format & curve points
        parseStealthMetaAddress(verified.metaAddress);

        return {
          ensName,
          metaAddress: verified.metaAddress,
          expires: verified.expires,
          signer: verified.signer,
          gatewayUrl: url,
          responseHex: json.data
        };
      } catch (err) {
        lastError = err instanceof Error ? err : new Error(String(err));
      }
    }

    throw lastError ?? new Error("All CCIP-Read gateways failed.");
  }
}
