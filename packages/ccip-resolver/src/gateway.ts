import * as secp from "@noble/secp256k1";
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  hexToBytes,
  parseStealthMetaAddress,
  publicKeyToAddress
} from "../../widget/src/stealth.js";
import {
  abiEncodeGatewayResponse,
  abiEncodeString,
  computeResolutionDigest,
  decodeResolveCallData,
  signDigestEip712
} from "./eip712.js";

export interface StealthCcipGatewayConfig {
  readonly chainId: number;
  readonly resolverAddress: string;
  readonly signerPrivateKey: Uint8Array;
  readonly ttlSeconds?: number;
  readonly records?: Record<string, string>;
  readonly nowSeconds?: () => number;
}

export interface CcipGatewayResult {
  readonly status: number;
  readonly body: { data?: string; message?: string };
}

export class StealthCcipGateway {
  readonly chainId: number;
  readonly resolverAddress: string;
  readonly signerAddress: string;
  private readonly signerPrivateKey: Uint8Array;
  private readonly ttlSeconds: number;
  private readonly records = new Map<string, string>();
  private readonly nowSeconds: () => number;

  constructor(config: StealthCcipGatewayConfig) {
    this.chainId = config.chainId;
    this.resolverAddress = config.resolverAddress;
    this.signerPrivateKey = config.signerPrivateKey;
    this.ttlSeconds = config.ttlSeconds ?? 300;
    this.nowSeconds = config.nowSeconds ?? (() => Math.floor(Date.now() / 1000));

    const uncompressed = secp.getPublicKey(config.signerPrivateKey, false);
    this.signerAddress = publicKeyToAddress(uncompressed);

    if (config.records) {
      for (const [name, meta] of Object.entries(config.records)) {
        this.setRecord(name, meta);
      }
    }
  }

  setRecord(ensName: string, stealthMetaAddress: string): void {
    parseStealthMetaAddress(stealthMetaAddress);
    this.records.set(ensName.trim().toLowerCase(), stealthMetaAddress.trim());
  }

  getRecord(ensName: string): string | undefined {
    return this.records.get(ensName.trim().toLowerCase());
  }

  handleRequest(sender: string, callDataHex: string): CcipGatewayResult {
    if (sender.toLowerCase() !== this.resolverAddress.toLowerCase()) {
      return {
        status: 400,
        body: { message: "Sender does not match configured StealthOffchainResolver." }
      };
    }

    let ensName: string;
    try {
      const decoded = decodeResolveCallData(callDataHex);
      ensName = decoded.ensName;
    } catch (err) {
      return {
        status: 400,
        body: { message: err instanceof Error ? err.message : "Invalid callData." }
      };
    }

    const metaAddress = this.getRecord(ensName);
    if (!metaAddress) {
      return {
        status: 404,
        body: { message: `No stealth meta-address found for ${ensName}.` }
      };
    }

    const result = abiEncodeString(metaAddress);
    const expires = BigInt(this.nowSeconds() + this.ttlSeconds);
    const digest = computeResolutionDigest({
      chainId: this.chainId,
      resolverAddress: this.resolverAddress,
      extraData: hexToBytes(callDataHex),
      expires,
      result
    });
    const signature = signDigestEip712(digest, this.signerPrivateKey);
    const responseHex = abiEncodeGatewayResponse(result, expires, signature);

    return {
      status: 200,
      body: { data: responseHex }
    };
  }

  createHttpHandler(): (req: IncomingMessage, res: ServerResponse) => void {
    return (req, res) => {
      const sendJson = (status: number, payload: unknown) => {
        res.statusCode = status;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify(payload));
      };

      if (req.method === "GET" && req.url) {
        const match = /^\/(0x[0-9a-fA-F]{40})\/(0x[0-9a-fA-F]+)\.json(?:\?.*)?$/.exec(req.url);
        if (!match) {
          sendJson(400, { message: "Expected GET /{sender}/{data}.json" });
          return;
        }
        const out = this.handleRequest(match[1], match[2]);
        sendJson(out.status, out.body);
        return;
      }

      if (req.method === "POST") {
        let raw = "";
        req.on("data", (chunk) => {
          raw += chunk;
        });
        req.on("end", () => {
          try {
            const parsed = JSON.parse(raw) as { sender?: string; data?: string };
            if (!parsed.sender || !parsed.data) {
              sendJson(400, { message: "Missing sender or data." });
              return;
            }
            const out = this.handleRequest(parsed.sender, parsed.data);
            sendJson(out.status, out.body);
          } catch {
            sendJson(400, { message: "Invalid JSON body." });
          }
        });
        return;
      }

      sendJson(405, { message: "Method not allowed." });
    };
  }
}
