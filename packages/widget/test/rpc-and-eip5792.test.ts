import { describe, expect, it, vi } from "vitest";
import {
  CANONICAL_ERC5564_ANNOUNCER,
  fetchExplorerApi,
  inspectAccountCode,
  submitStealthPaymentWithEip5792,
  type ExplorerTelemetry,
  type JsonRpcProvider
} from "../src/index.js";

const SAMPLE_FROM = "0x1111111111111111111111111111111111111111";
const SAMPLE_STEALTH = "0x2222222222222222222222222222222222222222";
const SAMPLE_TOKEN = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const SAMPLE_EPH_PUB =
  "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

describe("EIP-7702 EOA preservation & Explorer fallback", () => {
  it("preserves EIP-7702 delegated EOAs (0xef0100 + 20-byte target) as EOA-like", async () => {
    const target = "abcdef0123456789abcdef0123456789abcdef01";
    const provider: JsonRpcProvider = {
      async request({ params }) {
        const addr = (params as string[])[0].toLowerCase();
        if (addr === SAMPLE_FROM.toLowerCase()) return "0x";
        if (addr === SAMPLE_STEALTH.toLowerCase()) return "0xef0100" + target;
        return "0x6080604052";
      }
    };

    const plainEoa = await inspectAccountCode(provider, SAMPLE_FROM);
    expect(plainEoa.kind).toBe("eoa");
    expect(plainEoa.isEoaLike).toBe(true);

    const delegated = await inspectAccountCode(provider, SAMPLE_STEALTH);
    expect(delegated.kind).toBe("eip7702_delegated_eoa");
    expect(delegated.isEoaLike).toBe(true);
    expect(delegated.delegationTarget?.toLowerCase()).toBe("0x" + target);
    expect(delegated.bytecodeBytes).toBe(23);

    const contract = await inspectAccountCode(provider, SAMPLE_TOKEN);
    expect(contract.kind).toBe("contract");
    expect(contract.isEoaLike).toBe(false);
  });

  it("falls back to Routescan when Blockscout returns HTTP 403 and emits clean telemetry", async () => {
    const telemetryEvents: ExplorerTelemetry[] = [];
    const fetchMock = vi.fn(async (url: string | URL) => {
      const s = String(url);
      if (s.includes("blockscout.com")) {
        return new Response("Forbidden", { status: 403 });
      }
      if (s.includes("routescan.io")) {
        return new Response(JSON.stringify({ status: "1", result: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" }
        });
      }
      return new Response("Not Found", { status: 404 });
    });

    const out = await fetchExplorerApi<{ status: string; result: unknown[] }>(
      1,
      { module: "account", action: "txlist", address: SAMPLE_STEALTH },
      {
        fetchImpl: fetchMock as unknown as typeof fetch,
        onTelemetry: (t) => telemetryEvents.push(t)
      }
    );

    expect(out.data.status).toBe("1");
    expect(out.telemetry.provider).toBe("routescan");
    expect(out.telemetry.outcomeCode).toBe("FALLBACK_ROUTESCAN_ON_403");
    expect(out.telemetry.httpStatus).toBe(200);
    expect(telemetryEvents).toHaveLength(1);
    expect(JSON.stringify(telemetryEvents[0])).not.toContain(SAMPLE_STEALTH);
  });
});

describe("EIP-5792 wallet_sendCalls batching & sequential fallback", () => {
  it("bundles ETH transfer + ERC-5564 announce() via wallet_sendCalls when wallet advertises EIP-5792", async () => {
    const methods: string[] = [];
    let pollCount = 0;
    const provider: JsonRpcProvider = {
      async request({ method, params }) {
        methods.push(method);
        if (method === "wallet_getCapabilities") {
          return { "0x1": { atomic: { status: "supported" } } };
        }
        if (method === "wallet_sendCalls") {
          const batch = (params as Array<{ calls: unknown[] }>)[0];
          expect(batch.calls).toHaveLength(2);
          return { id: "0xbatch123" };
        }
        if (method === "wallet_getCallsStatus") {
          pollCount += 1;
          if (pollCount === 1) return { status: "PENDING" };
          return {
            status: "CONFIRMED",
            receipts: [{ transactionHash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }]
          };
        }
        throw new Error("Unexpected method: " + method);
      }
    };

    const res = await submitStealthPaymentWithEip5792(provider, {
      chainId: 1,
      from: SAMPLE_FROM,
      stealthAddress: SAMPLE_STEALTH,
      ephemeralPubKey: SAMPLE_EPH_PUB,
      viewTag: 0x42,
      amountWei: 100000000000000000n,
      pollIntervalMs: 1
    });

    expect(res.mode).toBe("eip5792");
    expect(res.batchId).toBe("0xbatch123");
    expect(res.txHashes).toHaveLength(1);
    expect(res.calls[0].to).toBe(SAMPLE_STEALTH);
    expect(res.calls[1].to).toBe(CANONICAL_ERC5564_ANNOUNCER);
    expect(methods).toContain("wallet_sendCalls");
    expect(methods).toContain("wallet_getCallsStatus");
  });

  it("falls back to sequential eth_sendTransaction when wallet lacks EIP-5792 capabilities (ERC-20)", async () => {
    let txIdx = 0;
    const sentTxs: Array<{ to: string; data: string }> = [];
    const provider: JsonRpcProvider = {
      async request({ method, params }) {
        if (method === "wallet_getCapabilities") {
          throw { code: -32601, message: "Method not found" };
        }
        if (method === "eth_sendTransaction") {
          const tx = (params as Array<{ to: string; data: string }>)[0];
          sentTxs.push(tx);
          txIdx += 1;
          return "0x" + String(txIdx).repeat(64);
        }
        throw new Error("Unexpected method: " + method);
      }
    };

    const res = await submitStealthPaymentWithEip5792(provider, {
      chainId: 1,
      from: SAMPLE_FROM,
      stealthAddress: SAMPLE_STEALTH,
      ephemeralPubKey: SAMPLE_EPH_PUB,
      viewTag: 0x7f,
      amountWei: 5000000n,
      tokenAddress: SAMPLE_TOKEN
    });

    expect(res.mode).toBe("sequential_fallback");
    expect(res.txHashes).toHaveLength(2);
    expect(sentTxs[0].to).toBe(SAMPLE_TOKEN);
    expect(sentTxs[0].data.startsWith("0xa9059cbb")).toBe(true);
    expect(sentTxs[1].to).toBe(CANONICAL_ERC5564_ANNOUNCER);
  });
});
