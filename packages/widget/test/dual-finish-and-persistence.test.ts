import { describe, expect, it } from "vitest";
import {
  DualFinishPaymentController,
  MonotonicStatusError,
  MonotonicStatusLine,
  createMemoryStorage,
  type JsonRpcProvider,
  type RelayerClient
} from "../src/index.js";

const SAMPLE_FROM = "0x1111111111111111111111111111111111111111";
const SAMPLE_STEALTH = "0x2222222222222222222222222222222222222222";
const SAMPLE_EPH_PUB =
  "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

describe("Dual-finish flow, reload persistence, and monotonic status line", () => {
  it("enforces strictly forward-only monotonic status transitions", () => {
    const line = new MonotonicStatusLine();
    expect(line.status).toBe("IDLE");
    line.transition("RESOLVING");
    line.transition("ADDRESS_READY");
    line.transition("SUBMITTING_RELAYER");
    expect(() => line.transition("ADDRESS_READY")).toThrow(MonotonicStatusError);
    expect(() => line.transition("IDLE")).toThrow(MonotonicStatusError);
    line.transition("CONFIRMING");
    line.transition("CONFIRMED");
    expect(line.transitions).toEqual([
      "IDLE",
      "RESOLVING",
      "ADDRESS_READY",
      "SUBMITTING_RELAYER",
      "CONFIRMING",
      "CONFIRMED"
    ]);
  });

  it("persists seen and claimed payments across page reload", async () => {
    const storage = createMemoryStorage();
    const relayer: RelayerClient = {
      async submit() {
        return {
          txHash: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        };
      }
    };

    const firstSession = new DualFinishPaymentController({ storage });
    const res = await firstSession.executePayment({
      chainId: 1,
      stealthAddress: SAMPLE_STEALTH,
      ephemeralPubKey: SAMPLE_EPH_PUB,
      viewTag: 0x12,
      amountWei: 100000000000000000n,
      asset: "ETH",
      relayer
    });

    expect(res.status).toBe("CONFIRMED");
    expect(res.record?.via).toBe("relayer");
    expect(res.record?.state).toBe("seen");

    // Simulate page reload with a brand-new controller sharing the same storage
    const reloadedSession = new DualFinishPaymentController({ storage });
    const seenList = reloadedSession.loadPersistedPayments();
    expect(seenList).toHaveLength(1);
    expect(seenList[0].txHash).toBe(res.record?.txHash);
    expect(seenList[0].state).toBe("seen");

    reloadedSession.markPaymentClaimed(
      seenList[0].id,
      "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    );

    const thirdSession = new DualFinishPaymentController({ storage });
    const claimedList = thirdSession.loadPersistedPayments();
    expect(claimedList).toHaveLength(1);
    expect(claimedList[0].state).toBe("claimed");
    expect(claimedList[0].claimTxHash).toBe(
      "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    );
  });

  it("falls back to own wallet when relayer is unreachable", async () => {
    const storage = createMemoryStorage();
    const brokenRelayer: RelayerClient = {
      async submit() {
        throw new Error("503 Relayer unreachable");
      }
    };
    const walletProvider: JsonRpcProvider = {
      async request({ method }) {
        if (method === "wallet_getCapabilities") return {};
        if (method === "eth_sendTransaction") {
          return "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        }
        throw new Error("Unexpected method");
      }
    };

    const controller = new DualFinishPaymentController({ storage });
    const res = await controller.executePayment({
      chainId: 1,
      stealthAddress: SAMPLE_STEALTH,
      ephemeralPubKey: SAMPLE_EPH_PUB,
      viewTag: 0x12,
      amountWei: 100000000000000000n,
      asset: "ETH",
      relayer: brokenRelayer,
      walletProvider,
      walletFrom: SAMPLE_FROM
    });

    expect(res.status).toBe("CONFIRMED");
    expect(res.record?.via).toBe("wallet_sequential");
    expect(controller.statusLine.transitions).toEqual([
      "IDLE",
      "ADDRESS_READY",
      "SUBMITTING_RELAYER",
      "FALLBACK_WALLET",
      "CONFIRMING",
      "CONFIRMED"
    ]);
    expect(controller.loadPersistedPayments()).toHaveLength(1);
  });

  it("leaves ZERO phantom pending rows in storage when relay fails and no wallet completes", async () => {
    const storage = createMemoryStorage();
    const brokenRelayer: RelayerClient = {
      async submit() {
        throw new Error("Relayer timeout");
      }
    };
    const rejectingWallet: JsonRpcProvider = {
      async request({ method }) {
        if (method === "wallet_getCapabilities") return {};
        throw new Error("User rejected transaction");
      }
    };

    const controller = new DualFinishPaymentController({ storage });
    const res = await controller.executePayment({
      chainId: 1,
      stealthAddress: SAMPLE_STEALTH,
      ephemeralPubKey: SAMPLE_EPH_PUB,
      viewTag: 0x12,
      amountWei: 100000000000000000n,
      asset: "ETH",
      relayer: brokenRelayer,
      walletProvider: rejectingWallet,
      walletFrom: SAMPLE_FROM
    });

    expect(res.status).toBe("FAILED");
    expect(res.record).toBeUndefined();

    // Reloaded controller sees 0 rows (zero phantom pending rows)
    const reloaded = new DualFinishPaymentController({ storage });
    expect(reloaded.loadPersistedPayments()).toEqual([]);
  });

  it("hides stealth receive address in <ephemeral-pay> until chain and deployment config are verified", async () => {
    const { EphemeralPayElement, generateStealthMetaAddress } = await import("../src/index.js");
    const meta = generateStealthMetaAddress(
      new Uint8Array(32).fill(0x11),
      new Uint8Array(32).fill(0x22)
    );

    const attrs = new Map<string, string>([
      ["recipient", meta],
      ["amount", "0.1"],
      ["asset", "ETH"],
      ["chain-id", "999999"]
    ]);
    const el = new EphemeralPayElement();
    const fakeShadow = { innerHTML: "" };
    Object.defineProperty(el, "shadowRoot", { value: fakeShadow, configurable: true });
    (el as unknown as { getAttribute: (k: string) => string | null }).getAttribute = (k) =>
      attrs.get(k) ?? null;

    // Unverified chain: address must NOT be rendered
    el.prepareAndRender(new Uint8Array(32).fill(0x33));
    expect(fakeShadow.innerHTML).toContain("Hidden until chain and deployment config are verified");
    expect(fakeShadow.innerHTML).toContain("BLOCKED:");

    // Verified chain (Ethereum Mainnet = 1): verified stealth address renders
    attrs.set("chain-id", "1");
    el.prepareAndRender(new Uint8Array(32).fill(0x33));
    expect(fakeShadow.innerHTML).toContain("Verified Stealth Receive Address (Chain 1)");
    expect(fakeShadow.innerHTML).toContain("STATUS: ADDRESS_READY");
  });
});
