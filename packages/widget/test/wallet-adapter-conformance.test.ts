import { describe, expect, it } from "vitest";
import { isUserRejection, normalizeWalletError, TransportWalletAdapter, WalletAdapterError } from "../src/wallet-adapter.js";
import { makeInjectedStyle, makeQrSignerStyle } from "./helpers/wallet-fakes.js";
import { runWalletAdapterConformance } from "./helpers/wallet-conformance.js";

// Local compatibility tests: two connection styles, one shared suite.
runWalletAdapterConformance("injected provider style (Bitcoin.com style)", makeInjectedStyle);
runWalletAdapterConformance("QR air-gapped signer style (Keystone style)", makeQrSignerStyle);

describe("style specific behaviour", () => {
  it("injected style: wallet_sendCalls rejection keeps numeric code 4001 for downstream callers", async () => {
    const h = makeInjectedStyle();
    await h.adapter.connect();
    h.rejectNextPrompt();
    await expect(h.adapter.request({ method: "wallet_sendCalls", params: [{}] })).rejects.toMatchObject({ code: 4001, kind: "USER_REJECTED" });
  });

  it("QR style: the device never pushes events, so only app driven chain changes are announced", async () => {
    const h = makeQrSignerStyle();
    await h.adapter.connect();
    const seen: string[] = [];
    h.adapter.subscribe((e) => seen.push(e.type));
    await h.adapter.switchChain(10);
    expect(seen).toEqual(["chainChanged"]);
    expect(h.knownChains).not.toContain(8453);
    await expect(h.adapter.switchChain(8453)).rejects.toMatchObject({ kind: "CHAIN_UNSUPPORTED" });
  });

  it("QR style: no sign request reaches the device before sync completes", async () => {
    const h = makeQrSignerStyle();
    await expect(h.adapter.request({ method: "personal_sign" })).rejects.toMatchObject({ kind: "NOT_CONNECTED" });
    expect(h.received).toEqual([]);
  });
});

describe("error normalisation", () => {
  it("recognises the known rejection shapes", () => {
    expect(isUserRejection({ code: 4001 })).toBe(true);
    expect(isUserRejection({ code: "ACTION_REJECTED" })).toBe(true);
    expect(isUserRejection({ name: "UserCancelled" })).toBe(true);
    expect(isUserRejection(new Error("User denied transaction signature"))).toBe(true);
    expect(isUserRejection(new Error("insufficient funds"))).toBe(false);
    expect(isUserRejection(null)).toBe(false);
  });

  it("maps known codes and leaves adapter errors untouched", () => {
    const e = new WalletAdapterError("CHAIN_UNSUPPORTED", "x");
    expect(normalizeWalletError(e)).toBe(e);
    expect(normalizeWalletError({ code: 4902 }).kind).toBe("CHAIN_UNSUPPORTED");
    expect(normalizeWalletError({ code: 4900 }).kind).toBe("UNAVAILABLE");
    expect(normalizeWalletError({ code: 4100 }).kind).toBe("NOT_CONNECTED");
    expect(normalizeWalletError("odd").kind).toBe("WALLET_FAILED");
  });

  it("an empty account list fails the connect", async () => {
    const a = new TransportWalletAdapter("empty", {
      open: async () => ({ accounts: [], chainId: 1 }),
      close: async () => undefined,
      setChain: async (c) => c,
      send: async () => null,
      onWalletEvent: () => () => undefined
    });
    await expect(a.connect()).rejects.toMatchObject({ kind: "WALLET_FAILED" });
    expect(a.state.status).toBe("disconnected");
  });
});

describe("adapter as the provider of an existing session", () => {
  it("a rejected wallet_sendCalls through the adapter keeps the numeric 4001 the existing sessions test for", async () => {
    const h = makeInjectedStyle();
    await h.adapter.connect();
    h.rejectNextPrompt();
    const err = await h.adapter.request({ method: "wallet_sendCalls", params: [{}] }).catch((e) => e);
    expect((err as { code?: number }).code).toBe(4001);
  });
});
