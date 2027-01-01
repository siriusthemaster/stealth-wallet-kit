/**
 * Reusable conformance suite for WalletAdapter implementations. Covers
 * connection, chain change, disconnect and user rejection. Labelled as a
 * local compatibility test: passing it says nothing about a real wallet.
 */
import { describe, expect, it } from "vitest";
import { WalletAdapterError, type WalletAdapterEvent } from "../../src/wallet-adapter.js";
import type { WalletHarness } from "./wallet-fakes.js";

const record = (h: WalletHarness) => {
  const events: WalletAdapterEvent[] = [];
  h.adapter.subscribe((e) => events.push(e));
  return events;
};
const rejects = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return e as WalletAdapterError;
  }
  throw new Error("expected rejection");
};

export function runWalletAdapterConformance(name: string, make: () => WalletHarness, signMethod = "personal_sign"): void {
  describe(`wallet adapter conformance (local compatibility test, not a production integration): ${name}`, () => {
    it("labels itself as a local compatibility test", () => {
      expect(make().adapter.label).toBe("local-compatibility-test");
    });

    describe("connection", () => {
      it("starts disconnected and refuses requests before connect", async () => {
        const h = make();
        expect(h.adapter.state).toEqual({ status: "disconnected" });
        const err = await rejects(h.adapter.request({ method: signMethod }));
        expect(err.kind).toBe("NOT_CONNECTED");
        expect(h.received.filter((r) => r.method === signMethod)).toHaveLength(0);
      });

      it("connects, reports accounts and chain, emits one connect event", async () => {
        const h = make();
        const events = record(h);
        const res = await h.adapter.connect();
        expect(res.accounts).toHaveLength(1);
        expect(res.chainId).toBe(h.knownChains[0]);
        expect(h.adapter.state).toEqual({ status: "connected", accounts: res.accounts, chainId: res.chainId });
        expect(events.map((e) => e.type)).toEqual(["connect"]);
      });

      it("connecting twice returns the same session without a second prompt", async () => {
        const h = make();
        const first = await h.adapter.connect();
        const before = h.received.length;
        const second = await h.adapter.connect();
        expect(second).toEqual(first);
        expect(h.received.length).toBe(before);
      });

      it("rejects a concurrent connect while one is pending", async () => {
        const h = make();
        const p = h.adapter.connect();
        const err = await rejects(h.adapter.connect());
        expect(err.kind).toBe("ALREADY_CONNECTING");
        await p;
        expect(h.adapter.state.status).toBe("connected");
      });

      it("fails closed when the wallet is on a different chain than required", async () => {
        const h = make();
        const err = await rejects(h.adapter.connect({ chainId: 999999 }));
        expect(err.kind).toBe("CHAIN_UNSUPPORTED");
        expect(h.adapter.state).toEqual({ status: "disconnected" });
      });

      it("serves requests once connected", async () => {
        const h = make();
        await h.adapter.connect();
        await expect(h.adapter.request({ method: signMethod })).resolves.toBeDefined();
      });
    });

    describe("chain change", () => {
      it("switchChain updates state and emits exactly one chainChanged", async () => {
        const h = make();
        await h.adapter.connect();
        const events = record(h);
        const target = h.knownChains[1]!;
        await h.adapter.switchChain(target);
        expect(h.adapter.state).toMatchObject({ status: "connected", chainId: target });
        expect(events).toEqual([{ type: "chainChanged", chainId: target }]);
      });

      it("switching to the current chain is a silent no-op", async () => {
        const h = make();
        const { chainId } = await h.adapter.connect();
        const events = record(h);
        await h.adapter.switchChain(chainId);
        expect(events).toEqual([]);
      });

      it("an unknown chain is refused and state stays on the old chain", async () => {
        const h = make();
        const { chainId } = await h.adapter.connect();
        const err = await rejects(h.adapter.switchChain(424242));
        expect(err.kind).toBe("CHAIN_UNSUPPORTED");
        expect(h.adapter.state).toMatchObject({ chainId });
      });

      it("a wallet side switch is announced once even if the wallet repeats it", async () => {
        const h = make();
        await h.adapter.connect();
        const events = record(h);
        const target = h.knownChains[1]!;
        h.walletSwitchChainTwice(target);
        expect(events).toEqual([{ type: "chainChanged", chainId: target }]);
        expect(h.adapter.state).toMatchObject({ chainId: target });
      });

      it("a rejected switch prompt keeps the old chain and emits nothing", async () => {
        const h = make();
        const { chainId } = await h.adapter.connect();
        const events = record(h);
        h.rejectNextPrompt();
        // Wallets without a switch prompt simply succeed; both outcomes must leave a consistent state.
        const err = await h.adapter.switchChain(h.knownChains[1]!).then(() => null, (e: WalletAdapterError) => e);
        if (err) {
          expect(err.kind).toBe("USER_REJECTED");
          expect(h.adapter.state).toMatchObject({ chainId });
          expect(events).toEqual([]);
        } else {
          expect(events.map((e) => e.type)).toEqual(["chainChanged"]);
        }
      });
    });

    describe("disconnect", () => {
      it("user disconnect clears state, emits one disconnect and blocks requests", async () => {
        const h = make();
        await h.adapter.connect();
        const events = record(h);
        await h.adapter.disconnect();
        expect(h.adapter.state).toEqual({ status: "disconnected" });
        expect(events).toEqual([{ type: "disconnect", reason: "user" }]);
        expect((await rejects(h.adapter.request({ method: signMethod }))).kind).toBe("NOT_CONNECTED");
      });

      it("disconnect while disconnected is a harmless no-op", async () => {
        const h = make();
        const events = record(h);
        await h.adapter.disconnect();
        expect(events).toEqual([]);
      });

      it("a wallet side disconnect is announced and later chain events are ignored", async () => {
        const h = make();
        await h.adapter.connect();
        const events = record(h);
        h.walletDisconnect();
        h.walletSwitchChain(h.knownChains[1]!);
        expect(events).toEqual([{ type: "disconnect", reason: "wallet" }]);
        expect(h.adapter.state).toEqual({ status: "disconnected" });
      });

      it("can reconnect after a disconnect", async () => {
        const h = make();
        await h.adapter.connect();
        await h.adapter.disconnect();
        const res = await h.adapter.connect();
        expect(res.accounts).toHaveLength(1);
        expect(h.adapter.state.status).toBe("connected");
      });

      it("an unsubscribed listener hears nothing", async () => {
        const h = make();
        const seen: string[] = [];
        const off = h.adapter.subscribe((e) => seen.push(e.type));
        off();
        await h.adapter.connect();
        expect(seen).toEqual([]);
      });

      it("a throwing subscriber does not stop the others", async () => {
        const h = make();
        const seen: string[] = [];
        h.adapter.subscribe(() => {
          throw new Error("boom");
        });
        h.adapter.subscribe((e) => seen.push(e.type));
        await h.adapter.connect();
        expect(seen).toEqual(["connect"]);
      });
    });

    describe("user rejection", () => {
      it("a rejected connect surfaces USER_REJECTED with code 4001 and stays disconnected", async () => {
        const h = make();
        const events = record(h);
        h.rejectNextPrompt();
        const err = await rejects(h.adapter.connect());
        expect(err).toBeInstanceOf(WalletAdapterError);
        expect(err.kind).toBe("USER_REJECTED");
        expect(err.code).toBe(4001);
        expect(h.adapter.state).toEqual({ status: "disconnected" });
        expect(events).toEqual([]);
      });

      it("a rejected signature surfaces 4001 and keeps the session connected", async () => {
        const h = make();
        await h.adapter.connect();
        h.rejectNextPrompt();
        const err = await rejects(h.adapter.request({ method: signMethod }));
        expect(err.kind).toBe("USER_REJECTED");
        expect(err.code).toBe(4001);
        expect(h.adapter.state.status).toBe("connected");
        await expect(h.adapter.request({ method: signMethod })).resolves.toBeDefined();
      });

      it("a rejection is never retried automatically", async () => {
        const h = make();
        await h.adapter.connect();
        h.rejectNextPrompt();
        const before = h.received.filter((r) => r.method === signMethod).length;
        await rejects(h.adapter.request({ method: signMethod }));
        expect(h.received.filter((r) => r.method === signMethod).length).toBe(before + 1);
      });

      it("an unsupported method is a wallet failure, not a rejection", async () => {
        const h = make();
        await h.adapter.connect();
        const err = await rejects(h.adapter.request({ method: "eth_notAMethod" }));
        expect(err.kind).toBe("WALLET_FAILED");
        expect(err.code).not.toBe(4001);
      });
    });
  });
}
