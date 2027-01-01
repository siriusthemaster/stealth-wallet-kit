import { afterEach, describe, expect, it, vi } from "vitest";
import {
  PrivateReceiveAdapter,
  PrivateReceiveError,
  createAmbireStyleKeySource,
  createKohakuStyleKeySource
} from "../src/index.js";
import { ACCOUNT_A, ACCOUNT_B, makeInjectedStyle, makeQrSignerStyle, type WalletHarness } from "./helpers/wallet-fakes.js";

const SEED = new Uint8Array(32).fill(0x42);
const OTHER_SEED = new Uint8Array(32).fill(0x43);
const EPH = new Uint8Array(32).fill(0x33);

async function connected(make: () => WalletHarness): Promise<WalletHarness> {
  const h = make();
  await h.adapter.connect();
  return h;
}

function catchKind(fn: () => unknown): PrivateReceiveError {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(PrivateReceiveError);
    return e as PrivateReceiveError;
  }
  throw new Error("expected PrivateReceiveError");
}

describe("private receive adapter (local compatibility tests)", () => {
  const g = globalThis as Record<string, unknown>;
  const saved = {
    fetch: g.fetch,
    localStorage: g.localStorage,
    sessionStorage: g.sessionStorage,
    indexedDB: g.indexedDB,
    WebSocket: g.WebSocket,
    navigator: Object.getOwnPropertyDescriptor(globalThis, "navigator")
  };
  afterEach(() => {
    g.fetch = saved.fetch;
    g.localStorage = saved.localStorage;
    g.sessionStorage = saved.sessionStorage;
    g.indexedDB = saved.indexedDB;
    g.WebSocket = saved.WebSocket;
    if (saved.navigator) Object.defineProperty(globalThis, "navigator", saved.navigator);
    else delete g.navigator;
  });

  it("derives and displays with zero outbound calls and zero writes (both styles)", async () => {
    const injected = await connected(makeInjectedStyle);
    const qr = await connected(makeQrSignerStyle);
    const cases = [
      { h: injected, keys: createAmbireStyleKeySource(SEED, ACCOUNT_A) },
      { h: qr, keys: createKohakuStyleKeySource(SEED) }
    ];
    for (const { h, keys } of cases) {
      const receivedBefore = h.received.length;
      const spies = {
        fetch: vi.fn(),
        ls: { getItem: vi.fn(), setItem: vi.fn(), removeItem: vi.fn(), clear: vi.fn() },
        ss: { getItem: vi.fn(), setItem: vi.fn(), removeItem: vi.fn(), clear: vi.fn() },
        idb: { open: vi.fn(), deleteDatabase: vi.fn() },
        ws: vi.fn(),
        clip: { writeText: vi.fn(), write: vi.fn(), readText: vi.fn(), read: vi.fn() }
      };
      g.fetch = spies.fetch;
      g.localStorage = spies.ls;
      g.sessionStorage = spies.ss;
      g.indexedDB = spies.idb;
      g.WebSocket = spies.ws;
      Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: spies.clip } });

      const view = new PrivateReceiveAdapter(h.adapter, keys).showReceive({ ephemeralPrivKey: EPH });
      expect(view.receive.stealthAddress).toMatch(/^0x[0-9a-fA-F]{40}$/);
      expect(view.metaAddress).toMatch(/^st:eth:0x/);

      const calls = [
        spies.fetch,
        ...Object.values(spies.ls),
        ...Object.values(spies.ss),
        ...Object.values(spies.idb),
        spies.ws,
        ...Object.values(spies.clip)
      ];
      for (const c of calls) expect(c).not.toHaveBeenCalled();
      // The wallet itself saw no request during derivation or display.
      expect(h.received.length).toBe(receivedBefore);
    }
  });

  it("is deterministic per key source and reports the verified chain and deployment", async () => {
    const h = await connected(makeInjectedStyle);
    const ad = new PrivateReceiveAdapter(h.adapter, createAmbireStyleKeySource(SEED, ACCOUNT_A));
    const a = ad.showReceive({ ephemeralPrivKey: EPH });
    const b = ad.showReceive({ ephemeralPrivKey: EPH });
    expect(a.receive.stealthAddress).toBe(b.receive.stealthAddress);
    expect(a.metaAddress).toBe(b.metaAddress);
    expect(a.chainId).toBe(1);
    expect(a.deployment.chainId).toBe(1);
    const other = new PrivateReceiveAdapter(h.adapter, createAmbireStyleKeySource(OTHER_SEED, ACCOUNT_A)).resolveMetaAddress();
    expect(other.metaAddress).not.toBe(a.metaAddress);
  });

  it("refuses before connect and returns nothing derived", () => {
    const h = makeInjectedStyle();
    const err = catchKind(() => new PrivateReceiveAdapter(h.adapter, createKohakuStyleKeySource(SEED)).resolveMetaAddress());
    expect(err.kind).toBe("WALLET_NOT_CONNECTED");
    expect(err.message).not.toMatch(/st:eth/);
  });

  it("refuses an unverified wallet chain, and re-verifies after a chain change", async () => {
    const h = await connected(makeInjectedStyle);
    const ad = new PrivateReceiveAdapter(h.adapter, createKohakuStyleKeySource(SEED));
    expect(ad.showReceive().chainId).toBe(1);
    h.walletSwitchChain(8453);
    expect(ad.showReceive().chainId).toBe(8453);
    h.walletSwitchChain(999999);
    const err = catchKind(() => ad.showReceive());
    expect(err.kind).toBe("CHAIN_NOT_VERIFIED");
    expect(err.message).not.toMatch(/st:eth|0x[0-9a-f]{40}/i);
  });

  it("refuses a deployment override that differs from the verified deployment", async () => {
    const h = await connected(makeInjectedStyle);
    const keys = createKohakuStyleKeySource(SEED);
    const bad = new PrivateReceiveAdapter(h.adapter, keys, { override: { erc5564Announcer: "0x" + "ab".repeat(20) } });
    expect(catchKind(() => bad.resolveMetaAddress()).kind).toBe("CHAIN_NOT_VERIFIED");
    const zero = new PrivateReceiveAdapter(h.adapter, keys, { override: { erc6538Registry: "0x" + "00".repeat(20) } });
    expect(catchKind(() => zero.showReceive()).kind).toBe("CHAIN_NOT_VERIFIED");
    const same = new PrivateReceiveAdapter(h.adapter, keys, {
      override: { erc5564Announcer: "0x55649E01B5Df198D18D95b5cc5051Af30cf172De".toLowerCase() }
    });
    expect(same.resolveMetaAddress().chainId).toBe(1);
  });

  it("does not touch key material when the chain check fails", async () => {
    const h = await connected(makeInjectedStyle);
    h.walletSwitchChain(999999);
    const metaAddress = vi.fn(() => {
      throw new Error("key source must not be read");
    });
    const keys = { ...createKohakuStyleKeySource(SEED), metaAddress };
    expect(catchKind(() => new PrivateReceiveAdapter(h.adapter, keys).resolveMetaAddress()).kind).toBe("CHAIN_NOT_VERIFIED");
    expect(metaAddress).not.toHaveBeenCalled();
  });

  it("ambire style: keys are bound to the connected account", async () => {
    const h = await connected(makeInjectedStyle);
    const foreign = createAmbireStyleKeySource(SEED, ACCOUNT_B);
    expect(catchKind(() => new PrivateReceiveAdapter(h.adapter, foreign).resolveMetaAddress()).kind).toBe("ACCOUNT_MISMATCH");
    const own = createAmbireStyleKeySource(SEED, ACCOUNT_A).metaAddress();
    expect(own).not.toBe(foreign.metaAddress());
  });

  it("kohaku style: a locked keystore shows nothing until unlocked", async () => {
    const h = await connected(makeQrSignerStyle);
    const keys = createKohakuStyleKeySource(SEED);
    const ad = new PrivateReceiveAdapter(h.adapter, keys);
    keys.lock();
    expect(catchKind(() => ad.showReceive()).kind).toBe("KEYS_LOCKED");
    keys.unlock();
    expect(ad.showReceive().receive.stealthAddress).toMatch(/^0x/);
  });

  it("refuses after the wallet disconnects", async () => {
    const h = await connected(makeInjectedStyle);
    const ad = new PrivateReceiveAdapter(h.adapter, createKohakuStyleKeySource(SEED));
    expect(ad.resolveMetaAddress().chainId).toBe(1);
    await h.adapter.disconnect();
    expect(catchKind(() => ad.resolveMetaAddress()).kind).toBe("WALLET_NOT_CONNECTED");
  });

  it("rejects short seeds and bad accounts", () => {
    expect(() => createAmbireStyleKeySource(new Uint8Array(8), ACCOUNT_A)).toThrow();
    expect(() => createAmbireStyleKeySource(SEED, "0x12")).toThrow();
    expect(() => createKohakuStyleKeySource(new Uint8Array(8))).toThrow();
  });
});
