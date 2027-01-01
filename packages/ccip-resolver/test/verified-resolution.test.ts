import { afterEach, describe, expect, it, vi } from "vitest";
import {
  generateStealthMetaAddress,
  hexToBytes,
  toChecksumAddress
} from "../../widget/src/stealth.js";
import {
  ResolutionStatusLine,
  StealthCcipGateway,
  VerifiedMetaAddressResolver,
  abiDecodeGatewayResponse,
  abiEncodeGatewayResponse,
  computeResolutionDigest,
  deriveAddressForDisplay,
  encodeResolveCallData,
  signDigestEip712,
  verifyGatewayResponse,
  type ResolutionStorage,
  type VerifiedResolution
} from "../src/index.js";

const SIGNER_PK = hexToBytes("0xA11CE00000000000000000000000000000000000000000000000000000000001");
const OTHER_PK = hexToBytes("0xB0B0000000000000000000000000000000000000000000000000000000000002");
const RESOLVER = "0x5555555555555555555555555555555555555555";
const RESOLVER_B = "0x6666666666666666666666666666666666666666";
const T0 = 1_766_700_000;
const META = generateStealthMetaAddress(new Uint8Array(32).fill(0x11), new Uint8Array(32).fill(0x22));
const META_B = generateStealthMetaAddress(new Uint8Array(32).fill(0x33), new Uint8Array(32).fill(0x44));

let clock = T0;
const now = () => clock;

function gw(chainId: number, resolver = RESOLVER, ttl = 300, meta = META, pk = SIGNER_PK) {
  return new StealthCcipGateway({
    chainId,
    resolverAddress: resolver,
    signerPrivateKey: pk,
    ttlSeconds: ttl,
    records: { "alice.eth": meta },
    nowSeconds: now
  });
}

/** In-process fetch: no sockets. Counts calls. */
function fakeFetch(handler: (url: string, init?: RequestInit) => { status: number; body: unknown } | Error) {
  const calls: string[] = [];
  const f = (async (url: string, init?: RequestInit) => {
    calls.push(String(url));
    const out = handler(String(url), init);
    if (out instanceof Error) throw out;
    return { ok: out.status >= 200 && out.status < 300, status: out.status, json: async () => out.body };
  }) as unknown as typeof fetch;
  return { f, calls };
}

function gatewayFetch(g: StealthCcipGateway) {
  return fakeFetch((url) => {
    const m = /\/(0x[0-9a-fA-F]{40})\/(0x[0-9a-fA-F]+)\.json/.exec(url);
    if (!m) return { status: 400, body: {} };
    const r = g.handleRequest(m[1], m[2]);
    return { status: r.status, body: r.body };
  });
}

function mem(): ResolutionStorage & { map: Map<string, string>; writes: number } {
  const map = new Map<string, string>();
  const s = {
    map,
    writes: 0,
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => {
      s.writes += 1;
      map.set(k, v);
    },
    removeItem: (k: string) => void map.delete(k)
  };
  return s;
}

const URLS = ["https://gw.test/{sender}/{data}.json"];

function resolver(
  chainId: number,
  fetchImpl: typeof fetch,
  extra: Partial<ConstructorParameters<typeof VerifiedMetaAddressResolver>[0]> = {}
) {
  return new VerifiedMetaAddressResolver({
    chainId,
    resolverAddress: RESOLVER,
    authorizedSigners: [gw(chainId).signerAddress],
    gatewayUrls: URLS,
    fetchImpl,
    nowSeconds: now,
    ...extra
  });
}

describe("verifyGatewayResponse hardening (regression)", () => {
  const callData = encodeResolveCallData("alice.eth", new Uint8Array(0));
  const base = (g: StealthCcipGateway) => ({
    chainId: 1,
    resolverAddress: RESOLVER,
    extraDataHex: callData,
    responseHex: g.handleRequest(RESOLVER, callData).body.data!,
    authorizedSigners: [g.signerAddress],
    nowSeconds: T0 + 1
  });

  it("accepts a good response", () => {
    expect(verifyGatewayResponse(base(gw(1))).metaAddress).toBe(META);
  });

  it("rejects a record signed for another chain", () => {
    const p = base(gw(10));
    expect(() => verifyGatewayResponse({ ...p, chainId: 1 })).toThrow(/Unauthorized gateway signer|signature/i);
  });

  it("rejects a record signed for another resolver identity", () => {
    const gb = gw(1, RESOLVER_B);
    const responseHex = gb.handleRequest(RESOLVER_B, callData).body.data!;
    const p = { ...base(gb), responseHex };
    expect(() => verifyGatewayResponse({ ...p, resolverAddress: RESOLVER })).toThrow(/Unauthorized/);
  });

  it("rejects a response for a different name (request binding)", () => {
    const g = gw(1);
    g.setRecord("bob.eth", META_B);
    const other = encodeResolveCallData("bob.eth", new Uint8Array(0));
    const resp = g.handleRequest(RESOLVER, other).body.data!;
    expect(() => verifyGatewayResponse({ ...base(g), responseHex: resp })).toThrow(/Unauthorized/);
  });

  it("rejects expired responses and responses valid for too long", () => {
    const p = base(gw(1));
    expect(() => verifyGatewayResponse({ ...p, nowSeconds: T0 + 301 })).toThrow(/expired/);
    expect(() => verifyGatewayResponse({ ...p, maxValiditySeconds: 100 })).toThrow(/validity exceeds/);
  });

  it("rejects malformed signatures: length, v, high-s", () => {
    const g = gw(1);
    const { result, expires, signature } = abiDecodeGatewayResponse(base(g).responseHex);
    const enc = (sig: Uint8Array) => abiEncodeGatewayResponse(result, expires, sig);
    expect(() => verifyGatewayResponse({ ...base(g), responseHex: enc(signature.subarray(0, 64)) })).toThrow(/length/);
    const badV = new Uint8Array(signature);
    badV[64] = 29;
    expect(() => verifyGatewayResponse({ ...base(g), responseHex: enc(badV) })).toThrow(/v value/);
    const highS = new Uint8Array(signature);
    highS.fill(0xff, 32, 64);
    expect(() => verifyGatewayResponse({ ...base(g), responseHex: enc(highS) })).toThrow();
    const flipped = new Uint8Array(signature);
    flipped[10] ^= 0x01;
    expect(() => verifyGatewayResponse({ ...base(g), responseHex: enc(flipped) })).toThrow();
  });

  it("rejects out of bounds offsets, truncated payloads and expiry above uint64", () => {
    const g = gw(1);
    const good = hexToBytes(base(g).responseHex);
    const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
    const hugeOffset = new Uint8Array(good);
    hugeOffset.fill(0, 0, 32);
    hugeOffset[0] = 0x7f;
    expect(() => abiDecodeGatewayResponse(hex(hugeOffset))).toThrow(/out of bounds/);
    expect(() => abiDecodeGatewayResponse(hex(good.subarray(0, good.length - 40)))).toThrow(/truncated|out of bounds/);
    const bigExpiry = new Uint8Array(good);
    bigExpiry[32 + 8] = 1;
    expect(() => abiDecodeGatewayResponse(hex(bigExpiry))).toThrow(/uint64/);
    expect(() => abiDecodeGatewayResponse("0x1234")).toThrow(/too short/);
  });
});

describe("VerifiedMetaAddressResolver", () => {
  afterEach(() => {
    clock = T0;
  });

  it("resolves, verifies config first, and tracks one forward-only status line", async () => {
    const { f, calls } = gatewayFetch(gw(1));
    const out = await resolver(1, f).resolve("Alice.ETH");
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    expect(out.resolution.metaAddress).toBe(META);
    expect(out.resolution.source).toBe("gateway");
    expect(out.history).toEqual(["IDLE", "VERIFYING_CONFIG", "LOOKING_UP", "VERIFIED"]);
    expect(calls).toHaveLength(1);
    const line = new ResolutionStatusLine();
    line.transition("VERIFYING_CONFIG");
    line.transition("FAILED");
    expect(() => line.transition("VERIFIED")).toThrow(/Non-monotonic/);
    expect(() => new ResolutionStatusLine().transition("IDLE")).toThrow(/Non-monotonic/);
  });

  it("blocks an unverified chain before any fetch, cache read or display", async () => {
    const store = mem();
    const { f, calls } = fakeFetch(() => ({ status: 200, body: {} }));
    const r = resolver(999999, f, { storage: store });
    const out = await r.resolve("alice.eth");
    expect(out).toMatchObject({ ok: false, code: "UNVERIFIED_CHAIN", status: "BLOCKED" });
    expect(r.peekCached("alice.eth")).toMatchObject({ ok: false, code: "UNVERIFIED_CHAIN" });
    const shown = await r.resolveForDisplay("alice.eth");
    expect(shown.ok).toBe(false);
    expect(calls).toHaveLength(0);
    expect(store.writes).toBe(0);
  });

  it("rejects wrong-chain records from a gateway signing for another chain", async () => {
    const { f } = gatewayFetch(gw(10));
    const out = await resolver(1, f).resolve("alice.eth");
    expect(out).toMatchObject({ ok: false, code: "VERIFICATION_FAILED" });
  });

  it("rejects a mismatched resolver identity", async () => {
    // a gateway that answers any sender but signs for resolver B
    const gb = gw(1, RESOLVER_B);
    const { f } = fakeFetch((url) => {
      const m = /\/(0x[0-9a-fA-F]{40})\/(0x[0-9a-fA-F]+)\.json/.exec(url)!;
      const r = gb.handleRequest(RESOLVER_B, m[2]);
      return { status: r.status, body: r.body };
    });
    const out = await resolver(1, f, { authorizedSigners: [gb.signerAddress] }).resolve("alice.eth");
    expect(out).toMatchObject({ ok: false, code: "VERIFICATION_FAILED" });
  });

  it("rejects an unauthorized signer, expired response and an over-long validity window", async () => {
    const bad = await resolver(1, gatewayFetch(gw(1, RESOLVER, 300, META, OTHER_PK)).f).resolve("alice.eth");
    expect(bad).toMatchObject({ ok: false, code: "VERIFICATION_FAILED" });
    const stale = new StealthCcipGateway({
      chainId: 1, resolverAddress: RESOLVER, signerPrivateKey: SIGNER_PK, ttlSeconds: 300,
      records: { "alice.eth": META }, nowSeconds: () => T0 - 1000
    });
    const exp = await resolver(1, gatewayFetch(stale).f).resolve("alice.eth");
    expect(exp).toMatchObject({ ok: false, code: "VERIFICATION_FAILED" });
    const long = await resolver(1, gatewayFetch(gw(1, RESOLVER, 86_400)).f, { maxValiditySeconds: 900 }).resolve("alice.eth");
    expect(long).toMatchObject({ ok: false, code: "VERIFICATION_FAILED" });
  });

  it("rejects malformed gateway payloads, HTTP errors, and a meta-address that is not scheme 1 or off curve", async () => {
    for (const body of [{}, { data: "nothex" }, { data: "0x" }, { data: "0x1234" }, { data: 5 }]) {
      const out = await resolver(1, fakeFetch(() => ({ status: 200, body })).f).resolve("alice.eth");
      expect(out.ok).toBe(false);
    }
    const http = await resolver(1, fakeFetch(() => ({ status: 503, body: {} })).f).resolve("alice.eth");
    expect(http).toMatchObject({ ok: false, code: "GATEWAY_FAILED" });
    const down = await resolver(1, fakeFetch(() => new Error("ECONNREFUSED")).f).resolve("alice.eth");
    expect(down).toMatchObject({ ok: false, code: "GATEWAY_FAILED" });

    // properly signed, but the payload is not a valid st:eth meta-address
    const callData = encodeResolveCallData("alice.eth", new Uint8Array(0));
    const result = new TextEncoder().encode("st:eth:0x" + "05".repeat(66));
    const abiString = (await import("../src/index.js")).abiEncodeString("st:eth:0x" + "05".repeat(66));
    void result;
    const expires = BigInt(T0 + 300);
    const digest = computeResolutionDigest({ chainId: 1, resolverAddress: RESOLVER, extraData: hexToBytes(callData), expires, result: abiString });
    const resp = abiEncodeGatewayResponse(abiString, expires, signDigestEip712(digest, SIGNER_PK));
    const offCurve = await resolver(1, fakeFetch(() => ({ status: 200, body: { data: resp } })).f).resolve("alice.eth");
    expect(offCurve).toMatchObject({ ok: false, code: "VERIFICATION_FAILED" });
  });

  it("times out a hung gateway and fails over to the next", async () => {
    const g = gw(1);
    const f = ((url: string, init?: RequestInit) => {
      if (url.includes("slow.test")) {
        return new Promise((_, rej) => init?.signal?.addEventListener("abort", () => rej(new Error("aborted"))));
      }
      const m = /\/(0x[0-9a-fA-F]{40})\/(0x[0-9a-fA-F]+)\.json/.exec(url)!;
      const r = g.handleRequest(m[1], m[2]);
      return Promise.resolve({ ok: true, status: 200, json: async () => r.body });
    }) as unknown as typeof fetch;
    const out = await resolver(1, f, {
      gatewayUrls: ["https://slow.test/{sender}/{data}.json", URLS[0]],
      gatewayTimeoutMs: 20
    }).resolve("alice.eth");
    expect(out.ok).toBe(true);
  });

  it("rejects invalid names and an empty gateway list", async () => {
    const { f } = fakeFetch(() => ({ status: 200, body: {} }));
    for (const n of ["", "nodot", "a..b", "bad name.eth", "x".repeat(300) + ".eth"]) {
      expect(await resolver(1, f).resolve(n)).toMatchObject({ ok: false, code: "INVALID_NAME" });
    }
    expect(await resolver(1, f, { gatewayUrls: [] }).resolve("alice.eth")).toMatchObject({ ok: false, code: "NO_GATEWAYS" });
  });

  it("constructor refuses bad config and unsupported schemes", () => {
    const { f } = fakeFetch(() => ({ status: 200, body: {} }));
    expect(() => resolver(1, f, { resolverAddress: "0x12" })).toThrow();
    expect(() => resolver(1, f, { schemeId: 3n })).toThrow(/schemeId 1/);
    expect(() => resolver(1, f, { authorizedSigners: [] })).toThrow();
    expect(() => resolver(0, f)).toThrow();
  });
});

describe("cache binding and offline validity", () => {
  afterEach(() => {
    clock = T0;
  });

  it("serves verified cache offline only within its validity", async () => {
    const store = mem();
    const live = gatewayFetch(gw(1));
    await resolver(1, live.f, { storage: store }).resolve("alice.eth");
    const down = fakeFetch(() => new Error("offline"));
    const r = resolver(1, down.f, { storage: store });

    clock = T0 + 100;
    const hit = r.peekCached("alice.eth");
    expect(hit).toMatchObject({ ok: true });
    const viaResolve = await r.resolve("alice.eth");
    expect(viaResolve.ok && viaResolve.resolution.source).toBe("cache");
    expect(down.calls).toHaveLength(0);

    clock = T0 + 100;
    const forced = await r.resolve("alice.eth", { forceRefresh: true });
    expect(forced.ok && forced.note).toMatch(/using verified cache/);

    clock = T0 + 301;
    expect(r.peekCached("alice.eth")).toMatchObject({ ok: false, code: "CACHE_EXPIRED" });
    const after = await r.resolve("alice.eth");
    expect(after).toMatchObject({ ok: false, code: "CACHE_EXPIRED" });
  });

  it("caps trust at maxValiditySeconds even when the gateway signed longer", async () => {
    const store = mem();
    await resolver(1, gatewayFetch(gw(1, RESOLVER, 800)).f, { storage: store, maxValiditySeconds: 900 }).resolve("alice.eth");
    const r = resolver(1, fakeFetch(() => new Error("x")).f, { storage: store, maxValiditySeconds: 200 });
    clock = T0 + 199;
    expect(r.peekCached("alice.eth").ok).toBe(true);
    clock = T0 + 201;
    expect(r.peekCached("alice.eth").ok).toBe(false);
  });

  it("does not display a cached address from one chain on another", async () => {
    const store = mem();
    await resolver(1, gatewayFetch(gw(1)).f, { storage: store }).resolve("alice.eth");
    const key = [...store.map.keys()][0];
    const blob = store.map.get(key)!;
    expect(key).toContain(":1:");

    // copy the chain 1 blob under the chain 10 key
    const k10 = key.replace(":1:", ":10:");
    store.map.set(k10, blob);
    const r10 = resolver(10, fakeFetch(() => new Error("offline")).f, { storage: store });
    expect(r10.peekCached("alice.eth")).toMatchObject({ ok: false });
    expect((await r10.resolveForDisplay("alice.eth")).ok).toBe(false);

    // copy it under another resolver key on the same chain
    const kr = key.replace(RESOLVER, RESOLVER_B);
    store.map.set(kr, blob);
    const rb = new VerifiedMetaAddressResolver({
      chainId: 1, resolverAddress: RESOLVER_B, authorizedSigners: [gw(1).signerAddress], gatewayUrls: URLS,
      fetchImpl: fakeFetch(() => new Error("offline")).f, nowSeconds: now, storage: store
    });
    expect(rb.peekCached("alice.eth").ok).toBe(false);

    // genuine chain 1 resolver still works offline; chain 10 genuine path is separate
    expect(resolver(1, fakeFetch(() => new Error("x")).f, { storage: store }).peekCached("alice.eth").ok).toBe(true);
    await resolver(10, gatewayFetch(gw(10)).f, { storage: store }).resolve("alice.eth");
    expect(store.map.size).toBe(3);
    expect(resolver(10, fakeFetch(() => new Error("x")).f, { storage: store }).peekCached("alice.eth").ok).toBe(true);
  });

  it("rejects a tampered entry: other signer set, edited name, swapped response, scheme, future fetch time", async () => {
    const store = mem();
    await resolver(1, gatewayFetch(gw(1)).f, { storage: store }).resolve("alice.eth");
    const key = [...store.map.keys()][0];
    const original = JSON.parse(store.map.get(key)!);
    const off = fakeFetch(() => new Error("x")).f;
    const peek = () => resolver(1, off, { storage: store }).peekCached("alice.eth").ok;
    expect(peek()).toBe(true);

    const put = (mut: (e: Record<string, unknown>) => void) => {
      const c = JSON.parse(JSON.stringify(original));
      mut(c.entries[0]);
      store.map.set(key, JSON.stringify(c));
    };
    put((e) => (e.signerSetHash = "0x00"));
    expect(peek()).toBe(false);
    put((e) => (e.schemeId = "3"));
    expect(peek()).toBe(false);
    put((e) => (e.chainId = 10));
    expect(peek()).toBe(false);
    put((e) => (e.fetchedAt = T0 + 100000));
    expect(peek()).toBe(false);
    // response for another name swapped in under alice.eth
    const g = gw(1);
    g.setRecord("bob.eth", META_B);
    const bobResp = g.handleRequest(RESOLVER, encodeResolveCallData("bob.eth", new Uint8Array(0))).body.data!;
    put((e) => (e.responseHex = bobResp));
    expect(peek()).toBe(false);
    store.map.set(key, "{not json");
    expect(peek()).toBe(false);
    store.map.set(key, JSON.stringify({ v: 2, entries: [] }));
    expect(peek()).toBe(false);
  });

  it("verifies the signer set on read: a rotated signer invalidates cached entries", async () => {
    const store = mem();
    await resolver(1, gatewayFetch(gw(1)).f, { storage: store }).resolve("alice.eth");
    const rotated = resolver(1, fakeFetch(() => new Error("x")).f, {
      storage: store,
      authorizedSigners: [toChecksumAddress("0x" + "ab".repeat(20))]
    });
    expect(rotated.peekCached("alice.eth").ok).toBe(false);
  });

  it("a failing or throwing storage never breaks a verified result", async () => {
    const broken: ResolutionStorage = {
      getItem: () => {
        throw new Error("denied");
      },
      setItem: () => {
        throw new Error("quota");
      },
      removeItem: () => {
        throw new Error("denied");
      }
    };
    const r = resolver(1, gatewayFetch(gw(1)).f, { storage: broken });
    expect((await r.resolve("alice.eth")).ok).toBe(true);
    r.handleRefreshEvent({ type: "refresh" });
  });

  it("a bad gateway answer never overwrites a good cache entry", async () => {
    const store = mem();
    await resolver(1, gatewayFetch(gw(1)).f, { storage: store }).resolve("alice.eth");
    clock = T0 + 50;
    const evil = resolver(1, gatewayFetch(gw(1, RESOLVER, 300, META_B, OTHER_PK)).f, { storage: store, refreshCooldownSeconds: 0 });
    const out = await evil.resolve("alice.eth", { forceRefresh: true });
    expect(out).toMatchObject({ ok: false, code: "VERIFICATION_FAILED" });
    expect(evil.peekCached("alice.eth")).toMatchObject({ ok: true });
  });
});

describe("bounded invalidation on refresh events", () => {
  afterEach(() => {
    clock = T0;
  });

  async function warm(store: ReturnType<typeof mem>, names: string[], extra = {}) {
    const g = gw(1);
    for (const n of names) g.setRecord(n, META);
    const f = gatewayFetch(g);
    const r = resolver(1, f.f, { storage: store, ...extra });
    for (const n of names) await r.resolve(n);
    return { r, f };
  }

  it("bounds the cache size and evicts the oldest", async () => {
    const store = mem();
    const names = ["a1.eth", "a2.eth", "a3.eth", "a4.eth"];
    const { r } = await warm(store, names, { maxEntries: 2 });
    expect(r.peekCached("a1.eth").ok).toBe(false);
    expect(r.peekCached("a2.eth").ok).toBe(false);
    expect(r.peekCached("a3.eth").ok).toBe(true);
    expect(r.peekCached("a4.eth").ok).toBe(true);
    const stored = JSON.parse([...store.map.values()][0]);
    expect(stored.entries.length).toBeLessThanOrEqual(2);
  });

  it("clamps maxEntries to the ceiling", async () => {
    const store = mem();
    const names = Array.from({ length: 5 }, (_, i) => `n${i}.eth`);
    const { r } = await warm(store, names, { maxEntries: 100000 });
    expect(r.peekCached("n0.eth").ok).toBe(true);
  });

  it("refresh event clears one name or all", async () => {
    const store = mem();
    const { r } = await warm(store, ["a1.eth", "a2.eth"]);
    r.handleRefreshEvent({ type: "refresh", ensName: "A1.eth" });
    expect(r.peekCached("a1.eth").ok).toBe(false);
    expect(r.peekCached("a2.eth").ok).toBe(true);
    r.handleRefreshEvent({ type: "refresh" });
    expect(r.peekCached("a2.eth").ok).toBe(false);
    expect(store.map.size).toBe(0);
  });

  it("chainChanged to another chain clears and blocks, changing back unblocks without restoring", async () => {
    const store = mem();
    const { r } = await warm(store, ["a1.eth"]);
    r.handleRefreshEvent({ type: "chainChanged", chainId: "0xa" });
    expect(r.blocked).toMatch(/bound to chain 1/);
    expect(r.peekCached("a1.eth")).toMatchObject({ ok: false, code: "CHAIN_MISMATCH", status: "BLOCKED" });
    expect(store.map.size).toBe(0);
    r.handleRefreshEvent({ type: "chainChanged", chainId: 1 });
    expect(r.blocked).toBeNull();
    expect(r.peekCached("a1.eth")).toMatchObject({ ok: false, code: "CACHE_EXPIRED" });
    r.handleRefreshEvent({ type: "chainChanged", chainId: "garbage" });
    expect(r.blocked).toMatch(/unreadable/);
  });

  it("attachChainEvents wires wallet chainChanged and detaches", async () => {
    const handlers = new Map<string, (...a: unknown[]) => void>();
    const src = {
      on: (e: string, l: (...a: unknown[]) => void) => void handlers.set(e, l),
      removeListener: (e: string) => void handlers.delete(e)
    };
    const { r } = await warm(mem(), ["a1.eth"]);
    const detach = r.attachChainEvents(src);
    handlers.get("chainChanged")!("0x89");
    expect(r.blocked).not.toBeNull();
    detach();
    expect(handlers.size).toBe(0);
  });

  it("resolverChanged to an untrusted resolver clears and blocks; same resolver is a no-op", async () => {
    const store = mem();
    const { r } = await warm(store, ["a1.eth"]);
    r.handleRefreshEvent({ type: "resolverChanged", resolverAddress: RESOLVER.toUpperCase().replace("0X", "0x") });
    expect(r.peekCached("a1.eth").ok).toBe(true);
    r.handleRefreshEvent({ type: "resolverChanged", resolverAddress: RESOLVER_B });
    expect(r.blocked).toMatch(/resolver changed/);
    expect(store.map.size).toBe(0);
  });

  it("signersChanged re-keys the cache; an empty set clears and blocks", async () => {
    const store = mem();
    const { r } = await warm(store, ["a1.eth"]);
    r.handleRefreshEvent({ type: "signersChanged", authorizedSigners: [gw(1).signerAddress] });
    expect(r.peekCached("a1.eth").ok).toBe(false);
    r.handleRefreshEvent({ type: "signersChanged", authorizedSigners: [] });
    expect(r.blocked).toMatch(/No authorized/);
  });

  it("a forced refresh inside the cooldown reuses the cache and does not hit the gateway", async () => {
    const store = mem();
    const { r, f } = await warm(store, ["a1.eth"], { refreshCooldownSeconds: 30 });
    const before = f.calls.length;
    clock = T0 + 10;
    for (let i = 0; i < 5; i++) await r.resolve("a1.eth", { forceRefresh: true });
    expect(f.calls.length).toBe(before);
    clock = T0 + 40;
    const out = await r.resolve("a1.eth", { forceRefresh: true });
    expect(out.ok && out.resolution.source).toBe("gateway");
    expect(f.calls.length).toBe(before + 1);
  });
});

describe("display derivation is pure and verified", () => {
  const originalFetch = globalThis.fetch;
  const g = globalThis as Record<string, unknown>;
  const saved = { ls: g.localStorage, ss: g.sessionStorage, idb: g.indexedDB, ws: g.WebSocket };
  const navDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");

  afterEach(() => {
    globalThis.fetch = originalFetch;
    g.localStorage = saved.ls;
    g.sessionStorage = saved.ss;
    g.indexedDB = saved.idb;
    g.WebSocket = saved.ws;
    if (navDesc) Object.defineProperty(globalThis, "navigator", navDesc);
  });

  const resolution: VerifiedResolution = {
    ensName: "alice.eth", metaAddress: META, chainId: 1, resolverAddress: RESOLVER, schemeId: 1n,
    signer: "0x0", expires: BigInt(T0 + 300), validUntil: T0 + 300, fetchedAt: T0, source: "gateway"
  };

  it("makes zero calls or writes to fetch, storage, IndexedDB, WebSocket and clipboard", () => {
    const spies = Array.from({ length: 9 }, () => vi.fn());
    globalThis.fetch = spies[0] as unknown as typeof fetch;
    g.localStorage = { getItem: spies[1], setItem: spies[2], removeItem: spies[3], clear: spies[3] };
    g.sessionStorage = { getItem: spies[1], setItem: spies[2], removeItem: spies[3], clear: spies[3] };
    g.indexedDB = { open: spies[4] };
    g.WebSocket = spies[5];
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: { clipboard: { writeText: spies[6], write: spies[7], readText: spies[8] } }
    });
    const out = deriveAddressForDisplay(resolution, 1, RESOLVER, new Uint8Array(32).fill(7));
    expect(out.stealthAddress).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(out.chainId).toBe(1);
    for (const s of spies) expect(s).not.toHaveBeenCalled();
  });

  it("refuses another chain, another resolver, another scheme, and an unverified chain", () => {
    expect(() => deriveAddressForDisplay(resolution, 10, RESOLVER)).toThrow(/bound to chain 1/);
    expect(() => deriveAddressForDisplay(resolution, 1, RESOLVER_B)).toThrow(/different resolver/);
    expect(() => deriveAddressForDisplay({ ...resolution, schemeId: 3n }, 1, RESOLVER)).toThrow(/schemeId 1/);
    expect(() => deriveAddressForDisplay({ ...resolution, chainId: 424242 }, 424242, RESOLVER)).toThrow(/Unsupported or unverified/);
  });

  it("resolveForDisplay returns an address only for a verified chain", async () => {
    const { f } = gatewayFetch(gw(1));
    const shown = await resolver(1, f).resolveForDisplay("alice.eth", { ephemeralPrivKey: new Uint8Array(32).fill(7) });
    expect(shown.ok).toBe(true);
    if (shown.ok) {
      expect(shown.address.chainId).toBe(1);
      expect(shown.address.deployment.chainId).toBe(1);
    }
  });

  it("same name resolves to independent addresses per chain, never crossed", async () => {
    const a = await resolver(1, gatewayFetch(gw(1, RESOLVER, 300, META)).f).resolveForDisplay("alice.eth", { ephemeralPrivKey: new Uint8Array(32).fill(9) });
    const b = await resolver(10, gatewayFetch(gw(10, RESOLVER, 300, META_B)).f).resolveForDisplay("alice.eth", { ephemeralPrivKey: new Uint8Array(32).fill(9) });
    expect(a.ok && b.ok).toBe(true);
    if (a.ok && b.ok) {
      expect(a.address.chainId).toBe(1);
      expect(b.address.chainId).toBe(10);
      expect(a.address.stealthAddress).not.toBe(b.address.stealthAddress);
    }
  });
});

describe("cache invalidation audit (D-394)", () => {
  afterEach(() => {
    clock = T0;
  });

  /** A fetch that answers only after release() is called, so events can land mid-flight. */
  function gatedFetch(g: StealthCcipGateway) {
    const inner = gatewayFetch(g);
    let release!: () => void;
    const gate = new Promise<void>((res) => (release = res));
    const f = (async (url: string, init?: RequestInit) => {
      await gate;
      return inner.f(url, init);
    }) as unknown as typeof fetch;
    return { f, release, calls: inner.calls };
  }

  it("a lookup in flight during chainChanged is neither cached nor returned", async () => {
    const store = mem();
    const g = gatedFetch(gw(1));
    const r = resolver(1, g.f, { storage: store });
    const pending = r.resolve("alice.eth");
    r.handleRefreshEvent({ type: "chainChanged", chainId: 10 });
    g.release();
    expect(await pending).toMatchObject({ ok: false, code: "CHAIN_MISMATCH", status: "BLOCKED" });
    expect(store.map.size).toBe(0);
    expect(store.writes).toBe(0);
    r.handleRefreshEvent({ type: "chainChanged", chainId: 1 });
    expect(r.peekCached("alice.eth")).toMatchObject({ ok: false, code: "CACHE_EXPIRED" });
  });

  it("a lookup in flight during a switch away and back is still discarded", async () => {
    const store = mem();
    const g = gatedFetch(gw(1));
    const r = resolver(1, g.f, { storage: store });
    const pending = r.resolve("alice.eth");
    r.handleRefreshEvent({ type: "chainChanged", chainId: 10 });
    r.handleRefreshEvent({ type: "chainChanged", chainId: 1 });
    g.release();
    expect(await pending).toMatchObject({ ok: false, code: "STALE_RESPONSE" });
    expect(store.writes).toBe(0);
  });

  it("a lookup in flight during a signer change or name refresh is not cached", async () => {
    for (const event of [
      { type: "signersChanged", authorizedSigners: [gw(1, RESOLVER, 300, META, OTHER_PK).signerAddress] },
      { type: "refresh", ensName: "alice.eth" },
      { type: "refresh" }
    ] as const) {
      const store = mem();
      const g = gatedFetch(gw(1));
      const r = resolver(1, g.f, { storage: store });
      const pending = r.resolve("alice.eth");
      r.handleRefreshEvent(event);
      g.release();
      expect(await pending).toMatchObject({ ok: false, code: "STALE_RESPONSE" });
      expect(store.writes).toBe(0);
    }
  });

  it("an in-flight lookup with no event still caches normally", async () => {
    const store = mem();
    const g = gatedFetch(gw(1));
    const r = resolver(1, g.f, { storage: store });
    const pending = r.resolve("alice.eth");
    g.release();
    expect(await pending).toMatchObject({ ok: true });
    expect(store.writes).toBe(1);
  });

  it("two recipients on one store never read each other's entry", async () => {
    const store = mem();
    const g = gw(1);
    g.setRecord("bob.eth", META_B);
    const r = resolver(1, gatewayFetch(g).f, { storage: store });
    const a = await r.resolve("alice.eth");
    const b = await r.resolve("bob.eth");
    expect(a.ok && b.ok && a.resolution.metaAddress).toBe(META);
    expect(a.ok && b.ok && b.resolution.metaAddress).toBe(META_B);
    const offline = resolver(1, fakeFetch(() => new Error("offline")).f, { storage: store });
    const pa = offline.peekCached("alice.eth");
    const pb = offline.peekCached("bob.eth");
    expect(pa.ok && pa.resolution.metaAddress).toBe(META);
    expect(pb.ok && pb.resolution.metaAddress).toBe(META_B);
    expect(offline.peekCached("carol.eth")).toMatchObject({ ok: false, code: "CACHE_EXPIRED" });
  });

  it("another deployment (resolver address or chain) on the same store never reads the entry", async () => {
    const store = mem();
    await resolver(1, gatewayFetch(gw(1)).f, { storage: store }).resolve("alice.eth");
    const otherResolver = new VerifiedMetaAddressResolver({
      chainId: 1,
      resolverAddress: RESOLVER_B,
      authorizedSigners: [gw(1).signerAddress],
      gatewayUrls: URLS,
      fetchImpl: fakeFetch(() => new Error("offline")).f,
      nowSeconds: now,
      storage: store
    });
    expect(otherResolver.peekCached("alice.eth")).toMatchObject({ ok: false, code: "CACHE_EXPIRED" });
    const otherChain = resolver(10, fakeFetch(() => new Error("offline")).f, { storage: store });
    expect(otherChain.peekCached("alice.eth")).toMatchObject({ ok: false });
    // Copying the stored blob under the other deployment's key still fails re-verification.
    const [key, blob] = [...store.map.entries()][0];
    const forged = mem();
    forged.map.set(key.replace(`:1:${RESOLVER}`, `:10:${RESOLVER}`), blob);
    expect(resolver(10, fakeFetch(() => new Error("offline")).f, { storage: forged }).peekCached("alice.eth")).toMatchObject({
      ok: false
    });
  });

  it("failed responses are never cached: HTTP error, malformed, wrong signer, expired", async () => {
    const cases: Array<() => typeof fetch> = [
      () => fakeFetch(() => ({ status: 500, body: {} })).f,
      () => fakeFetch(() => ({ status: 200, body: { data: "0x12" } })).f,
      () => fakeFetch(() => ({ status: 200, body: {} })).f,
      () => gatewayFetch(gw(1, RESOLVER, 300, META, OTHER_PK)).f,
      () =>
        gatewayFetch(
          new StealthCcipGateway({
            chainId: 1,
            resolverAddress: RESOLVER,
            signerPrivateKey: SIGNER_PK,
            ttlSeconds: 300,
            records: { "alice.eth": META },
            nowSeconds: () => T0 - 10_000
          })
        ).f
    ];
    for (let i = 0; i < cases.length; i++) {
      clock = T0;
      const store = mem();
      const f = cases[i]();
      const r = resolver(1, f, { storage: store });
      const out = await r.resolve("alice.eth");
      expect(out.ok).toBe(false);
      expect(store.writes).toBe(0);
      expect(store.map.size).toBe(0);
      expect(r.peekCached("alice.eth")).toMatchObject({ ok: false, code: "CACHE_EXPIRED" });
    }
  });

  it("an unknown name answered by the gateway is not cached", async () => {
    const store = mem();
    const r = resolver(1, gatewayFetch(gw(1)).f, { storage: store });
    const out = await r.resolve("nobody.eth");
    expect(out.ok).toBe(false);
    expect(store.writes).toBe(0);
  });
});
