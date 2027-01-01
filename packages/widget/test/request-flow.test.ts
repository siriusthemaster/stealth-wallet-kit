import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  EphemeralPayElement,
  HYBRID_SUITES,
  PaymentRequestSession,
  RequestStatusError,
  RequestStatusLine,
  createPaymentRequest,
  derivePaymentRequestAddress,
  generateHybridKeys,
  generateStealthMetaAddress,
  hexToBytes,
  hybridMetaAddressToUri,
  paymentRequestToFile,
  serializePaymentRequest,
  verifyPaymentRequest,
  type RequestScheme
} from "../src/index.js";

const NOW = 1_800_000_000;

function filled(n: number): Uint8Array {
  return new Uint8Array(32).fill(n);
}

function material(scheme: RequestScheme): { meta: string; spendingKey: Uint8Array } {
  if (scheme === "erc5564") return { meta: generateStealthMetaAddress(filled(0x11), filled(0x22)), spendingKey: filled(0x11) };
  const suite = HYBRID_SUITES[scheme];
  const seed = new Uint8Array(suite.keygenSeedLength).map((_, i) => (i * 5 + 1) & 0xff);
  seed.set(filled(0x11), 0);
  seed.set(filled(0x22), 32);
  const keys = generateHybridKeys(seed, suite);
  return { meta: hybridMetaAddressToUri(keys.metaAddress), spendingKey: keys.spendingKey };
}

function request(scheme: RequestScheme, over: { chainId?: number; ttlSeconds?: number } = {}) {
  const m = material(scheme);
  return createPaymentRequest({ scheme, metaAddress: m.meta, spendingKey: m.spendingKey, chainId: over.chainId ?? 1, amount: "5", now: NOW, ttlSeconds: over.ttlSeconds ?? 600 });
}

type G = Record<string, unknown>;
const g = globalThis as G;

describe("derivation and display perform zero outbound calls and zero writes", () => {
  const saved: G = {};
  const keys = ["fetch", "localStorage", "sessionStorage", "indexedDB", "WebSocket", "XMLHttpRequest"];
  const navDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const spies = {
    fetch: vi.fn(), wsCtor: vi.fn(), xhr: vi.fn(), idbOpen: vi.fn(),
    lsGet: vi.fn(), lsSet: vi.fn(), ssGet: vi.fn(), ssSet: vi.fn(),
    clipWrite: vi.fn(), clipWriteText: vi.fn(), clipRead: vi.fn(), clipReadText: vi.fn()
  };

  beforeEach(() => {
    for (const k of keys) saved[k] = g[k];
    for (const s of Object.values(spies)) s.mockReset();
    g.fetch = spies.fetch;
    g.WebSocket = spies.wsCtor;
    g.XMLHttpRequest = spies.xhr;
    g.indexedDB = { open: spies.idbOpen, deleteDatabase: vi.fn() };
    g.localStorage = { getItem: spies.lsGet, setItem: spies.lsSet, removeItem: vi.fn(), clear: vi.fn() };
    g.sessionStorage = { getItem: spies.ssGet, setItem: spies.ssSet, removeItem: vi.fn(), clear: vi.fn() };
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: { clipboard: { write: spies.clipWrite, writeText: spies.clipWriteText, read: spies.clipRead, readText: spies.clipReadText } }
    });
  });

  afterEach(() => {
    for (const k of keys) g[k] = saved[k];
    if (navDesc) Object.defineProperty(globalThis, "navigator", navDesc);
    vi.useRealTimers();
  });

  const total = () => Object.values(spies).reduce((n, s) => n + s.mock.calls.length, 0);

  it.each(["mlkem1024", "mlkem768", "erc5564"] as const)("%s: create, verify, derive, session, display", (scheme) => {
    const env = request(scheme);
    const text = serializePaymentRequest(env);
    const file = paymentRequestToFile(env);
    const v = verifyPaymentRequest(text, { now: NOW, expectedChainId: 1 });
    if (!v.ok) throw new Error(v.reason);
    derivePaymentRequestAddress(v.request, { now: NOW });
    const session = new PaymentRequestSession({ expectedChainId: 1, clock: () => NOW });
    session.importText(file.content);
    session.verify();
    session.showAddress();
    const view = session.view();
    expect(view.status).toBe("ADDRESS_READY");
    expect(view.address?.stealthAddress).toMatch(/^0x[0-9a-fA-F]{40}$/);
    session.requestText();
    expect(total()).toBe(0);
    for (const [name, spy] of Object.entries(spies)) expect(spy, name).toHaveBeenCalledTimes(0);
  });

  it("widget render with a request touches no clipboard, no network and no new storage writes", () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW * 1000);
    const env = request("mlkem1024");
    const attrs = new Map<string, string>([["chain-id", "1"], ["request", serializePaymentRequest(env)]]);
    const el = new EphemeralPayElement();
    const shadow = { innerHTML: "" };
    Object.defineProperty(el, "shadowRoot", { value: shadow, configurable: true });
    (el as unknown as { getAttribute: (k: string) => string | null }).getAttribute = (k) => attrs.get(k) ?? null;
    spies.lsGet.mockClear();
    el.prepareAndRender();
    expect(shadow.innerHTML).toContain("STATUS: ADDRESS_READY");
    expect(spies.fetch).toHaveBeenCalledTimes(0);
    expect(spies.wsCtor).toHaveBeenCalledTimes(0);
    expect(spies.idbOpen).toHaveBeenCalledTimes(0);
    expect(spies.lsSet).toHaveBeenCalledTimes(0);
    expect(spies.ssSet).toHaveBeenCalledTimes(0);
    expect(spies.clipWrite).toHaveBeenCalledTimes(0);
    expect(spies.clipWriteText).toHaveBeenCalledTimes(0);
    expect(spies.clipRead).toHaveBeenCalledTimes(0);
    expect(spies.clipReadText).toHaveBeenCalledTimes(0);
  });

  it("the copy button is the only clipboard write, once per explicit action", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW * 1000);
    const env = request("mlkem768");
    const el = new EphemeralPayElement();
    const shadow = { innerHTML: "" };
    Object.defineProperty(el, "shadowRoot", { value: shadow, configurable: true });
    (el as unknown as { getAttribute: (k: string) => string | null }).getAttribute = (k) =>
      new Map([["chain-id", "1"], ["request", serializePaymentRequest(env)]]).get(k) ?? null;
    el.prepareAndRender();
    expect(spies.clipWriteText).toHaveBeenCalledTimes(0);
    await el.copyRequest();
    expect(spies.clipWriteText).toHaveBeenCalledTimes(1);
    expect(spies.clipWriteText).toHaveBeenCalledWith(serializePaymentRequest(env));
    expect(shadow.innerHTML).toContain("Request copied.");
    spies.clipWriteText.mockRejectedValueOnce(new Error("denied"));
    await el.copyRequest();
    expect(shadow.innerHTML).toContain("Copy was blocked");
    expect(spies.fetch).toHaveBeenCalledTimes(0);
  });
});

describe("one forward-only status line and reasons for disabled controls", () => {
  it("status line only moves forward and REJECTED is terminal", () => {
    const line = new RequestStatusLine();
    line.transition("IMPORTED");
    line.transition("VERIFYING");
    expect(() => line.transition("IMPORTED")).toThrow(RequestStatusError);
    expect(() => line.transition("VERIFYING")).toThrow(RequestStatusError);
    line.transition("VERIFIED");
    line.transition("ADDRESS_READY");
    line.transition("REJECTED");
    expect(() => line.transition("ADDRESS_READY")).toThrow(RequestStatusError);
    expect(line.history).toEqual(["IDLE", "IMPORTED", "VERIFYING", "VERIFIED", "ADDRESS_READY", "REJECTED"]);
  });

  it("every control state has a reason exactly when it is disabled", () => {
    const text = serializePaymentRequest(request("mlkem1024"));
    const s = new PaymentRequestSession({ expectedChainId: 1, clock: () => NOW });
    const check = () => {
      for (const [name, c] of Object.entries(s.controls())) {
        if (c.enabled) expect(c.disabledReason, `${s.status} ${name}`).toBeNull();
        else expect((c.disabledReason ?? "").length, `${s.status} ${name}`).toBeGreaterThan(5);
      }
    };
    check();
    expect(s.controls().verify.disabledReason).toMatch(/Paste a request/);
    s.importText("   ");
    expect(s.status).toBe("IDLE");
    s.importText(text);
    check();
    expect(s.controls().verify.enabled).toBe(true);
    s.importText("");
    check();
    expect(s.controls().verify.enabled).toBe(false);
    expect(s.status).toBe("IMPORTED");
    s.importText(text);
    expect(s.showAddress()).toBe(false);
    expect(s.controls().showAddress.disabledReason).toMatch(/Verify the request first/);
    s.verify();
    check();
    expect(s.controls().showAddress.enabled).toBe(true);
    expect(s.controls().pay.enabled).toBe(false);
    s.showAddress();
    check();
    expect(s.controls().pay.enabled).toBe(true);
    expect(s.status).toBe("ADDRESS_READY");
    expect(s.statusLine.history).toEqual(["IDLE", "IMPORTED", "VERIFYING", "VERIFIED", "ADDRESS_READY"]);
  });

  it("rejection is terminal, hides everything, and explains each control", () => {
    const text = serializePaymentRequest(request("erc5564"));
    const s = new PaymentRequestSession({ expectedChainId: 10, clock: () => NOW });
    s.importText(text);
    expect(s.verify()).toBe(false);
    const v = s.view();
    expect(v.status).toBe("REJECTED");
    expect(v.rejection?.code).toBe("WRONG_CHAIN");
    expect(v.address).toBeNull();
    expect(v.summary).toBeNull();
    expect(s.requestText()).toBeNull();
    expect(s.showAddress()).toBe(false);
    expect(s.verify()).toBe(false);
    for (const c of Object.values(v.controls)) {
      if (!c.enabled) expect(c.disabledReason).toBeTruthy();
    }
    expect(v.controls.startOver.enabled).toBe(true);
    expect(v.statusText).toMatch(/^REJECTED: WRONG_CHAIN/);
  });

  it("an address is hidden as soon as the request expires, even while shown", () => {
    let now = NOW;
    const s = new PaymentRequestSession({ expectedChainId: 1, clock: () => now });
    s.importText(serializePaymentRequest(request("mlkem1024", { ttlSeconds: 60 })));
    s.verify();
    s.showAddress();
    expect(s.view().address).not.toBeNull();
    now = NOW + 60;
    const v = s.view();
    expect(v.status).toBe("REJECTED");
    expect(v.rejection?.code).toBe("EXPIRED");
    expect(v.address).toBeNull();
    expect(s.requestText()).toBeNull();
  });

  it("an expired request never passes verify and never reaches an address", () => {
    const s = new PaymentRequestSession({ expectedChainId: 1, clock: () => NOW + 601 });
    s.importText(serializePaymentRequest(request("mlkem1024")));
    expect(s.verify()).toBe(false);
    expect(s.view().rejection?.code).toBe("EXPIRED");
    expect(s.view().address).toBeNull();
  });

  it("file import verifies end to end and rejects oversize files", async () => {
    const file = paymentRequestToFile(request("mlkem768"));
    const s = new PaymentRequestSession({ expectedChainId: 1, clock: () => NOW });
    expect(await s.importFile({ name: file.filename, size: file.content.length, text: async () => file.content })).toBe(true);
    expect(s.verify()).toBe(true);
    const big = new PaymentRequestSession({ expectedChainId: 1, clock: () => NOW });
    expect(await big.importFile({ size: 1_000_000, text: async () => { throw new Error("must not read"); } })).toBe(false);
    expect(big.view().rejection?.code).toBe("TOO_LARGE");
    expect(big.view().address).toBeNull();
  });
});

describe("<ephemeral-pay> request integration", () => {
  function mount(attrs: Record<string, string>) {
    const map = new Map(Object.entries(attrs));
    const el = new EphemeralPayElement();
    const shadow = { innerHTML: "" };
    Object.defineProperty(el, "shadowRoot", { value: shadow, configurable: true });
    (el as unknown as { getAttribute: (k: string) => string | null }).getAttribute = (k) => map.get(k) ?? null;
    return { el, shadow, map };
  }

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW * 1000);
  });
  afterEach(() => vi.useRealTimers());

  it.each(["mlkem1024", "mlkem768", "erc5564"] as const)("%s request attribute shows the signed payment and a verified address", (scheme) => {
    const env = request(scheme);
    const { el, shadow } = mount({ "chain-id": "1", request: serializePaymentRequest(env), amount: "999", asset: "DAI" });
    el.prepareAndRender();
    const html = shadow.innerHTML;
    expect(html).toContain("STATUS: ADDRESS_READY");
    expect(html).toContain("Verified Stealth Receive Address (Chain 1)");
    expect(html).toContain("0.000000000000000005 ETH on chain 1");
    // The unsigned attributes never override the signed values.
    expect(html).not.toContain(">999 DAI");
    expect(html).not.toContain("DAI");
    expect(html.match(/data-testid="status-line"/g)).toHaveLength(1);
    expect(el.getRequestView()?.address?.stealthAddress).toMatch(/^0x/);
    if (scheme === "mlkem1024") expect(html).toContain("provisional, not registered by ERC-8441");
  });

  it("wrong widget chain, expired, tampered and malformed requests render no address", () => {
    const good = serializePaymentRequest(request("mlkem1024"));
    const tampered = good.slice(0, -4) + (good.endsWith("AAAA") ? "BBBB" : "AAAA");
    const cases: Array<[string, Record<string, string>, string]> = [
      ["wrong chain", { "chain-id": "10", request: good }, "WRONG_CHAIN"],
      ["tampered", { "chain-id": "1", request: tampered }, "REJECTED"],
      ["malformed", { "chain-id": "1", request: "hello" }, "MALFORMED"],
      ["unverified widget chain", { "chain-id": "999999", request: good }, "WRONG_CHAIN"]
    ];
    for (const [name, attrs, code] of cases) {
      const { el, shadow } = mount(attrs);
      el.prepareAndRender();
      expect(shadow.innerHTML, name).toContain(code);
      expect(shadow.innerHTML, name).toContain("Hidden until");
      expect(shadow.innerHTML, name).not.toContain("Verified Stealth Receive Address");
      expect(el.getRequestView()?.address, name).toBeNull();
    }
    vi.setSystemTime((NOW + 601) * 1000);
    const { el, shadow } = mount({ "chain-id": "1", request: good });
    el.prepareAndRender();
    expect(shadow.innerHTML).toContain("EXPIRED");
    expect(shadow.innerHTML).not.toContain("Verified Stealth Receive Address");
  });

  it("a request that expires after it was shown disappears on the next render", () => {
    const { el, shadow } = mount({ "chain-id": "1", request: serializePaymentRequest(request("mlkem768", { ttlSeconds: 60 })) });
    el.prepareAndRender();
    expect(shadow.innerHTML).toContain("Verified Stealth Receive Address");
    vi.setSystemTime((NOW + 61) * 1000);
    el.render();
    expect(shadow.innerHTML).not.toContain("Verified Stealth Receive Address");
    expect(shadow.innerHTML).toContain("EXPIRED");
  });

  it("paste then verify, file import, start over", async () => {
    const { el, shadow } = mount({ "chain-id": "1" });
    el.prepareAndRender();
    expect(shadow.innerHTML).toContain("Paste a request or import a file first.");
    el.stageRequestText(serializePaymentRequest(request("mlkem1024")));
    el.verifyRequest();
    expect(shadow.innerHTML).toContain("STATUS: ADDRESS_READY");
    el.startOver();
    expect(el.getRequestView()).toBeNull();
    expect(shadow.innerHTML).not.toContain("Verified Stealth Receive Address");
    const file = paymentRequestToFile(request("erc5564"));
    await el.importRequestFile({ name: file.filename, size: file.content.length, text: async () => file.content });
    expect(shadow.innerHTML).toContain("STATUS: ADDRESS_READY");
    await el.importRequestFile({ size: 5_000_000, text: async () => "" });
    expect(shadow.innerHTML).toContain("TOO_LARGE");
    expect(shadow.innerHTML).not.toContain("Verified Stealth Receive Address");
  });

  it("every disabled button in the legacy and request views states why (regression: bare disabled pay button)", () => {
    const check = (html: string) => {
      const buttons = [...html.matchAll(/<button[^>]*data-action="([a-zA-Z]+)"[^>]*>/g)];
      expect(buttons.length).toBeGreaterThan(3);
      for (const [tag, action] of buttons) {
        if (!/\sdisabled(\s|>)/.test(tag)) continue;
        expect(tag, action).toMatch(/title="[^"]{6,}"/);
        const reason = new RegExp(`data-reason-for="${action}">([^<]{6,})</div>`).exec(html);
        expect(reason, `visible reason for ${action}`).not.toBeNull();
      }
    };
    const legacyBlocked = mount({ recipient: generateStealthMetaAddress(filled(0x11), filled(0x22)), "chain-id": "999999" });
    legacyBlocked.el.prepareAndRender();
    check(legacyBlocked.shadow.innerHTML);
    expect(legacyBlocked.shadow.innerHTML).toContain("Chain or deployment config is not verified.");
    const legacyEns = mount({ recipient: "alice.eth", "chain-id": "1" });
    legacyEns.el.prepareAndRender();
    check(legacyEns.shadow.innerHTML);
    const req = mount({ "chain-id": "1", request: serializePaymentRequest(request("mlkem1024")) });
    req.el.prepareAndRender();
    check(req.shadow.innerHTML);
    const rejected = mount({ "chain-id": "10", request: serializePaymentRequest(request("mlkem1024")) });
    rejected.el.prepareAndRender();
    check(rejected.shadow.innerHTML);
  });

  it("escapes request-derived text", () => {
    const { el, shadow } = mount({ "chain-id": "1", request: "<img src=x onerror=alert(1)>" });
    el.prepareAndRender();
    expect(shadow.innerHTML).not.toContain("<img src=x");
    expect(shadow.innerHTML).not.toContain("onerror");
  });

  it("existing plain recipient flow is unchanged", () => {
    const { el, shadow } = mount({ recipient: generateStealthMetaAddress(filled(0x11), filled(0x22)), "chain-id": "1" });
    el.prepareAndRender(filled(0x33));
    expect(shadow.innerHTML).toContain("Verified Stealth Receive Address (Chain 1)");
    expect(shadow.innerHTML).toContain("STATUS: ADDRESS_READY");
    expect(hexToBytes("0x00").length).toBe(1);
  });
});
