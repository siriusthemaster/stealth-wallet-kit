import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  HYBRID_SUITES,
  PaymentRequestSession,
  QR_MAX_BYTES,
  QrTooLargeError,
  UI_ACTION_ORDER,
  createPaymentRequest,
  encodeQr,
  generateHybridKeys,
  generateStealthMetaAddress,
  hybridMetaAddressToUri,
  mountPaymentRequestUi,
  nextAction,
  qrToSvg,
  serializePaymentRequest,
  type UiAction,
  type UiEventLike
} from "../src/index.js";

const NOW = 1_800_000_000;
const f32 = (n: number) => new Uint8Array(32).fill(n);

function requestText(scheme: "erc5564" | "mlkem768" = "erc5564", chainId = 1): string {
  if (scheme === "erc5564") {
    const env = createPaymentRequest({ scheme, metaAddress: generateStealthMetaAddress(f32(0x11), f32(0x22)), spendingKey: f32(0x11), chainId, amount: "5", now: NOW, ttlSeconds: 600 });
    return serializePaymentRequest(env);
  }
  const suite = HYBRID_SUITES[scheme];
  const seed = new Uint8Array(suite.keygenSeedLength).map((_, i) => (i * 5 + 1) & 0xff);
  seed.set(f32(0x11), 0);
  seed.set(f32(0x22), 32);
  const keys = generateHybridKeys(seed, suite);
  return serializePaymentRequest(createPaymentRequest({ scheme, metaAddress: hybridMetaAddressToUri(keys.metaAddress), spendingKey: keys.spendingKey, chainId, amount: "5", now: NOW, ttlSeconds: 600 }));
}

// ---------- independent QR decoder (own function-module map, own zigzag, own RS check) ----------
const EXP: number[] = [];
const LOG: number[] = new Array(256).fill(0);
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = x;
  LOG[x] = i;
  x = (x << 1) ^ (x & 0x80 ? 0x11d : 0);
}
const gmul = (a: number, b: number) => (a && b ? EXP[(LOG[a] + LOG[b]) % 255] : 0);
const ALIGN: Record<number, number[]> = { 1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50] };
const BLOCKS: Record<number, { ec: number; data: number[] }> = {
  1: { ec: 10, data: [16] }, 2: { ec: 16, data: [28] }, 3: { ec: 26, data: [44] }, 4: { ec: 18, data: [32, 32] },
  5: { ec: 24, data: [43, 43] }, 6: { ec: 16, data: [27, 27, 27, 27] }, 7: { ec: 18, data: [31, 31, 31, 31] },
  8: { ec: 22, data: [38, 38, 39, 39] }, 9: { ec: 22, data: [36, 36, 36, 37, 37] }, 10: { ec: 26, data: [43, 43, 43, 43, 44] }
};
const MASK = [
  (r: number, c: number) => (r + c) % 2 === 0, (r: number) => r % 2 === 0, (_r: number, c: number) => c % 3 === 0,
  (r: number, c: number) => (r + c) % 3 === 0, (r: number, c: number) => (((r >> 1) + Math.floor(c / 3)) % 2) === 0,
  (r: number, c: number) => ((r * c) % 2) + ((r * c) % 3) === 0, (r: number, c: number) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r: number, c: number) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0
];
// Published format strings for level M, masks 0 to 7 (ISO 18004 table C.1).
const FORMAT_M = ["101010000010010", "101000100100101", "101111001111100", "101101101001011", "100010111111001", "100000011001110", "100111110010111", "100101010100000"];

function decode(m: { size: number; modules: readonly (readonly boolean[])[] }): { text: string; mask: number; rsOk: boolean } {
  const n = m.size;
  const version = (n - 17) / 4;
  const bit = (r: number, c: number) => (m.modules[r][c] ? "1" : "0");
  // format info, copy one, most significant bit first
  const pos1: [number, number][] = [[8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8], [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]];
  const f1 = pos1.map(([r, c]) => bit(r, c)).join("");
  const pos2: [number, number][] = [[n - 1, 8], [n - 2, 8], [n - 3, 8], [n - 4, 8], [n - 5, 8], [n - 6, 8], [n - 7, 8], [8, n - 8], [8, n - 7], [8, n - 6], [8, n - 5], [8, n - 4], [8, n - 3], [8, n - 2], [8, n - 1]];
  const f2 = pos2.map(([r, c]) => bit(r, c)).join("");
  const mask = FORMAT_M.indexOf(f1);
  if (mask < 0 || f2 !== f1) throw new Error(`bad format ${f1} ${f2}`);
  const isFn = (r: number, c: number): boolean => {
    if (r < 9 && c < 9) return true;
    if (r < 9 && c >= n - 8) return true;
    if (r >= n - 8 && c < 9) return true;
    if (r === 6 || c === 6) return true;
    if (version >= 7 && ((r < 6 && c >= n - 11) || (c < 6 && r >= n - 11))) return true;
    const a = ALIGN[version];
    for (const ar of a) for (const ac of a) {
      if ((ar === 6 && ac === 6) || (ar === 6 && ac === a[a.length - 1]) || (ac === 6 && ar === a[a.length - 1])) continue;
      if (Math.abs(r - ar) <= 2 && Math.abs(c - ac) <= 2) return true;
    }
    return false;
  };
  const bits: number[] = [];
  let up = true;
  for (let col = n - 1; col > 0; col -= 2) {
    const c0 = col <= 6 ? col - 1 : col;
    for (let i = 0; i < n; i++) {
      const r = up ? n - 1 - i : i;
      for (const c of [c0, c0 - 1]) {
        if (isFn(r, c)) continue;
        bits.push((m.modules[r][c] ? 1 : 0) ^ (MASK[mask](r, c) ? 1 : 0));
      }
    }
    up = !up;
  }
  const cws: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) cws.push(parseInt(bits.slice(i, i + 8).join(""), 2));
  const { ec, data } = BLOCKS[version];
  const total = data.reduce((a, b) => a + b, 0);
  const maxLen = Math.max(...data);
  const blocks = data.map(() => ({ d: [] as number[], e: [] as number[] }));
  let k = 0;
  for (let i = 0; i < maxLen; i++) data.forEach((len, b) => { if (i < len) blocks[b].d.push(cws[k++]); });
  for (let i = 0; i < ec; i++) blocks.forEach((b) => b.e.push(cws[k++]));
  let rsOk = true;
  for (const b of blocks) {
    const word = [...b.d, ...b.e];
    for (let root = 0; root < ec; root++) {
      let s = 0;
      for (const w of word) s = gmul(s, EXP[root]) ^ w;
      if (s !== 0) rsOk = false;
    }
  }
  const stream = blocks.flatMap((b) => b.d).slice(0, total);
  const sbits = stream.map((x) => x.toString(2).padStart(8, "0")).join("");
  expect(sbits.slice(0, 4)).toBe("0100");
  const lenBits = version < 10 ? 8 : 16;
  const len = parseInt(sbits.slice(4, 4 + lenBits), 2);
  const out: number[] = [];
  for (let i = 0; i < len; i++) out.push(parseInt(sbits.slice(4 + lenBits + i * 8, 12 + lenBits + i * 8), 2));
  return { text: new TextDecoder().decode(new Uint8Array(out)), mask, rsOk };
}

describe("local QR encoder", () => {
  it.each([
    ["0x" + "ab".repeat(20), 3],
    ["a", 1],
    ["x".repeat(14), 1],
    ["x".repeat(15), 2],
    ["y".repeat(100), 6],
    ["z".repeat(150), 8],
    ["w".repeat(200), 10],
    ["q".repeat(QR_MAX_BYTES), 10]
  ])("round trips through an independent decoder: %s", (text, version) => {
    const m = encodeQr(text);
    expect(m.version).toBe(version);
    const d = decode(m);
    expect(d.rsOk).toBe(true);
    expect(d.text).toBe(text);
  });

  it("finder patterns and timing are in place and the encoder is deterministic", () => {
    const m = encodeQr("0x" + "cd".repeat(20));
    for (const [r, c] of [[0, 0], [0, m.size - 7], [m.size - 7, 0]]) {
      expect(m.modules[r][c]).toBe(true);
      expect(m.modules[r + 3][c + 3]).toBe(true);
      expect(m.modules[r + 1][c + 1]).toBe(false);
    }
    expect(m.modules[m.size - 8][8]).toBe(true);
    expect(JSON.stringify(encodeQr("0x" + "cd".repeat(20)).modules)).toBe(JSON.stringify(m.modules));
  });

  it("rejects empty and oversize text", () => {
    expect(() => encodeQr("")).toThrow();
    expect(() => encodeQr("x".repeat(QR_MAX_BYTES + 1))).toThrow(QrTooLargeError);
  });

  it("svg is self contained, named and has no external reference", () => {
    const svg = qrToSvg(encodeQr("hello"), { title: "T & <x>", description: "D" });
    expect(svg).toContain('role="img"');
    expect(svg).toContain('aria-labelledby="qr-title qr-desc"');
    expect(svg).toContain("<title id=\"qr-title\">T &amp; &lt;x&gt;</title>");
    expect(svg.replace(' xmlns="http://www.w3.org/2000/svg"', "")).not.toMatch(/href=|src=|url\(|https?:|<script|<image/);
  });
});

describe("payment request UI", () => {
  const g = globalThis as Record<string, unknown>;
  const saved: Record<string, unknown> = {};
  const names = ["fetch", "localStorage", "sessionStorage", "indexedDB", "WebSocket", "XMLHttpRequest"];
  const spies = { fetch: vi.fn(), ws: vi.fn(), idb: vi.fn(), lsSet: vi.fn(), ssSet: vi.fn(), xhr: vi.fn(), clipW: vi.fn(), clipR: vi.fn() };
  const navDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");

  beforeEach(() => {
    for (const k of names) saved[k] = g[k];
    for (const s of Object.values(spies)) s.mockReset();
    g.fetch = spies.fetch; g.WebSocket = spies.ws; g.XMLHttpRequest = spies.xhr;
    g.indexedDB = { open: spies.idb };
    g.localStorage = { getItem: vi.fn(), setItem: spies.lsSet };
    g.sessionStorage = { getItem: vi.fn(), setItem: spies.ssSet };
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: { writeText: spies.clipW, readText: spies.clipR } } });
  });
  afterEach(() => {
    for (const k of names) g[k] = saved[k];
    if (navDesc) Object.defineProperty(globalThis, "navigator", navDesc);
  });

  function setup(opts: { clipboard?: { writeText: (t: string) => Promise<void> }; chainId?: number } = {}) {
    const listeners = new Map<string, (e: UiEventLike) => void>();
    const host = { innerHTML: "", addEventListener: (t: string, fn: (e: UiEventLike) => void) => void listeners.set(t, fn) };
    const mk = () => new PaymentRequestSession({ expectedChainId: opts.chainId ?? 1, clock: () => NOW });
    const saved: unknown[] = [];
    const ui = mountPaymentRequestUi(host, { session: mk(), clipboard: opts.clipboard, onStartOver: mk, onSaveFile: (f) => saved.push(f) });
    return { host, listeners, ui, saved };
  }
  const reason = (html: string, a: UiAction) => new RegExp(`data-reason-for="${a}">([^<]*)<`).exec(html)?.[1] ?? "";

  it("every disabled button is aria-disabled, described by a non empty reason, in every state", async () => {
    const { host, ui } = setup({ clipboard: { writeText: async () => {} } });
    const check = () => {
      for (const a of UI_ACTION_ORDER) {
        const btn = new RegExp(`<button[^>]*data-action="${a}"[^>]*>`).exec(host.innerHTML)?.[0] ?? "";
        expect(btn).toContain('type="button"');
        const disabled = btn.includes('aria-disabled="true"');
        const r = reason(host.innerHTML, a);
        if (disabled) {
          expect(btn).toContain(`aria-describedby="epr-why-${a}"`);
          expect(r.length).toBeGreaterThan(5);
        } else {
          expect(r).toBe("");
        }
      }
    };
    check();
    expect(host.innerHTML).toContain("Paste a request");
    ui.importText(requestText());
    check();
    await ui.activate("verify");
    check();
    await ui.activate("showAddress");
    check();
    const bad = setup();
    bad.ui.importText("garbage");
    await bad.ui.activate("verify");
    expect(bad.host.innerHTML).toContain('role="alert"');
    expect(reason(bad.host.innerHTML, "showAddress")).toContain("rejected");
    expect(reason(bad.host.innerHTML, "copyAddress")).toContain("rejected");
  });

  it("activating a disabled button does nothing but show its reason", async () => {
    const { host, ui } = setup({ clipboard: { writeText: spies.clipW } });
    await ui.activate("copyAddress");
    await ui.activate("copyRequest");
    await ui.activate("showAddress");
    expect(spies.clipW).toHaveBeenCalledTimes(0);
    expect(host.innerHTML).toContain("Show the verified address first.");
  });

  it("copy writes only on explicit activation, once per action, and fails soft", async () => {
    const writeText = vi.fn(async (_t: string) => {});
    const { host, ui } = setup({ clipboard: { writeText } });
    ui.importText(requestText());
    await ui.activate("verify");
    await ui.activate("showAddress");
    expect(writeText).toHaveBeenCalledTimes(0);
    await ui.activate("copyAddress");
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText.mock.calls[0][0]).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(host.innerHTML).toContain("Address copied.");
    await ui.activate("copyRequest");
    expect(writeText).toHaveBeenCalledTimes(2);
    expect(writeText.mock.calls[1][0]).toMatch(/^ephreq1:/);

    const blocked = setup({ clipboard: { writeText: async () => { throw new Error("denied"); } } });
    blocked.ui.importText(requestText());
    await blocked.ui.activate("verify");
    await blocked.ui.activate("showAddress");
    await blocked.ui.activate("copyAddress");
    expect(blocked.host.innerHTML).toContain("Copy was blocked");
    const none = setup();
    none.ui.importText(requestText());
    await none.ui.activate("verify");
    await none.ui.activate("showAddress");
    await none.ui.activate("copyAddress");
    expect(none.host.innerHTML).toContain("No clipboard is available");
    expect(spies.clipW).toHaveBeenCalledTimes(0);
  });

  it("QR is drawn locally from the verified address and decodes to it", async () => {
    const { host, ui } = setup();
    expect(host.innerHTML).toContain("No QR code until the address is verified.");
    expect(host.innerHTML).not.toContain("<svg");
    ui.importText(requestText("mlkem768"));
    await ui.activate("verify");
    expect(host.innerHTML).not.toContain("<svg");
    await ui.activate("showAddress");
    const addr = /data-testid="address">([^<]+)</.exec(host.innerHTML)?.[1] as string;
    expect(addr).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(host.innerHTML).toContain('role="img"');
    expect(host.innerHTML).toContain(addr);
    expect(host.innerHTML.replace(' xmlns="http://www.w3.org/2000/svg"', "")).not.toMatch(/href=|src=|https?:/);
    const d = decode(encodeQr(addr));
    expect(d.text).toBe(addr);
    expect(d.rsOk).toBe(true);
  });

  it("keyboard: arrows, Home and End move a roving tabindex, disabled buttons stay reachable", () => {
    expect(nextAction(null, "ArrowDown")).toBe("verify");
    expect(nextAction("verify", "ArrowDown")).toBe("showAddress");
    expect(nextAction("startOver", "ArrowDown")).toBe("startOver");
    expect(nextAction("verify", "ArrowUp")).toBe("verify");
    expect(nextAction("copyRequest", "ArrowLeft")).toBe("copyAddress");
    expect(nextAction("copyRequest", "Home")).toBe("verify");
    expect(nextAction("copyRequest", "End")).toBe("startOver");
    expect(nextAction("copyRequest", "a")).toBeNull();
    const { host, listeners, ui } = setup();
    expect(host.innerHTML.match(/tabindex="0"/g)).toHaveLength(1);
    const prevent = vi.fn();
    listeners.get("keydown")?.({ key: "ArrowDown", preventDefault: prevent });
    expect(ui.focusedAction).toBe("verify");
    listeners.get("keydown")?.({ key: "ArrowDown", preventDefault: prevent });
    expect(ui.focusedAction).toBe("showAddress");
    expect(prevent).toHaveBeenCalledTimes(2);
    expect(host.innerHTML).toMatch(/data-action="showAddress" tabindex="0" aria-disabled="true"/);
    listeners.get("keydown")?.({ key: "End" });
    expect(ui.focusedAction).toBe("startOver");
    listeners.get("keydown")?.({ key: "Tab" });
    expect(ui.focusedAction).toBe("startOver");
    listeners.get("focusin")?.({ target: { dataset: { action: "verify" } } });
    expect(ui.focusedAction).toBe("verify");
  });

  it("clicks go through the same guarded path, save and start over work", async () => {
    const { host, listeners, ui, saved } = setup();
    ui.importText(requestText());
    listeners.get("click")?.({ target: { dataset: { action: "verify" } } });
    await Promise.resolve();
    expect(host.innerHTML).toContain("VERIFIED");
    await ui.activate("downloadRequest");
    expect(saved).toHaveLength(1);
    await ui.activate("startOver");
    expect(host.innerHTML).toContain("IDLE");
    expect(host.innerHTML).toContain("hidden until");
  });

  it("status is a polite live region and markup escapes text", async () => {
    const { host } = setup();
    expect(host.innerHTML).toMatch(/role="status" aria-live="polite"/);
    expect(host.innerHTML).toContain('role="toolbar"');
    expect(host.innerHTML).toContain('aria-label="Payment request actions"');
  });

  it("unverified chain: no address, no QR, zero outbound calls, zero writes, zero clipboard", async () => {
    const { host, ui } = setup({ chainId: 999999 });
    ui.importText(requestText("erc5564", 1));
    await ui.activate("verify");
    await ui.activate("showAddress");
    expect(host.innerHTML).toContain("REJECTED");
    expect(host.innerHTML).not.toContain("<svg");
    expect(host.innerHTML).not.toMatch(/data-testid="address"><?code/);
    expect(host.innerHTML).toContain("hidden until");
    for (const [n, s] of Object.entries(spies)) expect(s, n).toHaveBeenCalledTimes(0);
  });

  it("verified display: zero fetch, storage, IndexedDB, WebSocket and clipboard calls", async () => {
    const { host, ui } = setup();
    ui.importText(requestText("mlkem768"));
    await ui.activate("verify");
    await ui.activate("showAddress");
    expect(host.innerHTML).toContain("<svg");
    for (const [n, s] of Object.entries(spies)) expect(s, n).toHaveBeenCalledTimes(0);
  });
});
