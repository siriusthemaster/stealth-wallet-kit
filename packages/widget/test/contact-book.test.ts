import { afterEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  CONTACT_BOOK_KIND,
  ContactBook,
  ContactBookError,
  HYBRID_SUITES,
  contactBookKeyMaterial,
  createMemoryStorage,
  generateHybridKeys,
  generateStealthMetaAddress,
  hybridMetaAddressToUri,
  normalizeMetaAddress,
  type StorageAdapter
} from "../src/index.js";

const spend = new Uint8Array(32).fill(0x11);
const view = new Uint8Array(32).fill(0x22);
const KEYS = contactBookKeyMaterial(spend, view);
const FOREIGN = contactBookKeyMaterial(new Uint8Array(32).fill(0x51), new Uint8Array(32).fill(0x52));
const A = generateStealthMetaAddress(new Uint8Array(32).fill(0x31), new Uint8Array(32).fill(0x32));
const B = generateStealthMetaAddress(new Uint8Array(32).fill(0x33), new Uint8Array(32).fill(0x34));
const kat = JSON.parse(readFileSync(resolve(import.meta.dirname, "fixtures/erc8441-reference-kat.json"), "utf8"));
const seedOf = (n: string) => Uint8Array.from((kat[n].seed.replace(/^0x/, "").match(/../g) as string[]).map((x) => parseInt(x, 16)));
const H768 = hybridMetaAddressToUri(generateHybridKeys(seedOf("mlkem768"), HYBRID_SUITES.mlkem768).metaAddress);
const H1024 = hybridMetaAddressToUri(generateHybridKeys(seedOf("mlkem1024"), HYBRID_SUITES.mlkem1024).metaAddress);

async function book(keys = KEYS, storage: StorageAdapter = createMemoryStorage()) {
  const b = new ContactBook({ keyMaterial: keys, storage, now: () => 1_700_000_000 });
  await b.load();
  return { b, storage };
}
async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(ContactBookError);
    return (e as ContactBookError).code;
  }
  throw new Error("expected rejection");
}
const flip = (s: string, at: number) => s.slice(0, at) + (s[at] === "A" ? "B" : "A") + s.slice(at + 1);

describe("contact book: validation", () => {
  it("accepts erc5564 and both hybrid schemes, normalizing case", () => {
    expect(normalizeMetaAddress(A).scheme).toBe("erc5564");
    expect(normalizeMetaAddress(H768).scheme).toBe("mlkem768");
    expect(normalizeMetaAddress(H1024).scheme).toBe("mlkem1024");
    const upper = "st:eth:0x" + A.slice(9).toUpperCase();
    expect(normalizeMetaAddress(` ${upper} `).metaAddress).toBe(A);
  });

  it("rejects malformed addresses", async () => {
    const { b } = await book();
    const bad = [
      "", "0x1234", "st:eth:0x", "st:eth:0xzz", A.slice(0, -2), A + "00", A + "0", "st:btc:0x" + A.slice(9),
      "st:eth:0x" + "00".repeat(66), // not curve points
      "st:eth:0x" + "02" + "ff".repeat(32) + "02" + "ff".repeat(32), // x not on curve
      H768.slice(0, -2), H768.replace(/..$/, "00") + "00"
    ];
    for (const x of bad) expect(await code(b.add("x", x))).toBe("MALFORMED_ADDRESS");
    // Hybrid with a corrupted encapsulation key fails the FIPS 203 check.
    const ek = H768.slice(0, 9 + 132) + "ff".repeat(1184 - 1) + "ff";
    expect(await code(b.add("x", ek))).toBe("MALFORMED_ADDRESS");
    expect(await code(b.add("x", 5 as unknown as string))).toBe("MALFORMED_ADDRESS");
    expect(b.size).toBe(0);
  });

  it("rejects bad labels", async () => {
    const { b } = await book();
    for (const l of ["", "   ", "a".repeat(65), "bad\nlabel", "rtl\u202etext", 4 as unknown as string]) {
      expect(await code(b.add(l, A))).toBe("LABEL_INVALID");
    }
  });
});

describe("contact book: storage, duplicates, display", () => {
  it("stores only ciphertext and reloads with the same keys", async () => {
    const { b, storage } = await book();
    await b.add("Alice", A);
    await b.add("Bob", H768);
    const raw = storage.getItem("stealth-wallet-kit:contacts:v1")!;
    expect(raw).not.toContain("Alice");
    expect(raw).not.toContain(A.slice(9, 30));
    expect(JSON.parse(raw).kind).toBe(CONTACT_BOOK_KIND);
    const again = await book(KEYS, storage);
    expect(again.b.list(1).map((c) => c.label)).toEqual(["Alice", "Bob"]);
  });

  it("detects duplicates by address regardless of case, label or whitespace", async () => {
    const { b } = await book();
    await b.add("Alice", A);
    expect(await code(b.add("Other name", "st:eth:0x" + A.slice(9).toUpperCase()))).toBe("DUPLICATE_ADDRESS");
    expect(b.check(` ${A} `).duplicateOf?.label).toBe("Alice");
    expect(b.check(B).duplicateOf).toBeNull();
    expect(b.size).toBe(1);
  });

  it("a different wallet's keys cannot read the stored book", async () => {
    const { b, storage } = await book();
    await b.add("Alice", A);
    const foreign = new ContactBook({ keyMaterial: FOREIGN, storage });
    expect(await code(foreign.load())).toBe("AUTH_FAILED");
  });

  it("corrupt storage fails closed and never yields a partial book", async () => {
    const { b, storage } = await book();
    await b.add("Alice", A);
    storage.setItem("stealth-wallet-kit:contacts:v1", "{not json");
    const again = new ContactBook({ keyMaterial: KEYS, storage });
    expect(await code(again.load())).toBe("STORAGE_CORRUPT");
    expect(() => again.size).toThrow(ContactBookError);
  });

  it("remove works and persists", async () => {
    const { b, storage } = await book();
    const c = await b.add("Alice", A);
    expect(await b.remove(c.id)).toBe(true);
    expect(await b.remove(c.id)).toBe(false);
    expect((await book(KEYS, storage)).b.size).toBe(0);
  });

  it("rejects non-32-byte key material and short secrets", () => {
    expect(() => new ContactBook({ keyMaterial: new Uint8Array(31), storage: createMemoryStorage() })).toThrow(ContactBookError);
    expect(() => contactBookKeyMaterial(new Uint8Array(8))).toThrow(ContactBookError);
    expect(() => contactBookKeyMaterial()).toThrow(ContactBookError);
    expect(contactBookKeyMaterial(spend, view)).not.toEqual(contactBookKeyMaterial(view, spend));
  });
});

describe("contact book: export and import", () => {
  it("round trips into an empty wallet from keys plus the backup", async () => {
    const { b } = await book();
    await b.add("Alice", A);
    await b.add("Bob", H1024);
    const backup = await b.exportBackup();
    // Empty wallet: fresh storage, key material rebuilt from the raw keys alone.
    const restored = await book(contactBookKeyMaterial(new Uint8Array(32).fill(0x11), new Uint8Array(32).fill(0x22)));
    expect(restored.b.size).toBe(0);
    const report = await restored.b.importBackup(backup);
    expect(report.added).toHaveLength(2);
    expect(restored.b.list(1).map((c) => c.metaAddress)).toEqual([A, H1024]);
    // Persisted as ciphertext too.
    const reload = await book(KEYS, restored.storage);
    expect(reload.b.size).toBe(2);
  });

  it("import reports duplicates and label collisions and is idempotent", async () => {
    const { b } = await book();
    await b.add("Alice", A);
    const other = await book();
    await other.b.add("alice", B);
    await other.b.add("Carol", A);
    const report = await b.importBackup(await other.b.exportBackup());
    expect(report.duplicates).toHaveLength(1);
    expect(report.duplicates[0].existing.label).toBe("Alice");
    expect(report.labelCollisions).toHaveLength(1);
    expect(report.added.map((c) => c.metaAddress)).toEqual([B]);
    const again = await b.importBackup(await other.b.exportBackup());
    expect(again.added).toHaveLength(0);
    expect(again.duplicates).toHaveLength(2);
    expect(b.size).toBe(2);
  });

  it("rejects a backup made with foreign keys", async () => {
    const f = await book(FOREIGN);
    await f.b.add("Mallory", B);
    const mine = await book();
    expect(await code(mine.b.importBackup(await f.b.exportBackup()))).toBe("AUTH_FAILED");
    expect(mine.b.size).toBe(0);
  });

  it("rejects every tampered field and leaves the book unchanged", async () => {
    const { b, storage } = await book();
    await b.add("Alice", A);
    const backup = await b.exportBackup();
    const env = JSON.parse(backup);
    const before = storage.getItem("stealth-wallet-kit:contacts:v1");
    const tampered: Array<[string, string, string]> = [
      ["ct", JSON.stringify({ ...env, ct: flip(env.ct, 4) }), "AUTH_FAILED"],
      ["iv", JSON.stringify({ ...env, iv: flip(env.iv, 0) }), "AUTH_FAILED"],
      ["salt", JSON.stringify({ ...env, salt: flip(env.salt, 0) }), "AUTH_FAILED"],
      ["truncated ct", JSON.stringify({ ...env, ct: env.ct.slice(0, 8) }), "FILE_MALFORMED"],
      ["version", JSON.stringify({ ...env, v: 2 }), "FILE_UNSUPPORTED"],
      ["kind", JSON.stringify({ ...env, kind: "other" }), "FILE_MALFORMED"],
      ["extra field", JSON.stringify({ ...env, extra: 1 }), "FILE_MALFORMED"],
      ["bad base64", JSON.stringify({ ...env, ct: "!!!!" }), "FILE_MALFORMED"],
      ["not json", "nope", "FILE_MALFORMED"],
      ["array", "[]", "FILE_MALFORMED"],
      ["too large", "x".repeat(2_000_001), "FILE_TOO_LARGE"]
    ];
    for (const [name, text, expected] of tampered) {
      const other = await book();
      expect(await code(other.b.importBackup(text)), name).toBe(expected);
      expect(other.b.size, name).toBe(0);
    }
    expect(storage.getItem("stealth-wallet-kit:contacts:v1")).toBe(before);
  });

  it("rejects an authentic file whose contents were crafted with bad contacts (all or nothing)", async () => {
    // A holder of the keys can seal arbitrary JSON. Import must still validate every contact.
    const { b } = await book();
    await b.add("Alice", A);
    const sealWith = async (contacts: unknown) => {
      const s = new Map<string, string>();
      const store: StorageAdapter = { getItem: (k) => s.get(k) ?? null, setItem: (k, v) => void s.set(k, v), removeItem: (k) => void s.delete(k) };
      const w = new ContactBook({ keyMaterial: KEYS, storage: store });
      await w.load();
      await w.add("Alice", A);
      // Re-seal modified plaintext through the public format by exporting then editing via crypto.
      const env = JSON.parse(await w.exportBackup());
      const salt = Uint8Array.from(atob(env.salt), (c) => c.charCodeAt(0));
      const iv = Uint8Array.from(atob(env.iv), (c) => c.charCodeAt(0));
      const { hkdf } = await import("@noble/hashes/hkdf");
      const { sha256 } = await import("@noble/hashes/sha256");
      const key = await crypto.subtle.importKey("raw", new Uint8Array(hkdf(sha256, KEYS, salt, new TextEncoder().encode("aes-256-gcm"), 32)), "AES-GCM", false, ["encrypt"]);
      const ad = new TextEncoder().encode(`${CONTACT_BOOK_KIND}|1|${env.salt}|${env.iv}`);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: ad }, key, new TextEncoder().encode(JSON.stringify({ contacts }))));
      return JSON.stringify({ ...env, ct: btoa(String.fromCharCode(...ct)) });
    };
    const good = JSON.parse(JSON.stringify(b.list(1)[0]));
    const bads: unknown[][] = [
      [good, { ...good, metaAddress: "st:eth:0x1234", id: "x" }],
      [{ ...good, id: "tampered" }],
      [{ ...good, label: "" }],
      [{ ...good, scheme: "mlkem768" }],
      [{ ...good, metaAddress: good.metaAddress.toUpperCase().replace("ST:ETH:0X", "st:eth:0x") }],
      [good, good],
      [{ ...good, addedAt: -1 }],
      ["str"]
    ];
    for (const contacts of bads) {
      const fresh = await book();
      expect(await code(fresh.b.importBackup(await sealWith(contacts)))).toBe("CONTACT_INVALID");
      expect(fresh.b.size).toBe(0);
    }
    // And the good one is accepted, proving the helper itself is sound.
    const fresh = await book();
    expect((await fresh.b.importBackup(await sealWith([good]))).added).toHaveLength(1);
  });
});

describe("contact book: zero outbound and zero writes on display", () => {
  const g = globalThis as Record<string, unknown>;
  const saved = { fetch: g.fetch, localStorage: g.localStorage, sessionStorage: g.sessionStorage, indexedDB: g.indexedDB, WebSocket: g.WebSocket, XMLHttpRequest: g.XMLHttpRequest, navigator: Object.getOwnPropertyDescriptor(globalThis, "navigator") };
  afterEach(() => {
    Object.assign(g, { fetch: saved.fetch, localStorage: saved.localStorage, sessionStorage: saved.sessionStorage, indexedDB: saved.indexedDB, WebSocket: saved.WebSocket, XMLHttpRequest: saved.XMLHttpRequest });
    if (saved.navigator) Object.defineProperty(globalThis, "navigator", saved.navigator);
    else delete g.navigator;
  });

  it("list and check touch no fetch, XHR, WebSocket, IndexedDB, web storage, clipboard or injected storage", async () => {
    const getItem = vi.fn();
    const setItem = vi.fn();
    const removeItem = vi.fn();
    const seedStore = createMemoryStorage();
    const seeded = await book(KEYS, seedStore);
    await seeded.b.add("Alice", A);
    const raw = seedStore.getItem("stealth-wallet-kit:contacts:v1")!;
    const counting: StorageAdapter = { getItem: (k) => (getItem(k), raw), setItem, removeItem };
    const b = new ContactBook({ keyMaterial: KEYS, storage: counting });
    await b.load();
    getItem.mockClear();

    const spies = {
      fetch: vi.fn(), xhr: vi.fn(), ws: vi.fn(),
      ls: { getItem: vi.fn(), setItem: vi.fn(), removeItem: vi.fn(), clear: vi.fn() },
      ss: { getItem: vi.fn(), setItem: vi.fn(), removeItem: vi.fn(), clear: vi.fn() },
      idb: { open: vi.fn(), deleteDatabase: vi.fn() },
      clip: { writeText: vi.fn(), write: vi.fn(), readText: vi.fn(), read: vi.fn() }
    };
    Object.assign(g, { fetch: spies.fetch, XMLHttpRequest: spies.xhr, WebSocket: spies.ws, localStorage: spies.ls, sessionStorage: spies.ss, indexedDB: spies.idb });
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: spies.clip } });

    const shown = b.list(1);
    expect(shown[0].metaAddress).toBe(A);
    b.check(A);
    b.list(8453);
    // Unverified chain: refused, nothing displayed.
    expect(() => b.list(999999)).toThrow(/Unsupported or unverified/);
    expect(() => b.list(0)).toThrow(ContactBookError);

    for (const c of [spies.fetch, spies.xhr, spies.ws, ...Object.values(spies.ls), ...Object.values(spies.ss), ...Object.values(spies.idb), ...Object.values(spies.clip), setItem, removeItem, getItem]) {
      expect(c).not.toHaveBeenCalled();
    }
  });

  it("an unverified chain error carries no address", async () => {
    const { b } = await book();
    await b.add("Alice", A);
    try {
      b.list(999999);
      throw new Error("should refuse");
    } catch (e) {
      expect((e as ContactBookError).code).toBe("CHAIN_NOT_VERIFIED");
      expect((e as Error).message).not.toMatch(/st:eth|Alice/);
    }
  });
});
