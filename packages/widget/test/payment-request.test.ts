import { describe, expect, it } from "vitest";
import * as secp from "@noble/secp256k1";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  DEFAULT_REQUEST_SCHEME,
  HYBRID_SUITES,
  MAX_REQUEST_TEXT_LENGTH,
  REQUEST_TEXT_PREFIX,
  bytesToHex,
  checkHybridAnnouncement,
  checkStealthAnnouncement,
  createPaymentRequest,
  derivePaymentRequestAddress,
  formatRequestAmount,
  generateHybridKeys,
  generateStealthMetaAddress,
  hexToBytes,
  hybridMetaAddressToUri,
  isVerifiedPaymentRequest,
  paymentRequestToFile,
  parseStealthMetaAddress,
  readRequestFile,
  serializePaymentRequest,
  signingDigest,
  verifyPaymentRequest,
  type PaymentRequestEnvelope,
  type RequestScheme
} from "../src/index.js";

const NOW = 1_800_000_000;
const TOKEN = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const kat = JSON.parse(readFileSync(resolve(import.meta.dirname, "fixtures/erc8441-reference-kat.json"), "utf8"));

interface Party {
  scheme: RequestScheme;
  meta: string;
  spendingKey: Uint8Array;
  check(addr: { stealthAddress: string; ephemeralPubKey: string; viewTag: number }): boolean;
}

function filled(n: number): Uint8Array {
  return new Uint8Array(32).fill(n);
}

function party(scheme: RequestScheme, variant = 0): Party {
  if (scheme === "erc5564") {
    const spend = filled(0x11 + variant);
    const view = filled(0x22 + variant);
    const meta = generateStealthMetaAddress(spend, view);
    const spendPub = parseStealthMetaAddress(meta).spendingPubKey;
    return {
      scheme, meta, spendingKey: spend,
      check: (a) => checkStealthAnnouncement({ ...a, viewingPrivKey: view, spendingPubKey: spendPub })
    };
  }
  const suite = HYBRID_SUITES[scheme];
  const seed = hexToBytes(kat[scheme].seed);
  if (variant) {
    seed.set(filled(0x71 + variant), 0);
    seed.set(filled(0x81 + variant), 32);
  }
  const keys = generateHybridKeys(seed, suite);
  return {
    scheme, meta: hybridMetaAddressToUri(keys.metaAddress), spendingKey: keys.spendingKey,
    check: (a) => checkHybridAnnouncement({ suite, metaAddress: keys.metaAddress, trackingKey: keys.trackingKey, ...a })
  };
}

const SCHEMES: RequestScheme[] = ["mlkem1024", "mlkem768", "erc5564"];

function make(p: Party, over: Partial<Parameters<typeof createPaymentRequest>[0]> = {}): PaymentRequestEnvelope {
  return createPaymentRequest({
    scheme: p.scheme, metaAddress: p.meta, spendingKey: p.spendingKey, chainId: 1, amount: "100000000000000000", now: NOW, ttlSeconds: 3600, ...over
  });
}

/** Sign arbitrary fields with the real digest, to build requests the creator would refuse to make. */
function forge(p: Party, over: Record<string, unknown>, key = p.spendingKey): string {
  const base = make(p);
  const { signature: _s, ...fields } = base;
  const f = { ...fields, ...over } as unknown as PaymentRequestEnvelope;
  const sig = secp.sign(signingDigest(f), key, { lowS: true });
  return JSON.stringify({ ...f, signature: bytesToHex(sig.toCompactRawBytes()) });
}

function reencode(env: Record<string, unknown>): string {
  return REQUEST_TEXT_PREFIX + Buffer.from(JSON.stringify(env)).toString("base64url");
}

describe("signed payment requests: round trip", () => {
  it("defaults to ML-KEM-1024", () => {
    expect(DEFAULT_REQUEST_SCHEME).toBe("mlkem1024");
    const p = party("mlkem1024");
    const env = createPaymentRequest({ metaAddress: p.meta, spendingKey: p.spendingKey, chainId: 1, amount: "1", now: NOW });
    expect(env.scheme).toBe("mlkem1024");
  });

  it.each(SCHEMES)("%s: copy string, JSON file and file import all verify and derive an owned fresh address", async (scheme) => {
    const p = party(scheme);
    const env = make(p);
    const copy = serializePaymentRequest(env);
    expect(copy.startsWith(REQUEST_TEXT_PREFIX)).toBe(true);
    expect(copy).not.toMatch(/\s/);

    const viaCopy = verifyPaymentRequest(copy, { now: NOW + 10, expectedChainId: 1 });
    expect(viaCopy.ok).toBe(true);

    const file = paymentRequestToFile(env);
    expect(file.filename).toMatch(/\.ephreq\.json$/);
    const read = await readRequestFile({ name: file.filename, size: file.content.length, text: async () => file.content });
    expect(read.ok).toBe(true);
    const viaFile = verifyPaymentRequest(read.ok ? read.text : "", { now: NOW + 10, expectedChainId: 1 });
    expect(viaFile.ok).toBe(true);
    if (!viaCopy.ok || !viaFile.ok) throw new Error("unreachable");
    expect(viaFile.request.signature).toBe(viaCopy.request.signature);

    const a = derivePaymentRequestAddress(viaCopy.request, { now: NOW + 10 });
    const b = derivePaymentRequestAddress(viaCopy.request, { now: NOW + 10 });
    expect(a.stealthAddress).not.toBe(b.stealthAddress);
    expect(a.schemeId).toBe(viaCopy.request.schemeId);
    expect(p.check(a)).toBe(true);
    expect(p.check(b)).toBe(true);
    expect(a.amount).toBe("100000000000000000");
    expect(a.chainId).toBe(1);
  });

  it("carries ERC-20 asset, decimals and a provisional flag for ML-KEM-1024", () => {
    const p = party("mlkem1024");
    const env = make(p, { asset: TOKEN.toLowerCase(), decimals: 6, amount: "2500000" });
    expect(env.asset).toBe(TOKEN);
    const r = verifyPaymentRequest(serializePaymentRequest(env), { now: NOW });
    if (!r.ok) throw new Error(r.reason);
    expect(r.request.schemeRegistered).toBe(false);
    expect(formatRequestAmount(r.request.amount, r.request.decimals)).toBe("2.5");
    const r768 = verifyPaymentRequest(serializePaymentRequest(make(party("mlkem768"))), { now: NOW });
    if (!r768.ok) throw new Error(r768.reason);
    expect(r768.request.schemeRegistered).toBe(true);
    expect(r768.request.schemeId).toBe(3);
  });

  it("formats amounts", () => {
    expect(formatRequestAmount("1", 18)).toBe("0.000000000000000001");
    expect(formatRequestAmount("1500000000000000000", 18)).toBe("1.5");
    expect(formatRequestAmount("42", 0)).toBe("42");
    expect(formatRequestAmount("1000000", 6)).toBe("1");
  });

  it("creation refuses invalid input", () => {
    const p = party("erc5564");
    expect(() => make(p, { chainId: 999999 })).toThrow(/chainId/);
    expect(() => make(p, { amount: "0" })).toThrow(/amount/);
    expect(() => make(p, { ttlSeconds: 31 * 86400 })).toThrow(/30 day/);
    expect(() => make(p, { spendingKey: filled(0x99) })).toThrow(/does not match/);
    expect(() => make(p, { asset: "0x1234" })).toThrow(/asset/);
    expect(() => make(p, { scheme: "mlkem768" })).toThrow();
  });
});

describe("signed payment requests: rejected before any address", () => {
  const p = party("mlkem1024");
  const env = make(p);
  const text = serializePaymentRequest(env);

  it("expired, exactly at expiry, and not yet valid", () => {
    expect(verifyPaymentRequest(text, { now: env.expiry - 1 }).ok).toBe(true);
    for (const now of [env.expiry, env.expiry + 1, env.expiry + 86400]) {
      const r = verifyPaymentRequest(text, { now });
      expect(r.ok ? "ok" : r.code).toBe("EXPIRED");
    }
    const future = verifyPaymentRequest(text, { now: NOW - 301 });
    expect(future.ok ? "ok" : future.code).toBe("NOT_YET_VALID");
    expect(verifyPaymentRequest(text, { now: NOW - 300 }).ok).toBe(true);
  });

  it("wrong chain and unverified chain", () => {
    const wrong = verifyPaymentRequest(text, { now: NOW, expectedChainId: 10 });
    expect(wrong.ok ? "ok" : wrong.code).toBe("WRONG_CHAIN");
    const unverified = verifyPaymentRequest(forge(p, { chainId: 999999 }), { now: NOW });
    expect(unverified.ok ? "ok" : unverified.code).toBe("UNVERIFIED_CHAIN");
    const unverifiedExpected = verifyPaymentRequest(forge(p, { chainId: 999999 }), { now: NOW, expectedChainId: 999999 });
    expect(unverifiedExpected.ok ? "ok" : unverifiedExpected.code).toBe("UNVERIFIED_CHAIN");
  });

  it.each(SCHEMES)("%s: every altered field is rejected", (scheme) => {
    const party1 = party(scheme);
    const good = make(party1, { asset: TOKEN, decimals: 6 });
    const other = party(scheme, 1);
    const changes: Record<string, unknown> = {
      id: "f".repeat(32),
      chainId: 10,
      asset: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
      decimals: 7,
      amount: "2500001",
      issuedAt: good.issuedAt + 1,
      expiry: good.expiry + 1,
      metaAddress: other.meta
    };
    for (const [key, value] of Object.entries(changes)) {
      const altered = { ...good, [key]: value };
      const r = verifyPaymentRequest(reencode(altered), { now: NOW });
      expect(r.ok, `${scheme} ${key}`).toBe(false);
    }
    const sigBit = good.signature.slice(0, -1) + (good.signature.endsWith("0") ? "1" : "0");
    const r = verifyPaymentRequest(reencode({ ...good, signature: sigBit }), { now: NOW });
    expect(r.ok ? "ok" : r.code).toBe("BAD_SIGNATURE");
    // Extending the expiry of a request is the attack that matters most.
    const extended = verifyPaymentRequest(reencode({ ...good, expiry: good.expiry + 600 }), { now: NOW });
    expect(extended.ok ? "ok" : extended.code).toBe("BAD_SIGNATURE");
  });

  it("scheme relabelling is rejected", () => {
    const e5564 = make(party("erc5564"));
    const relabelled = verifyPaymentRequest(reencode({ ...e5564, scheme: "mlkem768" }), { now: NOW });
    expect(relabelled.ok ? "ok" : relabelled.code).toBe("SCHEME_MISMATCH");
    const e768 = make(party("mlkem768"));
    const as1024 = verifyPaymentRequest(reencode({ ...e768, scheme: "mlkem1024" }), { now: NOW });
    expect(as1024.ok ? "ok" : as1024.code).toBe("SCHEME_MISMATCH");
    const restricted = verifyPaymentRequest(serializePaymentRequest(e5564), { now: NOW, allowedSchemes: ["mlkem1024"] });
    expect(restricted.ok ? "ok" : restricted.code).toBe("SCHEME_NOT_ALLOWED");
  });

  it("foreign signer, malleated high-s signature", () => {
    const other = party("mlkem1024", 1);
    const foreign = verifyPaymentRequest(forge(p, {}, other.spendingKey), { now: NOW });
    expect(foreign.ok ? "ok" : foreign.code).toBe("BAD_SIGNATURE");
    const sig = secp.Signature.fromCompact(hexToBytes(env.signature));
    const high = new secp.Signature(sig.r, secp.CURVE.n - sig.s);
    const r = verifyPaymentRequest(reencode({ ...env, signature: bytesToHex(high.toCompactRawBytes()) }), { now: NOW });
    expect(r.ok ? "ok" : r.code).toBe("BAD_SIGNATURE");
  });

  it("malformed requests", () => {
    const o = { ...env } as Record<string, unknown>;
    const cases: Array<[string, string, string]> = [
      ["empty", "", "MALFORMED"],
      ["wrong prefix", "ephreq2:" + text.slice(8), "MALFORMED"],
      ["not base64url", REQUEST_TEXT_PREFIX + "!!!!", "MALFORMED"],
      ["not json", REQUEST_TEXT_PREFIX + Buffer.from("nope").toString("base64url"), "MALFORMED"],
      ["array", REQUEST_TEXT_PREFIX + Buffer.from("[]").toString("base64url"), "MALFORMED"],
      ["null", "{}".replace("{}", "null"), "MALFORMED"],
      ["extra key", reencode({ ...o, memo: "hi" }), "MALFORMED"],
      ["missing key", reencode((({ expiry: _e, ...rest }) => rest)(o as { expiry: unknown })), "MALFORMED"],
      ["proto key", reencode(JSON.parse(JSON.stringify(o).replace('"id"', '"__proto__"'))), "MALFORMED"],
      ["version 2", reencode({ ...o, version: 2 }), "UNSUPPORTED_VERSION"],
      ["numeric chain string", reencode({ ...o, chainId: "1" }), "BAD_FIELD"],
      ["float expiry", reencode({ ...o, expiry: 1.5 }), "BAD_FIELD"],
      ["amount zero", reencode({ ...o, amount: "0" }), "BAD_FIELD"],
      ["amount leading zero", reencode({ ...o, amount: "010" }), "BAD_FIELD"],
      ["amount negative", reencode({ ...o, amount: "-5" }), "BAD_FIELD"],
      ["amount decimal", reencode({ ...o, amount: "1.5" }), "BAD_FIELD"],
      ["amount over uint256", reencode({ ...o, amount: (2n ** 256n).toString() }), "BAD_FIELD"],
      ["amount number type", reencode({ ...o, amount: 5 }), "BAD_FIELD"],
      ["id upper hex", reencode({ ...o, id: "A".repeat(32) }), "BAD_FIELD"],
      ["asset unchecksummed", reencode({ ...o, asset: TOKEN.toLowerCase() }), "BAD_FIELD"],
      ["asset zero address", reencode({ ...o, asset: "0x" + "0".repeat(40) }), "BAD_FIELD"],
      ["ETH wrong decimals", reencode({ ...o, decimals: 6 }), "BAD_FIELD"],
      ["decimals 37", reencode({ ...o, asset: TOKEN, decimals: 37 }), "BAD_FIELD"],
      ["bad scheme", reencode({ ...o, scheme: "rsa" }), "BAD_FIELD"],
      ["short signature", reencode({ ...o, signature: "0x12" }), "BAD_FIELD"],
      ["upper-hex meta", reencode({ ...o, metaAddress: String(o.metaAddress).toUpperCase().replace("ST:ETH:0X", "st:eth:0x") }), "BAD_META"],
      ["truncated meta", reencode({ ...o, metaAddress: String(o.metaAddress).slice(0, -2) }), "SCHEME_MISMATCH"],
      ["bad lifetime", forge(p, { expiry: NOW }), "BAD_LIFETIME"],
      ["lifetime too long", forge(p, { expiry: NOW + 31 * 86400 }), "BAD_LIFETIME"],
      ["oversize", "x".repeat(MAX_REQUEST_TEXT_LENGTH + 1), "TOO_LARGE"]
    ];
    for (const [name, input, code] of cases) {
      const r = verifyPaymentRequest(input, { now: NOW });
      expect(r.ok ? "ok" : r.code, name).toBe(code);
    }
  });

  it("signed but invalid keys inside the meta-address are rejected", () => {
    // Bad compressed point in the spending key position cannot be signed for; flip the ek instead.
    const meta = hexToBytes(p.meta.slice("st:eth:".length));
    meta[66] = 0xff;
    meta[67] = 0xff;
    const badEk = forge(p, { metaAddress: "st:eth:" + bytesToHex(meta) });
    const r = verifyPaymentRequest(badEk, { now: NOW });
    expect(r.ok ? "ok" : r.code).toBe("BAD_META");
    const badView = hexToBytes(p.meta.slice("st:eth:".length));
    badView[33] = 0x05;
    const r2 = verifyPaymentRequest(forge(p, { metaAddress: "st:eth:" + bytesToHex(badView) }), { now: NOW });
    expect(r2.ok ? "ok" : r2.code).toBe("BAD_META");
  });

  it("file import rejects empty, oversize and unreadable files", async () => {
    expect((await readRequestFile({ size: 0, text: async () => "" })).ok).toBe(false);
    const big = await readRequestFile({ size: MAX_REQUEST_TEXT_LENGTH + 1, text: async () => { throw new Error("must not be read"); } });
    expect(big.ok ? "ok" : big.code).toBe("TOO_LARGE");
    const bad = await readRequestFile({ size: 10, text: async () => { throw new Error("io"); } });
    expect(bad.ok ? "ok" : bad.code).toBe("MALFORMED");
  });

  it("derive refuses objects that did not come from verify, and requests that expired since", () => {
    const r = verifyPaymentRequest(text, { now: NOW });
    if (!r.ok) throw new Error(r.reason);
    expect(isVerifiedPaymentRequest(r.request)).toBe(true);
    const forgedCopy = { ...r.request };
    expect(isVerifiedPaymentRequest(forgedCopy)).toBe(false);
    expect(() => derivePaymentRequestAddress(forgedCopy, { now: NOW })).toThrow(/not produced by verifyPaymentRequest/);
    expect(() => derivePaymentRequestAddress(r.request, { now: r.request.expiry })).toThrow(/expired/);
    expect(() => derivePaymentRequestAddress(r.request, { now: r.request.expiry - 1 })).not.toThrow();
  });
});
