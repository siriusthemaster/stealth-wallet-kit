import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CANONICAL_ERC5564_ANNOUNCER,
  checkStealthAnnouncement,
  computeStealthPrivateKey,
  deriveStealthAddress,
  deriveVerifiedStealthAddress,
  generateStealthMetaAddress,
  parseStealthMetaAddress,
  publicKeyToAddress,
  verifyChainAndDeploymentConfig
} from "../src/index.js";
import * as secp from "@noble/secp256k1";

function filledBytes(fill: number): Uint8Array {
  return new Uint8Array(32).fill(fill);
}

describe("ERC-5564 stealth derivation & zero-outbound-call guarantee", () => {
  const originalFetch = globalThis.fetch;
  const originalLocalStorage = (globalThis as Record<string, unknown>).localStorage;
  const originalSessionStorage = (globalThis as Record<string, unknown>).sessionStorage;
  const originalIndexedDB = (globalThis as Record<string, unknown>).indexedDB;
  const originalWebSocket = (globalThis as Record<string, unknown>).WebSocket;
  const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");

  afterEach(() => {
    globalThis.fetch = originalFetch;
    (globalThis as Record<string, unknown>).localStorage = originalLocalStorage;
    (globalThis as Record<string, unknown>).sessionStorage = originalSessionStorage;
    (globalThis as Record<string, unknown>).indexedDB = originalIndexedDB;
    (globalThis as Record<string, unknown>).WebSocket = originalWebSocket;
    if (originalNavigator) {
      Object.defineProperty(globalThis, "navigator", originalNavigator);
    }
  });

  it("produces 0 outbound calls and 0 writes across fetch, storage, IndexedDB, WebSocket, and clipboard", () => {
    const fetchSpy = vi.fn(() => {
      throw new Error("fetch must not be called");
    });
    const localSetSpy = vi.fn();
    const localGetSpy = vi.fn();
    const sessionSetSpy = vi.fn();
    const sessionGetSpy = vi.fn();
    const idbOpenSpy = vi.fn();
    const wsSpy = vi.fn();
    const clipWriteTextSpy = vi.fn();
    const clipWriteSpy = vi.fn();
    const clipReadTextSpy = vi.fn();

    globalThis.fetch = fetchSpy as unknown as typeof fetch;
    (globalThis as Record<string, unknown>).localStorage = {
      getItem: localGetSpy,
      setItem: localSetSpy,
      removeItem: vi.fn(),
      clear: vi.fn()
    };
    (globalThis as Record<string, unknown>).sessionStorage = {
      getItem: sessionGetSpy,
      setItem: sessionSetSpy,
      removeItem: vi.fn(),
      clear: vi.fn()
    };
    (globalThis as Record<string, unknown>).indexedDB = {
      open: idbOpenSpy,
      deleteDatabase: vi.fn()
    };
    (globalThis as Record<string, unknown>).WebSocket = wsSpy;
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: {
        clipboard: {
          writeText: clipWriteTextSpy,
          write: clipWriteSpy,
          readText: clipReadTextSpy
        }
      }
    });

    const spendPriv = filledBytes(0x11);
    const viewPriv = filledBytes(0x22);
    const ephPriv = filledBytes(0x33);

    const meta = generateStealthMetaAddress(spendPriv, viewPriv);
    const parsed = parseStealthMetaAddress(meta);
    const derived = deriveVerifiedStealthAddress(meta, 1, { ephemeralPrivKey: ephPriv });

    const matched = checkStealthAnnouncement({
      stealthAddress: derived.stealthAddress,
      ephemeralPubKey: derived.ephemeralPubKey,
      viewTag: derived.viewTag,
      viewingPrivKey: viewPriv,
      spendingPubKey: parsed.spendingPubKey
    });
    expect(matched).toBe(true);

    const stealthPriv = computeStealthPrivateKey({
      spendingPrivKey: spendPriv,
      viewingPrivKey: viewPriv,
      ephemeralPubKey: derived.ephemeralPubKey
    });
    const derivedFromPriv = publicKeyToAddress(secp.getPublicKey(stealthPriv, false));
    expect(derivedFromPriv).toBe(derived.stealthAddress);

    // Strictly 0 outbound calls and 0 writes on every sensitive surface
    expect(fetchSpy).toHaveBeenCalledTimes(0);
    expect(localSetSpy).toHaveBeenCalledTimes(0);
    expect(localGetSpy).toHaveBeenCalledTimes(0);
    expect(sessionSetSpy).toHaveBeenCalledTimes(0);
    expect(sessionGetSpy).toHaveBeenCalledTimes(0);
    expect(idbOpenSpy).toHaveBeenCalledTimes(0);
    expect(wsSpy).toHaveBeenCalledTimes(0);
    expect(clipWriteTextSpy).toHaveBeenCalledTimes(0);
    expect(clipWriteSpy).toHaveBeenCalledTimes(0);
    expect(clipReadTextSpy).toHaveBeenCalledTimes(0);
  });

  it("rejects foreign viewing key during announcement check", () => {
    const spendPriv = filledBytes(0x11);
    const viewPriv = filledBytes(0x22);
    const wrongViewPriv = filledBytes(0x99);
    const meta = generateStealthMetaAddress(spendPriv, viewPriv);
    const parsed = parseStealthMetaAddress(meta);
    const derived = deriveStealthAddress(meta, filledBytes(0x44));

    const matched = checkStealthAnnouncement({
      stealthAddress: derived.stealthAddress,
      ephemeralPubKey: derived.ephemeralPubKey,
      viewTag: derived.viewTag,
      viewingPrivKey: wrongViewPriv,
      spendingPubKey: parsed.spendingPubKey
    });
    expect(matched).toBe(false);
  });

  it("blocks stealth address derivation when chain or deployment config is unverified", () => {
    const meta = generateStealthMetaAddress(filledBytes(0x11), filledBytes(0x22));

    expect(verifyChainAndDeploymentConfig(999999).ok).toBe(false);
    expect(() => deriveVerifiedStealthAddress(meta, 999999)).toThrow(/Unsupported or unverified chainId/);

    expect(
      verifyChainAndDeploymentConfig(1, {
        erc5564Announcer: "0x1111111111111111111111111111111111111111"
      }).ok
    ).toBe(false);

    expect(
      verifyChainAndDeploymentConfig(1, {
        erc5564Announcer: CANONICAL_ERC5564_ANNOUNCER
      }).ok
    ).toBe(true);
  });
});
