/**
 * Private receive adapter for Ambire-style and Kohaku-style wallets.
 *
 * LOCAL COMPATIBILITY ONLY: the two key sources below model how an
 * account-scoped smart-account wallet (Ambire style) and a lockable privacy
 * keystore wallet (Kohaku style) hand out stealth keys. They are not
 * production integrations and make no claim about any real wallet product.
 *
 * Guarantees:
 *  - A stealth meta-address or receive address is returned only after the
 *    wallet is connected AND the wallet chain AND the deployment config pass
 *    verifyChainAndDeploymentConfig. On any failure nothing derived is
 *    returned or placed in the error text.
 *  - Derivation and display are pure and local: no wallet request, fetch,
 *    storage, IndexedDB, WebSocket or clipboard access, and no write.
 */
import * as secp from "@noble/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { assertVerifiedDeploymentConfig, type DeploymentConfig } from "./config.js";
import {
  deriveVerifiedStealthAddress,
  generateStealthMetaAddress,
  parseStealthMetaAddress,
  type VerifiedDerivedStealthAddress
} from "./stealth.js";
import type { WalletAdapter } from "./wallet-adapter.js";

export type PrivateReceiveStyle = "ambire-style" | "kohaku-style";

export type PrivateReceiveErrorCode =
  | "WALLET_NOT_CONNECTED"
  | "CHAIN_NOT_VERIFIED"
  | "KEYS_LOCKED"
  | "ACCOUNT_MISMATCH"
  | "INVALID_META_ADDRESS";

export class PrivateReceiveError extends Error {
  constructor(readonly kind: PrivateReceiveErrorCode, message: string) {
    super(message);
    this.name = "PrivateReceiveError";
  }
}

/** Supplies a meta-address synchronously from in-memory keys. No I/O. */
export interface ReceiveKeySource {
  readonly style: PrivateReceiveStyle;
  readonly label: "local-compatibility-test";
  /** Wallet account this source is bound to, lowercase, or null if not account scoped. */
  readonly boundAccount: string | null;
  readonly locked: boolean;
  metaAddress(): string;
}

function scalarFrom(seed: Uint8Array, domain: string): Uint8Array {
  const tag = new TextEncoder().encode(domain);
  const input = new Uint8Array(seed.length + tag.length);
  input.set(tag, 0);
  input.set(seed, tag.length);
  const n = secp.CURVE.n;
  let v = 0n;
  for (const b of keccak_256(input)) v = (v << 8n) | BigInt(b);
  v = (v % (n - 1n)) + 1n;
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function metaFromSeed(seed: Uint8Array, scope: string): string {
  return generateStealthMetaAddress(scalarFrom(seed, `${scope}|spend|`), scalarFrom(seed, `${scope}|view|`));
}

/** Ambire style: keys are scoped to the smart-account address that is connected. */
export function createAmbireStyleKeySource(seed: Uint8Array, account: string): ReceiveKeySource {
  if (seed.length < 32) throw new Error("Seed must be at least 32 bytes.");
  if (!/^0x[0-9a-fA-F]{40}$/.test(account)) throw new Error("Account must be a 20 byte hex address.");
  const bound = account.toLowerCase();
  const copy = Uint8Array.from(seed);
  return {
    style: "ambire-style",
    label: "local-compatibility-test",
    boundAccount: bound,
    locked: false,
    metaAddress: () => metaFromSeed(copy, `ambire-style|${bound}`)
  };
}

export interface LockableKeySource extends ReceiveKeySource {
  lock(): void;
  unlock(): void;
}

/** Kohaku style: a privacy keystore that can be locked and is not account scoped. */
export function createKohakuStyleKeySource(seed: Uint8Array): LockableKeySource {
  if (seed.length < 32) throw new Error("Seed must be at least 32 bytes.");
  const copy = Uint8Array.from(seed);
  let locked = false;
  return {
    style: "kohaku-style",
    label: "local-compatibility-test",
    boundAccount: null,
    get locked() {
      return locked;
    },
    lock() {
      locked = true;
    },
    unlock() {
      locked = false;
    },
    metaAddress() {
      if (locked) throw new PrivateReceiveError("KEYS_LOCKED", "The keystore is locked.");
      return metaFromSeed(copy, "kohaku-style");
    }
  };
}

export interface PrivateReceiveOptions {
  readonly override?: Partial<Pick<DeploymentConfig, "erc5564Announcer" | "erc6538Registry">>;
}

export interface ResolvedReceiveMeta {
  readonly style: PrivateReceiveStyle;
  readonly chainId: number;
  readonly deployment: DeploymentConfig;
  readonly metaAddress: string;
}

export interface PrivateReceiveView extends ResolvedReceiveMeta {
  readonly receive: VerifiedDerivedStealthAddress;
}

export class PrivateReceiveAdapter {
  constructor(
    private readonly wallet: WalletAdapter,
    private readonly keys: ReceiveKeySource,
    private readonly options: PrivateReceiveOptions = {}
  ) {}

  /** Verified, local-only resolution of the meta-address for the connected chain. */
  resolveMetaAddress(): ResolvedReceiveMeta {
    const state = this.wallet.state;
    if (state.status !== "connected") {
      throw new PrivateReceiveError("WALLET_NOT_CONNECTED", "Connect a wallet before showing a private receive address.");
    }
    // Chain and deployment are checked first, before any key material is touched.
    let deployment: DeploymentConfig;
    try {
      deployment = assertVerifiedDeploymentConfig(state.chainId, this.options.override);
    } catch (err) {
      throw new PrivateReceiveError("CHAIN_NOT_VERIFIED", err instanceof Error ? err.message : "Chain verification failed.");
    }
    if (this.keys.boundAccount !== null && !state.accounts.some((a) => a.toLowerCase() === this.keys.boundAccount)) {
      throw new PrivateReceiveError("ACCOUNT_MISMATCH", "The connected account does not own these receive keys.");
    }
    if (this.keys.locked) throw new PrivateReceiveError("KEYS_LOCKED", "The keystore is locked.");
    const metaAddress = this.keys.metaAddress();
    try {
      parseStealthMetaAddress(metaAddress);
    } catch {
      throw new PrivateReceiveError("INVALID_META_ADDRESS", "The key source returned an invalid meta-address.");
    }
    return { style: this.keys.style, chainId: state.chainId, deployment, metaAddress };
  }

  /** Verified display model: meta-address plus a fresh stealth receive address. */
  showReceive(options: { readonly ephemeralPrivKey?: Uint8Array } = {}): PrivateReceiveView {
    const meta = this.resolveMetaAddress();
    const receive = deriveVerifiedStealthAddress(meta.metaAddress, meta.chainId, {
      ephemeralPrivKey: options.ephemeralPrivKey,
      override: this.options.override
    });
    return { ...meta, receive };
  }
}
