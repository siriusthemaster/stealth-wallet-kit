/**
 * In-memory fakes for two wallet connection styles. LOCAL COMPATIBILITY
 * TESTS ONLY: they model connection behaviour, they are not production
 * integrations and talk to no real wallet, network, storage or clipboard.
 */
import {
  TransportWalletAdapter,
  type WalletAdapter,
  type WalletTransport,
  type WalletTransportEvent
} from "../../src/wallet-adapter.js";

export const ACCOUNT_A = "0x1111111111111111111111111111111111111111";
export const ACCOUNT_B = "0x2222222222222222222222222222222222222222";

export interface WalletHarness {
  readonly adapter: WalletAdapter;
  readonly knownChains: readonly number[];
  /** Number of wallet requests actually received by the fake. */
  readonly received: Array<{ method: string }>;
  /** The next user-facing prompt (connect, switch or sign) is rejected. */
  rejectNextPrompt(): void;
  /** Wallet side chain switch, as a user would do in the wallet UI. */
  walletSwitchChain(chainId: number): void;
  /** Wallet side disconnect, as a user would do in the wallet UI. */
  walletDisconnect(): void;
  /** Emits the same chain change twice, as some wallets do. */
  walletSwitchChainTwice(chainId: number): void;
}

class Emitter {
  private ls = new Set<(e: WalletTransportEvent) => void>();
  on(l: (e: WalletTransportEvent) => void) {
    this.ls.add(l);
    return () => void this.ls.delete(l);
  }
  emit(e: WalletTransportEvent) {
    for (const l of [...this.ls]) l(e);
  }
}

const rejection = () => Object.assign(new Error("User rejected the request."), { code: 4001 });

/** Injected EIP-1193 provider style (the style a browser wallet extension uses). */
export function makeInjectedStyle(): WalletHarness {
  const known = [1, 10, 8453];
  const received: Array<{ method: string }> = [];
  const events = new Emitter();
  let reject = false;
  let chainId = 1;
  let authorised = false;
  const takeReject = () => {
    const r = reject;
    reject = false;
    return r;
  };
  const provider = {
    async request(args: { method: string; params?: readonly unknown[] | Record<string, unknown> }): Promise<unknown> {
      received.push({ method: args.method });
      switch (args.method) {
        case "eth_requestAccounts":
          if (takeReject()) throw rejection();
          authorised = true;
          return [ACCOUNT_A];
        case "eth_chainId":
          return "0x" + chainId.toString(16);
        case "wallet_switchEthereumChain": {
          const target = parseInt((args.params as Array<{ chainId: string }>)[0]!.chainId, 16);
          if (takeReject()) throw rejection();
          if (!known.includes(target)) throw Object.assign(new Error("Unrecognized chain ID."), { code: 4902 });
          chainId = target;
          events.emit({ type: "chainChanged", chainId });
          return null;
        }
        default:
          if (!authorised) throw Object.assign(new Error("Unauthorized."), { code: 4100 });
          if (args.method === "personal_sign" || args.method === "wallet_sendCalls") {
            if (takeReject()) throw rejection();
            return args.method === "wallet_sendCalls" ? { id: "0xabc" } : "0x" + "11".repeat(65);
          }
          throw Object.assign(new Error("Method not found."), { code: -32601 });
      }
    }
  };
  const transport: WalletTransport = {
    async open() {
      const accounts = (await provider.request({ method: "eth_requestAccounts" })) as string[];
      const id = parseInt((await provider.request({ method: "eth_chainId" })) as string, 16);
      return { accounts, chainId: id };
    },
    async close() {
      authorised = false;
    },
    async setChain(target) {
      await provider.request({ method: "wallet_switchEthereumChain", params: [{ chainId: "0x" + target.toString(16) }] });
      return chainId;
    },
    send: (args) => provider.request(args),
    onWalletEvent: (l) => events.on(l)
  };
  return {
    adapter: new TransportWalletAdapter("injected-style", transport),
    knownChains: known,
    received,
    rejectNextPrompt: () => void (reject = true),
    walletSwitchChain(target) {
      chainId = target;
      events.emit({ type: "chainChanged", chainId });
    },
    walletSwitchChainTwice(target) {
      chainId = target;
      events.emit({ type: "chainChanged", chainId });
      events.emit({ type: "chainChanged", chainId });
    },
    walletDisconnect() {
      authorised = false;
      events.emit({ type: "disconnect" });
    }
  };
}

/**
 * QR air-gapped signer style: accounts arrive from a scanned sync payload,
 * every signature needs a scan round trip, the chain is chosen by the app and
 * the device never pushes events on its own.
 */
export function makeQrSignerStyle(): WalletHarness {
  const known = [1, 10];
  const received: Array<{ method: string }> = [];
  const events = new Emitter();
  let reject = false;
  let chainId = 1;
  let synced = false;
  const scan = async (): Promise<void> => {
    if (reject) {
      reject = false;
      throw Object.assign(new Error("Scan cancelled by user."), { name: "UserCancelled" });
    }
  };
  const transport: WalletTransport = {
    async open() {
      received.push({ method: "ur:sync" });
      await scan();
      synced = true;
      return { accounts: [ACCOUNT_B], chainId };
    },
    async close() {
      synced = false;
    },
    async setChain(target) {
      if (!known.includes(target)) throw Object.assign(new Error("Chain not in device list."), { code: 4902 });
      chainId = target;
      return chainId;
    },
    async send(args) {
      received.push({ method: args.method });
      if (!synced) throw Object.assign(new Error("Device not synced."), { code: 4100 });
      if (args.method === "eth_chainId") return "0x" + chainId.toString(16);
      if (args.method === "eth_accounts") return [ACCOUNT_B];
      if (args.method === "personal_sign" || args.method === "eth_sendTransaction") {
        await scan();
        return "0x" + "22".repeat(65);
      }
      throw Object.assign(new Error("Method not found."), { code: -32601 });
    },
    onWalletEvent: (l) => events.on(l)
  };
  return {
    adapter: new TransportWalletAdapter("qr-signer-style", transport),
    knownChains: known,
    received,
    rejectNextPrompt: () => void (reject = true),
    walletSwitchChain(target) {
      chainId = target;
      events.emit({ type: "chainChanged", chainId });
    },
    walletSwitchChainTwice(target) {
      chainId = target;
      events.emit({ type: "chainChanged", chainId });
      events.emit({ type: "chainChanged", chainId });
    },
    walletDisconnect() {
      synced = false;
      events.emit({ type: "disconnect" });
    }
  };
}
