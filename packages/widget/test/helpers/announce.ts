/** Test helpers: ABI encoding of ERC-5564 announcements and a deterministic in-memory chain. */
import { keccak_256 } from "@noble/hashes/sha3";
import { CANONICAL_ERC5564_ANNOUNCER, deriveStealthAddress, generateStealthMetaAddress } from "../../src/index.js";

export const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (h: string) => Uint8Array.from((h.replace(/^0x/, "").match(/../g) ?? []).map((x) => parseInt(x, 16)));
export const word = (n: bigint) => n.toString(16).padStart(64, "0");
const padded = (b: Uint8Array) => hex(b) + "00".repeat((32 - (b.length % 32)) % 32);

export const TOPIC0 = "0x" + hex(keccak_256(new TextEncoder().encode("Announcement(uint256,address,address,bytes,bytes)")));

export function encodeAnnounceCall(schemeId: number, stealth: string, eph: Uint8Array, meta: Uint8Array): string {
  const sel = hex(keccak_256(new TextEncoder().encode("announce(uint256,address,bytes,bytes)")).slice(0, 4));
  const off1 = 0x80n;
  const off2 = off1 + 32n + BigInt(padded(eph).length / 2);
  return "0x" + sel + word(BigInt(schemeId)) + word(BigInt(stealth)) + word(off1) + word(off2) + word(BigInt(eph.length)) + padded(eph) + word(BigInt(meta.length)) + padded(meta);
}

/** The `data` field of an Announcement log. */
export function encodeLogData(eph: Uint8Array, meta: Uint8Array): string {
  const off1 = 0x40n;
  const off2 = off1 + 32n + BigInt(padded(eph).length / 2);
  return "0x" + word(off1) + word(off2) + word(BigInt(eph.length)) + padded(eph) + word(BigInt(meta.length)) + padded(meta);
}

export interface TestLog {
  address: string;
  topics: string[];
  data: string;
  blockNumber: string;
  logIndex: string;
  transactionHash: string;
  removed?: boolean;
}

export function makeLog(p: { block: number; logIndex?: number; stealth: string; eph: Uint8Array; viewTag: number; schemeId?: number; address?: string }): TestLog {
  return {
    address: p.address ?? CANONICAL_ERC5564_ANNOUNCER,
    topics: [TOPIC0, "0x" + word(BigInt(p.schemeId ?? 1)), "0x" + word(BigInt(p.stealth)), "0x" + word(0n)],
    data: encodeLogData(p.eph, Uint8Array.of(p.viewTag)),
    blockNumber: "0x" + p.block.toString(16),
    logIndex: "0x" + (p.logIndex ?? 0).toString(16),
    transactionHash: "0x" + word(BigInt(p.block) * 1000n + BigInt(p.logIndex ?? 0) + 1n)
  };
}

export interface TestIdentity {
  spend: Uint8Array;
  view: Uint8Array;
  meta: string;
}

export function identity(spendFill: number, viewFill: number): TestIdentity {
  const spend = new Uint8Array(32).fill(spendFill);
  const view = new Uint8Array(32).fill(viewFill);
  return { spend, view, meta: generateStealthMetaAddress(spend, view) };
}

/** A payment announcement for `id` at `block`, with a deterministic ephemeral key. */
export function paymentLog(id: TestIdentity, block: number, ephFill: number, logIndex = 0): { log: TestLog; stealth: string } {
  const d = deriveStealthAddress(id.meta, new Uint8Array(32).fill(ephFill));
  return { log: makeLog({ block, logIndex, stealth: d.stealthAddress, eph: unhex(d.ephemeralPubKey), viewTag: d.viewTag }), stealth: d.stealthAddress };
}

export class MockChain {
  logs: TestLog[] = [];
  calls: Array<{ method: string; params?: unknown }> = [];
  getLogsFailures = 0;
  gate: Promise<void> | null = null;
  constructor(public chainId: number, public head: number) {}
  provider = {
    request: async (args: { method: string; params?: readonly unknown[] | Record<string, unknown> }): Promise<unknown> => {
      this.calls.push({ method: args.method, params: args.params });
      if (args.method === "eth_chainId") return "0x" + this.chainId.toString(16);
      if (args.method === "eth_blockNumber") return "0x" + this.head.toString(16);
      if (args.method === "eth_getLogs") {
        if (this.gate) await this.gate;
        if (this.getLogsFailures > 0) {
          this.getLogsFailures--;
          throw new Error("query returned more than 10000 results");
        }
        const f = (args.params as unknown[])[0] as { address: string; fromBlock: string; toBlock: string };
        const from = Number(BigInt(f.fromBlock)), to = Number(BigInt(f.toBlock));
        return this.logs.filter((l) => l.address.toLowerCase() === f.address.toLowerCase() && Number(BigInt(l.blockNumber)) >= from && Number(BigInt(l.blockNumber)) <= to);
      }
      throw new Error(`unexpected ${args.method}`);
    }
  };
  getLogsCalls() {
    return this.calls.filter((c) => c.method === "eth_getLogs");
  }
}
