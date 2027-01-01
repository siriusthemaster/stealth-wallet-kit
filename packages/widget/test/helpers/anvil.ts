/** Local anvil chain for tests. Never a fork; never an external RPC. */
import { spawn, type ChildProcess } from "node:child_process";
import { createServer } from "node:net";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { CANONICAL_ERC5564_ANNOUNCER, type JsonRpcProvider } from "../../src/index.js";

export const announcerFixture = JSON.parse(readFileSync(resolve(import.meta.dirname, "../fixtures/test-announcer.json"), "utf8"));

const handedOut = new Set<number>();

/** Never hands the same port twice in one process, because anvil binds a moment after the probe closes. */
async function freePort(): Promise<number> {
  for (;;) {
    const port = await new Promise<number>((ok, fail) => {
      const s = createServer();
      s.listen(0, "127.0.0.1", () => {
        const p = (s.address() as { port: number }).port;
        s.close(() => ok(p));
      });
      s.on("error", fail);
    });
    if (!handedOut.has(port)) {
      handedOut.add(port);
      return port;
    }
  }
}

export interface LocalChain {
  chainId: number;
  url: string;
  proc: ChildProcess;
  rpc<T = string>(method: string, params?: unknown[]): Promise<T>;
  provider: JsonRpcProvider & { calls: string[] };
  stop(): void;
}

export async function startAnvil(chainId: number): Promise<LocalChain> {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  // Hardfork pinned to prague: anvil defaults to a later fork whose repriced account creation breaks 21000 gas transfers.
  const proc = spawn("anvil", ["--port", String(port), "--host", "127.0.0.1", "--chain-id", String(chainId), "--hardfork", "prague", "--silent"], { stdio: "ignore" });
  let id = 1;
  const calls: string[] = [];
  const rpc = async <T = string>(method: string, params: unknown[] = []): Promise<T> => {
    calls.push(method);
    const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: id++, method, params }) });
    const body = (await res.json()) as { result?: T; error?: { message: string } };
    if (body.error) throw new Error(`${method}: ${body.error.message}`);
    return body.result as T;
  };
  const spawnError = new Promise<never>((_, bad) => proc.once("error", bad));
  const ready = (async () => {
    for (let i = 0; i < 100; i++) {
      try {
        if (BigInt(await rpc("eth_chainId")) === BigInt(chainId)) return;
      } catch {
        // not listening yet
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error("anvil did not start");
  })();
  await Promise.race([ready, spawnError]);
  await rpc("anvil_setCode", [CANONICAL_ERC5564_ANNOUNCER, announcerFixture.runtimeBytecode]);
  calls.length = 0;
  return {
    chainId,
    url,
    proc,
    rpc,
    provider: { calls, request: (a) => rpc(a.method, (a.params ?? []) as unknown[]) },
    stop: () => void proc.kill("SIGKILL")
  };
}
