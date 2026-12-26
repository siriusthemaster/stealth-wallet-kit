import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateStealthMetaAddress, hexToBytes } from "../../widget/src/stealth.js";
import {
  StealthCcipClient,
  StealthCcipGateway,
  encodeResolveCallData,
  verifyGatewayResponse
} from "../src/index.js";

const SIGNER_PK = hexToBytes(
  "0xA11CE00000000000000000000000000000000000000000000000000000000001"
);
const RESOLVER_ADDR = "0x5555555555555555555555555555555555555555";
const CHAIN_ID = 1;
const FIXED_NOW = 1_766_700_000;

describe("EIP-3668 ENS CCIP-Read Gateway & Client E2E", () => {
  const sampleMeta = generateStealthMetaAddress(
    new Uint8Array(32).fill(0x11),
    new Uint8Array(32).fill(0x22)
  );

  const gateway = new StealthCcipGateway({
    chainId: CHAIN_ID,
    resolverAddress: RESOLVER_ADDR,
    signerPrivateKey: SIGNER_PK,
    ttlSeconds: 300,
    records: {
      "vitalik.eth": sampleMeta
    },
    nowSeconds: () => FIXED_NOW
  });

  let server: Server;
  let baseUrl: string;

  beforeAll(async () => {
    server = createServer(gateway.createHttpHandler());
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("resolves st:eth:... meta-address over HTTP GET with EIP-712 verification", async () => {
    const client = new StealthCcipClient({
      chainId: CHAIN_ID,
      resolverAddress: RESOLVER_ADDR,
      authorizedSigners: [gateway.signerAddress],
      nowSeconds: () => FIXED_NOW + 10
    });

    const res = await client.resolveStealthMetaAddress("vitalik.eth", [
      `${baseUrl}/{sender}/{data}.json`
    ]);

    expect(res.ensName).toBe("vitalik.eth");
    expect(res.metaAddress).toBe(sampleMeta);
    expect(res.signer).toBe(gateway.signerAddress);
    expect(res.expires).toBe(BigInt(FIXED_NOW + 300));
  });

  it("supports POST gateway endpoint and automatic failover from unavailable primary URL", async () => {
    const client = new StealthCcipClient({
      chainId: CHAIN_ID,
      resolverAddress: RESOLVER_ADDR,
      authorizedSigners: [gateway.signerAddress],
      nowSeconds: () => FIXED_NOW + 10
    });

    const res = await client.resolveStealthMetaAddress("vitalik.eth", [
      "http://127.0.0.1:1/unreachable",
      `${baseUrl}/`
    ]);

    expect(res.metaAddress).toBe(sampleMeta);
    expect(res.gatewayUrl).toBe(`${baseUrl}/`);
  });

  it("rejects expired TTL and unauthorized signers", () => {
    const callData = encodeResolveCallData("vitalik.eth", new Uint8Array(0));
    const gwRes = gateway.handleRequest(RESOLVER_ADDR, callData);
    expect(gwRes.status).toBe(200);
    const responseHex = gwRes.body.data!;

    // Expired timestamp
    expect(() =>
      verifyGatewayResponse({
        chainId: CHAIN_ID,
        resolverAddress: RESOLVER_ADDR,
        extraDataHex: callData,
        responseHex,
        authorizedSigners: [gateway.signerAddress],
        nowSeconds: FIXED_NOW + 301
      })
    ).toThrow(/expired/);

    // Unauthorized signer
    expect(() =>
      verifyGatewayResponse({
        chainId: CHAIN_ID,
        resolverAddress: RESOLVER_ADDR,
        extraDataHex: callData,
        responseHex,
        authorizedSigners: ["0x9999999999999999999999999999999999999999"],
        nowSeconds: FIXED_NOW + 10
      })
    ).toThrow(/Unauthorized gateway signer/);
  });

  it("verifies live TypeScript gateway EIP-712 signature inside Solidity StealthOffchainResolver.resolveWithProof", () => {
    const foundryResolverAddr = "0x5615dEB798BB3E4dFa0139dFa1b3D433Cc23b72f";
    const foundryGateway = new StealthCcipGateway({
      chainId: 31337,
      resolverAddress: foundryResolverAddr,
      signerPrivateKey: SIGNER_PK,
      ttlSeconds: 300,
      records: { "vitalik.eth": sampleMeta },
      nowSeconds: () => FIXED_NOW
    });

    const callData = encodeResolveCallData("vitalik.eth", new Uint8Array(0));
    const gwRes = foundryGateway.handleRequest(foundryResolverAddr, callData);
    expect(gwRes.status).toBe(200);

    const ccipPkgDir = resolve(import.meta.dirname, "..");
    const home = process.env.HOME ?? "/home/box";
    const env = {
      ...process.env,
      PATH: `${home}/.foundry/bin:${process.env.PATH ?? ""}`,
      TS_CCIP_EXTRA_DATA: callData,
      TS_CCIP_RESPONSE: gwRes.body.data!,
      TS_CCIP_EXPECTED_META: sampleMeta
    };

    const output = execFileSync(
      "forge",
      ["test", "--match-test", "test_CrossLanguageTypescriptGatewaySignature", "-vv"],
      { cwd: ccipPkgDir, env, encoding: "utf8" }
    );
    expect(output).toContain("[PASS] test_CrossLanguageTypescriptGatewaySignature()");
  });
});
