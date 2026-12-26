import { deriveStealthAddress } from "../../widget/src/stealth.js";

interface OfflineChainConfig {
  readonly chainId: number;
  readonly chainName: string;
  readonly erc5564Announcer: string;
  readonly erc6538Registry: string;
}

const OFFLINE_VERIFIED_CHAINS: Readonly<Record<number, OfflineChainConfig>> = Object.freeze({
  1: Object.freeze({
    chainId: 1,
    chainName: "Ethereum Mainnet",
    erc5564Announcer: "0x55649E01B5Df198D18D95b5cc5051Af30cf172De",
    erc6538Registry: "0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538"
  }),
  10: Object.freeze({
    chainId: 10,
    chainName: "OP Mainnet",
    erc5564Announcer: "0x55649E01B5Df198D18D95b5cc5051Af30cf172De",
    erc6538Registry: "0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538"
  }),
  8453: Object.freeze({
    chainId: 8453,
    chainName: "Base",
    erc5564Announcer: "0x55649E01B5Df198D18D95b5cc5051Af30cf172De",
    erc6538Registry: "0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538"
  }),
  42161: Object.freeze({
    chainId: 42161,
    chainName: "Arbitrum One",
    erc5564Announcer: "0x55649E01B5Df198D18D95b5cc5051Af30cf172De",
    erc6538Registry: "0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538"
  }),
  11155111: Object.freeze({
    chainId: 11155111,
    chainName: "Sepolia",
    erc5564Announcer: "0x55649E01B5Df198D18D95b5cc5051Af30cf172De",
    erc6538Registry: "0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538"
  })
});

function initOfflineApp(): void {
  const form = document.getElementById("derive-form") as HTMLFormElement | null;
  const metaInput = document.getElementById("meta-input") as HTMLTextAreaElement | null;
  const chainSelect = document.getElementById("chain-select") as HTMLSelectElement | null;
  const statusEl = document.getElementById("status-line") as HTMLDivElement | null;
  const outputEl = document.getElementById("output-pre") as HTMLPreElement | null;

  if (!form || !metaInput || !chainSelect || !statusEl || !outputEl) return;

  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const chainId = Number(chainSelect.value);
    const chainCfg = OFFLINE_VERIFIED_CHAINS[chainId];
    if (!chainCfg) {
      statusEl.textContent = "STATUS: BLOCKED (Unverified chain configuration)";
      outputEl.textContent = "";
      return;
    }
    try {
      const derived = deriveStealthAddress(metaInput.value);
      const payload = {
        chainId: chainCfg.chainId,
        chainName: chainCfg.chainName,
        erc5564Announcer: chainCfg.erc5564Announcer,
        schemeId: Number(derived.schemeId),
        stealthAddress: derived.stealthAddress,
        ephemeralPubKey: derived.ephemeralPubKey,
        viewTag: derived.viewTagHex
      };
      statusEl.textContent = "STATUS: ADDRESS_READY (Derived locally with zero network calls)";
      outputEl.textContent = JSON.stringify(payload, null, 2);
    } catch (err) {
      statusEl.textContent =
        "STATUS: ERROR (" + (err instanceof Error ? err.message : "Derivation failed") + ")";
      outputEl.textContent = "";
    }
  });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initOfflineApp);
  } else {
    initOfflineApp();
  }
}
