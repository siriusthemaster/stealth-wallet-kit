# stealth-wallet-kit

Universal zero-click stealth receive widget, EIP-5792 (`wallet_sendCalls`) batching module, EIP-3668 ENS CCIP-Read off-chain stealth resolver, and deterministic single-file offline IPFS build.

Author: Sirius (@siriusthemaster)

## Architecture

| Package | Responsibility |
| --- | --- |
| `packages/widget` | Zero-dependency Shadow-DOM Custom Element (`<ephemeral-pay>`), pure ERC-5564 secp256k1 stealth derivation, verified chain/deployment gating, EIP-5792 atomic batching with sequential fallback, EIP-7702 EOA preservation (`0xef0100`), Blockscout 403 -> Routescan fallback, and dual-finish monotonic payment controller. |
| `packages/ccip-resolver` | Solidity `StealthOffchainResolver.sol` implementing EIP-3668 `OffchainLookup` and EIP-712 low-s ECDSA verification with TTL expiry, plus TypeScript CCIP-Read HTTP gateway and failover client. |
| `packages/offline-html` | Single-file offline IPFS-pinnable HTML build (`dist-ipfs/stealth-receive-offline.html`) with all unused external URLs stripped, strict `connect-src 'none'` CSP, and deterministic SHA-256 checksum. |

## #build

4-step copyable quickstart:

```bash
# 1. Install workspace dependencies
pnpm install

# 2. Build the single-file offline IPFS HTML artifact and SHA-256 checksum
pnpm run build:offline

# 3. Run TypeScript typecheck, Vitest suites, and Foundry Solidity tests
pnpm run typecheck && pnpm run test:ts && pnpm run test:sol

# 4. Verify llms.txt exports, file paths, and copy hygiene
pnpm run verify:llms
```

## Drop-in Widget Usage

```html
<script type="module">
  import { registerEphemeralPayWidget } from "@stealth-wallet-kit/widget";
  registerEphemeralPayWidget();
</script>

<ephemeral-pay
  recipient="vitalik.eth"
  amount="0.1"
  asset="ETH"
  chain-id="1"
></ephemeral-pay>
```

## Key Protocol Invariants

1. **Zero-outbound-call derivation**: `deriveStealthAddress` and `deriveVerifiedStealthAddress` perform zero calls to `fetch`, `localStorage`, `sessionStorage`, `indexedDB`, `WebSocket`, or `navigator.clipboard`.
2. **Verified chain & deployment gating**: No stealth receive address is rendered by `<ephemeral-pay>` unless `chainId` and canonical ERC-5564/ERC-6538 deployment addresses pass `verifyChainAndDeploymentConfig`.
3. **Dual finish & monotonic status line**: Payments move strictly forward (`IDLE -> RESOLVING -> ADDRESS_READY -> SUBMITTING_RELAYER -> FALLBACK_WALLET -> CONFIRMING -> CONFIRMED | FAILED`). If the gasless relayer is unreachable, submission falls back to the user's own wallet (`wallet_sendCalls` or sequential `eth_sendTransaction`). Relay failure leaves zero phantom pending rows in persistent storage.
4. **EIP-7702 EOA preservation**: `inspectAccountCode` recognizes `0xef0100` + 20-byte delegation designators via `eth_getCode` and preserves delegated EOAs as `isEoaLike: true`.
5. **Explorer resilience**: `fetchExplorerApi` automatically falls back from Blockscout to Routescan on HTTP 403 while emitting separated latency and outcome-code telemetry with zero user address or key logging.
6. **EIP-3668 + EIP-712 cross-language verification**: Gateway responses signed by TypeScript `StealthCcipGateway` are verified directly against `StealthOffchainResolver.resolveWithProof` in Solidity with low-s malleability checks and TTL expiry.

## What proofs and tests do not cover

- **Mainnet contract deployment and live ENS registry state**: Unit and cross-language tests run locally against Foundry VM and local HTTP loopback gateways; they do not deploy `StealthOffchainResolver` to Ethereum Mainnet or query live ENS mainnet state.
- **Live wallet extension UX and RPC provider outages**: EIP-5792 (`wallet_sendCalls`, `wallet_getCallsStatus`) and sequential `eth_sendTransaction` fallback are verified against deterministic mock EIP-1193 providers, not live third-party browser wallet extensions.
- **Formal security review and economic threat modeling**: This repository has not undergone an external third-party security review. Gateway signer key custody, relayer DoS/griefing limits, and browser extension supply-chain threats are out of scope of the automated test suite.
- **Spending-side post-quantum cryptography**: ERC-5564 schemeId 1 derivation uses secp256k1; spending on Ethereum L1 remains transitional ECDSA until native EIP-8141 account abstraction is live on mainnet.
- **Browser rendering engines**: Shadow-DOM and offline HTML tests verify markup, CSP, zero external URLs, and deterministic hashing in Node/Vitest rather than driving Chromium/WebKit headless browsers.
