# stealth-wallet-kit

Universal zero-click stealth receive widget, EIP-5792 (`wallet_sendCalls`) batching module, EIP-3668 ENS CCIP-Read off-chain stealth resolver, and deterministic single-file offline IPFS build.

Author: Sirius (@siriusthemaster)

## Architecture

| Package | Responsibility |
| --- | --- |
| `packages/widget` | Zero-dependency Shadow-DOM Custom Element (`<ephemeral-pay>`), pure ERC-5564 secp256k1 stealth derivation, verified chain/deployment gating, EIP-5792 atomic batching with sequential fallback, EIP-7702 EOA preservation (`0xef0100`), Blockscout 403 -> Routescan fallback, and dual-finish monotonic payment controller. |
| `packages/widget/src/treasury.ts` | Private treasury payout adapter: validates a list of stealth payments, checks `wallet_getCapabilities` for atomic batching, builds one `wallet_sendCalls` request (transfer plus ERC-5564 `announce` per payment, `atomicRequired: true`), exposes an exact-call review with a digest, invalidates the review when the account or chain changes, and never falls back to sequential transactions. |
| `packages/widget/src/batch-tracker.ts` | Persistent EIP-5792 batch tracking: one submission per batch key across tabs and reloads, `wallet_getCallsStatus` mapped to pending, confirmed, failed, partial or unknown, no resend after an unclear answer, no phantom row after an explicit wallet refusal. |
| `packages/widget/src/payment-request.ts`, `hybrid.ts`, `request-session.ts` | Offline signed private payment requests: recipient meta-address, asset, amount, expiry and chain, signed by the meta-address spending key and verified locally before any address is derived. ERC-8441 ML-KEM-1024 is the default, ML-KEM-768 (schemeId 3) and ERC-5564 (schemeId 1) are also accepted. Copy string and file import, no QR needed. |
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

## Treasury payout adapter

```ts
import { TreasuryPayoutSession, formatTreasuryReview } from "@stealth-wallet-kit/widget";

const prepared = await TreasuryPayoutSession.prepare(window.ethereum, { chainId: 1, from, payments });
if (!prepared.ok) {
  // prepared.explanation says why (invalid input, or atomic batching unsupported). Nothing was sent.
} else {
  const { session } = prepared;
  showToOperator(formatTreasuryReview(session.review)); // exact calls and digest
  const result = await session.send({ approvedDigest: session.review.digest });
}
```

- One atomic request holds all payments; there is no sequential path in this module.
- `session.controls().send.disabledReason` always says why the send button is off.
- The status line only moves forward: `VALIDATING -> CHECKING_CAPABILITIES -> REVIEW_READY -> SENDING -> CONFIRMING -> CONFIRMED`, or ends in `FAILED`, `BLOCKED` or `REVIEW_INVALIDATED`.
- Default limit is 100 payments per batch (`maxPayments`).

## Persistent batch tracking

```ts
import { BatchTracker, BatchView, TreasuryPayoutSession } from "@stealth-wallet-kit/widget";

const tracker = new BatchTracker({ storage: window.localStorage }); // uses navigator.locks when present
const prepared = await TreasuryPayoutSession.prepare(window.ethereum, input, { tracker });
// prepared.code === "ALREADY_TRACKED" means this exact batch is already pending, final or unclear.
const view = new BatchView(tracker, digest); // digest = session.review.digest
const controls = view.sync(); // one forward-only status line; every disabled control has a reason
```

- Batch key is the review digest, so two tabs building the same payout collide on purpose.
- States: `CLAIMING`, `UNCERTAIN`, `PENDING`, `UNKNOWN`, `PARTIAL`, `FAILED`, `CONFIRMED`. Final states (`CONFIRMED`, `PARTIAL`, `FAILED`) are never overwritten.
- Status mapping: 100 pending; 200 confirmed (a reverted receipt downgrades it to partial); 400 and 500 failed; 600 partial; anything else, a null answer, a thrown error or 5730 is `UNKNOWN`, which keeps polling and never resends.
- Only explicit wallet refusals (4001, 4100, 4200, -32601, 5700 to 5760) remove the row. Any other `wallet_sendCalls` error, a missing id, or a page reload while the wallet prompt was open leaves `UNCERTAIN`. It is never resent; the operator attaches the wallet batch id or confirms it was not sent.
- A poll timeout is `UNCONFIRMED` in the treasury session, not `FAILED`. Only a `FAILED` batch (400 or 500) can be submitted again, as a new attempt.
- The store keeps key, chain, sender, call count, batch id, state and tx hashes only. No calls, stealth addresses or keys.
- Fix in `submitStealthPaymentWithEip5792`: an error from `wallet_getCallsStatus` after the wallet accepted the batch used to fall through to sequential `eth_sendTransaction`, which could pay twice. It now surfaces the error.

## Signed private payment requests

```ts
import { createPaymentRequest, serializePaymentRequest, paymentRequestToFile,
         verifyPaymentRequest, derivePaymentRequestAddress } from "@stealth-wallet-kit/widget";

// Recipient: sign with the spending key that is already inside the meta-address.
const envelope = createPaymentRequest({ metaAddress, spendingKey, chainId: 1, amount: "100000000000000000", ttlSeconds: 3600 });
const copyText = serializePaymentRequest(envelope);   // ephreq1:... one line, paste anywhere
const file = paymentRequestToFile(envelope);          // *.ephreq.json

// Payer: verify, then derive. derive only accepts what verify returned.
const result = verifyPaymentRequest(copyText, { expectedChainId: 1 });
if (result.ok) {
  const pay = derivePaymentRequestAddress(result.request); // fresh address on every call
}
```

```html
<ephemeral-pay chain-id="1" request="ephreq1:..."></ephemeral-pay>
```

- Request fields: version, id, scheme, metaAddress, chainId, asset (`ETH` or an EIP-55 token address), decimals, amount (integer base units), issuedAt, expiry, signature. Unknown or missing fields are rejected.
- Schemes: `mlkem1024` (default), `mlkem768` (ERC-8441 schemeId 3) and `erc5564` (schemeId 1). The meta-address length must match the scheme.
- Checks run before any address exists, in this order: size, parse, field shape, scheme and meta-address (curve points, FIPS 203 key check), chain and deployment config, chain equals the widget chain, lifetime (at most 30 days), not issued in the future (5 minute skew), not expired, signature. Failures return a code (`EXPIRED`, `WRONG_CHAIN`, `UNVERIFIED_CHAIN`, `BAD_SIGNATURE`, `MALFORMED`, and others) and never throw.
- `derivePaymentRequestAddress` re-checks expiry and the deployment config, and refuses any object that did not come from `verifyPaymentRequest`.
- Verify, derive and display perform zero calls to `fetch`, `XMLHttpRequest`, `WebSocket`, `indexedDB`, `localStorage`, `sessionStorage` and the clipboard. The only clipboard write is the explicit Copy request button.
- The widget status line is one line and only moves forward: `IDLE -> IMPORTED -> VERIFYING -> VERIFIED -> ADDRESS_READY`, or `REJECTED` (terminal). Start over creates a new session. Every disabled button has a title and a visible reason. The pay button in the plain recipient flow now states why it is disabled too.
- The amount, asset and chain shown come from the signed request. The `amount` and `asset` attributes are ignored while a request is loaded.
- ML-KEM-1024 has no schemeId registered by ERC-8441. The id used here (0xfff1) is the experimental one from the erc8441-ts reference tests and the widget labels it provisional. ML-KEM-768 and ERC-5564 derivations match the reference. ML-KEM-768 and ML-KEM-1024 known answers come from erc8441-ts v0.3.0 with fixed randomness (`packages/widget/test/fixtures/erc8441-reference-kat.json`).

## Watch-only mode

`WatchOnlySession` (`packages/widget/src/watch-only.ts`) scans ERC-5564 scheme 1 announcements with a viewing key and never holds a spending key.

- **Input**: `ephwatch1:<64 hex viewing private key>:<st:eth meta-address>`. The meta-address carries the spending public key the scanner needs. The viewing key must match the viewing public key in the meta-address. A key equal to the spending public key is refused (`SPENDING_KEY_SUPPLIED`).
- **Indexes**: one saved index per chain and per viewing identity, under `ephwatch:v1:idx:<chainId>:<keyId>`. The key id is a hash of the two public keys, so no private material appears in a storage key. A record filed under another chain, key or announcer, or with a bad checksum, is discarded and rescanned.
- **Cursor**: the cursor and the matches it covers are written in one `setItem` call, read back, and only then kept in memory. A failed write leaves the previous cursor. Two tabs merge on write (union of matches, highest cursor wins).
- **Chain gate**: the chain id and the canonical announcer must verify before anything is scanned or shown, and the provider's `eth_chainId` must equal the session chain, or the session ends in `REJECTED` with no addresses shown.
- **Lock and clear**: `lock()` zeroes the viewing key bytes and hides matches; the saved index stays. `clear()` removes this chain and key index, also from `LOCKED`. `clearAllWatchIndexes(storage)` removes every index. A scan in flight stops without writing after either.
- **Status line**: `IDLE`, `KEY_LOADED`, `SCANNING`, `SYNCED`, `LOCKED`, `CLEARED`, `REJECTED`, forward only. A rescan of a synced session refreshes in place. An RPC error keeps `SCANNING` and shows a stalled note with the cursor kept.
- **Spending**: spend, claim, sweep, export spending key and pay are always disabled with the watch-only reason. `assertSpendAllowed()` always throws. Match records hold the address, ephemeral public key, view tag, block, log index and transaction hash only.

Run it: `pnpm exec vitest run packages/widget/test/watch-only.test.ts packages/widget/test/watch-only-anvil.test.ts` (the anvil file needs `anvil` on the PATH).

## Reviewed sweep planner

`buildSweepPlan` and `SweepSession` (`packages/widget/src/sweep.ts`) group discovered stealth payments into bounded batches for the EIP-7702 receive flow and let the operator review them before anything is signed.

- **Grouping and bounds**: payments are grouped per stealth address (one EIP-7702 authorization each) and per asset, in a deterministic address order, then cut into batches of at most 10 addresses and 1,500,000 estimated gas by default. The addresses per batch can be set from 1 to 25 and never higher. A batch key and the plan digest do not depend on input order.
- **Review before signing**: `formatSweepReview` lists the chain, the destination, every address with asset and amount, the totals per asset, the estimated gas and fee, whether the own-wallet fallback is on, and each excluded payment with its reason. The operator approves a digest that covers all of it.
- **Gas estimate**: a fixed local model (`GAS_MODEL`: 21,000 per transaction, 25,000 per authorization, 30,000 per native balance, 65,000 per ERC-20 balance). It is an ESTIMATE from constants. It was not measured on any chain and is labelled that way in the review. The fee is shown only when you pass a gas price.
- **Exclusions**: a payment is left out when the scanner marks it claimed, when the ledger holds it as `PENDING` or `CLAIMED`, when it belongs to another chain, or when its amount is zero. An unreadable ledger blocks planning (`LEDGER_UNREADABLE`) instead of reading as empty.
- **Changed destination**: `changeDestination()` and `execute({ currentDestination })` invalidate the review (`REVIEW_INVALIDATED`) when the destination differs, and nothing is sent. Changing it back does not revive the review. A digest from another destination or fallback setting is refused.
- **Relay completion and fallback**: each batch goes to the relay with its batch key as an idempotency key. Only a structured `{ status: "refused" }` reply, or a thrown `RelayRefusedError`, means the relay did not send. Then, and only if you supplied a wallet executor (shown in the digest), the batch goes to your own wallet. A timeout, any other thrown error, a malformed reply, an unknown status or a `sent` without a valid hash is UNCLEAR: the wallet is not called, the batch stays `PENDING` and flagged uncertain, it is not resent, and it stays excluded from new plans until `SweepLedger.resolveUncertain` records what really happened.
- **Reservation**: all batches are reserved in the ledger before the first one is submitted, so a second tab cannot take part of the same plan. Batches that never started are released when a run stops.
- **Status line**: `IDLE`, `REVIEW_READY`, `SENDING`, then one of `COMPLETED`, `FAILED`, `PARTIAL`, `UNCERTAIN`, `BLOCKED`, `REVIEW_INVALIDATED`, forward only. Batch progress and the fallback notice change the message only. Every disabled control carries its reason, and the fallback cannot be started by hand.
- **Address display**: the plan builder returns no address unless the chain and canonical deployment config verified, and it makes no fetch, storage, IndexedDB, WebSocket or clipboard call. The ledger holds payment ids, batch keys, states and transaction hashes, never addresses, amounts or keys.

Run it: `pnpm exec vitest run packages/widget/test/sweep.test.ts`.

## Verified multi-chain meta-address resolution

`VerifiedMetaAddressResolver` (`packages/ccip-resolver/src/verified-resolution.ts`) resolves an ENS name to an `st:eth:` meta-address through CCIP-Read gateways and caches only results it can re-verify.

- **Config first**: the chain and canonical deployment config are verified before any fetch, cache read or address display. An unverified chain is `BLOCKED` with nothing fetched or stored.
- **Bound cache**: the storage key and every entry carry chain id, resolver address, scheme id (1 only), ENS name and a hash of the authorized signer set. Every read re-runs the EIP-712 check, so an entry copied to another chain or resolver key, edited, or signed by a rotated-out signer is dropped. A cached address from one chain is never shown for another.
- **Strict responses**: out of bounds ABI offsets, truncated payloads, expiry above uint64, bad signature length, `v` or high-s, unauthorized signer, another chain, another resolver, another name, expired answers and answers valid longer than `maxValiditySeconds` (default 900) are rejected. The meta-address must parse as scheme 1 with both points on the curve.
- **Offline**: a verified entry is served offline only until the earlier of the gateway expiry and fetch time plus `maxValiditySeconds`. Only transport failures fall back to the cache; a gateway answer that fails verification is an error and never replaces a good entry.
- **Refresh events**: `handleRefreshEvent` and `attachChainEvents` clear the cache on `chainChanged` (other chain also blocks), an untrusted `resolverChanged`, `signersChanged` and `refresh`. The cache holds at most `maxEntries` (default 32, ceiling 256), and a forced refresh inside `refreshCooldownSeconds` (default 5) reuses the cache.
- **Status line**: `IDLE`, `VERIFYING_CONFIG`, `LOOKING_UP`, then one of `VERIFIED`, `BLOCKED`, `FAILED`, forward only. Every failure returns a code and reason for the disabled state.
- **Display**: `deriveAddressForDisplay` makes no fetch, storage, IndexedDB, WebSocket or clipboard call, and refuses a resolution from another chain, resolver or scheme.

Run it: `pnpm exec vitest run packages/ccip-resolver/test/verified-resolution.test.ts`.

## What proofs and tests do not cover

- **Batch tracking across real tabs**: tests simulate two tabs with two trackers over one in-memory store and a mutex standing in for `navigator.locks`. No real browser, `localStorage` event ordering or Web Locks implementation was driven. Without Web Locks the claim is a synchronous read-modify-write plus a readback check, which narrows but does not strictly remove a cross-tab race on `localStorage`.
- **Batch tracking against real wallets**: status codes follow the EIP-5792 text; real wallets may answer late, differently or with their own ids. An `UNKNOWN` batch can stay unknown indefinitely, and the operator must then check the wallet.
- **Batch tracking limits**: a storage write failing right after the wallet accepted a batch leaves a `CLAIMING` row that turns `UNCERTAIN` (safe, but needs the operator to attach the id). Clearing site data deletes the record and with it the duplicate protection. Stale-lease time is a heuristic (default 2 minutes). This change does not touch scanning, restore, backup, key derivation or Solidity, so no anvil recovery test, Foundry fuzz, Halmos or Slither run was added.
- **Treasury adapter against real wallets**: tests use a mock EIP-1193 wallet. Real wallets may report `atomic` differently, show their own prompts, or split a batch; none were driven. Only the standard `atomic.status` of `supported` or `ready` is accepted, so wallets that only expose older fields are refused.
- **Treasury input checks stop at format**: `ephemeralPubKey` is checked as a 33-byte compressed key by prefix and length, not as a point on the curve. Stealth addresses are not re-derived from a meta-address here; callers must supply addresses they derived and trust. Gas for a 20-payment batch was not measured.
- **Treasury ERC-20 announcements**: announcement metadata carries the view tag and any caller `extraMetadata`; the ERC-5564 token metadata convention is not added automatically.
- **Recovery and contracts**: this change does not touch scanning, restore, backup, key derivation or Solidity, so no anvil recovery test, Foundry fuzz, Halmos or Slither run was added for it.

- **Payment requests, signature strength**: the signature is secp256k1 ECDSA by the spending key. It proves the request came from the holder of that key and was not altered. It is not post-quantum: an attacker who can forge ECDSA can forge a request. Requests are bearer text; anyone who copies one can pay it, and nothing stops the same request being paid twice by different people.
- **Payment requests, ML-KEM-1024 interoperability**: there is no registered ERC-8441 schemeId or announcer rule for ML-KEM-1024. A scanner that only knows schemeId 3 will not find a 1024 payment. The default exists as requested, but treat it as provisional until a schemeId is registered. Only known answers against erc8441-ts (one fixed vector per KEM) were checked; the other reference implementations were not run.
- **Payment requests, what the tests drive**: widget tests use a fake shadow root, not a real browser, so the textarea, file input, click handlers and Blob download were not exercised by a DOM. Clipboard behaviour is checked against a stub. `Date.now` is mocked with fake timers; a wrong device clock changes what counts as expired.
- **Payment requests, announcement and payment sending**: this change derives and displays the address and the announcement fields (ephemeral key, view tag, schemeId). It does not send the payment or call an announcer. The Pay button is the same placeholder as before. The recovery test pays with a plain anvil transfer plus a test-only announcer contract, not through the widget.
- **Recovery test scope**: the anvil test runs on a local anvil chain started with the Sepolia chain id and hardfork prague, not a fork and not a live network. The announcer is a test-only contract (`test/fixtures/TestAnnouncer.sol`) set at the canonical address with `anvil_setCode`, so real announcer behaviour on any network was not tested. Logs are read with one `eth_getLogs` over the whole range; provider log limits on real networks were not tested. The Slither, Foundry fuzz and Halmos steps were not run for this change because it adds no Solidity (the test announcer is not shipped).
- **Key derivation**: hybrid keys are generated from an explicit 128-byte seed. The HKDF keygen-seed derivation used by erc8441-ts (`deriveKeys`) is not ported here.
- **Dependency**: this change adds `@noble/post-quantum` 0.8.0 (pinned). The offline IPFS build does not bundle it yet, so the offline page cannot read payment requests.

- **Watch-only, recovery scope**: the anvil test runs two local chains (ids 11155111 and 42161, hardfork prague, not forks, no external RPC) with the test-only announcer from `test/fixtures/TestAnnouncer.sol`. It recovers 3 seeded payments after 2100+ blocks from empty storage with a viewing key and the spending public key, and a stranger key finds none. Real announcer contracts, real log limits and reorgs were not tested. Chain id 8453 could not be used locally because anvil treats it as Base and rejects the pinned hardfork.
- **Watch-only, what it does not do**: scheme 1 (secp256k1) only. ML-KEM schemes (3 and the provisional 0xfff1) are not scanned. Confirmations default to 0, so a reorg deeper than the cursor can leave a match for a block that no longer exists; set `confirmations` to hold the head back. Scanning starts at `startBlock` (default 0), so a first scan on a long real chain can be slow. The batch size halves on any `eth_getLogs` error, which also hides a persistent outage until it reaches one block.
- **Watch-only, local data**: the saved index lists your stealth addresses, ephemeral public keys and transaction hashes in plain text in whatever storage you give it. It holds no private key, but anyone who can read that storage learns which payments are yours. The viewing key itself is held in memory only and is not saved; there is no encrypted at-rest store. Lock zeroes the copy the session holds, not copies made by the caller or the JS engine.
- **Watch-only, UI**: `renderWatchOnlyHtml` is a pure string builder tested for one status line, a reason under every disabled button and escaped text. It is not wired into the `<ephemeral-pay>` element and no browser DOM, focus or click handling was driven. Cross-tab merging was tested with two sessions on one in-memory store, not real tabs. This change touches scanning and key handling but no Solidity, so no Foundry, Halmos or Slither run was added for it (the existing suite still runs them).

- **Sweep planner, what it does not do**: it plans, reviews and tracks. It does not build or sign EIP-7702 authorizations, hold a stealth private key, or call a delegate contract. The relay and own-wallet executors are interfaces you supply, so no real relay, real wallet or real 7702 transaction was driven; tests use deterministic fakes. "Sent" means the relay or wallet reported a valid transaction hash. Receipts are not fetched, so a reported hash can still revert or be dropped.
- **Sweep planner, gas**: the figures are estimates from fixed constants and were not measured against a node or a delegate contract. Real cost can be higher or lower, and a batch inside the local limit can still fail on a chain with a lower block gas limit.
- **Sweep planner, ledger and races**: the ledger is a read-modify-write on the storage you provide. Two real tabs on `localStorage` can race; the tests use two sessions on one in-memory store. Clearing site data removes the pending and claimed marks and with them the double-sweep protection. An uncertain batch needs a human to check the chain and call `resolveUncertain`; nothing resolves it automatically. A relay that answers late after the timeout is ignored, so its result is only learned by checking the chain.
- **Sweep planner, scope of checks**: this change touches no scanning, restore, backup, key derivation or Solidity, so no anvil recovery test, Foundry, Halmos or Slither run was added for it (the existing suite still runs them). The UI is plain state and text, not wired into the `<ephemeral-pay>` element, and no browser DOM was driven.

- **Mainnet contract deployment and live ENS registry state**: Unit and cross-language tests run locally against Foundry VM and local HTTP loopback gateways; they do not deploy `StealthOffchainResolver` to Ethereum Mainnet or query live ENS mainnet state.
- **Live wallet extension UX and RPC provider outages**: EIP-5792 (`wallet_sendCalls`, `wallet_getCallsStatus`) and sequential `eth_sendTransaction` fallback are verified against deterministic mock EIP-1193 providers, not live third-party browser wallet extensions.
- **Formal security review and economic threat modeling**: This repository has not undergone an external third-party security review. Gateway signer key custody, relayer DoS/griefing limits, and browser extension supply-chain threats are out of scope of the automated test suite.
- **Spending-side post-quantum cryptography**: ERC-5564 schemeId 1 derivation uses secp256k1; spending on Ethereum L1 remains transitional ECDSA until native EIP-8141 account abstraction is live on mainnet.
- **Browser rendering engines**: Shadow-DOM and offline HTML tests verify markup, CSP, zero external URLs, and deterministic hashing in Node/Vitest rather than driving Chromium/WebKit headless browsers.

- **Verified resolution, scope**: tests use in-process fake gateways and an in-memory store, not real HTTP gateways, a real ENS registry, or real `localStorage`. Gateway timeouts are tested with an abortable stub. The resolver is not yet wired into the `<ephemeral-pay>` element, which still shows "Awaiting ENS CCIP-Read resolution" for names. The on-chain resolver is unchanged, so no Foundry, Halmos or Slither addition was made; the existing Foundry suite still runs. This change does not touch scanning, restore, backup or key derivation, so no anvil recovery test was added.
- **Verified resolution, trust limits**: the cache trusts the gateway signer set you pass in; a compromised signer key can sign any record within the validity window. Validity depends on the device clock, and an entry whose fetch time is more than 60 seconds ahead of the clock is dropped. Cache contents are readable in plain text by anything that can read the storage you provide. Clearing storage removes offline reuse only.

## Wallet adapter conformance (local compatibility tests)

`packages/widget/src/wallet-adapter.ts` defines a small `WalletAdapter` interface (connect, chain change, disconnect, user rejection) and a `TransportWalletAdapter` base. `packages/widget/test/helpers/wallet-conformance.ts` is a reusable suite any adapter can run. Two in-memory fakes exercise it: an injected-provider style and a QR air-gapped signer style. These are local compatibility tests, not production integrations, and say nothing about any real wallet product.

## Private receive adapter (local compatibility tests)

`packages/widget/src/private-receive.ts` adds `PrivateReceiveAdapter` for Ambire-style (account scoped keys) and Kohaku-style (lockable keystore) key sources. A meta-address or receive address is returned only after the wallet is connected and `verifyChainAndDeploymentConfig` passes for the wallet chain; the chain is re-checked on every call. Derivation and display are local: tests assert zero wallet requests, fetch, storage, IndexedDB, WebSocket and clipboard calls. The key sources are in-memory models, not production integrations.
