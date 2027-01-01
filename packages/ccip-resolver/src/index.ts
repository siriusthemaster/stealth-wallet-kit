export {
  DOMAIN_NAME_HASH,
  DOMAIN_VERSION_HASH,
  EIP712_DOMAIN_TYPEHASH,
  RESOLVE_SELECTOR,
  RESOLVE_WITH_PROOF_SELECTOR,
  STEALTH_RESOLUTION_TYPEHASH,
  TEXT_SELECTOR,
  abiDecodeGatewayResponse,
  abiDecodeString,
  abiEncodeBytes,
  abiEncodeGatewayResponse,
  abiEncodeString,
  computeDomainSeparator,
  computeResolutionDigest,
  decodeResolveCallData,
  dnsDecodeName,
  dnsEncodeName,
  encodeResolveCallData,
  recoverSignerFromDigest,
  signDigestEip712,
  verifyGatewayResponse
} from "./eip712.js";

export {
  StealthCcipGateway,
  type CcipGatewayResult,
  type StealthCcipGatewayConfig
} from "./gateway.js";

export {
  StealthCcipClient,
  type CcipResolutionResult,
  type OffchainLookupParams,
  type StealthCcipClientOptions
} from "./client.js";

export {
  ResolutionStatusLine,
  VerifiedMetaAddressResolver,
  deriveAddressForDisplay,
  type ChainEventSource,
  type ResolutionFailureCode,
  type ResolutionOutcome,
  type ResolutionRefreshEvent,
  type ResolutionStatus,
  type ResolutionStorage,
  type VerifiedResolution,
  type VerifiedResolverOptions
} from "./verified-resolution.js";
