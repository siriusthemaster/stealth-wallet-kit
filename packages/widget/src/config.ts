export interface DeploymentConfig {
  readonly chainId: number;
  readonly chainName: string;
  readonly erc5564Announcer: string;
  readonly erc6538Registry: string;
  readonly blockscoutApiUrl: string;
  readonly routescanApiUrl: string;
}

export interface VerificationResult {
  readonly ok: boolean;
  readonly config?: DeploymentConfig;
  readonly reason?: string;
}

const HEX_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

export const CANONICAL_ERC5564_ANNOUNCER = "0x55649E01B5Df198D18D95b5cc5051Af30cf172De";
export const CANONICAL_ERC6538_REGISTRY = "0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538";

export const VERIFIED_DEPLOYMENTS: Readonly<Record<number, DeploymentConfig>> = /*#__PURE__*/ Object.freeze({
  1: /*#__PURE__*/ Object.freeze({
    chainId: 1,
    chainName: "Ethereum Mainnet",
    erc5564Announcer: CANONICAL_ERC5564_ANNOUNCER,
    erc6538Registry: CANONICAL_ERC6538_REGISTRY,
    blockscoutApiUrl: "https://eth.blockscout.com/api",
    routescanApiUrl: "https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api"
  }),
  10: /*#__PURE__*/ Object.freeze({
    chainId: 10,
    chainName: "OP Mainnet",
    erc5564Announcer: CANONICAL_ERC5564_ANNOUNCER,
    erc6538Registry: CANONICAL_ERC6538_REGISTRY,
    blockscoutApiUrl: "https://optimism.blockscout.com/api",
    routescanApiUrl: "https://api.routescan.io/v2/network/mainnet/evm/10/etherscan/api"
  }),
  8453: /*#__PURE__*/ Object.freeze({
    chainId: 8453,
    chainName: "Base",
    erc5564Announcer: CANONICAL_ERC5564_ANNOUNCER,
    erc6538Registry: CANONICAL_ERC6538_REGISTRY,
    blockscoutApiUrl: "https://base.blockscout.com/api",
    routescanApiUrl: "https://api.routescan.io/v2/network/mainnet/evm/8453/etherscan/api"
  }),
  42161: /*#__PURE__*/ Object.freeze({
    chainId: 42161,
    chainName: "Arbitrum One",
    erc5564Announcer: CANONICAL_ERC5564_ANNOUNCER,
    erc6538Registry: CANONICAL_ERC6538_REGISTRY,
    blockscoutApiUrl: "https://arbitrum.blockscout.com/api",
    routescanApiUrl: "https://api.routescan.io/v2/network/mainnet/evm/42161/etherscan/api"
  }),
  11155111: /*#__PURE__*/ Object.freeze({
    chainId: 11155111,
    chainName: "Sepolia",
    erc5564Announcer: CANONICAL_ERC5564_ANNOUNCER,
    erc6538Registry: CANONICAL_ERC6538_REGISTRY,
    blockscoutApiUrl: "https://eth-sepolia.blockscout.com/api",
    routescanApiUrl: "https://api.routescan.io/v2/network/testnet/evm/11155111/etherscan/api"
  })
});

export function isValidNonZeroAddress(addr: string): boolean {
  return HEX_ADDRESS_RE.test(addr) && addr.toLowerCase() !== ZERO_ADDRESS;
}

export function verifyChainAndDeploymentConfig(
  chainId: number,
  override?: Partial<Pick<DeploymentConfig, "erc5564Announcer" | "erc6538Registry">>
): VerificationResult {
  if (!Number.isInteger(chainId) || chainId <= 0) {
    return { ok: false, reason: "Invalid chainId: must be a positive integer." };
  }
  const canonical = VERIFIED_DEPLOYMENTS[chainId];
  if (!canonical) {
    return { ok: false, reason: `Unsupported or unverified chainId: ${chainId}.` };
  }
  if (override?.erc5564Announcer !== undefined) {
    if (!isValidNonZeroAddress(override.erc5564Announcer)) {
      return { ok: false, reason: "Invalid override ERC-5564 announcer address." };
    }
    if (override.erc5564Announcer.toLowerCase() !== canonical.erc5564Announcer.toLowerCase()) {
      return {
        ok: false,
        reason: `Unverified ERC-5564 announcer mismatch for chain ${chainId}.`
      };
    }
  }
  if (override?.erc6538Registry !== undefined) {
    if (!isValidNonZeroAddress(override.erc6538Registry)) {
      return { ok: false, reason: "Invalid override ERC-6538 registry address." };
    }
    if (override.erc6538Registry.toLowerCase() !== canonical.erc6538Registry.toLowerCase()) {
      return {
        ok: false,
        reason: `Unverified ERC-6538 registry mismatch for chain ${chainId}.`
      };
    }
  }
  if (!isValidNonZeroAddress(canonical.erc5564Announcer) || !isValidNonZeroAddress(canonical.erc6538Registry)) {
    return { ok: false, reason: "Canonical deployment config contains invalid contract address." };
  }
  return { ok: true, config: canonical };
}

export function assertVerifiedDeploymentConfig(
  chainId: number,
  override?: Partial<Pick<DeploymentConfig, "erc5564Announcer" | "erc6538Registry">>
): DeploymentConfig {
  const result = verifyChainAndDeploymentConfig(chainId, override);
  if (!result.ok || !result.config) {
    throw new Error(result.reason ?? "Chain and deployment verification failed.");
  }
  return result.config;
}
