// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title StealthOffchainResolver
 * @author Sirius (@siriusthemaster)
 * @notice EIP-3668 (CCIP-Read) ENS Extended Resolver for ERC-5564 stealth meta-addresses.
 *         Verifies EIP-712 gateway signatures with strict low-s ECDSA checks and TTL expiry.
 */
contract StealthOffchainResolver {
    /// @notice EIP-3668 OffchainLookup revert error.
    error OffchainLookup(
        address sender,
        string[] urls,
        bytes callData,
        bytes4 callbackFunction,
        bytes extraData
    );

    error Unauthorized();
    error InvalidSignatureLength();
    error InvalidSignatureS();
    error InvalidSignatureV();
    error InvalidSignature();
    error SignatureExpired(uint64 expires, uint256 currentTimestamp);
    error ZeroAddress();
    error EmptyGatewayUrls();

    event SignerUpdated(address indexed signer, bool allowed);
    event GatewayUrlsUpdated(string[] urls);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant NAME_HASH = keccak256("StealthOffchainResolver");
    bytes32 public constant VERSION_HASH = keccak256("1");

    bytes32 public constant STEALTH_RESOLUTION_TYPEHASH =
        keccak256("StealthResolution(address resolver,bytes32 requestHash,uint64 expires,bytes32 resultHash)");

    /// @dev secp256k1n / 2 for EIP-2 low-s malleability protection.
    uint256 internal constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @dev ERC-165 interface IDs.
    bytes4 internal constant INTERFACE_ID_ERC165 = 0x01ffc9a7;
    bytes4 internal constant INTERFACE_ID_EXTENDED_RESOLVER = 0x9061b923;

    address public owner;
    string[] internal _urls;
    mapping(address => bool) public signers;

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    constructor(string[] memory initialUrls, address[] memory initialSigners) {
        if (initialUrls.length == 0) revert EmptyGatewayUrls();
        owner = msg.sender;
        for (uint256 i = 0; i < initialUrls.length; i++) {
            _urls.push(initialUrls[i]);
        }
        for (uint256 i = 0; i < initialSigners.length; i++) {
            if (initialSigners[i] == address(0)) revert ZeroAddress();
            signers[initialSigners[i]] = true;
            emit SignerUpdated(initialSigners[i], true);
        }
        emit OwnershipTransferred(address(0), msg.sender);
    }

    function urls() external view returns (string[] memory) {
        return _urls;
    }

    function setSigner(address signer, bool allowed) external onlyOwner {
        if (signer == address(0)) revert ZeroAddress();
        signers[signer] = allowed;
        emit SignerUpdated(signer, allowed);
    }

    function setUrls(string[] calldata newUrls) external onlyOwner {
        if (newUrls.length == 0) revert EmptyGatewayUrls();
        delete _urls;
        for (uint256 i = 0; i < newUrls.length; i++) {
            _urls.push(newUrls[i]);
        }
        emit GatewayUrlsUpdated(newUrls);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        address prev = owner;
        owner = newOwner;
        emit OwnershipTransferred(prev, newOwner);
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                NAME_HASH,
                VERSION_HASH,
                block.chainid,
                address(this)
            )
        );
    }

    function computeResolutionDigest(
        bytes32 requestHash,
        uint64 expires,
        bytes32 resultHash
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                STEALTH_RESOLUTION_TYPEHASH,
                address(this),
                requestHash,
                expires,
                resultHash
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /**
     * @notice ENS IExtendedResolver entry point. Always reverts with EIP-3668 OffchainLookup.
     * @param name DNS-encoded ENS name.
     * @param data ABI-encoded resolver call (e.g. text(bytes32,string) or stealthMetaAddress(bytes32)).
     */
    function resolve(bytes calldata name, bytes calldata data) external view returns (bytes memory) {
        bytes memory callData = abi.encodeWithSelector(this.resolve.selector, name, data);
        revert OffchainLookup(
            address(this),
            _urls,
            callData,
            this.resolveWithProof.selector,
            callData
        );
    }

    /**
     * @notice EIP-3668 callback verifying the off-chain gateway EIP-712 signature and TTL expiry.
     * @param response ABI-encoded (bytes result, uint64 expires, bytes signature).
     * @param extraData Original callData echoed from OffchainLookup.
     * @return result Verified ABI-encoded stealth meta-address payload.
     */
    function resolveWithProof(
        bytes calldata response,
        bytes calldata extraData
    ) external view returns (bytes memory result) {
        uint64 expires;
        bytes memory signature;
        (result, expires, signature) = abi.decode(response, (bytes, uint64, bytes));

        if (block.timestamp > uint256(expires)) {
            revert SignatureExpired(expires, block.timestamp);
        }

        bytes32 digest = computeResolutionDigest(
            keccak256(extraData),
            expires,
            keccak256(result)
        );

        address recovered = _recoverSigner(digest, signature);
        if (recovered == address(0) || !signers[recovered]) {
            revert InvalidSignature();
        }
        return result;
    }

    function _recoverSigner(bytes32 digest, bytes memory signature) internal pure returns (address) {
        if (signature.length != 65) revert InvalidSignatureLength();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(signature, 32))
            s := mload(add(signature, 64))
            v := byte(0, mload(add(signature, 96)))
        }
        if (uint256(s) > SECP256K1_HALF_N) revert InvalidSignatureS();
        if (v != 27 && v != 28) revert InvalidSignatureV();
        return ecrecover(digest, v, r, s);
    }

    function supportsInterface(bytes4 interfaceID) external pure returns (bool) {
        return
            interfaceID == INTERFACE_ID_EXTENDED_RESOLVER ||
            interfaceID == INTERFACE_ID_ERC165;
    }
}
