// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "../contracts/StealthOffchainResolver.sol";

contract StealthOffchainResolverTest is Test {
    StealthOffchainResolver internal resolver;
    uint256 internal constant SIGNER_PK = 0xA11CE00000000000000000000000000000000000000000000000000000000001;
    uint256 internal constant ATTACKER_PK = 0xBAD0000000000000000000000000000000000000000000000000000000000002;
    address internal signerAddr;

    string internal constant SAMPLE_META =
        "st:eth:0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179802c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

    function setUp() public {
        vm.warp(1_766_700_000);
        signerAddr = vm.addr(SIGNER_PK);
        string[] memory urls = new string[](2);
        urls[0] = "https://gateway-primary.example/{sender}/{data}.json";
        urls[1] = "https://gateway-backup.example/{sender}/{data}.json";

        address[] memory initialSigners = new address[](1);
        initialSigners[0] = signerAddr;

        resolver = new StealthOffchainResolver(urls, initialSigners);
    }

    function _signResponse(
        uint256 pk,
        bytes memory extraData,
        bytes memory result,
        uint64 expires
    ) internal view returns (bytes memory response) {
        bytes32 digest = resolver.computeResolutionDigest(
            keccak256(extraData),
            expires,
            keccak256(result)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        bytes memory sig = abi.encodePacked(r, s, v);
        return abi.encode(result, expires, sig);
    }

    function test_SupportsInterfaces() public view {
        assertTrue(resolver.supportsInterface(0x9061b923));
        assertTrue(resolver.supportsInterface(0x01ffc9a7));
        assertFalse(resolver.supportsInterface(0xffffffff));
    }

    function test_ResolveRevertsWithOffchainLookup() public {
        bytes memory dnsName = hex"07766974616c696b0365746800"; // vitalik.eth
        bytes memory innerCall = abi.encodeWithSignature(
            "text(bytes32,string)",
            bytes32(uint256(1)),
            "stealth.meta-address"
        );
        bytes memory expectedCallData = abi.encodeWithSelector(
            resolver.resolve.selector,
            dnsName,
            innerCall
        );

        string[] memory expectedUrls = resolver.urls();

        vm.expectRevert(
            abi.encodeWithSelector(
                StealthOffchainResolver.OffchainLookup.selector,
                address(resolver),
                expectedUrls,
                expectedCallData,
                resolver.resolveWithProof.selector,
                expectedCallData
            )
        );
        resolver.resolve(dnsName, innerCall);
    }

    function test_ResolveWithProofValidSignature() public view {
        bytes memory extraData = abi.encodeWithSelector(
            resolver.resolve.selector,
            hex"07766974616c696b0365746800",
            abi.encodeWithSignature("text(bytes32,string)", bytes32(uint256(1)), "stealth.meta-address")
        );
        bytes memory encodedResult = abi.encode(SAMPLE_META);
        uint64 expires = uint64(block.timestamp + 300);

        bytes memory response = _signResponse(SIGNER_PK, extraData, encodedResult, expires);
        bytes memory returned = resolver.resolveWithProof(response, extraData);

        string memory decoded = abi.decode(returned, (string));
        assertEq(decoded, SAMPLE_META);
    }

    function test_ResolveWithProofRevertsWhenExpired() public {
        bytes memory extraData = hex"1234";
        bytes memory encodedResult = abi.encode(SAMPLE_META);
        uint64 expires = uint64(block.timestamp - 1);

        bytes memory response = _signResponse(SIGNER_PK, extraData, encodedResult, expires);

        vm.expectRevert(
            abi.encodeWithSelector(
                StealthOffchainResolver.SignatureExpired.selector,
                expires,
                block.timestamp
            )
        );
        resolver.resolveWithProof(response, extraData);
    }

    function test_ResolveWithProofRevertsForUnauthorizedSigner() public {
        bytes memory extraData = hex"1234";
        bytes memory encodedResult = abi.encode(SAMPLE_META);
        uint64 expires = uint64(block.timestamp + 300);

        bytes memory response = _signResponse(ATTACKER_PK, extraData, encodedResult, expires);

        vm.expectRevert(StealthOffchainResolver.InvalidSignature.selector);
        resolver.resolveWithProof(response, extraData);
    }

    function test_ResolveWithProofRevertsOnTamperedResult() public {
        bytes memory extraData = hex"1234";
        bytes memory encodedResult = abi.encode(SAMPLE_META);
        uint64 expires = uint64(block.timestamp + 300);

        bytes32 digest = resolver.computeResolutionDigest(
            keccak256(extraData),
            expires,
            keccak256(encodedResult)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        bytes memory tamperedResult = abi.encode("st:eth:0xdeadbeef");
        bytes memory response = abi.encode(tamperedResult, expires, abi.encodePacked(r, s, v));

        vm.expectRevert(StealthOffchainResolver.InvalidSignature.selector);
        resolver.resolveWithProof(response, extraData);
    }

    function test_ResolveWithProofRevertsOnHighSMalleableSignature() public {
        bytes memory extraData = hex"1234";
        bytes memory encodedResult = abi.encode(SAMPLE_META);
        uint64 expires = uint64(block.timestamp + 300);

        bytes32 digest = resolver.computeResolutionDigest(
            keccak256(extraData),
            expires,
            keccak256(encodedResult)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        uint256 secpN = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 highS = bytes32(secpN - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;

        bytes memory response = abi.encode(encodedResult, expires, abi.encodePacked(r, highS, flippedV));

        vm.expectRevert(StealthOffchainResolver.InvalidSignatureS.selector);
        resolver.resolveWithProof(response, extraData);
    }

    function testFuzz_ResolveWithProofRoundTrip(bytes memory extraData, string memory meta, uint32 ttl) public view {
        vm.assume(ttl > 0 && ttl < 30 days);
        bytes memory encodedResult = abi.encode(meta);
        uint64 expires = uint64(block.timestamp + ttl);

        bytes memory response = _signResponse(SIGNER_PK, extraData, encodedResult, expires);
        bytes memory returned = resolver.resolveWithProof(response, extraData);
        assertEq(abi.decode(returned, (string)), meta);
    }

    function test_CrossLanguageTypescriptGatewaySignature() public view {
        bytes memory extraData = vm.envOr("TS_CCIP_EXTRA_DATA", bytes(""));
        bytes memory response = vm.envOr("TS_CCIP_RESPONSE", bytes(""));
        string memory expectedMeta = vm.envOr("TS_CCIP_EXPECTED_META", string(""));
        if (extraData.length == 0 || response.length == 0) {
            // Standalone forge test run: verify with local signing
            extraData = abi.encodeWithSelector(
                resolver.resolve.selector,
                hex"07766974616c696b0365746800",
                bytes("")
            );
            response = _signResponse(SIGNER_PK, extraData, abi.encode(SAMPLE_META), uint64(block.timestamp + 300));
            expectedMeta = SAMPLE_META;
        }
        bytes memory returned = resolver.resolveWithProof(response, extraData);
        assertEq(abi.decode(returned, (string)), expectedMeta);
    }
}
