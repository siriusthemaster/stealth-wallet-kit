// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Test-only ERC-5564 style announcer for local anvil recovery tests. Same event signature as
/// the ERC-5564 Announcer. Not shipped, not deployed anywhere but a disposable local chain.
contract TestAnnouncer {
    event Announcement(
        uint256 indexed schemeId,
        address indexed stealthAddress,
        address indexed caller,
        bytes ephemeralPubKey,
        bytes metadata
    );

    function announce(
        uint256 schemeId,
        address stealthAddress,
        bytes memory ephemeralPubKey,
        bytes memory metadata
    ) external {
        emit Announcement(schemeId, stealthAddress, msg.sender, ephemeralPubKey, metadata);
    }
}
