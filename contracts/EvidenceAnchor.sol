// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title EvidenceAnchor
/// @notice Anchors evidence hash-chain roots on BNB Chain (testnet for demo).
/// @dev Only a bytes32 root + record count are stored. Never wallet
///      addresses, RPC payloads, or sensitive data. Anchoring proves the
///      evidence log was not modified after anchoring; it does not prove
///      mixnet traversal or gateway honesty.
contract EvidenceAnchor {
    struct Anchor {
        address anchorer;
        uint64 count;
        uint64 timestamp;
    }

    mapping(bytes32 => Anchor) public anchors;
    bytes32 public latestRoot;

    event Anchored(bytes32 indexed root, address indexed anchorer, uint64 count, uint64 timestamp);

    function anchor(bytes32 root, uint64 count) external {
        require(root != bytes32(0), "zero root");
        require(anchors[root].timestamp == 0, "already anchored");
        anchors[root] = Anchor(msg.sender, count, uint64(block.timestamp));
        latestRoot = root;
        emit Anchored(root, msg.sender, count, uint64(block.timestamp));
    }

    function isAnchored(bytes32 root) external view returns (bool) {
        return anchors[root].timestamp != 0;
    }

    function getAnchor(bytes32 root) external view returns (address anchorer, uint64 count, uint64 timestamp) {
        Anchor memory a = anchors[root];
        return (a.anchorer, a.count, a.timestamp);
    }
}
