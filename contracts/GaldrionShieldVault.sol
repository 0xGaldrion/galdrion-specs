// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title GaldrionShieldVault & GaldrionShieldFactory
 * @notice Chain-agnostic Post-Quantum Smart Vault using pure-Keccak256
 *         Winternitz One-Time Signatures (WOTS+, w = 16, 67 chains with checksum)
 *         inside a Merkle Tree (XMSS-style multi-use) plus optional 2-Step
 *         Commit-Reveal mempool protection and optional ECDSA Dual-Guard.
 *
 * Security model:
 * - Zero elliptic-curve (secp256k1 / BN254) assumptions for vault authorization.
 * - Relies strictly on second-preimage resistance of Keccak-256 (128-bit PQ security
 *   against Grover's algorithm), with domain separation per (pubSeed, leafIndex, chain, step).
 * - Runs natively on any standard EVM chain (BNB Chain, Base, Ethereum, Arbitrum, Polygon)
 *   as well as Galdrion L1 without requiring custom precompiles.
 * - Non-custodial, immutable, zero admin keys.
 */
library WotsMerkleLib {
    uint256 internal constant W_MAX = 15; // w = 16 (4-bit nibbles, 0..15)
    uint256 internal constant MSG_CHAINS = 64; // 32 bytes * 2 nibbles
    uint256 internal constant TOTAL_CHAINS = 67; // 64 message + 3 checksum nibbles

    bytes32 internal constant LEAF_DOMAIN = keccak256("GALDRION-SHIELD-WOTS-LEAF-v1");
    bytes32 internal constant NODE_DOMAIN = keccak256("GALDRION-SHIELD-MERKLE-NODE-v1");

    /**
     * @dev Verifies a WOTS+ (w=16) signature over `digest` and proves its derived
     *      public key leaf belongs to `merkleRoot` at `leafIndex`.
     */
    function verify(
        bytes32 merkleRoot,
        bytes32 pubSeed,
        uint8 treeHeight,
        bytes32 digest,
        uint32 leafIndex,
        bytes32[67] calldata sig,
        bytes32[] calldata merkleProof
    ) internal pure returns (bool) {
        if (merkleProof.length != treeHeight) return false;
        if (uint256(leafIndex) >= (uint256(1) << treeHeight)) return false;

        bytes32 leaf = recoverLeaf(pubSeed, leafIndex, digest, sig);
        bytes32 computed = leaf;
        uint256 idx = leafIndex;

        for (uint8 level = 0; level < treeHeight; ) {
            bytes32 sibling = merkleProof[level];
            if ((idx & 1) == 0) {
                computed = hashNode(pubSeed, level, computed, sibling);
            } else {
                computed = hashNode(pubSeed, level, sibling, computed);
            }
            idx >>= 1;
            unchecked {
                ++level;
            }
        }

        return computed == merkleRoot;
    }

    /**
     * @dev Advances each WOTS+ signature element from step = nibble..14 to recover
     *      the 67 public key endpoints, then hashes them into the Merkle leaf.
     *      Uses a single 70-byte scratch buffer in memory to keep gas low.
     */
    function recoverLeaf(
        bytes32 pubSeed,
        uint32 leafIndex,
        bytes32 digest,
        bytes32[67] calldata sig
    ) internal pure returns (bytes32 leaf) {
        // Leaf preimage layout (2,212 bytes):
        // [0..31]    LEAF_DOMAIN (32)
        // [32..63]   pubSeed (32)
        // [64..67]   leafIndex (uint32 BE)
        // [68..2211] pk[0..66] (67 * 32 = 2,144)
        bytes memory leafBuf = new bytes(2212);
        bytes32 leafDomain = LEAF_DOMAIN;

        // 70-byte chain hash scratch buffer:
        // [0..31]  pubSeed (32)
        // [32..35] leafIndex (uint32 BE)
        // [36]     chainIdx (uint8)
        // [37]     step (uint8)
        // [38..69] node (32)
        bytes memory chainBuf = new bytes(70);

        uint256 checksum = 0;

        assembly {
            let lPtr := add(leafBuf, 32)
            mstore(lPtr, leafDomain)
            mstore(add(lPtr, 32), pubSeed)
            mstore(add(lPtr, 64), shl(224, leafIndex))

            let cPtr := add(chainBuf, 32)
            mstore(cPtr, pubSeed)

            let pkOut := add(lPtr, 68)
            let sigBase := sig

            // 64 message chains (32 bytes, high nibble then low nibble)
            for { let b := 0 } lt(b, 32) { b := add(b, 1) } {
                let byteVal := byte(b, digest)

                // High nibble (chainIdx = 2 * b)
                {
                    let nib := shr(4, byteVal)
                    checksum := add(checksum, sub(15, nib))
                    let chainIdx := shl(1, b)
                    let node := calldataload(add(sigBase, shl(5, chainIdx)))
                    for { let step := nib } lt(step, 15) { step := add(step, 1) } {
                        let hdr := or(or(shl(16, leafIndex), shl(8, chainIdx)), step)
                        mstore(add(cPtr, 32), shl(208, hdr))
                        mstore(add(cPtr, 38), node)
                        node := keccak256(cPtr, 70)
                    }
                    mstore(add(pkOut, shl(5, chainIdx)), node)
                }

                // Low nibble (chainIdx = 2 * b + 1)
                {
                    let nib := and(byteVal, 0x0f)
                    checksum := add(checksum, sub(15, nib))
                    let chainIdx := add(shl(1, b), 1)
                    let node := calldataload(add(sigBase, shl(5, chainIdx)))
                    for { let step := nib } lt(step, 15) { step := add(step, 1) } {
                        let hdr := or(or(shl(16, leafIndex), shl(8, chainIdx)), step)
                        mstore(add(cPtr, 32), shl(208, hdr))
                        mstore(add(cPtr, 38), node)
                        node := keccak256(cPtr, 70)
                    }
                    mstore(add(pkOut, shl(5, chainIdx)), node)
                }
            }

            // 3 checksum chains: chainIdx = 64, 65, 66 (big-endian nibbles of checksum)
            for { let j := 0 } lt(j, 3) { j := add(j, 1) } {
                let shiftAmt := mul(sub(2, j), 4)
                let nib := and(shr(shiftAmt, checksum), 0x0f)
                let chainIdx := add(64, j)
                let node := calldataload(add(sigBase, shl(5, chainIdx)))
                for { let step := nib } lt(step, 15) { step := add(step, 1) } {
                    let hdr := or(or(shl(16, leafIndex), shl(8, chainIdx)), step)
                    mstore(add(cPtr, 32), shl(208, hdr))
                    mstore(add(cPtr, 38), node)
                    node := keccak256(cPtr, 70)
                }
                mstore(add(pkOut, shl(5, chainIdx)), node)
            }

            leaf := keccak256(lPtr, 2212)
        }
    }

    function hashNode(
        bytes32 pubSeed,
        uint8 level,
        bytes32 left,
        bytes32 right
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(NODE_DOMAIN, pubSeed, level, left, right));
    }
}

contract GaldrionShieldVault {
    uint256 public constant COMMIT_TTL_BLOCKS = 1000;
    uint16 public constant MAX_COMMIT_DELAY = 100;
    uint8 public constant MIN_TREE_HEIGHT = 4; // 16 PQ keys
    uint8 public constant MAX_TREE_HEIGHT = 8; // 256 PQ keys

    bytes32 public merkleRoot;
    bytes32 public pubSeed;
    uint8 public treeHeight;
    uint32 public epoch;
    uint32 public usedLeafCount;

    address public ecdsaCoSigner; // Optional 2FA co-signer (address(0) = pure PQ mode)
    uint16 public commitDelayBlocks; // 0 = instant WOTS+, >=1 = 2-step commit-reveal
    string public label;

    // epoch => wordIndex (leafIndex >> 8) => 256-bit usage bitmask
    mapping(uint32 => mapping(uint256 => uint256)) private _usedLeaves;
    // commitHash => block.number committed
    mapping(bytes32 => uint256) public commits;

    uint256 private _locked;

    event Deposited(address indexed sender, uint256 amount);
    event ActionCommitted(bytes32 indexed commitHash, address indexed committer, uint256 blockNumber);
    event NativeExecuted(
        uint32 indexed epoch,
        uint32 indexed leafIndex,
        address indexed to,
        uint256 amount,
        address executor
    );
    event ERC20Executed(
        uint32 indexed epoch,
        uint32 indexed leafIndex,
        address indexed token,
        address to,
        uint256 amount,
        address executor
    );
    event MerkleRootRotated(
        uint32 indexed newEpoch,
        bytes32 indexed newMerkleRoot,
        bytes32 newPubSeed,
        uint8 newTreeHeight
    );
    event GuardUpdated(
        uint32 indexed epoch,
        uint32 indexed leafIndex,
        address newEcdsaCoSigner,
        uint16 newCommitDelayBlocks
    );

    error InvalidTreeHeight();
    error InvalidMerkleRoot();
    error InvalidCommitDelay();
    error ExpiredDeadline();
    error UnauthorizedCoSigner();
    error LeafAlreadyUsed();
    error InvalidWotsProof();
    error MissingCommit();
    error CommitAlreadyExists();
    error CommitTooFresh();
    error CommitExpired();
    error ZeroAddress();
    error InsufficientBalance();
    error TransferFailed();
    error Reentrancy();

    modifier nonReentrant() {
        if (_locked == 1) revert Reentrancy();
        _locked = 1;
        _;
        _locked = 0;
    }

    constructor(
        bytes32 _merkleRoot,
        bytes32 _pubSeed,
        uint8 _treeHeight,
        address _ecdsaCoSigner,
        uint16 _commitDelayBlocks,
        string memory _label
    ) {
        if (_merkleRoot == bytes32(0)) revert InvalidMerkleRoot();
        if (_treeHeight < MIN_TREE_HEIGHT || _treeHeight > MAX_TREE_HEIGHT) revert InvalidTreeHeight();
        if (_commitDelayBlocks > MAX_COMMIT_DELAY) revert InvalidCommitDelay();

        merkleRoot = _merkleRoot;
        pubSeed = _pubSeed;
        treeHeight = _treeHeight;
        ecdsaCoSigner = _ecdsaCoSigner;
        commitDelayBlocks = _commitDelayBlocks;
        label = _label;
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    function totalLeaves() public view returns (uint256) {
        return uint256(1) << treeHeight;
    }

    function remainingLeaves() external view returns (uint256) {
        uint256 total = totalLeaves();
        return usedLeafCount >= total ? 0 : total - usedLeafCount;
    }

    function isLeafUsed(uint32 _epoch, uint32 leafIndex) public view returns (bool) {
        uint256 word = _usedLeaves[_epoch][leafIndex >> 8];
        return ((word >> (leafIndex & 255)) & 1) == 1;
    }

    /**
     * @notice Step 1 of 2-Step Commit-Reveal mempool shield.
     *         commitHash = keccak256(abi.encodePacked("GALDRION-SHIELD-COMMIT-v1", actionDigest, salt, msg.sender))
     *         Rejects overwriting an active unexpired commit so mempool observers cannot reset commitDelayBlocks.
     */
    function commitAction(bytes32 commitHash) external {
        uint256 existing = commits[commitHash];
        if (existing != 0 && block.number <= existing + COMMIT_TTL_BLOCKS) {
            revert CommitAlreadyExists();
        }
        commits[commitHash] = block.number;
        emit ActionCommitted(commitHash, msg.sender, block.number);
    }

    function computeCommitHash(
        bytes32 actionDigest,
        bytes32 salt,
        address caller
    ) public pure returns (bytes32) {
        return keccak256(abi.encodePacked("GALDRION-SHIELD-COMMIT-v1", actionDigest, salt, caller));
    }

    function nativeActionDigest(
        uint32 _epoch,
        uint32 leafIndex,
        address to,
        uint256 amount,
        uint256 deadline
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                "GALDRION-SHIELD-NATIVE-v1",
                block.chainid,
                address(this),
                _epoch,
                leafIndex,
                to,
                amount,
                deadline
            )
        );
    }

    function erc20ActionDigest(
        uint32 _epoch,
        uint32 leafIndex,
        address token,
        address to,
        uint256 amount,
        uint256 deadline
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                "GALDRION-SHIELD-ERC20-v1",
                block.chainid,
                address(this),
                _epoch,
                leafIndex,
                token,
                to,
                amount,
                deadline
            )
        );
    }

    function rotateRootActionDigest(
        uint32 _epoch,
        uint32 leafIndex,
        bytes32 newMerkleRoot,
        bytes32 newPubSeed,
        uint8 newTreeHeight,
        uint256 deadline
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                "GALDRION-SHIELD-ROTATE-v1",
                block.chainid,
                address(this),
                _epoch,
                leafIndex,
                newMerkleRoot,
                newPubSeed,
                newTreeHeight,
                deadline
            )
        );
    }

    function updateGuardActionDigest(
        uint32 _epoch,
        uint32 leafIndex,
        address newCoSigner,
        uint16 newCommitDelayBlocks,
        uint256 deadline
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                "GALDRION-SHIELD-GUARD-v1",
                block.chainid,
                address(this),
                _epoch,
                leafIndex,
                newCoSigner,
                newCommitDelayBlocks,
                deadline
            )
        );
    }

    /**
     * @notice Withdraw native chain asset (BNB, ETH, POL, GALD) authorized by WOTS+ Merkle proof.
     */
    function executeNative(
        address payable to,
        uint256 amount,
        uint256 deadline,
        uint32 leafIndex,
        bytes32 salt,
        bytes32[67] calldata sig,
        bytes32[] calldata merkleProof
    ) external nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        if (address(this).balance < amount) revert InsufficientBalance();
        if (ecdsaCoSigner != address(0) && msg.sender != ecdsaCoSigner) revert UnauthorizedCoSigner();

        uint32 curEpoch = epoch;
        bytes32 digest = nativeActionDigest(curEpoch, leafIndex, to, amount, deadline);
        _consumeCommitAndWots(curEpoch, leafIndex, digest, deadline, salt, sig, merkleProof);

        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();

        emit NativeExecuted(curEpoch, leafIndex, to, amount, msg.sender);
    }

    /**
     * @notice Withdraw any ERC-20 token (USDT, USDC, BTCB, WBNB, GUSD, etc.) authorized by WOTS+ Merkle proof.
     */
    function executeERC20(
        address token,
        address to,
        uint256 amount,
        uint256 deadline,
        uint32 leafIndex,
        bytes32 salt,
        bytes32[67] calldata sig,
        bytes32[] calldata merkleProof
    ) external nonReentrant {
        if (token == address(0) || to == address(0)) revert ZeroAddress();
        if (token.code.length == 0) revert TransferFailed();
        if (ecdsaCoSigner != address(0) && msg.sender != ecdsaCoSigner) revert UnauthorizedCoSigner();

        uint32 curEpoch = epoch;
        bytes32 digest = erc20ActionDigest(curEpoch, leafIndex, token, to, amount, deadline);
        _consumeCommitAndWots(curEpoch, leafIndex, digest, deadline, salt, sig, merkleProof);

        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();

        emit ERC20Executed(curEpoch, leafIndex, token, to, amount, msg.sender);
    }

    /**
     * @notice Rotate to a fresh WOTS+ Merkle tree so the vault never runs out of one-time keys.
     *         Authorized strictly by a valid WOTS+ key from the current tree.
     */
    function rotateRoot(
        bytes32 newMerkleRoot,
        bytes32 newPubSeed,
        uint8 newTreeHeight,
        uint256 deadline,
        uint32 leafIndex,
        bytes32 salt,
        bytes32[67] calldata sig,
        bytes32[] calldata merkleProof
    ) external nonReentrant {
        if (newMerkleRoot == bytes32(0)) revert InvalidMerkleRoot();
        if (newTreeHeight < MIN_TREE_HEIGHT || newTreeHeight > MAX_TREE_HEIGHT) revert InvalidTreeHeight();

        uint32 curEpoch = epoch;
        bytes32 digest = rotateRootActionDigest(
            curEpoch,
            leafIndex,
            newMerkleRoot,
            newPubSeed,
            newTreeHeight,
            deadline
        );
        _consumeCommitAndWots(curEpoch, leafIndex, digest, deadline, salt, sig, merkleProof);

        uint32 nextEpoch = curEpoch + 1;
        epoch = nextEpoch;
        merkleRoot = newMerkleRoot;
        pubSeed = newPubSeed;
        treeHeight = newTreeHeight;
        usedLeafCount = 0;

        emit MerkleRootRotated(nextEpoch, newMerkleRoot, newPubSeed, newTreeHeight);
    }

    /**
     * @notice Sovereign Post-Quantum recovery / guard update.
     *         Authorized ONLY by WOTS+ proof (intentionally bypasses ecdsaCoSigner so a lost or
     *         quantum-compromised MetaMask can ALWAYS be evicted by the offline PQ key holder).
     */
    function updateGuard(
        address newCoSigner,
        uint16 newCommitDelayBlocks,
        uint256 deadline,
        uint32 leafIndex,
        bytes32 salt,
        bytes32[67] calldata sig,
        bytes32[] calldata merkleProof
    ) external nonReentrant {
        if (newCommitDelayBlocks > MAX_COMMIT_DELAY) revert InvalidCommitDelay();

        uint32 curEpoch = epoch;
        bytes32 digest = updateGuardActionDigest(
            curEpoch,
            leafIndex,
            newCoSigner,
            newCommitDelayBlocks,
            deadline
        );
        _consumeCommitAndWots(curEpoch, leafIndex, digest, deadline, salt, sig, merkleProof);

        ecdsaCoSigner = newCoSigner;
        commitDelayBlocks = newCommitDelayBlocks;

        emit GuardUpdated(curEpoch, leafIndex, newCoSigner, newCommitDelayBlocks);
    }

    function _consumeCommitAndWots(
        uint32 curEpoch,
        uint32 leafIndex,
        bytes32 digest,
        uint256 deadline,
        bytes32 salt,
        bytes32[67] calldata sig,
        bytes32[] calldata merkleProof
    ) internal {
        if (block.timestamp > deadline) revert ExpiredDeadline();
        if (isLeafUsed(curEpoch, leafIndex)) revert LeafAlreadyUsed();

        if (commitDelayBlocks > 0) {
            bytes32 commitHash = computeCommitHash(digest, salt, msg.sender);
            uint256 commitBlock = commits[commitHash];
            if (commitBlock == 0) revert MissingCommit();
            if (block.number < commitBlock + commitDelayBlocks) revert CommitTooFresh();
            if (block.number > commitBlock + COMMIT_TTL_BLOCKS) revert CommitExpired();
            delete commits[commitHash];
        }

        bool valid = WotsMerkleLib.verify(
            merkleRoot,
            pubSeed,
            treeHeight,
            digest,
            leafIndex,
            sig,
            merkleProof
        );
        if (!valid) revert InvalidWotsProof();

        // Mark leaf permanently consumed BEFORE any external call (CEI)
        _usedLeaves[curEpoch][leafIndex >> 8] |= (uint256(1) << (leafIndex & 255));
        unchecked {
            ++usedLeafCount;
        }
    }

    function getVaultInfo()
        external
        view
        returns (
            bytes32 _merkleRoot,
            bytes32 _pubSeed,
            uint8 _treeHeight,
            uint32 _epoch,
            uint32 _usedLeafCount,
            uint256 _totalLeaves,
            address _ecdsaCoSigner,
            uint16 _commitDelayBlocks,
            uint256 _nativeBalance,
            string memory _label
        )
    {
        return (
            merkleRoot,
            pubSeed,
            treeHeight,
            epoch,
            usedLeafCount,
            totalLeaves(),
            ecdsaCoSigner,
            commitDelayBlocks,
            address(this).balance,
            label
        );
    }
}

contract GaldrionShieldFactory {
    mapping(address => address[]) private _vaultsByCreator;
    address[] public allVaults;

    event ShieldVaultCreated(
        address indexed creator,
        address indexed vault,
        bytes32 indexed merkleRoot,
        uint8 treeHeight,
        address ecdsaCoSigner,
        uint16 commitDelayBlocks,
        string label
    );

    function createVault(
        bytes32 merkleRoot,
        bytes32 pubSeed,
        uint8 treeHeight,
        address ecdsaCoSigner,
        uint16 commitDelayBlocks,
        string calldata label
    ) external returns (address vaultAddr) {
        GaldrionShieldVault vault = new GaldrionShieldVault(
            merkleRoot,
            pubSeed,
            treeHeight,
            ecdsaCoSigner,
            commitDelayBlocks,
            label
        );
        vaultAddr = address(vault);
        _vaultsByCreator[msg.sender].push(vaultAddr);
        allVaults.push(vaultAddr);

        emit ShieldVaultCreated(
            msg.sender,
            vaultAddr,
            merkleRoot,
            treeHeight,
            ecdsaCoSigner,
            commitDelayBlocks,
            label
        );
    }

    function getVaultsByCreator(address creator) external view returns (address[] memory) {
        return _vaultsByCreator[creator];
    }

    function totalVaults() external view returns (uint256) {
        return allVaults.length;
    }
}
