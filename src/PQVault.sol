// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title PQVault — a vault authorized exclusively by an original hash-based
/// signature scheme (Winternitz chains + Merkle tree, SHA-256 only; see
/// SPEC.md in this repo). No elliptic curves anywhere in the authorization
/// path, so Shor's algorithm has nothing to attack; Grover only halves
/// SHA-256's margin to ~128 bits.
///
/// One contract = one vault. Withdrawals and root rotations must carry a
/// signature from the current Merkle root's one-time leaves. Each leaf may
/// be used exactly once; the contract tracks spent leaves in a bitmap and
/// the off-chain signer burns leaves fail-closed before signing.
contract PQVault {
    uint256 public constant LEN = 67;      // WOTS+ chains (64 digits + 3 checksum)
    uint256 public constant HEIGHT = 10;   // Merkle height → 1024 leaves
    uint256 public constant N_LEAVES = 1024;
    uint8 public constant ACTION_WITHDRAW = 0;
    uint8 public constant ACTION_ROTATE = 1;

    address public immutable owner;
    bytes32 public root;
    bytes32 public pubSeed;
    uint256 public epoch; // increments on rotation; bitmap keys include it

    mapping(uint256 => uint256) private _usedWords; // key: (epoch << 8) | word

    event Deposited(address indexed from, uint256 amount);
    event Withdrawn(uint32 indexed leafIndex, address indexed to, uint256 amount);
    event Rotated(bytes32 newRoot, uint256 epoch);

    error LeafOutOfRange();
    error LeafAlreadyUsed();
    error BadArrayLength();
    error BadSignature();
    error InsufficientBalance();
    error TransferFailed();

    constructor(bytes32 root_, bytes32 pubSeed_) {
        owner = msg.sender;
        root = root_;
        pubSeed = pubSeed_;
    }

    function deposit() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    function leafUsed(uint32 leafIndex) public view returns (bool) {
        uint256 word = _usedWords[(epoch << 8) | (leafIndex >> 8)];
        return (word >> (leafIndex & 255)) & 1 == 1;
    }

    function _burnLeaf(uint32 leafIndex) internal {
        uint256 key = (epoch << 8) | (leafIndex >> 8);
        _usedWords[key] |= (1 << (leafIndex & 255));
    }

    /// @notice The intent digest a leaf must sign. Byte layout identical to
    /// pqvault/intent.py — any drift between the two breaks every test.
    function intentDigest(uint8 action, address to, uint256 amount, uint32 leafIndex)
        public
        view
        returns (bytes32)
    {
        return sha256(abi.encodePacked(block.chainid, address(this), owner, action, to, amount, leafIndex));
    }

    function _chainStep(bytes32 value, uint32 leaf, uint16 chain, uint16 step)
        internal
        view
        returns (bytes32)
    {
        return sha256(abi.encodePacked(bytes1(0x01), pubSeed, leaf, chain, step, value));
    }

    function _digits(bytes32 digest) internal pure returns (uint8[67] memory digits) {
        uint256 checksum;
        for (uint256 i = 0; i < 64; i++) {
            uint8 byteVal = uint8(digest[i >> 1]);
            uint8 d = (i & 1 == 0) ? (byteVal >> 4) : (byteVal & 0x0f);
            digits[i] = d;
            checksum += 15 - d;
        }
        digits[64] = uint8((checksum >> 8) & 0xf);
        digits[65] = uint8((checksum >> 4) & 0xf);
        digits[66] = uint8(checksum & 0xf);
    }

    /// @notice Full scheme verification: WOTS+ tops → leaf → Merkle root.
    function verifySignature(uint32 leafIndex, bytes32[] calldata sig, bytes32[] calldata path, bytes32 digest)
        public
        view
        returns (bool)
    {
        if (sig.length != LEN || path.length != HEIGHT || leafIndex >= N_LEAVES) return false;
        uint8[67] memory digits = _digits(digest);
        bytes32[] memory tops = new bytes32[](LEN);
        for (uint256 c = 0; c < LEN; c++) {
            bytes32 v = sig[c];
            for (uint16 k = digits[c] + 1; k <= 15; k++) {
                v = _chainStep(v, leafIndex, uint16(c), k);
            }
            tops[c] = v;
        }
        bytes32 node = sha256(abi.encodePacked(bytes1(0x02), pubSeed, abi.encodePacked(tops)));
        uint32 idx = leafIndex;
        for (uint256 level = 0; level < HEIGHT; level++) {
            bytes32 sibling = path[level];
            node = (idx & 1 == 0)
                ? sha256(abi.encodePacked(bytes1(0x03), node, sibling))
                : sha256(abi.encodePacked(bytes1(0x03), sibling, node));
            idx >>= 1;
        }
        return node == root;
    }

    function _authorize(uint8 action, address to, uint256 amount, uint32 leafIndex,
        bytes32[] calldata sig, bytes32[] calldata path) internal {
        if (leafIndex >= N_LEAVES) revert LeafOutOfRange();
        if (sig.length != LEN || path.length != HEIGHT) revert BadArrayLength();
        if (leafUsed(leafIndex)) revert LeafAlreadyUsed();
        bytes32 digest = intentDigest(action, to, amount, leafIndex);
        if (!verifySignature(leafIndex, sig, path, digest)) revert BadSignature();
        _burnLeaf(leafIndex);
    }

    /// @notice Withdraw. Callable by anyone (relayer-safe): only the PQ
    /// signature authorizes the payment, never the caller's key.
    function withdraw(uint32 leafIndex, bytes32[] calldata sig, bytes32[] calldata path,
        address to, uint256 amount) external {
        if (amount > address(this).balance) revert InsufficientBalance();
        _authorize(ACTION_WITHDRAW, to, amount, leafIndex, sig, path);
        emit Withdrawn(leafIndex, to, amount);
        (bool ok,) = payable(to).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// @notice Rotate to a fresh root key, authorized by a signature from the
    /// CURRENT tree (action ROTATE, to = address(0), amount = uint256(newRoot)).
    function rotate(bytes32 newRoot, bytes32 newPubSeed, uint32 leafIndex,
        bytes32[] calldata sig, bytes32[] calldata path) external {
        _authorize(ACTION_ROTATE, address(0), uint256(newRoot), leafIndex, sig, path);
        root = newRoot;
        pubSeed = newPubSeed;
        epoch += 1;
        emit Rotated(newRoot, epoch);
    }
}
