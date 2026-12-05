// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {PQVault} from "../src/PQVault.sol";

interface Vm {
    function deal(address, uint256) external;
    function ffi(string[] calldata) external returns (bytes memory);
    function prank(address) external;
    function expectRevert(bytes4) external;
}

contract PQVaultTest {
    Vm constant VM = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    address owner = address(0xA11CE);
    address recipient = address(0xB0B);

    /// Forge runs tests in parallel, so every test gets its OWN signer state
    /// file and its OWN vault instance — no shared mutable state anywhere.
    function freshVault(string memory tag) internal returns (PQVault v, string memory state) {
        state = string(abi.encodePacked("test/state-", tag, ".json"));
        rm(state);
        bytes memory kp = newKey(state, tag);
        bytes32 root = bytes32(slice(kp, 0, 32));
        bytes32 pubSeed = bytes32(slice(kp, 32, 32));
        VM.prank(owner);
        v = new PQVault(root, pubSeed);
        VM.deal(address(this), 10 ether);
        v.deposit{value: 10 ether}();
    }

    // --- ffi helpers ---------------------------------------------------------
    function rm(string memory path) internal {
        string[] memory cmd = new string[](3);
        cmd[0] = "rm";
        cmd[1] = "-f";
        cmd[2] = path;
        VM.ffi(cmd);
    }

    function newKey(string memory state, string memory tag) internal returns (bytes memory) {
        string[] memory cmd = new string[](5);
        cmd[0] = "python3";
        cmd[1] = "tools/pq.py";
        cmd[2] = "new";
        cmd[3] = state;
        cmd[4] = tag;
        return VM.ffi(cmd);
    }

    struct Signed {
        uint32 leaf;
        bytes32[] sig;
        bytes32[] path;
    }

    function signIntent(PQVault v, string memory state, uint8 action, address to, uint256 amount, uint256 chainid)
        internal
        returns (Signed memory s)
    {
        string[] memory cmd = new string[](10);
        cmd[0] = "python3";
        cmd[1] = "tools/pq.py";
        cmd[2] = "sign";
        cmd[3] = state;
        cmd[4] = toStr(chainid);
        cmd[5] = toHex(address(v));
        cmd[6] = toHex(owner);
        cmd[7] = action == 0 ? "0" : "1";
        cmd[8] = toHex(to);
        cmd[9] = toStr(amount);
        bytes memory raw = VM.ffi(cmd);
        s.leaf = uint32(bytes4(slice(raw, 0, 4)));
        s.sig = words(slice(raw, 4, 67 * 32));
        s.path = words(slice(raw, 4 + 67 * 32, 10 * 32));
    }

    function slice(bytes memory b, uint256 off, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) out[i] = b[off + i];
    }

    function words(bytes memory b) internal pure returns (bytes32[] memory arr) {
        arr = new bytes32[](b.length / 32);
        for (uint256 i = 0; i < arr.length; i++) {
            bytes32 w;
            assembly {
                w := mload(add(add(b, 32), mul(i, 32)))
            }
            arr[i] = w;
        }
    }

    function toHex(address a) internal pure returns (string memory) {
        bytes memory alphabet = "0123456789abcdef";
        bytes memory out = new bytes(42);
        out[0] = "0";
        out[1] = "x";
        for (uint256 i = 0; i < 20; i++) {
            uint8 byteVal = uint8(bytes20(a)[i]);
            out[2 + 2 * i] = alphabet[byteVal >> 4];
            out[3 + 2 * i] = alphabet[byteVal & 0xf];
        }
        return string(out);
    }

    function toStr(uint256 v) internal pure returns (string memory) {
        if (v == 0) return "0";
        uint256 digits;
        uint256 t = v;
        while (t > 0) {
            digits++;
            t /= 10;
        }
        bytes memory out = new bytes(digits);
        while (v > 0) {
            out[--digits] = bytes1(uint8(48 + (v % 10)));
            v /= 10;
        }
        return string(out);
    }

    function assertEq(uint256 a, uint256 b, string memory what) internal pure {
        require(a == b, what);
    }

    function assertTrue(bool c, string memory what) internal pure {
        require(c, what);
    }

    // --- tests ---------------------------------------------------------------
    function testWithdrawAuthorizedByPQSignatureOnly() public {
        (PQVault v, string memory st) = freshVault("t-withdraw");
        Signed memory s = signIntent(v, st, 0, recipient, 4 ether, 31337);
        v.withdraw(s.leaf, s.sig, s.path, recipient, 4 ether);
        assertEq(recipient.balance, 4 ether, "recipient paid");
        assertTrue(v.leafUsed(s.leaf), "leaf marked used");
    }

    function testReplaySameSignatureFails() public {
        (PQVault v, string memory st) = freshVault("t-replay");
        Signed memory s = signIntent(v, st, 0, recipient, 4 ether, 31337);
        v.withdraw(s.leaf, s.sig, s.path, recipient, 4 ether);
        VM.expectRevert(PQVault.LeafAlreadyUsed.selector);
        v.withdraw(s.leaf, s.sig, s.path, recipient, 4 ether);
    }

    function testTamperedAmountFails() public {
        (PQVault v, string memory st) = freshVault("t-tamper");
        Signed memory s = signIntent(v, st, 0, recipient, 1 ether, 31337);
        VM.expectRevert(PQVault.BadSignature.selector);
        v.withdraw(s.leaf, s.sig, s.path, recipient, 2 ether);
    }

    function testSignatureForOtherChainFails() public {
        (PQVault v, string memory st) = freshVault("t-chain");
        Signed memory s = signIntent(v, st, 0, recipient, 1 ether, 56);
        VM.expectRevert(PQVault.BadSignature.selector);
        v.withdraw(s.leaf, s.sig, s.path, recipient, 1 ether);
    }

    function testRotateThenNewTreeWithdraws() public {
        (PQVault v, string memory stA) = freshVault("t-rotate-a");
        string memory stB = "test/state-t-rotate-b.json";
        rm(stB);
        bytes memory kpB = newKey(stB, "t-rotate-b");
        bytes32 rootB = bytes32(slice(kpB, 0, 32));
        bytes32 pubSeedB = bytes32(slice(kpB, 32, 32));
        Signed memory rot = signIntent(v, stA, 1, address(0), uint256(rootB), 31337);
        v.rotate(rootB, pubSeedB, rot.leaf, rot.sig, rot.path);
        assertEq(uint256(v.root()), uint256(rootB), "root rotated");
        Signed memory stale = signIntent(v, stA, 0, recipient, 1 ether, 31337);
        VM.expectRevert(PQVault.BadSignature.selector);
        v.withdraw(stale.leaf, stale.sig, stale.path, recipient, 1 ether);
        Signed memory s = signIntent(v, stB, 0, recipient, 3 ether, 31337);
        v.withdraw(s.leaf, s.sig, s.path, recipient, 3 ether);
        assertEq(recipient.balance, 3 ether, "paid from new tree");
    }
}
