"""PQVault hash-based signature scheme — original implementation per SPEC.md.

Only SHA-256 (hashlib) is used. No third-party crypto.
"""
import hashlib

H_LEN = 32
W = 16            # Winternitz base: one 4-bit digit per chain
LEN1 = 64         # 256 digest bits / 4
LEN2 = 3          # checksum digits (max checksum 64*15 = 960 < 16**3)
LEN = LEN1 + LEN2  # 67 chains
HEIGHT = 10
N_LEAVES = 1 << HEIGHT


def H(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def digits_of(digest: bytes) -> list[int]:
    """Split a 32-byte digest into 64 base-16 digits, then append the
    3 checksum digits of sum(15 - d_i)."""
    if len(digest) != H_LEN:
        raise ValueError("digest must be 32 bytes")
    digits = []
    for byte in digest:
        digits.append(byte >> 4)
        digits.append(byte & 0x0F)
    checksum = sum(15 - d for d in digits)
    digits.extend([(checksum >> 8) & 0xF, (checksum >> 4) & 0xF, checksum & 0xF])
    return digits


def _chain(pub_seed: bytes, leaf: int, chain: int, value: bytes, from_step: int, to_step: int) -> bytes:
    """Advance a hash chain: value is v_from_step, returns v_to_step."""
    v = value
    for k in range(from_step + 1, to_step + 1):
        v = H(b"\x01" + pub_seed + leaf.to_bytes(4, "big") + chain.to_bytes(2, "big")
              + k.to_bytes(2, "big") + v)
    return v


def _chain_secret(master_seed: bytes, leaf: int, chain: int) -> bytes:
    return H(b"\x04" + master_seed + leaf.to_bytes(4, "big") + chain.to_bytes(2, "big"))


def wots_public(master_seed: bytes, pub_seed: bytes, leaf: int) -> list[bytes]:
    tops = []
    for c in range(LEN):
        secret = _chain_secret(master_seed, leaf, c)
        tops.append(_chain(pub_seed, leaf, c, secret, 0, W - 1))
    return tops


def leaf_digest(pub_seed: bytes, tops: list[bytes]) -> bytes:
    return H(b"\x02" + pub_seed + b"".join(tops))


class KeyTree:
    """A full Merkle tree over WOTS+ leaves for one root key."""

    def __init__(self, master_seed: bytes, pub_seed: bytes, height: int = HEIGHT):
        self.master_seed = master_seed
        self.pub_seed = pub_seed
        self.height = height
        self.n = 1 << height
        leaves = [leaf_digest(pub_seed, wots_public(master_seed, pub_seed, i))
                  for i in range(self.n)]
        self.levels = [leaves]
        level = leaves
        while len(level) > 1:
            level = [H(b"\x03" + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
            self.levels.append(level)
        self.root = self.levels[-1][0]

    def auth_path(self, leaf: int) -> list[bytes]:
        path = []
        idx = leaf
        for level in self.levels[:-1]:
            path.append(level[idx ^ 1])
            idx //= 2
        return path

    def sign(self, leaf: int, digest: bytes) -> list[bytes]:
        digits = digits_of(digest)
        sig = []
        for c in range(LEN):
            secret = _chain_secret(self.master_seed, leaf, c)
            sig.append(_chain(self.pub_seed, leaf, c, secret, 0, digits[c]))
        return sig


def verify(root: bytes, pub_seed: bytes, leaf: int, sig: list[bytes],
           path: list[bytes], digest: bytes, height: int = HEIGHT) -> bool:
    if len(sig) != LEN or len(path) != height or leaf < 0 or leaf >= (1 << height):
        return False
    digits = digits_of(digest)
    tops = [_chain(pub_seed, leaf, c, sig[c], digits[c], W - 1) for c in range(LEN)]
    node = leaf_digest(pub_seed, tops)
    idx = leaf
    for level in range(height):
        sibling = path[level]
        if idx & 1 == 0:
            node = H(b"\x03" + node + sibling)
        else:
            node = H(b"\x03" + sibling + node)
        idx //= 2
    return node == root
