"""Vault intent digests — the exact byte layout the Solidity contract uses."""
from .scheme import H

ACTION_WITHDRAW = 0
ACTION_ROTATE = 1


def _addr(a: str) -> bytes:
    return bytes.fromhex(a[2:] if a.startswith("0x") else a)


def intent_digest(chainid: int, vault: str, owner: str, action: int,
                  to: str, amount: int, leaf_index: int) -> bytes:
    return H(
        chainid.to_bytes(32, "big")
        + _addr(vault)
        + _addr(owner)
        + bytes([action])
        + _addr(to)
        + amount.to_bytes(32, "big")
        + leaf_index.to_bytes(4, "big")
    )
