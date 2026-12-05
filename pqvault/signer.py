"""Stateful, fail-closed signer for the PQVault scheme.

The state file is the single source of truth for which leaves are burned.
A signature is produced only after the incremented counter has been durably
persisted; any doubt about state means refusal, never a guess.
"""
import json
import os

from . import scheme


class SignerError(Exception):
    pass


def _persist(path: str, state: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    dir_fd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


class Signer:
    def __init__(self, state_path: str):
        self.state_path = state_path
        try:
            with open(state_path) as f:
                state = json.load(f)
            self._master = bytes.fromhex(state["master_seed"])
            self._pub_seed = bytes.fromhex(state["pub_seed"])
            self._height = int(state["height"])
            self._next = int(state["next"])
        except (OSError, ValueError, KeyError) as e:
            raise SignerError(f"signer state unreadable, refusing to sign: {e}") from e
        if self._next < 0 or self._next > (1 << self._height):
            raise SignerError("signer state counter out of range, refusing to sign")
        self._tree = None

    @classmethod
    def create(cls, state_path: str, master_seed: bytes, pub_seed: bytes,
               height: int = scheme.HEIGHT) -> "Signer":
        if os.path.exists(state_path):
            raise SignerError("state file already exists; refusing to overwrite a key")
        _persist(state_path, {
            "master_seed": master_seed.hex(),
            "pub_seed": pub_seed.hex(),
            "height": height,
            "next": 0,
        })
        return cls(state_path)

    @property
    def pub_seed(self) -> bytes:
        return self._pub_seed

    @property
    def next_index(self) -> int:
        return self._next

    def tree(self) -> scheme.KeyTree:
        if self._tree is None:
            self._tree = scheme.KeyTree(self._master, self._pub_seed, self._height)
        return self._tree

    @property
    def root(self) -> bytes:
        return self.tree().root

    def sign(self, digest: bytes) -> tuple[int, list[bytes], list[bytes]]:
        """Burn the next leaf and sign `digest` with it.

        The counter is persisted BEFORE the signature is computed, so a
        crash can waste a leaf but can never reuse one.
        """
        idx = self._next
        if idx >= (1 << self._height):
            raise SignerError("key exhausted: all leaves burned, rotate to a new root")
        _persist(self.state_path, {
            "master_seed": self._master.hex(),
            "pub_seed": self._pub_seed.hex(),
            "height": self._height,
            "next": idx + 1,
        })
        self._next = idx + 1
        tree = self.tree()
        return idx, tree.sign(idx, digest), tree.auth_path(idx)
