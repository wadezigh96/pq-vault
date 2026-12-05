#!/usr/bin/env python3
"""CLI bridge between Foundry tests (vm.ffi) and the PQVault signer.

  pq.py new  <statefile> <tag>                       -> hex root||pub_seed
  pq.py sign <statefile> <chainid> <vault> <owner> <action> <to> <amount>
                                                     -> hex leaf(4B)||sig||path
Keys are derived deterministically from <tag> for tests only.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pqvault import scheme
from pqvault.intent import intent_digest
from pqvault.signer import Signer


def cmd_new(statefile: str, tag: str) -> None:
    master = scheme.H(b"PQV-MASTER-" + tag.encode())
    pub = scheme.H(b"PQV-PUBSEED-" + tag.encode())
    signer = Signer.create(statefile, master, pub, scheme.HEIGHT)
    sys.stdout.write((signer.root + signer.pub_seed).hex())


def cmd_sign(statefile, chainid, vault, owner, action, to, amount) -> None:
    signer = Signer(statefile)
    idx = signer.next_index
    digest = intent_digest(int(chainid), vault, owner, int(action), to, int(amount), idx)
    used, sig, path = signer.sign(digest)
    assert used == idx
    out = idx.to_bytes(4, "big") + b"".join(sig) + b"".join(path)
    sys.stdout.write(out.hex())


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "new":
        cmd_new(sys.argv[2], sys.argv[3])
    elif mode == "sign":
        cmd_sign(*sys.argv[2:9])
    else:
        sys.exit(2)
