import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pqvault import scheme
from pqvault.intent import intent_digest, ACTION_WITHDRAW
from pqvault.signer import Signer, SignerError

MASTER = scheme.H(b"pqvault-test-master")
PUBSEED = scheme.H(b"pqvault-test-pubseed")
MSG = scheme.H(b"a very important intent")


class SchemeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = scheme.KeyTree(MASTER, PUBSEED, scheme.HEIGHT)

    def sign_leaf(self, leaf, digest=MSG):
        return self.tree.sign(leaf, digest), self.tree.auth_path(leaf)

    def test_roundtrip_several_leaves(self):
        for leaf in (0, 1, 511, 1023):
            sig, path = self.sign_leaf(leaf)
            self.assertTrue(scheme.verify(self.tree.root, PUBSEED, leaf, sig, path, MSG))

    def test_tampered_message_fails(self):
        sig, path = self.sign_leaf(7)
        other = scheme.H(b"a different intent")
        self.assertFalse(scheme.verify(self.tree.root, PUBSEED, 7, sig, path, other))

    def test_tampered_signature_fails(self):
        sig, path = self.sign_leaf(7)
        sig[10] = scheme.H(b"forged element")
        self.assertFalse(scheme.verify(self.tree.root, PUBSEED, 7, sig, path, MSG))

    def test_tampered_path_fails(self):
        sig, path = self.sign_leaf(7)
        path[3] = scheme.H(b"fake sibling")
        self.assertFalse(scheme.verify(self.tree.root, PUBSEED, 7, sig, path, MSG))

    def test_wrong_leaf_index_fails(self):
        sig, path = self.sign_leaf(7)
        self.assertFalse(scheme.verify(self.tree.root, PUBSEED, 8, sig, path, MSG))

    def test_wrong_root_fails(self):
        sig, path = self.sign_leaf(7)
        self.assertFalse(scheme.verify(scheme.H(b"other root"), PUBSEED, 7, sig, path, MSG))

    def test_chain_climbing_forgery_fails(self):
        """Classic WOTS attack: from a signature on MSG, climb chains to try
        to forge a signature on a second message. Where the target digit is
        lower, climbing is impossible; the checksum forces at least one such
        digit. The best an attacker can do must still fail verification."""
        sig, path = self.sign_leaf(42)
        target = scheme.H(b"attacker chosen message")
        d_have = scheme.digits_of(MSG)
        d_want = scheme.digits_of(target)
        forged = []
        for c in range(scheme.LEN):
            if d_want[c] >= d_have[c]:
                forged.append(scheme._chain(PUBSEED, 42, c, sig[c], d_have[c], d_want[c]))
            else:
                forged.append(sig[c])  # cannot descend; best effort
        self.assertFalse(scheme.verify(self.tree.root, PUBSEED, 42, forged, path, target))

    def test_cross_context_replay_fails(self):
        """An intent signed for one chain/vault/amount must not verify for another."""
        vault = "0x" + "11" * 20
        owner = "0x" + "22" * 20
        to = "0x" + "33" * 20
        leaf = 5
        d1 = intent_digest(97, vault, owner, ACTION_WITHDRAW, to, 10**18, leaf)
        sig, path = self.sign_leaf(leaf, d1)
        self.assertTrue(scheme.verify(self.tree.root, PUBSEED, leaf, sig, path, d1))
        for mutated in (
            intent_digest(56, vault, owner, ACTION_WITHDRAW, to, 10**18, leaf),   # other chain
            intent_digest(97, vault, owner, ACTION_WITHDRAW, to, 2 * 10**18, leaf),  # more money
            intent_digest(97, vault, owner, ACTION_WITHDRAW, "0x" + "44" * 20, 10**18, leaf),  # other recipient
        ):
            self.assertFalse(scheme.verify(self.tree.root, PUBSEED, leaf, sig, path, mutated))


class SignerTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "state.json")

    def make(self, height=2):
        return Signer.create(self.path, MASTER, PUBSEED, height)

    def test_indices_strictly_increase_and_persist(self):
        s = self.make()
        i0, _, _ = s.sign(MSG)
        i1, _, _ = s.sign(MSG)
        self.assertEqual((i0, i1), (0, 1))
        s2 = Signer(self.path)  # reload from disk: counter must not reset
        i2, _, _ = s2.sign(MSG)
        self.assertEqual(i2, 2)

    def test_exhaustion_refuses(self):
        s = self.make(height=2)  # 4 leaves
        for _ in range(4):
            s.sign(MSG)
        with self.assertRaises(SignerError):
            s.sign(MSG)

    def test_corrupt_state_refuses(self):
        self.make()
        with open(self.path, "w") as f:
            f.write("{not json")
        with self.assertRaises(SignerError):
            Signer(self.path)

    def test_missing_state_refuses(self):
        with self.assertRaises(SignerError):
            Signer(os.path.join(self.dir, "nope.json"))

    def test_create_refuses_overwrite(self):
        self.make()
        with self.assertRaises(SignerError):
            Signer.create(self.path, MASTER, PUBSEED, 2)

    def test_signer_signature_verifies(self):
        s = self.make(height=2)
        idx, sig, path = s.sign(MSG)
        self.assertTrue(scheme.verify(s.root, PUBSEED, idx, sig, path, MSG, height=2))


if __name__ == "__main__":
    unittest.main(verbosity=2)
