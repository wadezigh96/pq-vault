# PQVault Lab — original hash-based post-quantum vault

An original stateful hash-based signature scheme + EVM vault, designed,
implemented, tested, and self-audited entirely in this workspace
(2026-12-05). No implementation was copied: the code here is written from
the published mathematics of hash chains (Winternitz, 1989) and Merkle
trees (1979), with our own domain separation, intent binding, and
fail-closed signer state.

- `SPEC.md` — the scheme: WOTS+ chains (w=16, 67 chains), Merkle height 10
  (1024 one-time leaves), SHA-256 only, domain bytes 0x01–0x04.
- `pqvault/` — Python reference implementation + stateful signer.
- `src/PQVault.sol` — vault contract: withdrawals and root rotations are
  authorized ONLY by scheme signatures; spent leaves tracked in an
  on-chain bitmap; the deployer EOA cannot move funds.
- `tests/test_pq.py` — 14 Python tests incl. forgery and replay attacks.
- `test/PQVault.t.sol` — 5 Foundry end-to-end tests (ffi to the signer).
- `AUDIT.md` — our own security analysis, including its limits.

Run: `python3 -m unittest discover -s tests` and `forge test`.

Status: experimental lab work. Self-audited only — see AUDIT.md before
even thinking about real funds.

Related: this lab is the reference hash-based construction for the
[QBC grant proposal](https://github.com/wadezigh96/QBC) (post-quantum
vault and authorization layer for BNB New L1) — see `docs/PQVAULT.md`
in that repository for the integration mapping.
