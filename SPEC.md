# PQVault Scheme — SPEC v1 (original construction, written for this lab)

A stateful hash-based signature scheme built only from SHA-256, designed and
implemented from first principles in this workspace. It combines two old,
public-domain ideas — Winternitz hash chains (1989) and Merkle trees (1979) —
with our own domain separation, context binding, and fail-closed signer state.
No code or parameters are copied from any existing implementation.

## Parameters

- Hash: SHA-256 everywhere (Solidity has a cheap precompile; Python hashlib).
- Winternitz parameter w = 16 → each chain encodes one 4-bit digit, 15 steps.
- Message digest: 32 bytes → 64 digits. Checksum: sum(15 - d_i) over the 64
  digits, max 960, encoded as 3 base-16 digits → **67 chains** total.
- Merkle height: 10 → **1024 one-time leaves** per root key.
- Public seed: 32 random bytes per root key, published; used for domain
  separation of every hash call.

## Hash domains (first byte is a domain tag, all inputs fixed-length fields)

- Chain step k (1..15) of chain c under leaf L:
  `H(0x01 || pub_seed || L:u32be || c:u16be || k:u16be || value)`
  v_0 is the secret chain element; pubkey element is v_15.
  Signing digit d reveals v_d; verification iterates k = d+1..15.
- Secret chain element: `H(0x04 || master_seed || L:u32be || c:u16be)`.
- Leaf digest: `H(0x02 || pub_seed || tops)` where tops = the 67 v_15 values
  concatenated (2144 bytes).
- Merkle node: `H(0x03 || left || right)`. Leaves sit at level 0.
- Vault intent digest (what actually gets signed for a withdrawal):
  `H(chainid:u256 || vault:addr || owner:addr || action:u8 || to:addr || amount:u256 || leafIndex:u32be)`
  action 0 = withdraw, 1 = rotate root (then `to`/`amount` carry the new
  root's hash commitment — see contract).

## Signer state rules (fail-closed)

- State file holds master seed, public seed, height, next leaf index.
- A signature is released only AFTER the incremented state is durably
  written (write temp file, fsync, atomic rename, fsync dir).
- Missing/corrupt state file, or an index at/past 2^height → hard refusal.
  There is no override flag. Leaf reuse is catastrophic for any one-time
  scheme, so the signer treats it as impossible, not discouraged.

## Security sketch (full analysis in AUDIT.md)

- Forgery needs a SHA-256 preimage/second-preimage somewhere in a chain,
  leaf, or tree node: classical ~2^256, quantum (Grover) ~2^128 queries.
- The checksum makes digit-wise "climbing" forgery impossible: increasing
  any message digit forces decreasing a checksum digit, which requires
  inverting a chain step.
- Signatures bind (chain, contract, owner, action, target, amount, leaf)
  through the intent digest → no cross-context replay.
