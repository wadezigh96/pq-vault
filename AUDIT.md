# AUDIT — PQVault scheme & contract (self-audit, performed in this lab)

Date: 2026-12-05. Auditors: the same people who wrote the code — read the
limits section before trusting any of this.

## Threat model

Attacker sees every public key, signature, and contract call (all on-chain),
controls the network/relayer layer, and may own a large classical cluster.
We evaluate a future cryptographically relevant quantum computer (CRQC)
separately. The off-chain signer machine is trusted; its compromise is out
of scope (and fatal — see limits).

## What security reduces to

Every secret in the scheme sits behind SHA-256 preimage resistance:

- Chain elements: forging digit d' < d for any chain requires inverting one
  chain step — a preimage attack on SHA-256 with fixed-length 73-byte input.
- Checksum: raising any message digit forces lowering a checksum digit
  (sum is conserved), so "climb-only" forgery always faces at least one
  inversion. Tested directly (`test_chain_climbing_forgery_fails`).
- Leaves/tree: substituting a leaf or sibling requires a second preimage
  against a node hash.
- Margins: classical ~2^256 per target. Grover gives ~2^128 quantum queries
  per target. Multi-target effects (≈68k chain values per root) shave this
  to roughly ~2^120 quantum queries for a first break of one leaf — still
  far beyond any projected CRQC for decades, and breaking ONE leaf yields
  ONE signature on ONE attacker-chosen intent only if the attacker also
  beats the checksum constraint per attempt.

## Length extension / domain separation

SHA-256 is a Merkle–Damgård hash, so we checked length extension: every
hash input in the scheme is fixed-length for its domain (chain step 73 B,
node 65 B, intent 153 B, leaf 2177 B) and starts with a distinct domain
byte (0x01–0x04). No construction hashes attacker-controlled variable-length
data as a prefix, so extension does not apply.

## State & reuse — the real killer of one-time schemes

Two independent layers, either of which alone stops reuse:

1. Signer (off-chain): counter persisted (fsync + atomic rename) BEFORE a
   signature is computed. Crash → a leaf is wasted, never reused. Corrupt,
   missing, or out-of-range state → hard refusal with no override. Creating
   a key over an existing state file is refused.
2. Contract (on-chain): a spent-leaf bitmap per epoch; replaying even a
   legitimately revealed signature reverts (`LeafAlreadyUsed`). Rotation
   bumps the epoch, so old-tree bitmap entries can never collide with the
   new tree's.

Residual risk: an operator who copies an OLD state file backup and signs
with it defeats layer 1 — but layer 2 still rejects the replay on-chain,
because the leaf is already burned there. The dangerous case is signing
two DIFFERENT intents with the same leaf before either lands on-chain;
that requires deliberately running two signer copies against one state
file, which the file format cannot prevent. Operational rule: one live
signer per key, backups are for recovery to a FRESH root, never for
resuming an old counter.

## Contract review notes

- Checks-effects-interactions: leaf is burned and state updated before the
  external call in `withdraw`; reentrancy cannot double-spend a leaf or the
  balance (amount checked against live balance first).
- Relayer safety: anyone may submit; the signature binds chain id, vault,
  owner, action, recipient, amount, and leaf index, so a relayer can only
  execute exactly what was signed. Front-running executes the owner's own
  intent — no theft vector found.
- Rotation is authorized by the current tree only; after rotation, old-tree
  signatures fail (`BadSignature`), verified by test.
- No admin backdoor, no upgradeability, no owner override: the deployer
  EOA can deposit but cannot move funds. That is deliberate — and means a
  lost/exhausted key with no rotation signed in time locks the vault.
  Operational rule: rotate well before exhaustion (1024 leaves).

## Test evidence

- Python: 14/14 — roundtrips at tree edges, tampered message/signature/
  path, wrong leaf, wrong root, chain-climbing forgery, cross-context
  replay (chain/amount/recipient), signer monotonicity across reloads,
  exhaustion refusal, corrupt/missing state refusal, overwrite refusal.
- Foundry: 5/5 — end-to-end withdraw authorized by PQ signature only,
  on-chain replay rejection, amount tampering, wrong-chain signature,
  rotation + new-tree withdraw + old-tree death.

## Limits (read this part twice)

- This is a self-audit of an original construction. There is NO external
  cryptanalysis, NO formal proof, and NO independent audit. The design uses
  conservative, well-understood components, but "we tested it thoroughly"
  is not the same as "the field has attacked it for years".
- The Python signer is a reference implementation: no side-channel
  hardening, no HSM, seed stored as plaintext JSON. Not production key
  management.
- Parameters (SHA-256, w=16, height 10) are reasonable, not standardized.
  This is NOT LMS/XMSS/SLH-DSA and claims no NIST category.
- Verdict: sound enough to demo, develop, and submit for review or grants.
  NOT cleared to secure real funds. That step requires independent audit —
  which is a funding milestone, not a weekend task.
