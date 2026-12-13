# Compact SHRINCS for scheduled Sentry shares (integration target)

Use SHA-256 SHRINCS with a full compact signature for scheduled shares. The
operator credential remains separate and stateless-only. This integration
branch tests the verifier before changing the registered ChainLock profile,
wire format or daemon signing path.

## Exact verification contract

A candidate epoch uses a freshly derived standard balanced-depth-8 SHRINCS
key, distinct from the operator, owner, voting-delegate or collateral keys.
The 48-byte hybrid key is bound to the frozen epoch root and authenticated via
the existing outer tree; proposing that binding does not turn a Sentry share
into a P2MR spend. Reject reserved slots 235–255, other depths, compact indices
other than the consensus-assigned slot, and all stateless proofs. The verifier
uses the existing #636 SHA-256 engine under the distinct scheduled-share signing
context; a future caller must supply the existing complete authenticated
statement digest and consensus-derived slot rather than trusting either a
claimed witness index or a caller-selected digest. The phase/epoch schedule
cannot be made looser just because the signature verifies.

The release candidate must provision independent epoch seeds, domain-separated
by the actual role and frozen network/operator/tree/epoch lineage, without UUID
relabelling an old physical key. Existing durable reserve-before-sign rules
must bind the physical key and slot and permit only exact deterministic replay
after a crash or reorg. Duty windows can overlap across active epoch rosters.
Do not advance/reclaim the journal according to wall clock or height rollback.

## Cost and comparability

- Existing: 592-byte hidden-slot body in a fully warm certificate; 1,360-byte
  cold proof includes eight 32-byte inner siblings and sixteen 32-byte outer
  siblings.
- Compact: 660 bytes for a fixed depth-8 SHRINCS signature (including eight
  16-byte inner siblings). If the cold proof sends an explicit 48-byte epoch
  key plus the same depth-16 outer path, the estimate is 1,220 bytes, down
  112,140 bytes across 801 signers, before any framing changes.
- After authenticating the member's epoch key and outer proof, a receiver
  can check later signatures with that same public key. Keep every signature
  complete. Key the authenticated data by the exact frozen authority and
  epoch. A receiver without that data needs the complete opening.
- The exact-slot path cache from #643 required the full proof for that same
  slot first. In a local pass over all 235 distinct slots, initial hits were
  0/235 and same-proof replays were 235/235. These are synthetic counts.
  A peer that saw a share could save 130 bytes on that same slot in a later
  certificate, but a peer missing the path would need the full proof.
  The current collector skips pending and accepted duplicates. Its verifier
  can reuse a successful check between a share and a certificate when the
  full proof and authority transcript match. Preserve that behavior when
  switching to SHRINCS, independently of any transport optimization.
- The balanced key exposes a common verification seed/root once first opened;
  the current design hides slot material independently. A 16-byte inner
  construction under an outer full-width commitment is not interchangeable
  with the current 32-byte inner-node transcript. Compare the actual security
  model before accepting a public wire format.

On the local Xeon 8573C, a C++ harness verified eight pinned Rust vectors and
timed the compact verifier both with a cached epoch key and with actual Core
outer leaf/node hashing on a synthetic depth-16 path. SHA-NI median 13.94 µs
warm, 19.22 µs cold; without SHA acceleration 67.45 µs / 85.17 µs. These are
crypto-path timings, not network or quorum admission results. The reference
Rust path took about 60 ms to provision a hybrid balanced epoch key and 19 ms
to sign with uncached authentication nodes, sampled on the same CPU. Do not
compare those implementation timings alone to #638's accelerated C++ tree
provisioning as if they were a lower bound on the scheme.

## Provisioning cost

Only a Sentry preparing a new schedule would generate these keys. Ordinary
full nodes verify openings. For one synthetic depth-16 schedule on macOS
arm64 with 12 workers, generating 65,536 independent balanced-depth-8 public
keys took 794.3 seconds with the previous Rust build and 91.0 seconds with
hardware SHA-256 and the prepared seed block. The 3 MiB public-key table,
outer root, all 235 signatures for a sample epoch and six openings across
the schedule matched byte for byte. Outer tree assembly took 15 ms.

The signer prepares the padded public seed once per Winternitz chain. Each
step hashes the full address and current node. No path, signature or
verification result survives the call. These measurements cover a candidate
key schedule and exclude persistence, registration and node sync.
