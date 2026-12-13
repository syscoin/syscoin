# Compact SHRINCS for scheduled Sentry shares (comparison candidate)

This draft does not register a new ChainLock profile or change signer/relay/chain
behavior. It isolates an exact-slot verifier for evaluation against the current
SHAKE hidden-slot construction and the SHA-256 hidden-slot candidate (#638).
The long-lived operator verifier (#637) remains stateless-only and separate.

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
- A warm signature as encoded is 660 bytes, 68 more than the old body. A
  lossless reconstruction from cached exact authenticated path nodes and
  fixed height/index could reduce the relayed portion to 530 bytes, excluding
  framing or missing nodes. A key-only cache cannot reconstruct these bytes.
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

## Receiver warm-cache comparison

The test-only implementation omits the one-byte height, one-byte index and
eight 16-byte inner siblings to form an exact 530-byte body. It restores
canonical per-profile header bytes and authenticates the complete proof using
the same exact-slot crypto verification. The cache does not store verdicts,
secret material, writable pointers, or authoritative epoch keys. Only a valid
full proof can insert a path. A cache miss does not create state; a bad hit is
invalid, not a miss. It does not promote entries until successful verification.
An otherwise valid full proof which cannot use a cache entry stays full-only,
not invalid. Entry count is capped at 4,096 per receiver cache (not per peer).

Lookup identity includes authenticated genesis, profile, registration, tree
ID and generation, outer root, epoch, complete epoch key and slot. Return to
the current frozen view before final admission, even when the cache helper
returns a verified proof. Clear/eviction is not a registry revocation and
cannot cancel a check already in flight. Across reorg or restart, use only
the independently selected valid scope; losing the cache loses compression,
not the ability to verify cold shares. No signer/journal state is read,
modified, rolled back or freed. Same-slot warm transport still requires
capability and inventory negotiation, exact cold repair without re-signing,
a rate-limited miss queue, canonical whole-share ID checks, and handling of
warm-miss versus full-repair without suppressing valid signer participation.
No such wire integration is part of this draft.

Standalone tests link the actual cache and SHRINCS verifier with Boost and
exercise exact cold to warm byte identity; all tuple fields; all single-byte
mutations of a known full proof and compressed body; changed digest, bad
lengths, reserved slots; LRU promotion, clamping, eviction, clear, disabled
cache and concurrent reader/clear/reinsert. ASan and UBSan passed on scalar
and paired SHA-NI verification. LeakSanitizer was disabled after the sandbox
refused its process check; full daemon and TSAN qualification did not run.
