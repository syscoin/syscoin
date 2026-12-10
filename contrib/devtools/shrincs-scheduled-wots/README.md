# Experimental SHA-256 hidden-slot WOTS comparison

This is a local prototype, not a consensus or wallet change. It leaves the
existing SHAKE implementation, verifier, commitment types and wire parser
untouched. The experiment uses separate symbols, a separate body type, the
`SYS-HIDDEN-SLOT-WOTS-SHA256-OUTER-V1` transcript domain, and a **local**
discriminator `0x8003` which the existing production configuration rejects.
The number is not an assigned wire value or a migration/activation plan.
Replacing the legacy parser or interpreting a legacy frozen root using
the candidate rules is not valid.

## Cryptographic profile

* The 592-byte body remains `R[16] || WOTS[560] || seed[16]`. WOTS uses 32
  base-16 message digits and three checksum digits. Paths have the same
  width, indexed order, and purpose split (231 ChainLock slots followed by
  four payment-audit slots). A 32-byte epoch root commits 235 real leaves
  plus 21 deterministic padding leaves. The 16-level outer tree still uses
  Core's ordered SHA256d leaf/node hashes and commits the profile. The raw
  cold proof still occupies 1,360 bytes: 592 + 8×32 + 16×32.
* The schedule and Merkle hashes have a distinct profile tag, operation byte, and fixed
  transcript fields. The secret seed, public seed and randomizer key are
  independently derived with HMAC-SHA256 keyed by the master. The
  randomizer is keyed separately and bound to the outer tree, physical
  slot and message. Public SHA256 hashes use only the original 16- or
  32-byte output width, as appropriate. The 22-byte WOTS address binds
  chain, step and slot, and its input uses the complete 64-byte, seed-padded
  SHA-256 prefix (following the SHA2 WOTS tweakable-hash format).
* This does **not** interpret a full SHRINCS payment signature as a
  hidden-slot proof. It reuses the SHA256 block engine from Core #636 for
  WOTS chains, including optional two-lane SHA-NI, with a scalar tail and
  scalar fallback. Verification recomputes each endpoint and commits
  endpoints in chain order. There is no CPU affinity. The scheduled proof
  still relies on one-time signing and authenticated enrollment. This
  standalone prototype does **not** implement the signing journal, roster
  admission, activation, or archival migration and is not independently
  audited.

## Reproducing the comparison

From this checkout on Linux x86-64 with GCC 14, Python 3, and the Core header
prerequisites installed:

```sh
contrib/devtools/shrincs-scheduled-wots/run.sh
contrib/devtools/shrincs-scheduled-wots/run.sh --no-shani
```

The harness compiles the real SHAKE baseline (including runtime AVX2/AVX512
selection), Core SHA-256 from the exact #636 baseline `fb2fa9c9`, and the
experimental candidate. The known-answer SHA-256 root, slot commitment and
signature hash come from an independent Python hashlib/HMAC implementation.
The harness checks scalar/paired results, synthetic frozen outer roots,
cross-profile rejection, malformed padding, wrong messages, and inactive
slots. It rotates the three measured modes across nine single-threaded
rounds. Eight slots in each cold batch cover both purposes and the final
partially padded pair. No warm commitment cache or thread pinning is used.

The cold metric covers cryptographic leaf recovery, all eight inner
levels, and 16 outer levels using the real Core outer hash routines. The
test constructs an anchored synthetic outer path, not a live quorum roster or
complete production node. The provisioning metric builds all 235 WOTS
keys and the complete 256-leaf **epoch** tree. It does not benchmark all
65,536 epochs in a production outer tree, network relay, certificate
aggregation, or chain-state setup. The existing SHAKE provisioning
entry point is scalar; its cold verification uses the best compiled SIMD
backend. The SHA-256 “scalar” column means a single compression lane and
still uses single-lane SHA-NI when available.

Benchmark results describe the tested platform, not a universal decision:
on CPUs without SHA-NI, SHA256 can lose cold verification to the existing
optimized SHAKE verifier. Keep legacy validation until a full versioned
rollout and target CPU qualification are available.

Representative medians (same Xeon Platinum 8573C, GCC 14.2; no CPU affinity):

| Workload | SHAKE baseline | SHA-256 one lane | SHA-256 auto |
|---|---:|---:|---:|
| Cold cryptographic share, SHA-NI available | 58.90 µs | 35.98 µs | 26.84 µs |
| Complete epoch provisioning, SHA-NI available | 63.38 ms | 10.99 ms | 7.94 ms |
| Cold share, CPU SHA disabled, baseline AVX512 retained | 72.91 µs | 117.11 µs | 115.70 µs |
| Complete epoch provisioning, CPU SHA disabled | 65.11 ms | 39.82 ms | 37.47 ms |

## Profile transition checklist (design only)

The extended fixture checks ordered pair reconstruction with both signing
purposes, wrong siblings and every mutated descriptor entry, the last live
leaf and prescribed padding, wrong epochs, and rejection of legacy pair roots
under the candidate profile. The output bytes are not admitted by Core.

1. Define one reviewed profile ID distinct from SHAKE and the test ID here.
   Select it from the frozen per-epoch roster and matching child-root record,
   never from a signature selector or by trying both engines. Route
   `ChildKeyTreeCommitment::IsStructurallyValid`,
   `ChildKeyTreeConfig::FromCommitment` and `FrozenAuthority::FromRoster`
   through the same profile policy. Reprovision SHA-256 roots before selecting
   the new profile. Existing operator updates have a known ProReg hash before
   child-root derivation, so no identity or registration-tx circularity is needed.
2. Keep the full fixed body and ordered inner/outer paths unchanged in size.
   Route both `VerifyFull` and `PairCache::{Build,Expand}` by authenticated
   profile; prove the descriptor against the frozen outer root before granting
   cache authority. Cache keys must bind profile and the full existing
   network/tree/epoch/generation/roster/member context; verification success
   must still require the exact serialized proof hash. Cache files need exact
   profile in header/checksum and namespaces to avoid same-root-path aliases.
   No cache may authorize another digest, alternate path or profile merely
   because its body parses.
3. Use `SignBoundShare`'s existing full path preflight, reserve-before-sign,
   and persist-before-announcement ordering for both purposes. Namespace the
   new physical keys by their versioned secret derivation context and protect
   the existing operator-wide statement lock across rollout; a parallel
   journal made from scratch would silently discard that lock. Journal,
   payment-audit/staging, relay descriptor, final record, and archive/profile
   formats must be reviewed together. Legacy rows stay readable and must never
   be interpreted or replayed as the new profile with unchanged body widths.
4. Before any release selection, run cold import and cache hit/mismatch tests
   across both profiles, audited SHAKE history and new-generation admission,
   side branches with different frozen rosters, process death after reserve
   and after storing (exact replay or fail closed), reorg and restart, mixed
   quorum transition, both ChainLock/audit consumers, and CPU compatibility.
   Retain all existing SHAKE verification until the history/replay policy is
   explicitly approved. This checklist is not a default or activation change.
