# PoDA and zkSYS proof receipts during paired replay

Status: proposed; this document changes no network or client behavior.
Scope: PQ Core, its paired NEVM engine, and direct zkSYS settlement.

## Decision

Use one branch-bound historical replay gate for two distinct checks:

* **PoDA availability:** Core observes bytes matching the publication commitment.
* **zkSYS validity:** Core observes matching bytes and the pinned verifier accepts
  the exact settlement statement.

Keep PoDA transport, retention, and payload format unchanged for ordinary
blobs. Do not turn PoDA membership into proof validation. A normal live NEVM
block with locally checked inputs does not wait for a ChainLock.

## Live validation

Resolve each publication from the canonical bytes committed by the Core
transaction. Validate size, type, and hash before doing expensive work. For a
proof publication, use a separate consensus-defined receipt type and a fixed
version-to-verifier-profile mapping. The profile binds the verifier, key,
recursion identity, and statement format. The receipt binds that profile, the
proof digest, settlement domain, and full batch statement. Store the claim in
non-prunable block data; successful **validation** of the claim is separate
from inclusion of its bytes.

Only forward checked receipts to paired NEVM. The settlement contract derives
the exact expected statement from its own stored consecutive batches; it
queries a proof-receipt namespace, not ordinary PoDA membership. Consume from
an earlier canonical Core publication. Preserve Executor's sequential
settlement rules.

Missing or corrupt transport bytes are retryable auxiliary-data failures, not
success and not proof that the base block is invalid. A correctly committed
proof that fails its consensus verifier invalidates the typed verification
claim; it can never produce a receipt. Ordinary blob publication remains a
separate operation. Keep
size and deterministic verifier-work limits separate, and check both before
scheduling proof verification.

## Historical replay

Reuse the shape of BTCC preseal, not the assumption that its current authorization
also covers these new receipts. On a cold replay, when an older publication
has no sidecar, Core may still validate and replay base blocks and build the
local Sentry registry. Starting at the first unresolved paired block, defer
NEVM delivery of the entire paired suffix in order. Do not send an incomplete
membership view or turn an unresolved entry into ordinary absence in Geth.
Recent missing sidecars remain mandatory; expiry of the fetch window does not
produce a successful check.

Persist the pending boundary before advancing past it. Bind it to the
active branch, the last applied Core/NEVM pair, and the exact unresolved
inputs. An authenticated covering ChainLock may release only the prefix it actually
authenticates on that branch. Coverage must come from locally durable
validation or independently authenticated finality, not a network claim,
block age, a best-height comparison, or the mere presence of the receipt.
Coverage is not a claim that old bytes are still retrievable.

The new gate must compose with BTCC, not replace it. Resume each block only
when **all** its dependencies are satisfied, replay every paired block in
order, and require the correct applied pair after flushing buffered
imports. RPC, mining and ChainLock signing must not advertise the deferred
suffix as fully validated. A syncing Sentry must not sign its own unresolved
history into validity: it must check still-required inputs or inherit a
previously authenticated covering seal. Reorgs invalidate branch-local pending
and authorization state. Crash recovery retries from the last durable pair.

Core can keep replaying provisionally only if receipt status itself does not
change base-chain or quorum eligibility. Any provisional base state dependent
on later NEVM validation, including paired root consumers, must remain within
the existing replay readiness boundary; do not promote it as fully applied.
If quorum derivation depends on an unresolved result, the cold-sync path
requires independently authenticated bootstrap coverage or retrievable
witnesses instead. Apply the new requirements only at their agreed network
activation boundary; do not reinterpret earlier PoDA or legacy ChainLocks.

## Integration boundaries

* Classify sidecar evidence both at block admission and at connection. Current
  admission stores auxiliary data for blocks that may connect out of order.
  Only the connection path has authority to advance the replay boundary.
  Do not publish authority in template checks or from an auxiliary cache.
* Use the paired replay/readiness layer for the common hold. Rebuild claims
  from retained Core block data, use the historical policy at that height,
  and negotiate transport support before sending a typed proof-receipt vector.
  The existing NEVM data-hash index is not a source of proof receipts.
* Pruning follows durable canonical coverage and the existing availability
  buffer, not a volatile tip or unresolved local marker. Preserve the real
  data availability requirement of zkSYS withdrawals and state reconstruction;
  a proof sidecar is not a substitute for rollup pubdata.
* Pick the feature's network activation and settlement verifier profile in
  the matched implementation PRs. Do not change legacy validation or assign a
  verifier ID or precompile address based on this draft. A node cannot verify
  every proof independently from genesis once all copies have been pruned.

## Qualification before activation

1. Exact matched Core/Sysgeth builds, empty datadirs, with retained base
   history and pruned historical sidecars. Exercise PoDA-only, proof-only,
   and mixed blocks. Core base replay proceeds; the Geth pair and ready/signing
   status never advance over unresolved history.
2. An authenticated covering seal releases exactly its prefix. Check the next
   unresolved block, BTCC and sidecar boundaries in both orders, and matched
   Core/Geth replay results with all sidecars available as a control.
3. Check restart with a pending or partially replayed range, failed engine
   flush, canonical reorg above the existing durable floor, and persistence
   before pruning. Verify branch identities, not equivalent heights.
4. Live boundaries: available valid sidecars need no extra finality wait;
   missing recent bytes are retried; invalid proof/statement/profile and
   ordinary PoDA membership never grant settlement. Check unavailable finality
   without publishing readiness, and ensure matched active validators cannot
   seal unverified inputs.
5. Measure bounded verifier throughput and memory on target Core hardware.
   Compare native verdicts against the agreed verifier on matching fixtures,
   then qualify the paired public-target settlement path independently.

## Existing source precedents

* [BTCC branch-local preseal and its hold](https://github.com/syscoin/syscoin/blob/6ee9380a14d495fe3638a35995c162d315ff3c90/src/validation.cpp#L2407-L2438).
* [Historical ChainLock selection waits for base catch-up](https://github.com/syscoin/syscoin/blob/6ee9380a14d495fe3638a35995c162d315ff3c90/src/llmq/quorums_chainlocks.cpp#L9112-L9175).
* [Paired replay reconstructs existing PoDA commitments](https://github.com/syscoin/syscoin/blob/6ee9380a14d495fe3638a35995c162d315ff3c90/src/validation.cpp#L4891-L4936).
* [Paired connect, flush, and startup protocol](../nevm-zmq.md).
