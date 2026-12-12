# Core validation of prunable PoDA and proof sidecars

Status: proposed. No runtime changes in this draft.
Scope: UTXO Core validation, historical coverage, and pruning. This does not
change NEVM sync or move verification to a downstream consumer.

## Shared rule, distinct checks

Core owns both checks:

* **PoDA availability:** Core obtains the sidecar and checks that the bytes
  match the publication commitment.
* **zk proof validity:** Core checks those bytes and runs an allowlisted native
  verifier on the full statement declared by the publication.

A well-formed commitment is not a successful check. Ordinary PoDA membership
must never stand in for a proof verdict. Keep existing PoDA transport and
retention for ordinary blobs. Do not add a finality wait on valid live inputs.

## Live path

For an activated publication type, Core parses the commitment from the base
transaction, validates the canonical sidecar bytes, and records the result
against that publication's exact block. Check size, digest, and deterministic
work budgets before expensive proof verification.

A proof-publication claim belongs in non-prunable block data. Its type and
canonical encoding bind the chain and settlement domain, full batch statement,
proof digest, and version. The version selects an immutable consensus profile,
including the verifier key, recursion identity, and statement encoding.
Missing or mismatched transport bytes are retryable auxiliary-data failures.
A canonical, correctly committed proof that the selected verifier rejects
cannot produce a verified receipt. Alternate ordinary blob publication is
a distinct operation, not a fallback proof type.

Core's proof receipt means that a verifier accepted the bound statement. It
does not assert that a downstream contract has accepted or executed a batch.

## Historical path

Track unresolved claims in Core when old bytes are not present during cold
replay. The IBD gate needs the height and hash of the **newest unresolved
publication block** across both types. Derive that marker from retained
block data and durable validation state; do not just clear it if its last
publication is resolved or reorganized away. Distinguish locally checked
claims from claims covered by authenticated finality. A node's clock may
select whether auxiliary bytes are expected on the wire; it does not convert
an unresolved entry into a verified one.

Base blocks and the Sentry registry can advance during catch-up so Core can
authenticate covering finality. That is safe only while unresolved
publication results are not inputs to base or quorum eligibility. If they
are required there, provide authenticated bootstrap coverage or the actual
witnesses rather than authorizing them provisionally. A Sentry must not use
its own replay of unresolved history as authority to attest to it.

When bytes arrive, verify locally. Otherwise, a covering ChainLock can
release an old unresolved prefix only under Core's existing historical
authorization rules and for the exact active ancestry it authenticates.
An older lock can cover only its actual prefix; an unrelated, unverified, or
stale lock cannot regress existing durable coverage or clear later entries.
Persist the checked or covered state before retiring pending records. On
restart and reorg, recompute against the exact selected branch.

## Keep block bodies while they are needed to serve sidecars

Current block serving needs the carrier block body even when the sidecar
payload remains in the separate PoDA database. The existing Geth-durability
fence protects execution replay; it does not express the PoDA serving
obligation. With that transport unchanged, protect carrier block files
until every applicable sidecar for that publication is eligible for
pruning under the durable ChainLock coverage and retention buffer, and
until Core no longer needs the body to resolve or rebuild its pending
history. Local verification alone does not end the duty to serve the bytes.
The two-hour mandatory-data window is not the prune deadline.

Use a Core block-file prune lock from the **oldest** protected carrier
and apply it to automatic and manual pruning. This is separate from the
**newest** unresolved marker used for IBD. Restore the lock at startup before
file selection; update it on active-chain changes and only advance it on
durable evidence that the old floor is no longer needed. Keep existing
engine and index locks independent. A lagging sidecar garbage-collection
pass or republication of the same digest does not by itself extend the
original publication's retention deadline. A long finality stall can
exceed the configured prune budget; report the limiting lock instead of
deleting required data. Supporting independent sidecar retrieval could
later relax the P2P body requirement, but is outside this proposal.

## Core IBD exit

Keep base block catch-up and full IBD separate. A missing historical sidecar
must not stop base and registry replay or disable the scheduler that requests
covering certificates. In full IBD, add the resolved-through-active-tip
condition alongside existing PQ history authentication. Before Core latches
out of IBD, every required activated claim on the selected branch must have
either a durable local check or exact authenticated historical coverage. A
seal may cover the old prefix while Core validates the unfinalized tail from
its actual bytes. No fresh ChainLock is required if Core checked all the
inputs itself.

Do not use the one-way IBD latch as the only authorization check. Receipt
export and signing must also check current branch-bound coverage. If a live
block lacks required sidecar bytes, do not connect it as verified; retry the
auxiliary fetch normally. If restart or branch reconciliation invalidates
the pending or checked view, do not export or sign against that view until
it is reconciled. Keep existing startup and engine checks unchanged.

Core must never expose a pending result as verified. Downstream consumers
only get the checked or historically authenticated result; they neither
verify the sidecar nor choose when Core resolves it. No new NEVM sync latch,
paired transport, or replay path is specified here.

## BTCC precedent and activation

BTCC certificate authentication and replay authority also belong in Core.
The existing preseal path can advance base and registry replay while a
branch-local certificate dependency is pending. Its separate delivery guard
only controls when an authenticated BTC cursor can be forwarded. Reuse the
Core pattern, not the existing BTCC certificate as a source of authority for
different publication checks.

Apply the new rules prospectively at the selected activation boundary. The
native proof profile, publication wire format, and any consumer interface
need matched implementation PRs. This draft changes neither legacy PoDA nor
BTCC. A node cannot independently reverify an old proof once all copies
have been pruned; historical finality coverage is the explicit alternative.

## Qualification before activation

1. Exact Core builds with empty datadirs, available and pruned sidecars, and
   no preloaded current ChainLock. Cover PoDA-only, proof-only, and mixed
   blocks. Base and registry replay can finish, but Core remains in full IBD,
   does not promote pending claims, and does not sign across the boundary.
2. Verify available bytes without waiting for finality. Verify that a genuine
   covering seal releases only its authenticated prefix. Check an older lock,
   sibling branch, later unresolved publication, and concurrent BTCC and
   publication dependencies. Confirm IBD exits from direct verification even
   with no ChainLock, and does not exit after a seal that leaves a gap.
3. Check restart with pending records and after partially resolving them,
   canonical reorg, and persistence before pruning. Test that the durable
   coverage cannot roll backward or attach to a same-height sibling. During
   a finality stall, pressure both manual and automatic block-file pruning
   past a locally verified but still-servable publication. The carrier and
   blob must both remain retrievable, including after restart. Advance the
   coverage past the retention buffer and confirm pruning can resume.
4. Verify exact native verdict agreement on independently generated fixtures;
   exercise size limits, supported profiles, and retryable auxiliary-data
   errors. Measure bounded verification work on target Core hardware.

## Source precedents

* [PoDA digest admission and auxiliary-data window](https://github.com/syscoin/syscoin/blob/6ee9380a14d495fe3638a35995c162d315ff3c90/src/validation.cpp#L6171-L6216).
* [Core records branch-local BTCC preseal dependencies](https://github.com/syscoin/syscoin/blob/6ee9380a14d495fe3638a35995c162d315ff3c90/src/validation.cpp#L2407-L2438).
* [Historical finality selection waits for base catch-up](https://github.com/syscoin/syscoin/blob/6ee9380a14d495fe3638a35995c162d315ff3c90/src/llmq/quorums_chainlocks.cpp#L9112-L9175).
* [Separate BTC cursor delivery checks](https://github.com/syscoin/syscoin/blob/6ee9380a14d495fe3638a35995c162d315ff3c90/src/validation.cpp#L4628-L4652).
* [Core's separate base and full IBD conditions](https://github.com/syscoin/syscoin/blob/6ee9380a14d495fe3638a35995c162d315ff3c90/src/validation.cpp#L3344-L3398).
* [P2P block serving requires the body](https://github.com/syscoin/syscoin/blob/6ee9380a14d495fe3638a35995c162d315ff3c90/src/net_processing.cpp#L5789-L5821).
* [Both block-prune paths honor Core's prune locks](https://github.com/syscoin/syscoin/blob/6ee9380a14d495fe3638a35995c162d315ff3c90/src/validation.cpp#L7316-L7344).
* [BTCC's separate block-file retention precedent](https://github.com/syscoin/syscoin/blob/6ee9380a14d495fe3638a35995c162d315ff3c90/src/llmq/quorums_chainlocks.cpp#L7132-L7159).
