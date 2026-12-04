# NEVM connect results

Core uses the trusted NEVM engine's request/reply endpoint configured by
`-zmqpubnevm`. This is separate from the public block and transaction PUB
notifications described in [zmq.md](zmq.md).

Before every connect, Core sends the serialized string `connect-pair-v1` on
`nevmcomms` and requires the same string back on that topic. The check runs
on every request because the engine can restart between two blocks.

The `nevmconnectpair` request begins with the expected child execution number
(8 bytes, little endian) and the parent's Syscoin hash (32 bytes in Core
serialization order). The existing connect payload follows unchanged. For
Syscoin height `H` and NEVM start height `A`, the execution number is
`H - A + 1`. Execution block one uses a zero parent Syscoin hash. Later blocks
use the Syscoin header's previous-block hash. Geth checks the parent pair
against its applied or buffered head before accepting the child. A stale
engine returns an operational error and Core can replay the missing prefix.

Geth replies on `nevmconnectpair`. The second frame contains its result.

| Response | Meaning |
| --- | --- |
| `connected` | The engine accepted this request. During buffered sync this may only queue it; use `flush` and `nevmblockinfo` to verify the applied pair. |
| `invalid:<nevm-hash>:<sys-hash>` | A positively classified consensus failure for the indicated pair. |
| `payload-invalid:<nevm-hash>:<sys-hash>:<fingerprint>` | A rejected payload representation bound to the pair and exact supplied bytes; authorizes payload recovery, not block invalidation. |
| `error:<diagnostic>` | An operational or unclassified failure. The diagnostic is for logging, not classification. |

Both hashes use Core's 64-character lowercase `uint256::GetHex()` display
order, which reverses their 32 serialized bytes. This applies to the NEVM
hash too; it is not Geth's usual `common.Hash.Hex()` order. No prefixes,
suffixes, or extra fields are allowed in an `invalid` response.

An entire `invalid` response matching both requested hashes establishes
invalidity of that candidate. Buffered insertion may fail on an earlier pair,
so Geth reports the pair at the failing insertion index. Core handles that
ancestor separately as described below; the current request is not marked
independently invalid. Malformed results, unbound identities, legacy error
text and unknown results remain operational errors.

For `nevmcomms` with the serialized string `flush`, the second response frame
is `flushed`, the same `invalid` or `payload-invalid` token, or
`flush-failed: <diagnostic>`. Only the complete canonical token carries a
rejected pair; diagnostic text is never parsed as a validation verdict.

At the end of IBD, Core sends `startnetwork-v1:<count>:<sys-hash>` for its
published active tip. Before NEVM activation the pair is zero with a null hash.
Geth drains the last batch, checks its executed pair, switches subsequent
connects to immediate import and echoes the command. Peer discovery can start
asynchronously. A failed drain uses the same error replies as `flush`. Core
reconciles the selected chain and retries the handoff after a failed or lost
reply. This handshake requires the companion Sysgeth update.

A successful `nevmblock` template request retains its two-frame reply:
`nevmblock` and the binary template. A failed request returns exactly three
frames: `nevmblock`, `error`, and either a canonical `invalid` /
`payload-invalid` token or `template-failed: <diagnostic>`. Template creation
flushes buffered imports first. Core checks the resulting execution number and
Syscoin hash against its selected parent before issuing the template. A
mismatch schedules prefix recovery. A rejected pair can belong to an earlier
accepted Core block. Geth reports that error without terminating or assembling
a template. Core gates fresh and cached work and retains the classified verdict
for its recovery scheduler, outside the mining locks. Operational failures
trigger ordinary prefix recovery; payload repair and consensus invalidation
retain their existing distinct checks.

Geth classifies errors at their validation origin. Storage and local execution
read failures take precedence over computed validation mismatches. Mutable
payload failures do not establish invalidity of a committed block hash.

## Rejected payload recovery

The fingerprint is a single SHA256 over the ASCII string
`syscoin-nevm-payload-v1` followed by one NUL byte, then the raw 32-byte NEVM
hash, transaction root, receipt root, Syscoin hash, and the exact NEVM payload
without its CompactSize length. The fingerprint in the response uses the same
reversed display order as the two hashes. Core accepts only the complete
canonical token and matches it to the stored commitment and payload.

Before checking a replacement, Core negotiates the serialized string
`payload-v1` on `nevmcomms`. Exactly two response frames, `nevmcomms` and
`payload-v1`, establish support. It then sends `nevmvalidate` with the existing
connect envelope: committed header, payload, Syscoin hash, empty version-hash
vector, default masternode diff, and zero BTC cursor. Exactly two reply frames
are required: `nevmvalidate` and `payload-valid`, a canonical `payload-invalid`
token, or an error diagnostic. Send and receive timeouts are five seconds.
This check decodes the payload and verifies its header and body commitments;
it does not import, execute, buffer, or pair the block.

Core persists a repair obligation before requesting replacement bytes from one
designated peer. Only that payload is substituted into the existing stored
Syscoin block. The configured engine must approve it before Core appends the
replacement, durably publishes its disk positions, and replays the missing
NEVM prefix. Transactions, AuxPoW, validity, chain work and undo are preserved.
The obligation remains until replay completes. Restart verifies the stored
representation, including a crash after disk replacement; reindex checks
differing payload duplicates before choosing the surviving record. Recovery
requires a compatible engine with `payload-v1` support, including these restart
and reindex cases.

Healthy new imports add no payload fingerprint, parser or body-validation
pass. Pending rejection handling uses index metadata to stop repeated
activation of the same branch before block reads or engine calls. Persistence
retries and peer requests are rate limited; an authenticated rejection can
still incur a recovery flush and replacement validation. Undrained retired
requests close their connection so a fresh connection can retry without
confusing late responses. A valid branch that supersedes the rejected branch
clears its obsolete repair obligation.

When best-chain selection, administrative invalidation or ChainLock enforcement
removes an active suffix during pending payload repair, Core first flushes
Geth and binds its fresh applied endpoint to the active Core ancestry.
Only blocks above that endpoint omit external
disconnects; blocks Geth applied still receive ordinary exact-pair disconnects.
An unavailable, inconsistent or different-branch endpoint stops the switch
before undo. This reuses normal local rollback, including durable root and
coins updates, and preserves finality and activation-handoff checks. The
repair marker itself never authorizes skipping a disconnect.

## Live recovery

After an operational connect failure, Core flushes Geth's remaining buffer
and queries `nevmblockinfo` for its applied count and paired Syscoin hash.
The reported pair must match an ancestor of the pending block, or that exact
pending block if its successful reply was lost. A different branch or an
unexpected ahead pair stops recovery with an operational error.

A recovery flush can also reject the pending request whose reply was lost.
If both rejected hashes match that request, Core uses its normal current-block
verdict handling without retrying it or unwinding its valid parent.

Core resends only the missing, already-connected predecessors. It reconstructs
their historical NEVM payload, PoDA version hashes and masternode address
diffs without reconnecting Core's coins or republishing its local caches.
Existing BTC receipt authorization still applies. Each batch of at most 64
blocks is flushed and checked against its exact expected applied pair before
proceeding. Core then retries the pending block once. A rejection of a
predecessor does not independently mark the pending block consensus-invalid.

This recovery also runs after replacing an unavailable managed Geth process.
Template checks, startup coins recovery and authenticated deferred BTCC replay
retain their own behavior. An unsupported connect protocol requires a compatible
engine, and a matching consensus-invalid result is not retried. Missing replay
inputs or another engine failure leave the candidate retryable. During ordinary
sync the five-second recovery worker can resume a pending block before PQ
participation is enabled, even if no further peer block arrives. Engine loss
first encountered during a normal reorg disconnect follows the disconnect
error path.

Before issuing fresh or cached mining work after unresolved ordinary prefix
recovery, Core requires a flushed applied count/hash matching the active Core
tip. A buffered connect acknowledgement, networking
acknowledgement or template response cannot clear this obligation. Startup also
classifies a behind engine, including an empty one, so reopening Core does not
bypass the gate. Healthy block connections and template requests add no recovery
probe. The mining gates only check readiness. The private recovery scheduler
retries every five seconds with the chainstate mutex acquired before `cs_main`,
excluding activation and invalidation for the whole replay. Invalidation retains its
applied-endpoint authority across its deliberate `cs_main` releases, so mining
cannot replay blocks that rollback still classifies as unapplied. A failed
operational replay leaves mining unavailable and local coins, roots and mint
markers unchanged. Structured rejections use normal payload repair or
endpoint- and finality-checked invalidation under that same exclusion.
Rollback preflight arms the same guard before flushing, since even a failed
flush can discard the acknowledged buffer. An unavailable or inconsistent
endpoint, or an interrupted transition from a verified behind endpoint, leaves
the guard armed. The recovery scheduler verifies the resulting active prefix
before a later mining request can proceed. Successful block extensions do not
add a preflight or recovery probe.

A saved consensus rejection from template creation remains pending across an
engine-only restart. If Geth reopens at an older checkpoint, Core authenticates
the rejected block's stored commitment and replays only through its parent
before reconciling the rejection. A separate replay result preserves the saved
verdict; an earlier rejection takes priority. Unavailable replay inputs or an
operational failure keep mining gated for retry. Payload rejections retain the
existing payload-repair path.

## Startup status timeout

Ordinary nodes can continue with NEVM offline when managed Geth fails to
start or attach. If Core recorded an unfinished block connection, startup
requires Geth to reconcile it while the recorded parent is still active.
Public Sentries require an NEVM connection.
When an attached Geth reports genesis and Core is ahead, Core replays retained
blocks and waits for the matching execution tip before mining. If Core confirms
that a required block was pruned or an old masternode snapshot is absent,
it asks Geth to confirm its durable genesis tip and empty import buffer. On
a missing acknowledgement, Core drains the import buffer and reads the
executed tip again. If the tip advances, Core validates that pair. If it
stays at genesis, Core makes up to three confirmation attempts in total.
Persistent failure stops startup with a recovery error. On confirmation
a regular node logs the missing height and hash and starts in
Core-only mode for that run. Sentries keep Geth enabled and require execution
on the target branch before signing. Outstanding payload repairs, paired
recovery and authenticated replay obligations also keep Geth enabled.
An already accepted Geth startup pair ahead of Core is different: Core must
recover that exact prefix and obtain a fresh matching engine status before
publishing readiness. Missing headers or blocks do not consume a timeout.
Once Core reaches the prefix, unavailable engine status is bounded by
`-gethstartuptimeout` (default 300 seconds; `0` explicitly waits indefinitely).
Expiry reports a fatal startup error and retains the recovery obligation;
it never marks the prefix invalid or silently switches it to offline mode.
Restore Geth availability and restart to retry recovery.

## Delayed buffered rejection

A consensus `invalid` rejection received during live connect, template creation,
predecessor replay or deferred BTCC replay may identify a block Core previously accepted. Core binds both hashes
to that active block's stored commitment, then flushes and requires Geth's
fresh applied pair to match its exact predecessor. Zero applied blocks require
a zero paired hash and rejection of the first NEVM block. An unknown identity,
different branch, farther-behind endpoint or unavailable status stops the
operation without authorizing invalidation.

Once bound, Core uses its normal invalidation routine to remove the rejected
block and accepted descendants. External disconnect notifications are omitted
only for this verified unapplied suffix; coins, roots, mint authority, local
indexes and mempool cleanup still run. Durable finality and the PQ activation
handoff remain enforced. Core checks completion and persists the result before
selecting another known branch. An interrupted unwind cannot report success.

Deferred replay retains its original marker and does not call its finalizer
after reconciliation, because the original target was not applied. Replacement
selection runs after releasing the replay activation lock.

Successful deferred BTCC or payment-audit replay requires `durable-pair-v1`
for the exact completed endpoint before clearing its marker and releasing
retained replay inputs. This also applies when a retry finds the endpoint
already applied. A failed acknowledgement retains the marker for retry. The
durability request occurs at completion, not after every batch or healthy block.

## Root ownership during rollback

A receipt-deferred suffix can repeat a NEVM hash already carried by the retained
branch. Each published carrier records the previous root tuple in the
roots database. Before undoing that carrier, Core reads this compact undo record;
clean completion restores the previous tuple or erases the key when no previous
owner existed. Routine rollback uses bounded database lookups rather than scanning
ancestry. The coins durability barrier, pending-root masking, and consumed-proof
cleanup ordering still apply.

Undo records reach disk before root publication or disconnect journaling. Startup
recovery applies these records across the divergent suffix and still authenticates
recent discarded and replacement block bodies when reconstructing mint cleanup.
Missing or inconsistent metadata stops recovery with a local error.
Post-NEVM UTXO snapshots cannot supply this ownership history and require normal
block synchronization.

## Interrupted mint rollback

Core keeps the root-disconnect journal until both parent coins and consumed-proof
marker deletions are durable. Startup reconstructs pending mint cleanup from
authenticated discarded block bodies, even when the coins database has already
finished its rollback. It preserves any proof consumed in the recovered
replacement suffix, including mints whose outputs have since been spent. Missing
or inconsistent carrier data stops recovery with a local error. Healthy block
connections require no additional reads or writes for this cleanup.

## Root recovery with pruning

Root ownership and per-carrier undo records remain in the roots database after
block bodies are pruned. Pruning does not retain coinbase transactions or Merkle
proofs. A shallow rollback can restore an older root owner from its undo record
without reading the old owner's block body or scanning back to NEVM activation.
Startup recovery is limited to the divergent suffix. Recent discarded and
replacement bodies remain necessary for consumed-mint cleanup.

Manual and automatic pruning first select files without changing their indexes.
The existing full state flush then persists the auxiliary dependencies and
synchronizes coins before publishing pruning tombstones and unlinking files.
Until that barrier succeeds, the bodies and disk positions needed to recover an
earlier published root tip remain available. This adds a coins sync only when
files are selected for pruning, not on each healthy block connection.

A database from the prior root schema requires a one-time chainstate rebuild to
populate the ownership and undo records. An unpruned node can use
`-reindex-chainstate`. A node that has already pruned the required block history
must use full `-reindex` and redownload that history; `-reindex-chainstate` is
incompatible with prune mode.

## Upgrade order

Upgrade Core before Geth, or stop both and upgrade them together. Updated Core
refuses connects to an engine without `connect-pair-v1`. Older Core may classify
arbitrary engine errors as invalid blocks and cannot safely consume the new
error contract. Keep the pair on compatible versions when downgrading.

With managed `--exitwhensynced`, Core preserves its clean shutdown callback
before classifying a failed connect as an operational error, including a
matching invalid response. It does not persist a failed-block flag on that
shutdown path.

## Managed Geth reindex and key preservation

Core reindex clears the managed Geth chain database at `geth/geth/chaindata`
and its supported legacy location, `geth/chaindata`, relative to the Core
network data directory. Paired NEVM metadata and default ancient storage are
inside that database. Keystore files, modern and legacy node identity keys,
JWT secrets, and other entries outside these database directories stay in
place. Interrupted database removal can be retried without copying or
relocating key files. Custom ancient database locations are not cleared by
this operation and may require an explicit engine rebuild.

Before managed startup or reindex, Core acquires Geth's exclusive instance
lock at `geth/geth/LOCK`. If another process holds it, Core places a fresh
challenge in that instance directory and requests an orderly stop over ZMQ.
A matching Sysgeth acknowledges the challenge and shuts down. Core waits
up to 40 seconds for the lock. If the owner cannot acknowledge the request,
stop that specific process before restarting Core. Core must hold the lock
throughout database removal. A shutdown failure, timeout, or lock error leaves chain data
untouched. Core resets its NEVM request socket before launching the
replacement, so a queued stop cannot reach the new engine. The lock file
is preserved; its presence alone does not block startup.

On a host running several pairs, give each Core its own data directory, P2P
and RPC listeners, and `-zmqpubnevm` endpoint. Configure distinct Sysgeth
peer and enabled RPC listeners using `-gethcommandline`. If both Cores manage
a Bitcoin header node, configure distinct `-btcheaderport` and
`-btcheaderrpcport` values too. During initial attach Core verifies the ZMQ
endpoint against its own Sysgeth instance directory. During ordinary shutdown
Core signals its own child process.

If `keystoretmp` or `nodekeytmp` exists from an older copy/restore attempt,
managed startup and reindex stop before resetting data or launching Geth.
These paths may contain the only complete keys; an existing original may
also be a partial restoration. Establish the authoritative key set and
recover it before resuming. Core does not choose between, merge, or discard
these ambiguous copies automatically.
