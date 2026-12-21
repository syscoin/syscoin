# SHA-256 SHRINCS for Sentry operators

The operator and scheduled signer use separate keys. The operator credential
is a 48-byte seed. The ChainLock tree uses an independent 32-byte master.
Keep one active signer. By default preserve its current voting journal across
restarts. Hosts can opt into [off-host height reservations](#hosted-signing-with-an-off-host-height-reservation)
before first use.

## Wire assignments

| Record | Version | Profile or purpose | Encoded bytes |
|---|---|---|---:|
| Global operator | 2 | 1, stateless SHA-256 SHRINCS | 140 |
| Scheduled commitment | 1 | 2, balanced depth-8 epoch key | 80 |
| Operator registration with a legacy owner during preparation | 3 | Initial | 6,049 |
| Operator registration with a SHRINCS owner | 3 | Initial or recovery | Up to 11,882 |
| Operator rotation | 3 | Incumbent authorization and candidate possession | Up to 17,659 |
| MNAUTH | 2 | Operator | 5,816 |
| Governance | 2 | Operator | 5,851 |
| Proposal funding | 2 | Independent voting delegate | 5,900 |

The global record contains a 48-byte public key. Its little-endian prefix
is `02000100`. The child commitment starts with `01000200eb001000`.
Core checks the version and profile together. Registry snapshots and disk
records use version 2. The [wire vector](../src/test/pq_chainlock_types_tests.cpp)
pins all 140 bytes against the SDK.

The [provider codec](../src/evo/pq_providertx.h) carries one 5,777-byte
operator signature for initial registration or recovery. Rotation adds a
second signature for the new operator. Enrolled owners open the incumbent
commitment and authorize a fresh successor. A key-only rotation preserves
the scheduled root. Replacing the root must respect the generation and
first mutable epoch rules.

## Signing and recovery

The [native signer](../src/native/src/signer.rs) derives the operator key
with HMAC-SHA256 bound to the chain genesis and the operator seed domain.
The caller binds the [operation purpose](../src/llmq/pq_global_auth.cpp)
and authorization digest before signing. Core checks stateless encoding,
the derived public key and the signature. Neither a scheduled signature nor
a compact wallet signature is an operator authorization.

The [scheduled signer](pq-chainlocks.md#33-scheduled-sha-256-shrincs) has
231 ChainLock positions and four payment-audit positions per epoch. A full
share contains a 660-byte signature, a 48-byte epoch key and sixteen 32-byte
siblings. Verify the slot against the authenticated schedule. The global
credential cannot recreate this signing history.

### Default journal recovery

On first signer startup, Core pairs `llmq/pq-signer-journal` with
`pq-signer-journal.id` in the network data directory. An intact older
journal keeps its votes and reservations. The ID is a local random value.
Keep both together during an offline move. After pairing, a missing or
mismatched journal stops signer startup. A non-signing node can still sync.

If startup fails, stop all copies of the signer and preserve both paths.
If storage was temporarily unavailable, restore access to the intact,
current pair. For non-signing sync, omit both `masternodeoperatorseed` and
`masternodechainlockseed` from the configuration and command line.

If the latest vote history is lost or uncertain, retire the affected
scheduled keys. Use a fresh independent ChainLock master seed and commit
its replacement child root through the authorized operator rotation or
owner recovery path. Respect the first mutable epoch. A global operator
key change alone can leave the old root active. Provision a fresh data
directory for the replacement signer, sync it without signing and verify
the new commitment is effective before enabling that signer. Leave the
old signer offline. Never clear the marker or journal to resume voting.

The ID stays the same across votes. It cannot detect
a stale copy of the same journal, a cloned or rolled-back data directory,
or loss of both records. Before the first successful pairing Core has no
independent record of previous use. Keep one active signer.

## Hosted signing with an off-host height reservation

A hosting provider can keep both seeds and replace a failed server without
asking the owner for a new signature **if the provider reserved every signing
height from first use**. The local journal still records each vote. The
provider needs one durable high-water mark per signing identity instead of a
synchronous copy of each journal write. This setting changes local signing
policy only. It does not rotate keys, activate a fork or send a transaction.

1. Choose `pqsignerreservations=1` in every signer configuration **before the
   first vote**, including every replacement image. Do not switch an existing
   journal between modes. Core rejects a mode mismatch. A blank machine
   cannot infer prior use from two seeds. A provider must never provision
   those seeds to a fresh signer without this setting.
2. Store `reservedThroughHeight` with the protected key record, network
   genesis and registration. Initialize to zero only for a never-used
   identity. Never share a key across registrations or reset its ceiling on
   a network reorganization, snapshot restore or failover. Use a single
   serializable writer or a strong database compare-and-swap. Acknowledged
   writes must survive failover. If you promote a standby, it must already
   contain every ceiling released to a signer. A periodic backup alone
   cannot establish this. Stop issuing grants if you cannot verify the
   standby is current.
3. Fence the old host and its reservation issuer. Expose the following RPCs
   only to trusted operator infrastructure. Core cannot authenticate the
   provider's database or prevent another server from using a copied seed.
   Once the active registration is available, read
   `syscoin-cli getpqsignerreservation`. Check `genesis` and `protxhash` against
   the expected identity. Bind the request to the returned `session`.
4. Under the provider lock, read the durable ceiling as `previous`. If the
   local ceiling is higher, stop and reconcile. For a new session, choose
   `through` above both `previous` and the synchronized tip. A 30-block
   window is an example. For the same session, extend before exhaustion
   using the current ceiling as `previous`. Commit `through` durably **before**
   sending the grant. Then run
   `syscoin-cli setpqsignerreservation "$session" "$genesis" "$protxhash" "$previous" "$through"`.
   The RPC does not sign a message or take seeds.
5. Read the session and bounds back. If delivery is uncertain, keep the
   committed ceiling. If the same session still has the old bounds, retry
   the same grant. If the session changed, start a fresh reservation above
   the entire committed range. Never transfer an old session's grant.
   Keep the grant history monotone even if a request times out.

For example, if the provider committed 3,000,000 and the host died at
2,999,870, a replacement granted 3,000,001 through 3,000,030 can synchronize
immediately. It skips every earlier target, even if the old host never used
the last 130 heights. It can vote at the first eligible scheduled target
inside the new range after ordinary startup, ancestry, execution and
quorum checks. An extension during that session preserves its original
lower bound. A restart always creates a new session, including when the
original journal survived.

Monitor both bounds with `getpqsignerreservation`. Equal bounds mean no
grant. Compare the next scheduled target to the upper bound even if
`masternode_status` shows `GRANTED`. When a grant runs out, validation and
sync continue while scheduled signing abstains. A journal failure reports
`JOURNAL_FAILED`, disables scheduled signing for that process and leaves the
node online for validation. Preserve the failed installation. Use a fresh
data directory on the fenced replacement with the two seeds, the managed
setting and the surviving provider record. A first read of zero on a new
machine never overrides the durable provider record.

For a fleet restart, provide several independent peers. Many cold hosts
sharing one network address and a single source can reach the block tip
while governance or certificate downloads are still queued. Check
`getblockchaininfo` for initial download, `mnsync status` for sync,
the paired NEVM tip, and the session and bounds on every host. A
`READY` service state alone does not establish signing eligibility.

If the ceiling is lost, could have rolled back, or does not cover the entire
signing history, follow the fresh-root procedure above. Waiting for a later
epoch or reading the latest ChainLock cannot establish which votes were
issued. `protx_update_service` only updates service information.

## Qualification

Run the native signer vectors, the Core wire and domain tests, and
`rpc_masternode.py` with live peer authentication. Check rotation, revocation,
restart, rollback and scheduled recovery with the same build. Match the SDK
and wallet against the same network, record prefix and signing bytes.
Independent review of the pinned construction and its bounded use remains
a release requirement.
