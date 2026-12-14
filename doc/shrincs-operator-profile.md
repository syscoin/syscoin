# SHA-256 SHRINCS for Sentry operators

The operator and scheduled signer use separate keys. The operator credential
is a 48-byte seed. The ChainLock tree uses an independent 32-byte master.
Keep one active signer and preserve the voting journal across restarts.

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

If the journal is stale or missing, retire the affected voting key and
commit a fresh root before signing again. A copied or rolled-back datadir
cannot establish which slots have already been consumed. Keep the old
journal for diagnosis. Never restore eligibility by clearing it.

## Qualification

Run the native signer vectors, the Core wire and domain tests, and
`rpc_masternode.py` with live peer authentication. Check rotation, revocation,
restart, rollback and scheduled recovery with the same build. Match the SDK
and wallet against the same network, record prefix and signing bytes.
Independent review of the pinned construction and its bounded use remains
a release requirement.
