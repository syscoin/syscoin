# Post-quantum ChainLocks: consensus and migration design

Status: design specification; disabled pending the complete required test matrix
and independent security review

This document specifies the intended replacement for Syscoin's BLS/DKG
ChainLock stack. It is implementation guidance for the consensus, wire, state,
and migration work. It does not claim that the scheduled SHA-256 SHRINCS child
signature profile is standardized, audited, or ready for mainnet.

The final activated implementation has no BLS cryptography and no DKG. It keeps
only byte-exact, non-cryptographic legacy decoders needed to replay blocks below
the configured activation height `A`. `A` is a rule boundary, not a block-hash
or reconstructed-state checkpoint.

## 1. Decisions and non-goals

The design fixes the following decisions:

- Existing masternodes may migrate ECDSA owner authority to a SHA-256
  SHRINCS owner at preparation. After activation, active Sentry duties need
  an enrolled owner. Rewards also require a voting delegate and a qualified
  operator root. The delegate controls proposal funding votes.
- The long-lived operator key uses stateless SHA-256 SHRINCS. The key is
  independent of the scheduled signing seed and all wallet roles.
- The global key authenticates long-lived operator duties, direct MNAUTH, and
  one fixed-depth Merkle commitment to automatically derived short-lived
  ChainLock keys.
- Each member has a distinct **scheduled SHA-256 SHRINCS** child key for each
  quorum epoch. The child profile has an explicit protocol-assigned leaf for
  every authorized signing purpose and is never used for MNAUTH, provider
  updates, governance, or another epoch.
- Quorums are selected deterministically from chain state. There is no shared
  secret, contribution phase, complaint phase, justification phase,
  verification vector, threshold-key recovery, or mined DKG commitment.
- A final ChainLock contains raw signatures: exactly 267 member signatures from
  each of exactly three of the four active quorums.
- Full nodes announce final ChainLocks with `CLANN` and request a specific
  witness with `GETCLDATA`. A collector can request just its missing signatures. No DA service, SNARK, Flock proof, or unbounded historical signature archive is
  part of the security model.
- ChainLocks continue to target one absolute eligible height every five blocks.
  A syncing node does not download every historical ChainLock. After old
  authorization edges are pruned, it needs the exact receipt-selected base
  certificate described in Section 7.4, followed by ordinary verification of
  any newer finality certificate. The latest certificate alone does not prove
  its missing roster-authorization history.
- Bitcoin checkpoint acceptance is a cursor in the ChainLock transcript. A
  ChainLock may keep the previous cursor (a null advance), so a missing bound
  candidate does not halt Syscoin finality.
- A scheduled candidate can reach NEVM only through its fixed `H + 10`
  on-chain receipt. Live admission verifies the receipt's exact `KEEP` or
  `ADVANCE` CLSIG; only `ADVANCE` forwards a new Bitcoin hash to NEVM.
  Historical sync uses the configured receipt baseline and the explicit
  PoW-backed historical boundary below, or the existing exact marker-bound
  verification path, instead of retaining every old full certificate.
- A payment-audit certificate is required while its receipt is live, but it is
  not a permanent historical dependency. `PaymentAuditReceipt` commits the
  classified 400-member bitmap on chain; historical IBD may replay that compact
  prefix provisionally, then cover it with a normally verified CLSIG or the
  explicitly trusted PoW-history endpoint below. This historical coverage is
  distinct from individually verifying the omitted audit certificates.
- The first PQ-only block is selected by height `A`. Below it, opaque legacy
  replay follows the ordinary valid-most-work chain. At and above it, legacy
  authority is retired and PQ roots are required. Before the first durable PQ
  certificate, the active PoW branch supplies the block at `A-1`; the first
  fully verified certificate binds that branch through signed ancestry. The
  independently updateable exact receipt assumption `R` authenticates only
  compact BTCC receipt history.

The design does not attempt to:

- make ECDSA-protected coins or collateral post-quantum, or automatically
  migrate existing owners without their authorization;
- provide encrypted or channel-bound transport through MNAUTH;
- prove historical Bitcoin best-chain membership from AuxPoW alone;
- make the scheduled child profile production-ready by specification fiat; or
- preserve any post-activation BLS/DKG RPC or P2P compatibility.

## 2. Consensus constants

The current quorum geometry remains the starting point:

| Constant | Proposed value | Meaning |
| --- | ---: | --- |
| `PQ_QUORUM_SIZE` | 400 | Ordered roster slots per epoch |
| `PQ_QUORUM_MIN_VALID` | 300 | Minimum valid child roots in a selected recovery roster; a normal roster requires all 400 |
| `PQ_QUORUM_THRESHOLD` | 267 | Required signatures in one quorum (`2f+1`, `f=133`) |
| `PQ_ACTIVE_QUORUMS` | 4 | Consecutive active epochs |
| `PQ_REQUIRED_QUORUMS` | 3 | Quorums required in a final CLSIG |
| `PQ_EPOCH_BLOCKS` | 288 | Blocks between quorum epochs |
| `PQ_CL_PERIOD` | 5 | Absolute eligible ChainLock-height cadence |
| `PQ_CL_SIGN_LAG` | 5 | Local generation delay; not part of certificate validity |
| `SCHEDULED_TREE_HEIGHT` | 8 | Depth of the balanced SHRINCS key for one Sentry and epoch |
| `SCHEDULED_TREE_LEAF_COUNT` | 256 | Complete physical leaf domain |
| `SCHEDULED_CHAINLOCK_LEAF_COUNT` | 231 | Leaves 0 through 230 reserved for ordinary ChainLocks |
| `SCHEDULED_PAYMENT_AUDIT_LEAF_BASE` | 231 | First of four payment-audit leaves |
| `SCHEDULED_PAYMENT_AUDIT_LEAF_COUNT` | 4 | Leaves 231 through 234 reserved for audits |
| `SCHEDULED_USAGE_CAP` | 235 | Exact authorized leaf domain; leaves 235 through 255 are invalid |
| `CHILD_KEY_TREE_DEPTH` | 16 | One commitment covers 65,536 consecutive epochs |
| `CHILD_KEY_TREE_MAX_GENERATION` | 16 | One initial root plus at most 15 exceptional replacements per operator |
| `CHILD_KEY_PROOF_SIZE` | 560 bytes | 48-byte epoch public key plus sixteen 32-byte siblings in the signer-side authorization proof |
| `MAX_PQ_CLSIG_BYTES` | 4,000,000 | Hard wire and allocation limit, including framing |

The deployment-specific epoch origin is `PQ_EPOCH_ORIGIN`. For height `h`:

```text
epoch(h) = floor((h - PQ_EPOCH_ORIGIN) / PQ_EPOCH_BLOCKS)
base(e)  = PQ_EPOCH_ORIGIN + e * PQ_EPOCH_BLOCKS
```

An epoch is a fixed time interval. It advances even if too few members publish
keys or sign. A failed epoch is not extended and an older quorum is not kept
alive to preserve liveness. This fixed expiry is required for the child-key
leaf schedule.

`PQ_EPOCH_ORIGIN` should be aligned to both the 288-block rotation and the
five-block ChainLock cadence. Their least common multiple is 1,440 blocks.

Key-registry deployment is fail-closed behind three additional values:
the first tx86 preparation height, the registration-cutoff lag, and the
maximum future epoch horizon. Preparation must be at or above DIP3, strictly
before activation, and strictly before epoch zero's cutoff.
The roster snapshot lag used for deterministic selection is a
different consensus constant and must not be reused as the registration
cutoff.

### 2.1 Scheduled leaf allocation

A quorum remains in a four-quorum active window for at most:

```text
4 * 288 = 1,152 blocks
```

With one eligible absolute height every five blocks, any 1,152-block interval
contains at most:

```text
ceil(1,152 / 5) = 231 eligible heights
```

For an ordinary ChainLock, `EligibleTargetsForEpoch(config, childEpoch)`
defines the child's complete eligible span. The leaf is the zero-based ordinal
of `targetHeight` within that span:

```text
chainLockLeaf = (targetHeight - firstEligibleHeight) / PQ_CL_PERIOD
```

The result must be an exact cadence point in the span and in `0..230`. Thus the
first eligible target uses leaf 0 and the maximum 231st target uses leaf 230.
Signer and verifier derive the slot independently. The encoded compact index
must match that slot exactly.

Payment audits use the four remaining authorized leaves. With the full
payment-audit schedule validated and `sealEpoch = epoch(sealHeight)`:

```text
paymentAuditLeaf = 231 + (sealEpoch - childEpoch)
```

Only the four active child epochs at the exact audit seal are accepted, so the
result is exactly 231 through 234. Leaves 235 through 255 are always invalid.
There is no runtime usage tally: protocol scheduling assigns a physical leaf,
and the burn-before-sign journal prevents that leaf from being reused.

If a future protocol changes the active lifetime, cadence, or audit purposes,
it must introduce a new child-profile ID and leaf schedule. It must not silently
reuse `CHILD_SHRINCS_V1` with a wider authorized domain.

## 3. Cryptographic key hierarchy

### 3.1 Owner authority and migration

Ownership, delegated voting, and operator authority are distinct roles. Each
has its own signing domain and key record. The
collateral outpoint remains the base masternode identity and retains its
existing spending rules. The legacy voting identifier remains serialized for
historical replay, but is not accepted as proposal funding authority after
activation.

The wallet generates separate collateral, owner and voting keys. All three
addresses use the network's Bech32m encoding of a 32-byte witness-v2 P2MR root.
Each root commits to a role-specific SHA-256 SHRINCS spending leaf at
version `0xc4` and a fixed `OP_RETURN` sibling. After activation of the
typed rules, Core rejects retired `0xc2` leaves. The owner provider
authorization uses suite `0xc6`, independent of the spending leaf version.
The Sentry record's key version counts rotations.
Owner roots are scoped to each sentry. Registering a public root for another
sentry does not reserve it or authorize changes to the original sentry.
Inside the leaf, a network- and role-specific hash hides the SHRINCS
public key until use. A custodian generating the addresses independently
must use a different key for each role. Distinct address strings alone do
not establish that the underlying secrets are independent.

Use a separate address for payments. Spending an output sent to a role
address reveals that role's public key. The wallet requires explicit input
selection to spend such an output.

After PQ preparation activates, use `getnewaddress "" "p2mr"` to receive an
ordinary payment. Unlock an encrypted wallet before generating a P2MR address.
Core derives fresh receive and change keys on separate branches of a dedicated
wallet payment seed. A full `backupwallet` made with that seed can recover
payments to addresses issued later, including transaction change. After
upgrading an existing encrypted wallet, unlock it once and make a new full
backup. First-time wallet encryption starts a fresh payment seed for future
addresses and retains the previous branch for recovery. Back up again after
encryption. Older Core versions cannot open a wallet containing these seed
records. An empty blank-wallet backup predating its first payment seed needs
to be refreshed once that seed exists.

For a payment child, Core computes HMAC-SHA512 under the wallet payment
seed. The message is the ASCII string `SYS_WALLET_SHRINCS_PAYMENT_CHILD_V1`
without a terminator, the serialized genesis hash, a branch byte (0 for
receive or 1 for change) and a little-endian 32-bit index starting at zero.
The first 32 bytes of the result followed by the serialized genesis hash
form the independent 64-byte child master.

The payment key commitment uses the ASCII tag `Syscoin/P2MR/SHRINCS/PaymentKey/v1`
over the serialized genesis hash and public key. The spend signature contexts are
`SYS_P2MR_SHRINCS_PAYMENT_SPEND_V1` for payments and
`SYS_P2MR_SHRINCS_OWNER_SPEND_V1` for owner outputs. Detached Sentry
authorizations retain `SYS_SENTRY_SHRINCS_OWNER_V1`. These strings are exact,
with no terminator. Changing the commitment tag changes the payment address
even for the same key. Regenerate pre-release payment addresses, receive
requests and fixtures before funding them. Signing journals stay with the
original keys across upgrades.

`restorewallet` searches 20 addresses ahead per branch and extends the search
as it finds used addresses. Unlock a restored encrypted wallet to complete
discovery beyond the addresses it already has on file. If you issued a larger
run of unused addresses before the next payment, use `keypoolrefill 0 N` on
the unlocked wallet with a larger lookahead, then `rescanblockchain` from the
first relevant block. Address issuance that never appeared on chain cannot be
reconstructed from an older backup.

Previously generated independent payment keys and keys from `importpqkey`
require a backup containing those keys. `dumppqkey` exports one private key
and a legacy text dump includes the issued keys. Keep a full wallet backup
to preserve the payment seed. Sentry owner, collateral, voting and operator
credentials continue to use their own backup procedures.

Both the sentry reward and operator reward accept P2MR payout addresses.
Use fresh keys reserved for these payouts. Specify a separately funded fee
address when the selected collateral source contains exactly the principal.

To fund collateral before registering, generate a fresh bootstrap owner with
`protx_generate_owner_key`. Give its P2MR address to the cold custodian, who
calls `protx_generate_collateral_key` with that address. Fund the returned
collateral address and keep the public descriptor with the cold-key backup.
At PQ activation, `protx_register` can reference this confirmed outpoint. The
bootstrap owner signs the exact registration and fee transaction. The sentry
starts with a fresh live owner and the original collateral height. The cold
key holder can withdraw the principal independently of the sentry owner.
Use a separate bootstrap owner and collateral address for each deposit.

To register using an existing payment coin, supply its outpoint in
`fundingOutpoints` to `protx_register_fund`, together with a fresh cold
collateral address. The transaction spends the payment coin and creates
the collateral. Its collateral age starts in the registration block. For
any new P2MR collateral funded by this RPC, supply the cold wallet's
`key_commitment`, or use an unbound cold address generated in the funding
wallet. After activation, Core verifies that commitment against the new output.
The wallet requires P2MR collateral for new SHRINCS owner registrations.
Existing sentries can roll their collateral over and retain seniority.

For an explicitly selected P2MR input, `send` and `walletprocesspsbt` use
`SIGHASH_DEFAULT` and commit to every prevout. The wallet obtains the full
previous transaction for an owner input from wallet history or the offline
signing package. With `finalize=false`, the signer saves a BIP174 proprietary
input record with identifier `syscoin`, subtype 1 and no key data. Its value
concatenates the signature, 48-byte public key, policy leaf and 33-byte
control block. The signature header determines its length. Core checks the
remaining leaf length, reconstructs the witness and verifies it against the
P2MR root, transaction and prevouts before finalization. An unsigned PSBT
exposes no new key.

At preparation height `P`, an existing sentry can enroll its P2MR owner address
using its current ECDSA owner authorization. At activation `A`, the authorized
registration transaction installs the new sentry's owner and voting roots.
An existing sentry that reaches activation without a PQ owner keeps its collateral,
registration and seniority. Its ECDSA owner can confirm one registrar transaction
to install the first PQ owner. This transaction preserves payout and existing delegation
and may enroll a missing voter or roll collateral under its separate spending rule.
The security of that first owner selection depends on the existing ECDSA owner key.
Once it confirms, the old ECDSA key has no sentry management authority on that branch.
Operator registration, rotation, service, revocation, readiness, MNAUTH and governance
require confirmed PQ ownership from activation. Rewards also require a voting delegate
and an eligible operator. Quorum selection uses the owner enrollment at its frozen
snapshot, so a late migrant enters a later eligible roster.

```text
protx_generate_owner_key
protx_generate_voting_key
protx_update_owner "proTxHash" "ownerAddress" "feeSourceAddress" "votingAddress"
```

Core builds the SHA-256 SHRINCS signer and native verifier in a single Rust
library. A descriptor wallet with SQLite can exercise Sentry owners on regtest.
Use the ordinary PQ registry preparation profile
(`-pqpreparationheight`, epoch, cutoff and horizon settings). The payment and
Sentry-owner SHRINCS suites are available starting at preparation `P`, once
SegWit and DIP3 are active. Existing operators can opt in during preparation
without waiting for `A`. The existing mandatory PQ provider/finality
boundary `A` is unchanged.

`protx_capabilities.shrincsOwnerActive` and
`getblockchaininfo.p2mr.{shrincsPaymentActive,shrincsOwnerActive}` describe the
next block. Use a fresh datadir or `-reindex` when changing the effective
preparation boundary or when a previously pinned experimental profile differs.
No public preparation or activation heights are assigned by this change.

`protx_generate_owner_key "shrincs-sha256"` returns the P2MR owner
address. The bare address is sufficient. The wallet also accepts the
`shrincs-sha256:` prefix on provider owner arguments.
`protx_info` reports the active suite in `state.pqOwnerSuite`. The provider
payload uses suite byte `0xc6`. Spending the corresponding owner output opens
a witness-v2 tree with an `OP_1` owner leaf at version `0xc4`.

A new Core owner has one short-signature reservation, shared by provider
authorization and spending. SQLite wallets with normal sync consume it in a
separate local journal before signing. Reopening the same wallet can use an
unused reservation. `restorewallet` gives the restored wallet a different
binding, and importing or exporting that master with `importpqkey` or
`dumppqkey` discards its local reservation. The restored signing key and any key without a
remaining local grant use stateless signatures. A wallet that creates a
fresh successor with a new nonce can reserve one compact slot for that
successor. The owner's old backup does not grant that slot to another
wallet. An abandoned attempt still consumes its slot. Never duplicate a
live signer or restore an earlier copy of its signing journal.
A `syspqkey2:` record contains the private owner master and its chain binding.
Use `importpqkey` on the same network to recover the active successor from the
chain. Keep the backup private and use an independently funded fee address.

Every action by an enrolled owner supplies the leaf version and the current
public key. Nodes reconstruct the owner P2MR root for that leaf, compare it
with the parent record, and use the shared P2MR signature verifier to check
the action, the sentry, the current version and the successor commitment. The
same state transition installs the successor and increments the owner version.
This applies to registrar updates, collateral rollover, and installation,
recovery or rotation of the global operator key and its child root. Routine
operator services and individual ChainLock shares use the operator's keys.

An empty successor argument on an enrolled owner's registrar update selects
the wallet's next derived commitment. To transfer control, the current owner
can explicitly authorize a fresh commitment supplied by the recipient. An
incorrect supplied commitment can leave the sentry without a usable owner
credential. The registrar signs the full action and the selected successor.
An empty voting argument preserves the registered delegate. Before activation
a registrar migration preserves the legacy provider metadata and payout and
can enroll a missing voting commitment.

Back up the owner master when it is generated. Its initial signer and subsequent
signers use separate derivation domains. Each automatic approval draws a fresh
32-byte random nonce. The owner signs it with the successor commitment. Consensus
stores it with the sentry's owner version. A restored wallet derives the current
signer from its master, the sentry identity, the active version and that nonce.
Importing a portable owner master checks its derived commitments against the
active sentry records and saves matching associations for locked-wallet queries.
Signing again from the same parent after a rollback selects a different successor,
including when the only backup predates the orphaned approval. An explicit transfer
uses a zero nonce and the receiving owner's independent backup. A public approval reveals the serving
key even when the transaction has yet to confirm. Rollback restores the previous
on-chain authority and version. A previously signed approval remains replayable
when its inputs, owner and other validity conditions are restored. Replaying those
exact bytes reinstalls the original successor. A rollback cannot make a previously revealed key secret
again. Deliberate reuse of a previously disclosed credential loses the hiding
property. A funding vote likewise reveals the delegated key, which remains valid
until its owner changes or revokes the delegation.

From preparation onward the PQ registrar can also spend the existing collateral
and create its full replacement in the same transaction. The current owner
authorizes the input set, output index and network-specific cold key commitment.
The previous collateral spending policy independently authorizes the input.
The replacement uses a dedicated P2MR key. Consensus preserves the proTxHash,
internal ID, registration and collateral ages, and PoSe state. An ordinary
withdrawal of the replacement output removes the sentry, including a withdrawal
later in the same block. The owner and custodian can roll it again in a later block.
Moving existing P2MR collateral requires separate signatures for the owner
action and the old collateral input. The cold-key signature is always
stateless. The owner authorization can use a compact signature if eligible.
The replacement custodian supplies its collateral address and, for a remote
rollover, the public `key_commitment` from `protx_generate_collateral_key`.
The submitting wallet checks that this value reconstructs the address before signing.

A rollover is the sole service, registrar or revocation update for its sentry
in that block. Later provider updates use the new binding. Governance votes
bind the collateral outpoint. After rollover, recast outstanding votes with
the replacement outpoint. A rollback restores the previous binding.

The wallet encrypts owner secrets with its other private material and preserves
them in `backupwallet`/`restorewallet`. Legacy `dumpwallet`/`importwallet` use a
separate `shrincsownerkey=` record, so importing a voting key does not add a local
owner role. Dumps contain unencrypted secrets and must be kept private. Older
wallet backups and descriptor-only exports do not recover these new keys.

The same wallet RPCs manage owner and voting keys in descriptor and legacy
wallets:

```text
listpqkeys
dumppqkey "address"
importpqkey "syspqkey2:..."
```

`listpqkeys` lists each key's P2MR address, role and algorithm, including collateral.
An owner entry identifies its backed-up master by its initial address. The list includes
generated but unregistered keys and old rotated keys. `associations` describes the current chain's masternode
registrations using that key, with the active address, role and key version. An empty
association list does not mean the secret is missing. This public inventory
works while the wallet is locked and does not reveal private material.

`dumppqkey` exports the selected role in a versioned, checksummed
`syspqkey2:` record. An export for a derived owner address includes the
owner master and the coordinates needed to reproduce that address after
rotation. The master also controls other addresses derived from it. Keep the
entire unencrypted record private. `importpqkey` validates the address
against the master before restoring the key. Importing a
voting-only record does not add a local owner role or import unrelated wallet
keys. Both commands require an encrypted wallet to be unlocked, and importing
private material is unavailable to wallets with private keys disabled or
external signers.

Selective import only changes local key storage. It does not broadcast a
registration, migrate ownership, update a voting delegate, or restore ordinary
coin keys. Use the relevant provider transaction to enroll a new commitment on
chain. Continue using a full wallet backup to preserve all wallet information.
To find payments to retired owner addresses from an original master backup,
unlock the wallet and rescan from before the owner rotations. This requires
access to those blocks. Exporting the specific derived address preserves its
coordinates even when those rotation blocks are unavailable.

In the legacy protocol, `ProRegTx.pubKeyOperator` stored the BLS operator
public key and an owner-signed `ProUpRegTx` could replace it. After the PQ
preparation boundary, both PQ `ProRegTx` and `ProUpRegTx` require that legacy
field to be null. The owner-signed registrar update controls owner migration
and rotation, the PQ voting record, and payout metadata; it cannot rotate
the global PQ operator key. Before activation only the owner-change operation
is available, optionally enrolling the voting key, with the other
historical metadata preserved.
The first tx86 record is the explicit owner-authorized bootstrap, with a
proof-of-possession by the new SHRINCS key. Subsequent tx86 rotation requires the current operator key and, after owner
enrollment, a fresh approval by the current owner. Recovery follows the
separately defined revocation delay.

After a global PQ key is active, ECDSA alone must not be able to replace it.
Otherwise a future attacker that forges the ECDSA authorization could replace
the PQ trust root. Active rotation and revocation require a valid signature
from the currently active global SHRINCS key. Revocation marks it inactive in
the containing block and clears that snapshot's retained child-key material.
Recovery is delayed for one full
four-quorum active window and then requires both the current owner's signature and
a proof of possession by a different new key at exactly the revoked key's
version plus one. It also starts a fresh child-tree generation; owner
authorization alone cannot rotate an active key.

### 3.1.1 Hosted operator registration without shared private keys

The hosting provider holds the global SHRINCS operator secret and the independent
ChainLock seed. The customer retains the owner key and, unless delegated, the
independent proposal voting key. The global operator key is per masternode; it
is not a single shared provider-wide key.

The provider prepares the registration in its funded wallet.

```text
protx_register_operator_prepare "proTxHash" "operatorKey" "chainlockSeed" "feeSourceAddress"
```

The returned object's `request` hex contains the public registration, its
operator proof of possession, and the funded transaction. It contains neither
the operator secret nor the ChainLock seed. The provider sends this request to
the customer, who uses a synced node with their owner wallet:

```text
protx_decode_operator_request "request"
protx_register_operator_sign "request"
```

Before signing, review the decoded masternode identity, network, operator
public key, and child commitment against the provider's intended setup. The
signing RPC returns an authorization signature as hex. It requires the current
owner key but no operator secret, ChainLock seed, or funds in the owner wallet.
During preparation an unmigrated owner can authorize operator registration with ECDSA.
From activation the owner must complete PQ enrollment before signing an operator registration with SHRINCS. The
customer returns only that signature to the provider:

```text
protx_register_operator_submit "request" "signature"
```

The provider seals the complete funded transaction under a separate SHRINCS request
domain. Changing fee outputs, input sequences, locktime, or registration data
invalidates the request before the customer signs it. The request is bound to
the network and is not an arbitrary-message signing interface.

Submission rechecks current owner authority, operator proof, transaction inputs,
and registration eligibility before signing the provider's fee inputs and
broadcasting. `submit=false` returns the completed transaction without
broadcasting. Changed ownership, stale cutoffs, or spent fee inputs require
preparing and signing a new request. Signing is local, while authority takes
effect only after the registration is confirmed on chain. This is a one-time
owner approval of an administrative operation. For a hosted rotation, the provider
uses `protx_rotate_operator_prepare` and the same owner sign and provider submit RPCs.

`protx_register_operator_key` remains the combined convenience RPC when one
wallet process intentionally holds both roles.

### 3.2 Global operator key

The [operator profile](shrincs-operator-profile.md) uses a 48-byte
SHRINCS public key and a 5,777-byte stateless signature. Its registration
publishes the entire public key. Rotation requires the incumbent's
authorization and the replacement's independent proof of possession.
Operator registration, service updates, revocation, governance, readiness
and MNAUTH each bind a purpose code and their own authorization digest.
The scheduled voting tree is independent of the operator credential.

### 3.2.1 Independent proposal funding key

Proposal `FUNDING` votes open a 32-byte commitment to an independent
SHRINCS key held by the owner or their voting delegate. The operator key cannot authorize those
votes. Proposal `VALID`, `DELETE`, and `ENDORSED` votes, and every trigger vote,
remain operator-authorized. The parent object's type determines the signing
role; a trigger's `FUNDING` signal does not select the owner's key.

`protx_generate_voting_key` creates an independent key in the selected wallet
and returns its P2MR voting address. The wallet stores and encrypts the voting
secret with its other private material. Back up the wallet after
key creation; `backupwallet` preserves the full database for `restorewallet`.
An older backup or a descriptor-only export cannot recover the new key.
A wallet containing these records requires a compatible
binary and must not be downgraded to one that ignores PQ key encryption.
Legacy BDB salvage refuses a wallet with PQ voting records without replacing
the original; use a full wallet backup to recover this independent authority.

For legacy wallets, `dumpwallet` also exports these secrets as
`pqvotingkey=<64-byte-master-hex> <32-byte-key-id-hex>` records.
The dump is unencrypted and must be kept private. Restore it with a PQ-capable
`importwallet`; older importers do not recognize these records. Import checks
the complete PQ key batch before adding any keys, preserves existing voting
keys, and encrypts imported secrets when the destination wallet is encrypted.
Both dump and import require an encrypted wallet to be unlocked.

PQ3 registration and registrar payloads carry the raw 32-byte voting P2MR root
in the owner-authorized transcript. The voting argument takes a P2MR address
on the current network. An empty registrar argument preserves the key. After
activation, `revoke` or 64 zeroes explicitly revokes it. Changing or revoking the key
increments its branch-local version and records the activation height. Repeating
the same key is a no-op. Operator service changes, rotation, and revocation do
not erase or replace this independent owner authority.

A funding vote carries leaf version `0xc4` and a 48-byte public key in a
5,900-byte governance v2 authorization. Signer type 1 identifies the
delegate. Core reconstructs the voting P2MR root with the chain genesis,
compares it to the registered root and checks the stateless signature.
A spend from that address and a funding vote use distinct signing domains.
Other governance authorizations use the 5,851-byte operator envelope
with signer type 0.

Funding signatures bind the network, masternode, voting-key version, proposal
vote, and signing block under their own domain. ECDSA funding signatures and
operator-key fallbacks are not accepted after activation. Reconciliation must
restore the applicable signed history after a branch rollback, including an
`A -> B -> A` public-key sequence with distinct key versions.

The DMN record uses an explicit storage discriminator (`-1`), format version
`1` and a one-byte flag indicating whether it carries an owner record. It includes
the voting and owner records in diffs and state commitments. Historical
records with no PQ voting-key history retain their old encoding. The mutable
operator/provider `nVersion` is not the storage discriminator: operator reset
can return it to the legacy value without revoking the voting key.
Inverse-journal version `1` records voting, ownership and collateral changes.

These changes belong to the same scheduled PQ activation. Deploy the upgraded
software before height `A`; it replays legacy blocks below `A` and enforces the
new rules at `A`. Existing pre-journal datadirs require a one-time reindex to
build the inverse history; this journal is not an existing mainnet format.
Existing masternode owners must register their voting key, either
together with ownership during preparation or through a PQ registrar update
after activation. Pre-activation ECDSA funding votes stop counting
at the boundary and must be recast with that key. The wallet signer waits six
blocks after key registration so its signing-block anchor includes the key.

PQ funding signatures protect the voting role independently of ownership. From activation, a funding vote requires a PQ owner enrolled on the signing
branch at the vote's anchor height. Owner rotations preserve the height of first
enrollment. Updating a registered delegate requires authorization by the current PQ owner.

### 3.3 Scheduled SHA-256 SHRINCS

Child profile 2 (`CHILD_SHRINCS_V1`) uses one independent balanced depth-8
SHRINCS key per Sentry and quorum epoch. A depth-16 commitment authenticates
65,536 consecutive epoch public keys. Each signature includes the entire
compact authentication path. Slot indices 0–230 authorize ChainLocks and
231–234 authorize payment audits. The verifier rejects all other indices,
depths and stateless encodings in this role.

The signer and verifier bind the network, frozen commitment, operator and
scheduled slot to the complete purpose-specific application hash. For an
audit this includes the reporter's own observed-members bitmap.

```text
digest = Hash(SYS_PQ_SHRINCS_SCHEDULED_SHARE_V1,
              genesisHash, outerRoot, proTxHash, treeId, generation,
              epoch, uint8(slot), applicationShareHash)
context = SYS_SENTRY_SHRINCS_SCHEDULED_V1
```

The signer checks the epoch key and its outer proof before reserving the
physical slot in the journal. A different outer root changes the digest
without granting another use of that slot. The signer checks each new or
replayed signature against the authenticated key, digest and exact slot.
An audit also requires the recorded seal. A restart can replay only the
original signed statement.

The epoch public key is common to its authorized slots. Its disclosure
does not disclose any other epoch seed. The public key and path may be
reused after authentication under the frozen roster. The inner signature
is always complete. Section 7 describes how to reconstruct the canonical
witness when a peer already knows some or all of the epoch keys.

### 3.4 Separation requirements

Every child secret must be distinct by tree generation and epoch. The global
signature certifies the Merkle root; it does not make a shared quorum key. A
child key must
never sign:

- a different epoch;
- an ineligible ChainLock height;
- two block hashes at the same absolute height;
- MNAUTH or an arbitrary RPC payload;
- a provider/governance transaction; or
- a BTCC-only message outside the ChainLock transcript.

The reference signer imports an independent 32-byte `chainlockSeed`. Consensus
derives `treeId` by hashing `SYS_PQ_CHILD_TREE_ID_V1`, the network genesis
hash, `proTxHash`, tree generation, and first covered epoch. The first 48
bytes from two HMAC-SHA256 blocks seed the epoch key. Domain strings use
their ASCII bytes without a trailing NUL.

```text
treeId = SHA256d(raw("SYS_PQ_CHILD_TREE_ID_V1") || genesisHash ||
                 proTxHash || LE32(generation) || LE32(firstEpoch))
part(tag) = HMAC-SHA256(chainlockSeed,
            raw("SYS_SENTRY_SHRINCS_SCHEDULED_SEED_V1") ||
            genesisHash || treeId || LE32(generation) || LE32(epoch) || uint8(tag))
epochSeed = part(0) || part(1)[0:16]
```

The ChainLock seed is never derived from the global SHRINCS secret, so a key-only
global rotation preserves the current child commitment and cannot strand
frozen quorums. A root rotation requires current-PQ authorization, increments the
generation, uses the exact deterministic `treeId` and a fresh root, and begins
exactly at the first mutable epoch. Owner recovery has the same fresh-root
rules after its delay. Including `proTxHash`, generation, and `firstEpoch` in
the ID separates operator incarnations, successive roots, and rescheduled
roots without retaining an unbounded historical-ID set.
Generation starts at one and is consensus-bounded at 16 for the lifetime of a
`proTxHash`. Thus one depth-16 root may be replaced exceptionally at most 15
times. Key-only global rotations remain valid at generation 16, but another
root-changing rotation or owner recovery does not. An exhausted or revoked
operator must use normal deterministic-masternode replacement.

One root covers `2^16 * 288` blocks, about 89.7 years at the nominal 150-second
block spacing. Across its epochs it has `2^24` physical slots, of which
`2^16 * 235` are authorized. This is finite child-root coverage, not the
signature budget of the reusable SHRINCS operator or voting key. Replace the child
root before its covered epochs end; rotating only the global SHRINCS key does not
extend that coverage.

## 4. Canonical serialization and domains

All integers below are fixed-width little-endian unless stated otherwise.
`uint256` uses Syscoin's existing consensus serialization. Variable-length
collections must have a consensus maximum before allocation. A domain is an
ASCII byte string including the terminating version shown below, followed by
the genesis hash and canonical fields. Implementations must not substitute a
human-readable JSON encoding or a generic concatenation.

The consensus and authorization domains used below include:

```text
SYS_PQ_GLOBAL_REGISTER_V1
SYS_PQ_GLOBAL_OWNER_REGISTER_V1
SYS_PQ_GLOBAL_ROTATE_V1
SYS_PQ_PROVIDER_SERVICE_V1
SYS_PQ_PROVIDER_REVOKE_V1
SYS_PQ_GOV_TRIGGER_V1
SYS_PQ_GOV_VOTE_V1
SYS_PQ_CHILD_TREE_ID_V1
SYS_PQ_SHRINCS_SCHEDULED_SHARE_V1
SYS_PQ_CHILD_TREE_LEAF_V1
SYS_PQ_CHILD_TREE_NODE_V1
SYS_PQ_CHILD_ROOT_LEAF_V1
SYS_PQ_CHAINLOCK_SHARE_V1
SYS_PQ_CHAINLOCK_SHARE_ID_V1
SYS_PQ_CHAINLOCK_LOGICAL_ID_V1
SYS_PQ_CHAINLOCK_WITNESS_ID_V1
SYS_PQ_MNAUTH_V1
SYS_PQ_QUORUM_MODIFIER_V1
SYS_PQ_QUORUM_CONTEXT_V1
SYS_PQ_QUORUM_MEMBER_LEAF_V1
SYS_PQ_QUORUM_MEMBER_PAD_V1
SYS_PQ_QUORUM_MEMBER_NODE_V1
SYS_PQ_QUORUM_CHILD_ABSENT_V1
SYS_PQ_QUORUM_CHILD_PAD_V1
SYS_PQ_QUORUM_CHILD_NODE_V1
SYS_PQ_BTCC_RECEIPT_STATE_V1
SYS_PQ_OPERATOR_KEY_STATE_V1
SYS_PQ_KEY_CONSENSUS_STATE_V1
```

The final implementation must define one helper for each transcript and publish
cross-language test vectors. Domains are independent even when the same global
key is used.

The global record is version 2, profile 1. Its 140 bytes start with
`02000100`. The scheduled child commitment is version 1, profile 2. Its
80 bytes start with `01000200eb001000` in little-endian order. The global
record parser rejects the old version even when the profile number matches.

Start prelaunch tests with fresh operator keys and fresh state. Regenerate
commitments, caches and signing fixtures from the launch build. The earlier
WOTS+ prototype also used child identifier 2, so the identifier alone cannot
distinguish its roots. Never relabel old commitments or reuse a signing key
after resetting its journal.

## 5. On-chain PQ key state

### 5.1 Global key record

The deterministic masternode state gains:

```text
PQGlobalKeyRecord {
    uint16  version;            // record format
    uint16  profile;            // GLOBAL_SHA256_SHRINCS_V1
    uint32  keyVersion;         // monotonic for this proTxHash
    bytes48 publicKey;           // SHA-256 SHRINCS
    ChildKeyTreeCommitment childCommitment;
    uint32  activatedHeight;
}

ChildKeyTreeCommitment {
    uint16  version;             // exactly 1
    uint16  profile;             // CHILD_SHRINCS_V1
    uint16  usageCap;            // exactly 235
    uint16  depth;               // exactly 16
    uint32  generation;          // 1..16, increments on root change
    uint32  firstEpoch;          // first covered absolute epoch
    uint256 treeId;              // H(domain, genesis, proTxHash, generation, firstEpoch)
    uint256 root;                // complete 2^16-leaf Merkle root
}
```

The registration transcript binds:

```text
domain, genesisHash, proTxHash, recordVersion, profile,
keyVersion, publicKey, completeChildCommitment, transactionInputsHash
```

An `INITIAL` transaction uses the owner authority from the previous
deterministic-masternode snapshot. Payload format 3 identifies the owner
authority with a separate byte. Type 0 carries the 65-byte compact ECDSA
owner signature during preparation. Type 1 includes the owner version and
suite, the 48-byte opening, successor suite and commitment, derivation
nonce and a length-prefixed SHRINCS signature. Only rotation adds a second
operator signature for candidate possession. The ECDSA owner signs:

```text
SYS_PQ_GLOBAL_OWNER_REGISTER_V1,
genesisHash,
transactionVersion, payloadVersion, ownerType, operation,
proTxHash,
recordVersion, profile, keyVersion, publicKey, completeChildCommitment,
activatedHeight,
transactionInputsHash
```

The owner signature bytes are excluded from the digest. `INITIAL` requires a
current-owner signature plus the independent new-global-key SHRINCS proof of
possession. The ECDSA owner requires a recoverable compact signature with header 27
through 34. Enrolled owners use the P2MR owner type for both operations. Its
`SYS_PQ_GLOBAL_P2MR_OWNER_REGISTER_V1` digest binds the operation, owner version,
commitment to the supplied opening and next owner commitment. An INITIAL
recovery advances the revoked global version by exactly one. ROTATE also
requires signatures from the current and candidate global keys. During preparation an unenrolled owner may leave rotation to the current operator.
From activation, global registration and rotation require an enrolled PQ owner.

Rotation additionally binds the complete old record and is signed by the old
global key. A key-only rotation preserves the child commitment. A root-changing
rotation must be a generation successor with the exact derived tree ID, a new
root, and the schedule's first mutable epoch. It never changes a root frozen into an
active or already selected quorum.

`protx_rotate_operator_key` therefore preserves the root by default. An
optional replacement 32-byte ChainLock seed performs an exceptional
root-changing rotation; the seed is wiped after the successor commitment is
built and must also replace the sentry's configured ChainLock seed when the new
global key is installed. The RPC refuses another seed-driven root replacement
once generation 16 is active; ordinary key-only rotation remains available.

### 5.2 Fixed-depth child-key commitment

Child-key maintenance needs no per-epoch registry or recurring wallet/controller transaction. One
tx86 registration or recovery authorizes a complete depth-16 Merkle root. A
normal global-key rotation preserves that root unless the current PQ key
explicitly authorizes its generation successor.

For leaf index `i`:

```text
epoch = firstEpoch + i
epochPublicKey = SHRINCS.KeyGen(epochSeed, balanced(8)).publicKey
leaf = Hash(SYS_PQ_CHILD_TREE_LEAF_V1,
            genesisHash, treeId, generation, firstEpoch, depth,
            CHILD_SHRINCS_V1, 235, epoch, epochPublicKey)
```

The complete binary tree has 65,536 leaves and uses a distinct tagged internal
node hash. Registration saves the public tree atomically in the network data
directory so a co-located operator can reuse it. The signer checks the profile,
network, tree ID, generation, epoch range, internal hashes and root before use.
The public tree occupies approximately 4 MiB on disk. Consensus records
the 80-byte outer commitment.
Every sentry derives the same leaf secret and proof automatically from its
independent seed, without a wallet on the sentry and without an external call
per epoch.

Production cache construction is an asynchronous setup task capped at sixteen
workers. The signing and network paths may load an already validated cache but
must never synchronously rebuild it. Cache loading recomputes every internal
layer and the root even if an attacker also rewrote the unkeyed file checksum.
Proof extraction verifies its own result against the committed root before a
one-time signing slot can be burned.

At each registration cutoff, operator state freezes the exact root metadata for
that absolute epoch. The bounded active history retains old root records while
they can still appear in one of the four active rosters. A later key/root
rotation cannot rewrite them. Revocation makes the current operator ineligible
and clears its live frozen records, while an exact earlier branch snapshot
remains independently reconstructible.

The PQ registry stores sorted operator states. A disk checkpoint contains the
full operator set; intermediate blocks contain only changed/removed operators.
Every sparse link binds its parent block hash, previous state
root, schedule revision, and resulting state root. Reorg rollback selects the
immutable parent snapshot. Deterministic tree IDs eliminate historical
namespace storage while the 16-generation per-operator consensus limit bounds
successive root rotations. Root rotation still pays and validates an ordinary
tx86 transaction; there is no periodic key transaction or coordinator. The
separate recovery-readiness declaration below is group-scoped and does not
replace or rebuild this tree.

Every registry snapshot is branch-local and authenticated by its parent link,
block identity, and resulting state root. No one snapshot is elevated into a
release-pinned migration commitment. The registry schema intentionally differs
from the abandoned per-key prototype, so stale databases fail closed instead
of being reinterpreted.

## 6. Deterministic quorum construction

There is no quorum-creation transaction or consensus ceremony.

For epoch `e`:

1. Determine `baseHeight = base(e)` and a fixed roster `snapshotHeight` that
   precedes it by the deployment's snapshot lag. The independently configured
   registration cutoff must be at or before this snapshot (`cutoffLag >=
   snapshotLag`), so every key resolved from the snapshot is already frozen.
   The snapshot must also be at or before the earliest target's signing-boundary
   anchor (`snapshotLag >= signLag`), preventing sibling targets from selecting
   different rosters after their common authority boundary.
2. For normal transitions, derive a non-serialized authorization mask from the
   statement's exact predecessor boundary. For bootstrap epochs zero through three, the
   authorization point is the descriptor's exact epoch-base block; for every
   later epoch it is the exact roster-snapshot block. A slot is authorized only
   when that point is on the predecessor's ancestry. Authorized slots must form
   an oldest-to-newest prefix and at least three slots must be authorized. Thus
   normal operation uses `1111`, while one in-flight rotation uses `0111` and
   still has the unchanged three older rosters needed for a certificate;
   `0011` fails closed. The block at `A-1` is at or after the fourth bootstrap
   base, and configuration checks ensure that every roster active at the first
   eligible target is already authorized by that predecessor height. INITIALIZE
   and RECOVER use their explicit reset authorization policy; a later INITIALIZE
   authorizes its four frozen rosters without requiring their snapshot heights
   to precede `A-1`.
3. Load the deterministic masternode list at the snapshot. Every candidate
   for a normal, initial or recovery roster must already have a PQ owner at the
   selection snapshot. Later enrollment leaves that snapshot intact. After a successful
   PoW refresh, apply the authenticated readiness-admission floor described
   below before scoring candidates; ordinary masternode and key eligibility
   still apply.
4. Use the existing deterministic score ordering with a domain-separated
   modifier that commits the frozen roster snapshot, epoch, canonical BTCPREV
   anchor, and delayed Bitcoin `H+37` hash to select 400 roster slots. The
   miner-influenced epoch-base block hash remains descriptor context but is
   deliberately excluded from the score modifier.
5. For every slot, resolve the child-root metadata already frozen at the
   independent registration cutoff from the exact PQ-registry state at the
   roster snapshot.
6. Mark a slot valid only if the masternode is eligible and has exactly the
   required profile and cap.
7. Commit the ordered roster and keys into a deterministic descriptor.

The descriptor is derived state, not a miner-chosen commitment:

```text
PQQuorumDescriptor {
    uint16  version;
    uint32  epoch;
    int32   baseHeight;
    uint256 baseHash;
    int32   snapshotHeight;
    uint256 snapshotHash;
    uint16  profile;              // CHILD_SHRINCS_V1
    uint16  usageCap;             // 235
    bitset400 validMembers;
    uint256 memberRoot;           // ordered proTxHash leaves
    uint256 childKeyRoot;         // ordered child-root authorization leaves
    uint16  validCount;
}
```

A child-root authorization leaf binds:

```text
epoch, slot, proTxHash, globalKeyVersion,
commitmentVersion, childProfile, usageCap, depth,
generation, firstEpoch, treeId, root
```

`memberRoot` and `childKeyRoot` use separately tagged, fully specified Merkle
constructions. The implementation uses a 512-leaf complete binary tree, fills
unused leaves with a tagged empty-slot hash, hashes leaves and internal nodes
under distinct tags, and binds the tree kind, epoch, and slot in every leaf.
Leaves include the slot index to prevent reordering and duplicate counting.

A normal epoch materializes only when its selected 400 identities all have
usable child roots. Recovery first fixes the selected 400 identities from the
authenticated source universe and then resolves their child roots; unavailable
entries are never replaced or backfilled. A selected recovery roster with fewer
than 300 valid child roots is unusable and cannot contribute to a ChainLock.
For INITIALIZE and RECOVER, slots 1, 2 and 3 must each meet that floor even if
one of them is omitted from this certificate. These are the three retained
quorums that must authorize the next rotation. Slot 0 can fall below 300 only
if the certificate leaves it out. Each voting roster still needs 267 signatures.
No old quorum lifetime is extended. Missing commitments do not recreate DKG
PoSe punishment unless a separate future consensus rule explicitly defines
such punishment.

The four active quorum slots at target height are the four fixed epochs selected
by the consensus epoch function, not "the last four successful quorums." This
property makes lifetime and leaf assignment deterministic.

The first stale four-epoch group gets one grace attempt using the exact source
in the receipted authorization base. Its frozen identity universe is re-scored
for the current epochs, with child keys resolved at the oldest epoch's
registration cutoff. This source may be a normal delayed-Bitcoin source or a
previously accepted PoW-refresh source. A new receipted target resets the
grace calculation. A locally observed certificate or a timer cannot reset it.

Mainnet and Tanenbaum enable rolling recovery with PQ activation at `A`.
Both public fork heights remain unscheduled in this candidate. Setting the
complete PQ deployment profile binds refresh to the same height automatically.
There is no second public switch. Each later stale group uses only its own
`POW_REFRESH` source. For absolute group `q`, the chain fixes

```text
R_q = S_q - readiness_window
S_q = base(4q) - snapshot_lag
F_q = S_q + entropy_delay
G_q = F_q + carrier_delay
A_q = H_q - sign_lag
R_q < S_q < F_q < G_q < A_q < H_q
```

`H_q` is the existing canonical joint ChainLock/BTCC target in epoch `4q+3`.
The whole preparation window starts at or after refresh activation. Explicit
minimum cumulative-work conditions cover `S_q` to `F_q` and `G_q` to `A_q`,
and `G_q` also has a minimum burial depth. Work is measured against the fixed
starting block's target, not merely a count of blocks after a difficulty drop.
The public schedule uses these block counts on both chains.

| Parameter | Blocks |
| --- | ---: |
| Readiness window ending at S | 128 |
| Snapshot lag before the first epoch of the group | 144 |
| S to F | 60 |
| F to G | 60 |
| Minimum depth of G at the authority cutoff | 5 |
| Minimum S to F work, in units of the work at S | 60 |
| Minimum G to the cutoff work, in units of the work at G | 5 |

After NEVM activation the ordinary difficulty interval is 144 blocks. The
epoch origin is a multiple of 1,440 and the group length is 1,152. S therefore
falls on a retarget boundary and F and G are within that same interval.
Tanenbaum's special minimum-difficulty blocks count at their actual work.
If S sets a harder target, even one such block in the next 60 can leave
the group short of the required work. Missing either work floor skips
that group. The next attempt needs fresh readiness and its own work sample.

Operators preparing for a retry should watch the next group's window as soon
as the grace attempt stalls. The reference block follows the previous
group's scheduled target by just 7 to 16 blocks. Pools should merge-mine F and
preserve the G coinbase commitment even outside BTCC candidate heights.
Qualify the miner templates, readiness submissions and operator key horizon
before publishing a fork height. Regtest can override the timing with
`-pqrecoveryrefresh=start:snapshot-lag:entropy-delay:carrier-delay:carrier-depth:snapshot-work:carrier-work:readiness-window`.

Registry and roster configuration validation also require all four recovery
epochs to fit the operator-state lookup window at `S_q`. A long-lived child-key
commitment does not bypass that window. The shared check covers the initial
schedule, its repeating groups, and checked height limits; an incompatible
snapshot lag / registration cutoff / future horizon is rejected before use.

At `S_q`, the universe contains mature, valid identities with an active global
PQ key, all four required child roots, and an explicit tx87 readiness declaration
for `q`. The current global key signs the exact `R_q` ancestor hash, key version,
group, and transaction inputs. Inclusion must be strictly after `R_q` and no
later than `S_q`; later inclusion, key rotation, or a different branch cannot
refresh that declaration. `protx_recovery_ready` renews readiness without
rotating a key/tree or modifying PoSe, payouts, or NEVM service state. Readiness
is an additional eligibility filter, not evidence of honesty or a promise of
future availability. Censorship of honest renewals affects the ready population.

Fund the readiness fee from a wallet address with confirmed spendable
outputs. Core selects a subset at that address and returns change there.
It excludes registered collateral and will fail if the specified address
cannot cover the fee. `feature_pq_recovery_refresh.py` exercises this
policy with regtest refresh enabled. Its `--fork-timing` variant checks the
public timing and an AuxPoW carrier outside the BTCC cadence.

`G_q` may carry one canonical bounded `pqrw` commitment containing an AuxPoW
proof binding the exact child block `F_q`, validated at `F_q`'s child difficulty.
The coinbase extra push carries the optional NEVM header,
recovery proof, payment-audit receipt, BTCC receipt, then BTCPREV. Each field
starts at the end of its predecessor. The recovery frame has a four-byte
little-endian payload length. Hashes and proof bytes may contain any marker.
This is a merged-work sample over `F_q`, not necessarily its accepted
BTCPREV/Nexus wrapper and not an authenticated Bitcoin parent or tip.
The seed binds the domain, genesis, group, `S_q` hash, sorted universe root,
`F_q` hash, and committed parent-work hash. Verifiers never use whichever mutable
AuxPoW wrapper they happened to receive first for `F_q`. The source and beacon
have explicit PoW discriminators and no fabricated Bitcoin cursor. Missing
proofs or insufficient work make this group unavailable; they do not select the
old committee as a fallback or prevent ordinary base-chain mining. Malformed
present commitments fail block validation.

The selected identities and `S_q` child keys stay fixed for the attempt and its
normal drain. Signing-boundary state can only disable a slot; it cannot replace,
reorder, or backfill one. The first normal rotation still requires usable slots
1/2/3, each with at least 300 valid roots. All thresholds, leaf assignments,
operator-wide journal burns, and the durable winner's ancestry floor are
unchanged. A later successful normal source can replace the retained source
only once recovery rosters no longer own it and the new source is usable.

An accepted refresh for group `q` sets the signed
`readiness_group_floor_plus_one` to `q+1` in all four active seeds and the next
normal seed. Zero means no post-refresh admission gate and is required at
initialization. All five seeds and the retained source carry the same floor.
Normal observation, reveal, rotation, and source advancement preserve it even
after every recovery roster has drained; grace recovery also preserves it.
Only a verified later PoW refresh may raise it. The serialized seed commitment
binds this admission policy into roster identity, caches, and persistence,
without changing the ordinary delayed-Bitcoin score modifier.

For a gated normal roster, an eligible operator must have a readiness record
for some group `g >= q`, authenticated by its current global key version at the
normal roster snapshot. The record must name the exact `R_g` ancestor and have
been included in `(R_g, min(S_g, normal_snapshot)]`. Thus the newly selected
normal rosters cannot reintroduce old operators that never declared readiness
for the recovered population. A new normal-source recovery capsule applies the
same gate, so a subsequent grace recovery cannot reopen that population either.

This is persistent admission, not a periodically expiring lease. An unchanged
key does not need a new declaration every group. Newcomers and returning
operators can join with an authenticated declaration in a later valid group's
readiness window; global key rotation or revocation clears the old declaration,
so a replacement key must declare readiness again. Operators should coordinate
key rotations with those scheduled windows. The floor proves neither honesty
nor continuing availability: an admitted operator can still go offline later.

This is work-backed, producer-biasable selection, not unbiased Bitcoin
randomness. A producer can try several valid parent-work samples before
committing `G_q`; burial makes the choice stable but does not remove that earlier
bias. Safety still assumes PoW common-prefix stability, at most 133 Byzantine
members in each selected ready roster, and bounded propagation of complete
certificates across views. Neither a global honest fraction nor readiness alone
proves those assumptions.

The quorum-context hash is:

```text
Hash(SYS_PQ_QUORUM_CONTEXT_V1,
     genesisHash,
     targetHeight,
     targetBlockHash,
     descriptor[oldest], ... descriptor[newest])
```

The target block hash makes the context branch-self-contained. An unrelated
active-chain descendant at `targetHeight + PQ_CL_SIGN_LAG` is never an input to
the transcript. The lag is only a sentry policy for waiting until the target
has been fully validated; a verifier does not require that descendant to be
known or active.

where each descriptor is serialized completely in the prescribed order.

## 7. ChainLock messages

PQ remains undeployed, so these are the first-release v1 encodings; there is no
compatibility decoder or migration path for superseded development layouts.
The readiness-floor field changes v1 serialization and its signed and database
hashes in place. All test binaries must be rebuilt together, and development
datadirs and persisted fixtures from the superseded layout must be reset or
regenerated; they cannot be reused with the new layout.

The canonical roster seed is 148 bytes, with the admission floor immediately
after the epoch:

```text
RosterBeaconSeed {
    uint16  version;
    uint8   anchorKind;
    uint8   state;
    uint32  epoch;
    uint32  readinessGroupFloorPlusOne;
    BTCCursor anchorCursor;
    int32   anchorBTCHeight;
    uint256 futureBTCHash;
    uint256 recoveryEntropyHash;
}
```

The recovery source is 357 bytes, the active bundle is 951 bytes, and the
complete four-active-plus-next roster window is 1,099 bytes. The common
ChainLock statement is 1,721 bytes.

### 7.1 Share transcript

Every valid member signs a member-specific transcript:

```text
PQChainLockShareTranscript {
    uint16  chainLockVersion;
    uint16  childProfile;
    int32   height;
    uint256 blockHash;
    int32   previousChainLockHeight;
    uint256 previousChainLockHash;
    uint256 quorumContextHash;
    uint8   rosterTransition;
    RosterBeaconWindow rosterBeacons;
    uint256 rosterAuthorizationStateHash;
    RosterAuthorizationBaseIdentity rosterAuthorizationBase;
    BTCCursor previousBTCCursor;
    BTCCursor acceptedBTCCursor;
    uint8   btccAdvance;
    BTCCReceiptState btccReceiptState;
    PaymentAuditReceiptState paymentAuditReceiptState;
    uint256 paymentProbationStateHash;
    uint32  quorumEpoch;
    uint256 quorumBaseHash;
    uint16  memberIndex;
    uint256 memberProTxHash;
}
```

The 1,791-byte canonical encoding is the complete common ChainLock statement
first, followed by the four signer-specific fields. This lets collectors
retain and compare one statement object without reconstructing it from an
interleaved member transcript.

The signature input is the canonical transcript prefixed with
`SYS_PQ_CHAINLOCK_SHARE_V1` and the genesis hash. Binding the epoch, base hash,
member index, and proTxHash prevents a signature from being counted in another
quorum or slot.

`height` is eligible only when it is on the absolute five-block schedule. The
signer waits `PQ_CL_SIGN_LAG` blocks and signs only a block locally valid through
scripts and all consensus-special processing. Post-initialization signing also
requires the branch-objective receipt mode described below. Fresh receipt
progress permits the next normal target; stale progress pauses ordinary rounds
and permits only the canonical phase-3 recovery target. The exact receipted
certificate fixes the authorization base; a scheduled refresh independently
fixes recovery membership. The durable local winner remains the wire
predecessor and ancestry floor.

The canonical `PQChainLockShare`, including its member identity, outer
depth-16 child-key proof, and scheduled signature, is exactly 3,011 bytes.

### 7.2 Final raw CLSIG

Each signer supplies a compact signature, epoch public key and outer Merkle
path. The verifier authenticates that key under the frozen root and verifies
the signature at the scheduled slot.

```text
PQChainLock {
    uint16  version;
    uint16  childProfile;
    int32   height;
    uint256 blockHash;
    int32   previousChainLockHeight;
    uint256 previousChainLockHash;
    uint256 quorumContextHash;
    uint8   rosterTransition;
    RosterBeaconWindow rosterBeacons;
    uint256 rosterAuthorizationStateHash;
    RosterAuthorizationBaseIdentity rosterAuthorizationBase;
    BTCCursor previousBTCCursor;
    BTCCursor acceptedBTCCursor;
    uint8   btccAdvance;              // KEEP or ADVANCE
    BTCCReceiptState btccReceiptState;
    PaymentAuditReceiptState paymentAuditReceiptState;
    uint256 paymentProbationStateHash;
    uint8   selectedQuorumMask;       // exactly three of four bits
    bitset400 signerBitmap[4];        // 50 bytes each
    uint16  signatureCount;           // exactly 801
    AuthenticatedChildSignature signatures[signatureCount]; // canonical order below
}

AuthenticatedChildSignature {
    bytes660 body;                    // full balanced depth-8 signature
    bytes48 epochPublicKey;
    bytes32 outerSiblings[16];
}
```

Canonical order is quorum-slot order from bit 0 through bit 3, skipping the one
unselected slot, then ascending member index for every set bit. An unselected
quorum's bitmap is all zero. Every selected bitmap contains exactly 267 bits.
There are no per-signature lengths or member indices in the signature array.

Authenticated-signature and complete wire sizes are:

```text
proof bytes per signer = 48 + 16 * 32 = 560
authenticated signer   = 660 + 560 = 1,220 bytes
3 * 267 * 1,220        = 977,220 bytes
statement/mask/bitmaps/count = 1,924 bytes
complete fixed wire    = 979,144 bytes
compact body           = 1,924 + 801 * 660 = 530,584 bytes
```

The fixed header and four 50-byte bitmaps keep the complete canonical encoding
well below the hard 4,000,000-byte limit. Deserialization rejects a larger
message before allocating signature storage.

Exactly 267 signatures are accepted per selected quorum, not "at least 267."
Exactly three distinct active quorum slots are accepted, not "at least three."

Different collectors can produce valid witness encodings for the same logical
ChainLock by choosing different 267-member subsets or different three-quorum
subsets. This is not a consensus conflict. Define:

```text
logicalChainLockId = Hash(common statement excluding mask, bitmaps, signatures)
witnessId          = Hash(full canonical PQChainLock)
```

Conflict and finality logic operates on the logical statement. P2P invalid-data
caches operate on `witnessId` so one invalid witness cannot suppress another
witness for the same statement.

### 7.3 Verification order

A verifier performs cheap checks before any scheduled SHRINCS work:

1. Enforce the 4,000,000-byte message limit and exact fixed encoding.
2. Check version/profile, eligible height, known fully validated block, previous
   ChainLock, and absence of a conflicting accepted logical statement.
3. Rebuild the four-epoch context at the signing snapshot and compare
   `quorumContextHash`. Derive the authorization mask from the declared
   predecessor's exact candidate-branch ancestry; all four descriptors remain
   structurally and cryptographically bound even when the newest is not yet
   authorized.
4. Require a three-bit selection mask that is a subset of the authorization
   mask, zero unselected bitmap, and exactly 267 bits in every selected bitmap.
5. Check eligibility and bind each exact share transcript to the member, scheduled slot, profile and frozen outer root.
6. Validate BTCC cursor structure and chain ancestry.
7. Verify all 801 epoch openings and scheduled signatures using the bounded verification pool.
8. Recheck the target-branch/context snapshot before publishing the result.
9. Atomically accept the first valid logical statement for the height and apply
   existing ChainLock fork/finality semantics.

No cryptographic verification holds `cs_main`. Exact-size admission,
witness-hash deduplication, one global in-flight final-certificate job, no
pending-job queue, randomized serial preflight checks, and bounded caches limit
CPU and memory exhaustion. The remaining independent checks are parallelized
only after the preflight succeeds. Relay occurs only after complete
verification.

Each successful-member cache entry binds the complete frozen authority, scheduled
slot and message. It holds the hash of the complete authenticated signature.
A cache hit requires the identical full proof. The separate public descriptor
cache holds authenticated epoch keys and their outer paths. It cannot replace
verification of a new signature. Alternate signatures undergo verification
and never replace or refresh an occupied entry, even when valid. Invalid
signatures are never cached. This prevents a Byzantine signer's valid signature
variants from consuming additional slots for the same member statement while
preserving cached honest checks from an otherwise invalid certificate.

The threshold is the standard `2f+1` for `n=400`, `f=133`. Within a common
roster, two 267-member sets intersect in at least 134 slots, which is greater
than `f`; conflicting thresholds therefore require at least one non-Byzantine
signer to equivocate when that selected roster contains at most 133 Byzantine
members. Any two three-of-four quorum masks over the same four rosters share at
least two rosters, yielding at least 268 double-signing member/epoch slots.
Here, the same roster means the same ordered identities, frozen keys, and
eligibility; its branch-bound descriptor may carry a different epoch-base hash.
This is not a claim of 801 unique operators: active rosters may overlap, which
is why the burn journal is keyed operator-wide and branch conflicts remain
correlated.

That deterministic intersection proof does not extend across differently
composed normal rotations or recovery views. Cross-view safety uses the same
bounded-certificate-propagation model as the one-phase ChainLock protocol: a
complete valid certificate must reach honest participants before they sign a
later view on a conflicting branch, and every selected roster is assumed to
contain at most 133 Byzantine members. A global population fraction below one
third does not by itself deterministically imply that per-roster bound.
Same-branch delayed certificates converge through the exact-base/current-state
projection rule; fully asynchronous conflicting-branch safety would require a
separate transferable view-lock or prepare/commit protocol and is not claimed
here.

### 7.4 P2P availability

Individual `PQCLSHARE` messages are sent only over authenticated quorum links
and to explicitly participating collectors. Any node may assemble the canonical
final object after collecting sufficient valid shares; there is no elected or
trusted aggregator.

An ordinary full node can download the same final certificate in a compact
form. Once the node accepts a ChainLock, it advertises the four verified rosters
and the authenticated keys for each roster with `CLCACHE`. Its 328 bytes
contain four roster IDs and four 400-bit descriptor bitmaps. Authenticated
Sentry links can advertise prepared signing rosters before the first
certificate. To fetch missing entries, the receiver sends `GETCLDESC` with
one 32-byte roster ID and a 50-byte bitmap requesting up to 16 members.
The supplier replies with one `CLDESC` per available requested member.
Each descriptor carries a 48-byte epoch key and 16 outer siblings, for
560 bytes before its roster ID and member index. The receiver checks the
proof against the frozen member commitment. A full certificate also supplies
the selected members' authenticated keys. Rotation retains entries for
rosters still active. Restart rebuilds the in-memory descriptor cache.

A serving peer announces the exact certificate in a 333-byte `CLANN`. It
includes the logical ID, full witness ID, target height and block hash, quorum
context hash, selected quorum mask and four signer bitmaps. Different peers
can hold different valid witnesses for the same logical ID. For each download,
the receiver chooses the format using **that peer's** announcement.

For a whole download, a receiver with authenticated descriptors for all 801
listed signers pins those entries and requests compact. Otherwise it
requests full. `GETCLDATA` names the logical ID, witness ID, format and a
fresh nonzero 64-bit attempt ID. Both whole-certificate requests are 73 bytes.
The sender strips the omitted paths directly from its verified full certificate.
It can serve compact immediately after restart, even with an empty descriptor
cache. A full request returns `CLSIG` with a 40-byte witness and attempt prefix
followed by the 979,144-byte certificate. A compact request
returns `CMPCLSIG` with a 40-byte witness and attempt prefix, a 530,584-byte body. A peer that has lost the exact witness
returns `CLNOTFOUND` echoing the request (73 bytes for whole or 273 bytes for partial). A delayed miss resolves
only the attempt it names, including when a newer request is for the same
witness in the same format. When the peer holds a
replacement witness for that logical ID, it can offer the replacement before
reporting the old witness unavailable.

Each compact signer entry contains the entire 660-byte signature. The
receiver restores the cached epoch key and path. It checks the full witness ID
and signer information against the announcement and runs ordinary certificate
verification. A reply in the wrong format fails request admission. A roster
rotation while a download is in flight preserves its pinned entries. At most
two downloads can pin entries.

A collector holding verified signatures for some of the exact signer positions
in the announcement can request the remaining positions in one message. It pins
its local signatures and adds a 200-byte missing-member bitmap to `GETCLDATA`.
When it has descriptors for every missing member it requests compact entries.
Otherwise it requests full entries. The supplier reads its own stored certificate
in signer order and sends one `PARTCLSIG` containing the logical ID, witness ID,
attempt ID and the requested signatures. With 700 local signatures and 101
missing, that reply is 66,732 bytes in compact form or 123,292 bytes in full form, including
its 72-byte prefix and excluding P2P framing.

Ordinary downloads use one supplier at a time. When a missing certificate
blocks chain activation, the node keeps an exact request already in flight
and can ask a second independent source for a whole certificate. A collector checks the
reconstructed witness ID and runs normal final certificate validation. When
the bytes fail to rebuild the advertised witness, it can request the entire
full certificate with a fresh attempt ID. The supplier reserves one source
upload credit for this connection's exact witness for up to two minutes.
When only one payload credit remains, it replies with just the 72-byte
`PARTCLSIG` prefix. The receiver then explicitly requests `FULL` with a
fresh attempt ID, and that response uses the reserved credit. Both paths
respect the two-upload limit. The receiver can select another announced source on timeout
or disconnect. After a timeout, the receiver retains up to four retired request
records per connection. A whole reply can fulfill a matching live request.
Otherwise, a retained record allows one matching late reply to be discarded
without penalizing the peer for sending unsolicited data.

The receiver assigns each missing roster member to one supplier at a time.
Up to 16 suppliers can each have one batch in flight. A disconnect releases
the assignment immediately. After 15 seconds another supplier can take over.
Nodes upload up to 16 descriptors per peer and 256 across all peers per
second. Each peer can request a given member again after two minutes, with a
limit of two deliveries for that roster member on the connection.

A live share names the signing statement by its 32-byte logical ID and packs
`quorumSlot * 400 + memberIndex` into two bytes. On a cold link the sender
appends the 1,220-byte authenticated signature, for 1,254 bytes total.
When the peer advertises the signer's descriptor, the sender appends the
660-byte signature, for 694 bytes total. Each advertisement belongs to one
connection and its named roster. The receiver restores the authenticated
key and path, reserves the member position and verifies the signature.
A receiver missing the descriptor can send the 34-byte statement and position
back on that authenticated connection to request the full share. The sender
can repair an offered position once from its verified collector. The
self-contained 3,011-byte share is used in historical payment-audit evidence.

An authenticated receiver can acknowledge a share directly to its original signer
with a 34-byte `pqclack`. The signer suppresses repeats to that connection for up
to 15 seconds. Other peers still receive their usual eager and fallback deliveries.
An explicit full-share repair retains its own credit. Changing the authenticated
peer or key clears the connection's hints.

At a socket send opportunity, two to eight consecutive forwarded shares for the
same statement can use one `pqclbatch` frame. The frame carries a 32-byte
statement, one count byte, and each share's form byte, two-byte position and body.
Locally originated shares and repair responses use individual frames. The
receiver checks the complete frame length before processing one entry per
regular peer scheduling turn. Eight warm entries take 5,361 bytes
with v1 framing. Actual savings depend on shares already queued on that link.

When an eligible peer's send buffer fills, an alternate healthy connection to
the same authenticated sentry receives the share immediately. On a sole slow
connection, the sender keeps one bit per forwarded position for each of the two
live statements. After ordinary traffic, each scheduling pass can relay up to
eight pending positions from the verified collector. The connection drops its
pending positions on reauthentication, and each pending statement expires after
15 minutes. Locally signed shares keep the existing journal-backed retry path.

Independent signatures can be verified in parallel. The C++ verifier uses
the shared SHA-256 implementation. Signing and verification agree on the
role context, frozen authority and exact assigned slot.

All eligible child-key members across the four active rosters form one
deterministic union relay overlay keyed by the quorum-context hash. A separate
overlay per roster is insufficient: four disjoint 400-member selections would
otherwise have no path by which one collector could obtain three thresholds.
The union has at most 1,600 identities and uses a successor ring plus
power-of-two shortcuts, giving each participant logarithmic fan-out while
remaining connected even when the four rosters do not overlap.

If a certificate remains incomplete after 30 seconds, a signer that has
journaled its own shares also explores additional routes within that same
frozen eligible union. It shuffles the candidates once per runtime context and
tries one new identity per 60 seconds without replacement, retaining at most
four extra connection targets. The normal sparse overlay remains in place.
Only the signer's existing journaled shares use these additional routes;
remote shares keep their normal forwarding bounds. Authentication uses the
existing MNAUTH queues and rate limits. The five-second retry loop can deliver
the cached shares over a fully authenticated outbound connection to a selected
peer, without signing again. Existing inbound-only connections do not establish
that the remote has completed verification of the local response; the fallback
continues exploring other candidates.

This fallback is runtime state tied to the signing context and collector
admission generation. Incoming shares cannot restart its timer. Completion,
context expiry or replacement removes its extra routes; connections opened
solely for the fallback are retired unless another connection purpose still
needs them. The fallback does not extend a signing window or establish a
deterministic delivery guarantee under every Byzantine placement. Progress
still requires an honest route to authenticate before the height-based window
closes; rapid blocks or exhausted authentication capacity may prevent that.

The authenticated P2P sender is a transport relay, not necessarily the member
that created the share. Admission requires the relay to be an eligible
child-key member in the active union; the transcript independently names the
original roster, slot, and signer. The collector verifies that original
identity and its scheduled SHRINCS signature against frozen state before relaying
the share once. After one witness verifies, any later witness for that member slot is
discarded before cryptography, and an invalid first witness never reserves the
slot.

Share acceptance, rejection, duplication, an incomplete threshold, final
certificate publication, and overlay or probe availability are runtime
finality events only. They never call `PoSePunish` or `PoSeDecrease` and never
mutate `nPoSePenalty`, `nPoSeBanHeight`, or `nPoSeRevivedHeight`.
`validMembers` records frozen child-key eligibility; it is not a blame bitmap.

Ordinary full nodes receive final ChainLock announcements. `GETCLSIG` can
solicit an announcement for the best certificate or an exact logical ID.
Durable CLSIG storage contains exactly one best certificate, at most one fully
verified exact-slot `KEEP` or `ADVANCE` certificate awaiting its fixed BTCC
carrier, at most 128 exact fully verified roster-authorization records, and
at most two dedicated current/fallback historical-sync serving records and one
replaceable bootstrap record described in Section 7.4. Historical-sync records retain their explicit PoW-backed provenance;
their presence does not make them ordinarily admitted certificates or finality.
The ordinary authorization category includes a payment-audit seal fetched only to reconstruct an
audit roster. It is servable by an exact targeted `GETCLSIG`, but does not
advance finality, enforcement, receipt state, or recent-winner order. Ordinary
inventory dedup treats that retained witness as already present; if it later
becomes currently admissible, the handler promotes the local verified object
after rederiving its current branch and authorization context instead of
downloading or verifying its 801 signatures again. The live store separately
keeps the most recent eight applied certificates in RAM for bounded relay and
exact lookup; it is not a historical signature archive.

Normal `LIVE` admission requires the receiver's exact durable winner as the
block-finality predecessor, including the exact accepted BTCC cursor, and the
target must be the first eligible height after that predecessor. The signed
roster-authorization base is a separate certificate identity selected from
the candidate branch's authenticated receipt state at the current round's
`H-sign_lag` fork anchor. The latest non-null carrier at or before that anchor
names the exact already-verified certificate whose roster state may authorize
the next statement. A higher same-ancestry local winner remains the wire
predecessor and the ancestry, receipt-state, and cursor floor; it cannot
replace that objective authorization base. When the two differ, admission also
projects from the current winner and requires the resulting active roster
bundle and next-beacon state to converge.

Every post-initialization target derives one mode from the latest receipted
target in the fully validated receipt state at its `H-sign_lag` fork anchor:

- `NORMAL` when receipt progress is in the target epoch or its predecessor;
- `RECOVER` only at the unique phase-3 recovery target when receipt progress
  is more than one epoch stale; or
- `PAUSE` at every other target, including while the first initialization
  certificate has not yet been receipted.

The modes are mutually exclusive and apply equally to local signing and peer
verification. A candidate's signatures or claimed roster fields cannot select
its mode or authorization base. Admissible sibling targets in one signing
round share that anchor and therefore share their mode, authorization base,
ordered signer identities, frozen keys, and eligibility. A full descriptor
remains branch-bound: when an epoch base lies between the fork anchor and the
target, its `base_hash` may differ without changing the signer set. Roster
caches therefore bind both the signing boundary and newest epoch-base hash.
The target's current receipt accumulator remains signed and fully verified,
but target-local receipts and deterministic-MN changes affect roster authority
only in the next signing round.

At a `RECOVER` target, the latest receipted certificate fixes the exact
authorization base. The grace attempt reuses its authenticated source. Later
public attempts use their own `S_q` ready universe
and `G_q` work commitment. Absolute group and epoch numbers domain-separate
the roster selections. Once the source universe is frozen, subsequent root
availability never changes ordering. Child keys are fixed at the oldest
epoch's registration cutoff for grace, or at `S_q` for a fresh attempt. State
at the `H-sign_lag` fork anchor may only disable a fixed entry, never replace
or backfill it. The recovery statement retains the receipted Bitcoin cursor
with `KEEP`.

A verified recovery certificate remains non-objective until its exact
non-null `KEEP` receipt is carried at `H+10` and reaches the next round's fork
anchor. Before that, all other targets remain paused, so a hidden certificate
cannot privately switch the roster state or trigger a competing normal
rotation. Normal signing then resumes and ordinary rotations drain the
recovery rosters. If an attempt never reaches threshold, the next phase-3 group
selects four fresh absolute-epoch rosters from that group's objective source.
Private test profiles with refresh disabled retain their fixed source across attempts.
Recovery therefore needs neither Bitcoin RPC on full nodes nor approval from
the failed active rosters.
Before the network's first winner, initialization advances through canonical
phase-3 BTCC targets, one per four-epoch group. The current attempt is the most
recent such target whose signing height has arrived. Its predecessor remains
the fully validated branch's `A-1`, with a null predecessor BTCC cursor. Each
attempt uses its own four absolute-epoch roster snapshots and registration
cutoffs, and one exact target BTCPREV/Bitcoin-`H+37` anchor for their NORMAL seeds.
Operators registered after `A` can therefore enter later initialization rounds;
there is no one-time pre-activation enrollment deadline. Per-round cutoffs still
freeze membership and keys before the round's entropy is known.

A PENDING attempt may follow a same-height branch replacement. A READY attempt
cannot change its anchor within the round. When the next canonical round becomes
signable, the older attempt expires and may be durably replaced by that round's
PENDING attempt. Signer-journal reservations are never erased or refunded.
Base-chain mining and most-work fork choice continue while no certificate forms.
The ChainLock spork gates participation, not this chain-derived schedule: enabling
it later starts the current eligible attempt rather than reviving the first one.
A certificate already accepted durably may still acquire its exact first receipt
later; historical receipt verification is not limited by live-round expiry.

If nodes accepted different initialization rounds on the same executed ancestry
before that first receipt, the fully verified first receipt determines authority
for their later roster transitions. A node retains its own finalized block floor;
it never replaces that floor with an older initializer. Reconciliation requires
the exact imported first-receipt capability, an INITIALIZE durable winner whose
signed receipt state is empty, matching branch/cursor/accumulator facts, and a
successor above both that winner and the authenticated coverage endpoint. Any
reconciliation of the provisional Bitcoin cursor is bound to that same proof and
atomically checked when the successor becomes durable. Ordinary cursor and
roster-authority regression remain forbidden.

A distinct current `CATCHUP` admission handles an already participating node
that was offline or missed one or more certificates, a fresh node with an
authenticated historical boundary, or the rolling recovery statement above.
It is allowed only after base block sync has completed on a
fully executed best-work AuxPoW branch, ordinary assume-valid shortcuts are no
longer in the candidate range, and any snapshot background validation has
completed. Public IBD may remain true while this final authentication tail is
resolved. The candidate
must be exactly the latest signable target and share the active chain's
`H - sign_lag` boundary. It may be the active target or a current competing
branch, so the first valid recovery certificate can cause the same bounded
reorg as a `LIVE` certificate. Its declared predecessor must be an ancestor of
the candidate at or beyond the node's durable winner, and that durable winner
must also be its ancestor. The candidate is still the first eligible target
after its own declared predecessor. Catch-up can therefore skip certificates
missing from the local store, but no certificate skips forward within its
signed predecessor view and no expired certificate becomes valid merely
because it is locally known or active.

Without the PoW-history boundary below, an older authorization base is
evidence, not authority by itself. The receiver
must possess the exact fully verified base certificate and derive both the
wire transition from that base and the canonical transition from its current
winner. Both derivations must authorize the selected quorum mask and produce
the identical active roster bundle, including the recovery source. The
next-beacon states must also match, except that current `CATCHUP` may remove one
provisional `PENDING`/`READY` observation only through the existing
candidate-bound null-carrier reconciliation proof. A carried cursor, a
different recovery source, or an unrelated future-beacon result never rebases.
The sole source-change exception is the scheduled PoW-refresh mode: the handler
must independently derive the exact indexed-work source and ready universe
before minting a target-bound authorization capability. A peer's source fields
or raw recovery admission enum cannot grant that authority.

A separate PoW-backed historical import supports both missing authorization
edges above the receiver's actual durable winner `D` and deferred historical
validation checks in the replayed prefix above D. After full base replay and any
snapshot background validation, the local active chain selects the latest
non-null receipt at the current signing lookback `H - sign_lag`. The receipt
fixes one exact certificate `B` by logical ID, target, and accepted cursor.
Peer-supplied certificate fields cannot choose this boundary.

Normally the replay endpoint E equals that lookback. On a cold node without
a durable winner, if the lookback reaches the first eligible recovery
target R but is still below its fixed receipt carrier, E stops at
`R - sign_lag` with the same B and carrier. This keeps R strictly above
E whether its receipt is present or a short reorganization brings it in
later. A receipted first recovery still requires its exact predecessor,
objective recovery authorization and independent threshold verification.
The active receipt marker must match through the durable write.

The existing exact-ID `GETCLSIG` path fetches B. The node reconstructs B's canonical rosters,
checks its complete statement against the indexed chain state, and verifies
all 801 signatures before publishing historical authorization.

This deliberately trusts the selected, fully replayed PoW history for the
missing roster-state edges. It is not a cryptographic proof that those omitted
edges were signed, and B's own threshold signatures do not prove its earlier
authorization. The assumption is that this independently selected history is
the intended chain; most-work selection alone does not make that assumption
unconditional. No Bitcoin RPC check or new certificate-history transport is
introduced for ordinary full nodes.

The imported capability binds the exact receipt carrier, E's block hash,
BTCC/payment receipt states, payment-probation commitment, and actual D. It
covers only that historical prefix, including deferred historical governance
outcome checks. It does not set individual verification bits, advance D,
finalize B's carrier or E, or refund any signer-journal reservation. Above E,
scripts, receipt provenance, and ordinary governance checks remain required.
Incomplete masternode synchronization can legitimately leave a historical
superblock with only its maximum-value bounds checked, without exact governance
provenance. This does not waive ordinary deterministic-masternode state, payee,
script, or receipt validation; prefix coverage discharges only the specifically
deferred historical checks, not those independent requirements.

A later certificate `C` must descend through E and D, use B as its exact
receipt-selected authorization base, pass the ordinary roster-state decision,
and supply all 801 signatures. The temporary D-to-B history gap does not waive
C's live-window, branch, or state-transition checks.
Once actual D reaches or passes B, the missing-base exception ends: later
stale-base statements must satisfy the existing convergence checks against D.

That forward-authority exception still requires `D < B`; historical-prefix
coverage does not. A returning node may use the exact receipt-selected `B <= D`
when `E > D`, with B, D, the carrier, and E on the required validated branch.
For `B = D`, the receipt must open the exact accepted and durable certificate,
including its logical ID, block hash, and accepted cursor. B's canonical roster
and signature evidence remain mandatory. This coverage neither replaces the
current authority nor bypasses ordinary stale-base convergence, and an already
ordinary B need not acquire a new serving role merely to cover the prefix.
While E remains above D, the capability must name the exact current durable
identity; a changed D requires reselecting and verifying that binding.

The same prefix coverage can release the historical signing gate without
waiting for a completed newer C. A fresh or returning sentry can therefore
participate in the ordinary future recovery window once its scheduled roster,
keys, suffix validation, and journal are ready; finality still requires the
normal threshold. Normal tip extension preserves an established runtime
capability's frozen endpoint. A newly buried governance obligation can extend
that capability's E only after the bounded scan has reached the old endpoint
and the next block is specifically blocked by that deferred governance check;
a scan-budget limit cannot move E. Ordinary full nodes run this same bounded
check without creating a signing context. They stop at any new receipt that
requires a separate certificate. Once a peer has verified and stored the
requested certificate, it can recheck that local copy without waiting for
the network response timer. A same-D restart rebuilds runtime coverage
by reselecting and fully reverifying the current lookback, which may have a
later E. Separately, a rebind of the same B and carrier to an advanced D still
below E preserves and revalidates the established E; advancing finality alone
cannot enlarge the historically trusted interval. A supporting reorg or
provenance revocation invalidates the capability and any prepared context
using it. Missing B or unavailable live signers may still delay recovery.

**Cold restart with PoDA.** A full node can supply the last receipted
certificate while every Sentry is offline. After independent verification,
an active, stored historical authorization covers missing old payloads only
through the certificate's signed block B. Its receipt carrier and the
historical replay endpoint E may be later. Every unchecked payload after B
and all mandatory recent bytes still require actual data and validation.
Core preserves the unchecked markers and rechecks the branch, stored identity
and receipt provenance when deciding whether to sign or mine. A revoked
authorization can therefore stop production again and trigger data repair
after initial sync. Only normal finality acceptance advances D.

Retain the unfinalized suffix even if the outage outlasts the normal expiry
interval. Block pruning, standalone expiry and serving use the latest saved
receipt-selected target whose branch and receipt are covered by the durable
winner. An unreceipted winner alone cannot release those bytes. Plan for disk
growth during an outage. At least one reachable source of each required
certificate and payload must survive. A cold validator can follow proof of
work while it waits for that evidence. It remains ineligible to sign until
all local prerequisites, including execution and signing history, are met.

**When mining has also stopped.** If the tip is older than the configured
maximum age (24 hours by default), use a connected, non-Sentry template
provider. Independently compare block hash and chainwork with trusted
operators. Check that blocks have caught up to the best header. On that
provider alone, call `syscoin-cli startminingrecovery "<confirmed-tip-hash>"`.
The RPC waives only the tip age for that parent. Wait for normal sync and
NEVM readiness, then check the parent returned by `getblocktemplate` or
`createauxblock` before mining. A tip change or restart consumes the
exception. A higher-work header blocks use of the stale parent. Once miners
produce a fresh block, other nodes follow normally without a recovery RPC.

`feature_pq_chainlocks_cold_restart.py --descriptors` tests a cold Sentry
using an ordinary peer with expired historical payloads. Add `--managed`
for the 26-hour mining outage, provider grant and second machine replacement.
The managed test keeps the tip stale across governance retries before
allowing mining to resume. It captures four shares from one live Sentry.
The certificate includes three of them and 798 fixture shares from a
deterministic roster. The donor uses ordinary peer upload limits. The
test advances the regtest clock to refill those limits between signing
windows. During initial download, an announcement ahead of the local tip
can wait in the request queue while required receipt and catch-up
certificates take priority.

Use `--managed --missed-recovery --lost-grant` to lose a host before its
reserved target 4615, fail over to the provider's saved ceiling, abstain
at 4620, recover at target 5765, and verify the receipt at 5775. A
second replacement skips a committed but undelivered grant and resumes
ordinary signing at target 5780. The optional slow `--rebuild-tree`
mode rebuilds the complete public tree from seed on cold machines.

`feature_pq_chainlocks_poda_reorg.py` removes the receipt branch after
initial download. It checks both mining RPCs stay gated until an archive
peer supplies the missing sidecars, then mines a replacement block.
`feature_pq_mining_recovery.py` tests mining with a simulated NEVM backend.
Providers should also rehearse their own database failover, peer topology
and paired NEVM restart before migration.

Providers separately retain the exact accepted receipt-selected certificate
in two dedicated current/fallback slots. These supplement, rather than replace,
the bounded recent/authorization archives and outstanding replay obligations.
Replacing B0 with B1 does not release B0 until an actually durable descendant
covers **B1's carrier**, not merely B1's target. Required roster snapshots and
recovery-universe capsules remain pinned. A slot mutation also cannot remove
the sole exact base of a durable best/unsealed record; pending or off-branch
durable restoration suspends destructive cleanup. Stored historical bytes are never
promoted into the ordinary authorization archive or `TRUSTED_PERSISTENCE`.
Restart recognizes an exact historical B dependency committed by a durable C
without granting B ordinary admission; runtime historical coverage must still
be revalidated. If an obsolete local INITIALIZE precommit exists, only an
exact checked ordinary successor can consume it atomically with the first
durable winner, leaving burned journal leaves unchanged.

An importing node stages its verified B in one separate, replaceable bootstrap
role. Advancing the exact receipt-selected B may replace this role repeatedly
while D is absent or stale; it does not consume either protected serving slot.
The bootstrap role has no retention promise to peers and cannot be the sole
authorization dependency of a durable best or unsealed owner. Its record hash
is role-bound, and replacing or invalidating it revokes the exact runtime
capability without changing D or journal burns.

Only fully verified ordinary C acceptance promotes bootstrap B into the
protected serving set. Under the existing finality-publication locks, the
handler binds C to the current B, frozen E, actual D, precommit, and both
serving record identities, and checks that C descends through their carriers
and endpoints. Persistence rechecks that snapshot and atomically writes C,
promotes B, retains any serving base still needed by the resulting durable
owners, and clears bootstrap. LIVE and catch-up retain their existing cursor,
receipt-archive, and verified recovery capabilities. After successful
publication, the handler rebinds only that same verified B to its new serving
record identity; B's PoW-history trust and frozen endpoint do not change.

When B was already D, or is an older ordinarily authenticated base, C can
advance finality without promoting the bootstrap role. Retention maintenance
then retires that local role only after the exact accepted and durable winner
covers E on the active, fully validated branch and independently authenticates
the remaining replay markers. If D's signed latest receipt still selects B,
the exact B statement must also survive in another durable role; otherwise
retirement waits until finality signs a later receipt. This preserves a sole
roster-base dependency even when C lands exactly at E. An in-progress payment-audit
checkpoint keeps the bootstrap evidence until its completed archive boundary
authenticates the covered payment markers without the historical-prefix
exemption. The fsynced retirement compares both the bootstrap identity/revision
and the exact durable winner; only successful publication revokes its runtime
capability and recomputes the auxiliary retention floor. Protected serving
slots and their carrier/authorization dependencies remain unchanged, while
replay markers and other durable owners continue to retain their own history.

When D is absent, the first durable winner may also be a canonical `RECOVER`
certificate. This requires a current verified historical B, an active target
strictly above and descending through its frozen coverage endpoint, the exact
B identity in the statement, and receipt-selected objective `RECOVER` authority
bound to the same verified B context. Uncovered replay markers keep their
existing gates. B does not become D, change the activation-predecessor floor,
or waive ordinary roster, suffix, cursor, and 801-signature verification.
Objective `NORMAL` or `PAUSE`, a revoked boundary, or a different B cannot use
this first-recovery admission. Ordinary current catch-up still rejects resets.

An uncovered crash-durable BTCC pre-seal marker adds only two
prolonged-outage admissions outside that ordinary current window:

- the exact terminal receipt's `KEEP` or `ADVANCE` certificate, whose target
  is `T = terminalCarrier - 10`; below the durable winner it is stored only as
  the receipt archive, while above that winner it follows catch-up acceptance;
  or
- a certificate whose target is on the active branch at or above the terminal
  carrier and descends through every uncovered durable marker whose terminal
  lies on that active branch.

The second case still obeys the normal declared-predecessor and durable-winner
ancestry rules. The marker cannot authorize another old certificate, invent a
certificate, waive a signature, or turn a losing branch into the active one.
Truncated or incomplete marker records lack the terminal dependency and fail
closed rather than being upgraded by inference.

Ordinary current catch-up derives the unique normal roster transition from the
exact receipt-selected authorization predecessor `S`; objective recovery
derives the canonical target-epoch recovery view from that same independently
authenticated boundary. Neither path treats the candidate's own roster
statement as an authorization edge. Each path then rebuilds the four exact rosters from the
candidate branch and verifies all 801 signatures under the single bounded
verifier. An unselected unauthorized
newest descriptor may have a snapshot above that predecessor, but it remains
fully structure-, root-, and context-bound and its slot cannot contribute a
share or final signature. Only then may admission read retained carrier bodies
or perform other chain-age-dependent receipt I/O. Ordinary current catch-up accepts the exact
indexed receipt state only after proving every index after the receipt
assumption boundary in range was fully validated without an assume-valid
shortcut. Without a PoW-backed endpoint covering the old marker range, a
marker-authorized covering certificate additionally starts from
the durable state immediately before the earliest carrier, rereads and
validates every retained carrier through the candidate, recomputes the
accumulator, and requires exact equality with the candidate's indexed and
signed state.

If catch-up skips an accepted roster-state transition that a later fixed
carrier still needs, persistence retains one bounded authorization edge: the
exact old durable predecessor, the catch-up winner that consumed it, and the
logical/witness identity of the current durable winner covering that owner.
The record contains no certificate witness and is created only from the
database's actual old best during the catch-up fsync; a peer cannot nominate
it. An ordinary network receipt archive must derive its roster transition from
that predecessor under `EXACT_NETWORK`. The requested carrier or replay token
is only an exact source/TOCTOU capability and never roster authority. Later
ordinary winners roll the covering identity forward atomically. The edge is
removed atomically either when the exact archive is fsynced or when a normal
`LIVE` winner, fully validated from the owner through the fixed carrier range,
proves the same indexed receipt state. A catch-up can also replace this
edge when the current durable best is the owner, its reverified historical
prefix covers the last possible carrier, and full validation succeeds from
that endpoint through the candidate. The active branch, owner, indexed
receipt and prepared context must still agree. A second unresolved catch-up
gap cannot overwrite the record. This preserves late-receipt liveness without retaining a
megabyte certificate per epoch or consulting Bitcoin RPC during consensus
verification.

Durable publication orders the block-index `BTCPREV`/receipt fsync before the
DMN/PQ snapshot and certificate fsyncs. A marker-authorized preparation carries
a token over the complete active/prospective marker tuple and its monotonic
revision across the index fsync; the branch, context, and token are rechecked
after that fsync, then the marker mutex pins that exact revision through the
synchronous DMN/PQ snapshot flush and final certificate/catch-up fsync. A
marker change or any failed barrier aborts publication. A later gap may use the
same constrained process again; neither the ordinary catch-up audit record nor
the pre-seal marker is a one-use permission bit.

The live winner's final branch recheck, block-index flush, certificate fsync,
and store publication share the active-chain transition lock with forced
invalidation. An invalidation therefore either completes before the final
recheck, causing publication to retry, or observes the newly durable winner
and cannot cross its active target, invalidate that target's side-branch
ancestry, or cross the active fork of a validated winner whose enforcement was
interrupted by a crash.

Historical catch-up is not a portable proof that every omitted quorum
transition produced a certificate. Its security claim is the intersection of
a fully validated branch inside the current bounded fork window, the exact
receipt-selected authorization boundary, and a valid three-of-four
certificate from the deterministically derived target rosters. A preseal
exception is additionally bound to the exact durable carrier range that caused
execution to pause. It does not retroactively recover historical ChainLock
transition security. Catch-up still requires an honest peer to serve either
the exact terminal certificate or a valid active-branch certificate covering
the terminal carrier; the marker is not a substitute for those 801
signatures. The configured release-pinned receipt baseline remains a deployment
requirement; the separately checked PoW-history endpoint can cover later
pruned authorization history without requiring a new release checkpoint.

Restart restoration from the node's own checksummed, fsynced latest-winner
database remains separate from network catch-up. It revalidates the target
branch, exact indexed receipt state, frozen rosters, roots, and all 801
signatures. Durable acceptance orders the receipt-state index flush before the
certificate record, so a crash cannot publish a winner whose branch metadata
was never made durable. After restoration or catch-up, exact `LIVE`
predecessor chaining resumes.

A node that already completed IBD does not reopen historical authentication
merely because a peer advertises a header ahead of its tip. An exact missing
certificate may move `READY` back to `PENDING` only after the best header
descends through the branch-local carrier and reaches the first height at which
that certificate may have left the bounded serving set. For a BTCC receipt at
target `T`, that height is
`T + recentCapacity * chainlockPeriod + signLag`; the signing lag is required
because a newer target cannot evict `T` before its own certificate can exist.
For a payment audit it is the audit window's exclusive carrier end. Once
entered, the exact crash-durable marker may sustain `PENDING` while the node
catches up, but unrelated ancestry and an early header fail closed.

At the five-block interval the warm certificate payload is 530,584 bytes and
the cold payload is 979,144 bytes. Compact P2P adds a 40-byte witness and attempt prefix. Benchmark both paths under adversarial
load, including descriptor traffic and verification of all 801 signatures.

## 8. Crash-safe signer leaf journal

Consensus assigns an explicit leaf but cannot observe signatures a compromised
signer generated privately. Every sentry therefore enforces a persistent,
leaf-keyed burn-before-sign journal for each child key.

The physical one-time slot key is:

```text
(genesisHash, childProfile, proTxHash, quorumEpoch, treeId,
 leafIndex)
```

The durable value also stores the logical purpose and absolute height:

```text
EMPTY -> RESERVED(purpose, absoluteHeight, messageHash)
      -> SIGNED(purpose, absoluteHeight, messageHash, signatureBytes)
```

Required behavior:

- Validate the complete schedule and require `leafIndex < 235` before any
  mutation. Leaves 235 through 255 never reserve a slot.
- Reserve and fsync the physical leaf before invoking the signer.
- After signing, atomically persist and fsync the message hash and exact
  signature bytes before announcing the share.
- A repeated request with the same leaf, logical metadata, and message returns
  the stored signature without generating another.
- The same physical leaf presented with a different purpose, absolute height,
  or message conflicts permanently, even if the alternate logical metadata
  would otherwise look valid.
- A reorg never deletes, rolls back, or refunds a reserved or signed leaf.
- Restoring an old chainstate, wallet backup, or EvoDB snapshot must not restore
  an older journal. The local journal therefore lives outside those databases.
- `RESERVED` after a crash is treated as consumed unless the signer can prove
  that no signature operation occurred. Safety takes precedence over one leaf
  of liveness.
- Once the node is synchronized, each journal process captures one startup tip
  per active `proTxHash`. Before ordinary ChainLock or audit signing, it
  fsyncs a batch of tombstones for absent physical slots in the ChainLock
  target or audit seal context whose signing opportunity had opened by that
  tip. Existing `SIGNED` entries retain exact replay, and existing `RESERVED`
  or conflicting entries remain untouched. This idempotent check runs for
  every eligible signing context, including a replacement context introduced
  by a same-height or deeper reorg.
- Staged ChainLock initialization skips these startup tombstones only after
  Core checks the current signing context and the persisted `READY` precommit.
  The `INITIALIZE` statement must match its seed, target height, block hash
  and BTCC anchor cursor, with `btcc_advance = ADVANCE`. Each new signature
  still requires a durable reservation. Retries of signed shares return the
  exact stored bytes.
- The startup quarantine does not proactively fill historical leaves: it only
  checks a signing context that is live now and was no later than the captured
  floor. It does not chase targets that become signable later in the same
  process. Under the supported sequential-signer model those later leaves could
  not have been used by the prior process; treating every new tip as another
  recovery floor would consume fresh leaves indefinitely.
- Network input, an invalid block, an ineligible height, an invalid audit seal,
  and generic RPC calls cannot reserve a leaf.

The journal has no per-child usage tally and no reservation migration. The 235
authorized physical keys are the bound. Its database format remains version 1
because this schema is unreleased; a nonempty schema-less or mismatched database
fails closed rather than being interpreted as an older layout.

There is no generic post-activation `quorum sign` RPC for child keys. The only
signing entry points accept fully constructed, internally validated ChainLock
or payment-audit candidates and their derived leaf.

For a default signer, detected journal corruption or a database failure
reports the journal path and failure reason through the fatal-error UI/log and
requests node shutdown. An unhealthy journal cannot silently start the signer.
Failures remain latched for the process; startup checks the schema, and record
corruption is detected when that record is accessed. Ordinary consumed-leaf,
branch-conflict, and unauthorized-leaf refusals remain nonfatal. None of these
local failures invalidates base-chain blocks.

At first signer startup, Core writes a random ID to the journal and to
`pq-signer-journal.id` in the network data directory. On later starts, if
the ID file remains but the database is missing or has a different ID,
Core stops the signer before it can vote. Non-signing nodes can still sync.
On POSIX, startup also checks that the marker directory can be synced.
Windows uses a file flush and rename without that directory check.

Preserve the ID file and `llmq/pq-signer-journal` together. If access fails
temporarily, restore access to the current pair before restarting. The ID
identifies the installation and stays the same across votes. It cannot detect
an older copy of that journal, loss of both records, or two active copies of
a data directory. Before the first pairing there is no independent record of
past use. Without a durable off-host reservation covering every vote from
first use, if the current journal is lost or its history is uncertain,
[retire the affected voting keys](shrincs-operator-profile.md) and commit a
new child root from a fresh seed. Wait for that root to take effect before
enabling the replacement signer.

Use one active signer. LevelDB writes reservations synchronously and the
data directory lock excludes a second process in that directory. An ordinary
restart can cost an operator the current ChainLock or audit share, so
simultaneous restarts can cost the network a round. Detecting concurrent
clones or rollback requires independent state, such as a monotonic hardware
counter or an external signer lease.

Hosted Sentries can opt into [externally reserved heights](shrincs-operator-profile.md#hosted-signing-with-an-off-host-height-reservation)
from first use with `-pqsignerreservations=1`. A managed journal has a
distinct schema guard. Under the journal mutex, Core checks the network,
registration and interval `skipThroughHeight < height <= reservedThroughHeight`
before reserving or replaying a scheduled signature. ChainLocks use the
statement height, including INITIALIZE and RECOVER. Payment audits use the
actual seal height. The ordinary journal and startup checks still apply.

The provider durably advances one ceiling per identity before issuing a
session-bound grant. Core syncs a local mirror before accepting it. A new
process skips the entire previous reservation and requires a new grant.
A managed journal failure disables local scheduled signing and reports
`JOURNAL_FAILED` while validation continues. An undetectable loss or
rollback of the external floor still requires fresh-root recovery.

That operational constraint is not part of quorum counting. Shares are keyed by the
frozen quorum slot, member index, and proTxHash, and a collector retains at most
one share for that slot. Cloning one sentry therefore cannot manufacture extra
weight: same-message deterministic signatures are exact duplicates, while
different-message signatures are equivocation by one Byzantine identity. The
three-of-four, 267-of-400 threshold and intersection arguments continue to
apply without multiplying that identity.

Accepted-certificate reconciliation pins a live journal to the latest durable
PQ ChainLock and prevents an older local vote from reopening an adjudicated
branch. It cannot detect a snapshot that rolls back the certificate database,
the journal, and the process together. Such unsupported cloning can violate the
scheduled profile's one-signature-per-authorized-leaf assumption for that one
identity, but cannot create another roster slot or additional quorum weight.

## 9. Direct SHRINCS MNAUTH

MNAUTH authenticates a peer with the global operator key. The fixed
5,816-byte message carries a stateless signature. The underlying transport
determines confidentiality.

```text
PQMNAUTH {
    uint16  version;   // exactly 2
    uint256 signerProTxHash;
    uint32  signerGlobalKeyVersion;
    uint8   signerRole;
    bytes5777 signature;
}
```

The transcript binds:

```text
SYS_PQ_MNAUTH_V1,
genesisHash,
networkMagic,
initiatorProTxHash,
responderProTxHash,
both global key records and public-key hashes,
both VERSION cookies and challenges,
both VERSION nonces, protocol versions, and service flags,
both deterministic masternode service endpoints,
signerRole
```

The receiver resolves the current global key from its deterministic masternode
tip state. Existing duplicate-connection and key-change disconnection behavior
is retained using the global key hash.

Because an inbound attacker can trigger expensive global signatures and
verification, implementation requires all of the following:

- MNAUTH only after successful VERSION/VERACK and service negotiation;
- the VERSION masternode identity is scoped to an explicitly dedicated
  masternode transport; ordinary relay and manual connections carry a random
  cookie but no operator identity and never enter the MNAUTH state machine;
- the transport role is immutable after VERSION. An exact-address ordinary
  collision is never upgraded in place: an explicit connection request is
  refused, while automatic quorum/probe intent remains pending until the
  ordinary socket is retired and a dedicated transport can be opened;
- one challenge and one accepted MNAUTH per connection;
- a fresh unpredictable challenge bound to that connection and direction;
- the connection initiator signs first; the inbound responder signs only after
  verifying that proof, and at most one local signing attempt is reserved;
- bounded asynchronous verification and signing executors; neither SHRINCS operation
  runs on a net-processing thread;
- reconnect-resistant actual-keyed-netgroup and global admission before
  verification; outbound initiator signing is admitted only when the connected
  service exactly matches the remote registry endpoint and is charged to that
  registry-attributed proTxHash/keyed-netgroup/global budget, while inbound
  responder signing additionally requires the authenticated proTxHash and uses
  the same budget dimensions, so an unauthenticated claim cannot debit an
  arbitrary operator's budget and connection churn cannot reset an
  expensive-work allowance;
- by default, responder signing permits one attempt per authenticated identity
  in each 60-second window, within the existing two-attempt global budget;
  cancellation does not refund it, and initiator signing keeps its own limits;
- a bounded verification allowance and queue reserve for locally initiated
  connections to exact registry endpoints, with bounded scheduling priority;
  inbound attempts cannot consume that reserve, and the total verification
  attempt, worker, and queue limits remain bounded;
- cheap structure, service-bit, proTxHash, key-version, and duplicate checks
  before SHRINCS verification;
- mandatory random VERSION cookies plus initiator-first response gating before
  the expensive inbound signing path;
- hard disconnect/misbehavior handling for malformed or repeated messages; and
- metrics for signing latency, verify latency, verification/signing queue depth,
  in-flight work, executor saturation, reconnect drops, and rate-limit drops.

Exact rate and queue limits are deployment constants. Exhausting either limit
refuses or disconnects the MNAUTH connection, including a probe; it must not
affect consensus.

## 10. Bitcoin checkpoint cursor

### 10.1 Candidate binding

At a scheduled Syscoin candidate height, the coinbase commits `BTCPREV` and
consensus requires:

```text
committed BTCPREV == AuxPoW parent header hashPrevBlock
```

The validated value is persisted in `CBlockIndex`. This binds the BTC hash to
the Syscoin block hash through the coinbase Merkle root. AuxPoW alone does not
prove that the value is on Bitcoin's best-work chain.

Mining RPCs obtain the parent-prev hash before constructing a candidate
template. With live policy enabled, `createauxblock` and zero-argument wallet
`getauxblock` auto-select it from the miner's independent Bitcoin active-chain
view; an explicitly supplied value is checked against that same view rather
than bypassing policy. Wallet `getauxblock` retains its two-argument submit
mode. Submitting the AuxPoW still verifies the committed value against the
actual parent header.

From PQ activation, the parent coinbase embedded in AuxPoW must be serialized
without witness. `submitauxblock` and the wallet's `getauxblock` submission mode
strip parent witness before constructing the submitted Syscoin block. Pools
using `submitblock` must construct the witness-free AuxPoW themselves. This
does not change the parent coinbase txid, parent Merkle proof, or Bitcoin's
own coinbase. Historical block decoding and weight calculations are unchanged;
Syscoin's own transaction witnesses and coinbase witness commitment are retained.

```text
BTCCursor {
    int32   sysHeight;  // -1 only for the genesis/null cursor
    uint256 sysHash;
    uint256 btcHash;
}
```

Every ChainLock transcript contains the complete currently accepted cursor,
even when it does not advance. A syncing node can learn the advertised cursor
from one recent CLSIG. Normal `LIVE` still requires the exact durable
block-finality predecessor. `LIVE` and the constrained current-quorum
`CATCHUP` path in Section 7.4 may use an older explicitly named
roster-authorization base only after the dual-derivation convergence proof;
the separate PoW-history path may supply an exact missing B for later ordinary
C verification. Neither path weakens the node's actual durable receipt or
cursor floor.

`btccAdvance` has two canonical values:

- `KEEP`: the cursor is byte-for-byte equal to the previous accepted
  ChainLock's cursor.
- `ADVANCE`: `sysHeight` is a scheduled candidate, `sysHash` is the ancestor of
  the ChainLocked block at that height, and `btcHash` equals that ancestor's
  stored `btcpPrevCommitment`.

An advance must be strictly later than the previous cursor and satisfy the
configured spacing/continuity rules. A signer advances only when the ChainLock
target itself is a scheduled, AuxPoW-bound candidate. At an intervening
five-block ChainLock target, or if that exact candidate is absent, it signs
`KEEP`; it never searches backwards for an older candidate.

AuxPoW authenticates the work and the merge-mining commitment, but does not by
itself prove that `hashPrevBlock` is on Bitcoin's active chain. A winning miner
can construct an otherwise valid AuxPoW parent with an arbitrary previous hash
without causing a Bitcoin fork. Miners therefore consult a local Bitcoin view
when creating candidates, and each sentry independently requires the exact
scheduled, indexed `BTCPREV` to be confirmed on its own fresh active-chain view
before emitting a ChainLock share that carries `ADVANCE`.

This Bitcoin policy is deliberately outside full-node consensus and replay.
It never changes the deterministic statement, and an unavailable view affects
only local template creation or an `ADVANCE` signing attempt. Ordinary block
validation, certificate verification, and `KEEP` ChainLocks do not invoke the
backend. A threshold certificate attests that independent sentries accepted
the live Bitcoin view; a consumer still chooses its safety level by supplying
a hash-linked Bitcoin-header proof from one or more accepted cursors and
waiting its required Bitcoin and/or Syscoin confirmation depth. Reorganization
handling remains explicit consumer policy rather than a claim that one BTCC is
immune to Bitcoin reorgs.

If the Bitcoin backend explicitly reports that the previous certified hash is
unknown, a fresh active-chain candidate may advance without resolving that old
header. The historical checkpoint remains recorded. This exception applies only
to the previous hash, not the new candidate, a payment-audit anchor, or a
roster-beacon anchor; RPC failures and malformed responses still stop signing.
Recovery retains all candidate and stable-tip checks and caps lag at 36 blocks,
or the exact depth required by a larger configured confirmation count. A
stricter configured lag still applies.
When the previous header is known, the ordinary Bitcoin-height continuity and
reorg checks remain unchanged.

### 10.2 Authenticated fixed carrier and NEVM replay

A Bitcoin cursor is not sent to NEVM merely because a miner placed `BTCPREV` in
an AuxPoW block. If candidate height `H` is also the ChainLock target, sentries
can first sign it at `H + 5`. Five more blocks are reserved for certificate
propagation, so its only carrier is `C = H + 10`. A later carrier may not roll
an old certificate forward.

Every carrier coinbase contains one canonical fixed-width slot:

```text
BTCCReceipt {                      // 138 bytes
    uint16  version;
    int32   chainLockTargetHeight;
    uint256 chainLockTargetHash;
    uint256 chainLockLogicalId;
    BTCCursor acceptedCursor;
}
```

The default body is the exact null receipt. A non-null body is valid only when
it names the exact certificate for `H = C - 10` and its target is that branch's
ancestor. An `ADVANCE` certificate must accept the cursor at `H`; a `KEEP`
certificate must retain the exact cursor in the carrier parent's receipt
state. In either case that cursor's Syscoin ancestor and persisted
`btcpPrevCommitment` are checked. Scheduled BTCPREV heights require AuxPoW; a
direct-mined block cannot omit the parent binding. A missing certificate at
its one carrier slot or an unauthenticated backend result produces a null
receipt. A non-null `KEEP` authenticates finality progress but remains a
zero/no-op toward NEVM, so an already-applied Bitcoin checkpoint is not sent
again.

An off-chain winner may temporarily carry an accepted Bitcoin cursor that is
newer than the indexed receipt cursor. Before that cursor's fixed carrier, the
next signing round keeps using the durable cursor; a descendant tip cannot be
used as premature evidence. At or after the carrier, the ChainLock target's own
ancestry makes the outcome objective. Every non-null carrier advances the
authenticated receipt prefix; only `ADVANCE` changes its Bitcoin cursor, while
`KEEP` retains it. A canonical null carrier instead leaves the whole receipt
state unchanged. A node whose durable winner is still ahead may
accept that reconciliation only after reconstructing the exact null carrier
from fully validated block-index provenance and binding the resulting proof to
the candidate, store recheck, and certificate fsync. This also covers a node
that learned a later `KEEP` winner without retaining the original `ADVANCE`;
it never makes an expired certificate or deeper fork admissible.

Live block admission verifies the exact certificate selected by
`chainLockLogicalId`, including all 801 signatures and the complete
target/cursor statement already accepted by the finality store. If the bytes
have not arrived, the most-work block becomes one bounded, non-punitive
dependency: the node requests that exact logical ID and retries activation when
it is accepted. It never substitutes zero for a non-null receipt, and ordinary
block or certificate validation never calls the Bitcoin RPC backend.

Each carrier updates a branch-local state:

```text
BTCCReceiptState {
    BTCCursor cursor;
    uint256   cumulativeHash;
    int32     latestChainLockTargetHeight;
    int32     latestReceiptCarrierHeight;
}
```

The hash commits the prior state, carrier height/hash, and exact receipt. Every
ChainLock statement signs the indexed state at its target. Once a fully
verified descendant ChainLock covers the carrier, that threshold statement
seals the ordered prefix. A non-null outcome makes the original 979,144-byte
receipt certificate prunable once no serving/bootstrap historical-sync or other
durable dependency still owns it; a canonical null outcome objectively retires the
unreceipted cursor. Until the carrier outcome is covered, a locally accepted
exact `KEEP` or `ADVANCE` remains durably retained and servable. The block index retains
each carrier's exact receipt logical ID beside the cumulative cursor/state,
allowing the receipt bytes to be
reconstructed and checked against that accumulator after the block body is
pruned. No covered full certificate is retained for audit seeding.

Historical sync starts from a separate release-pinned receipt-assumption
record containing an exact block hash, cursor, and cumulative hash. Above that
boundary all base blocks, AuxPoW, deterministic-masternode/PQ state, receipt
structure, ancestry, and accumulator transitions are executed. If an old
post-boundary non-null carrier no longer has its exact certificate, IBD durably
records a pre-seal marker and continues base Syscoin validation and sync.
The marker commits the earliest carrier and the receipt state immediately
before it, plus the terminal carrier, that carrier's exact non-null receipt,
and a monotonic revision. Another missing non-null receipt on the same branch
advances only the terminal dependency while preserving the earliest replay
boundary. Separate active and prospective-most-work markers are persisted
atomically so a crash between best-work selection and activation cannot erase
the branch that actually wins.

Before a non-empty marker becomes durable, pending DMN and PQ registry
snapshots are synchronously flushed. Its earliest active/prospective carrier
also installs the named block-pruning floor. That floor is lower-only for the
life of the obligation: later marker revisions cannot move it forward, while a
reorg may move it farther back; normal pruning resumes only after the durable
replay obligation clears. While the marker is live, every DMN snapshot produced
under its replay-retention state is synchronously written and maintenance
retains every persisted fork-local DMN/PQ snapshot, including prospective and
side-branch state. PQ registry snapshots are themselves write-through. A crash
test deliberately crosses the 1,728-entry DMN cache with a
greater-than-1,728-block null-receipt tail and proves the marker's earliest and
latest snapshots survive restart.

This retention is temporary and purpose-specific. The replay marker owns the
lower-only block floor and replay snapshot retention. The activation floor
retains the first initialization snapshots and subsequent bootstrap history
until a durable successor authenticates the chain's first receipt. An unreceipted
INITIALIZE alone cannot release that floor: an older round's certificate may
still supply the first receipt. Each accepted durable certificate also stores
its exact verified four-roster context. Every durable record whose active roster window
names a recovery-authority source also owns the exact deduplicated capsule of
that authenticated source identity universe, regardless of the record's
transition kind. The capsule replaces only the old source-identity snapshot:
each grace group's registration-cutoff snapshot (or a refreshed group's `S_q`
key snapshot) and signed-target liveness
snapshot remain retained while required. These objects replace an indefinitely
old source roster-snapshot floor without turning candidate fields into
authority. Ownership is capped at 134 distinct source IDs: at most 128 retained
authorization bases plus the durable best, unsealed BTCC, and receipt-archive
owner, plus the two historical-sync serving slots and one bootstrap role; referenced predecessors and seals
are already retained rows. Startup
accepts exactly the capsules reachable from those owners and fails closed on a
missing, mismatched, or orphaned capsule. Exact refresh `S_q` snapshots also write
through before the attempt. The stalled durable-winner floor protects later
snapshots and registry history; the existing publication barrier synchronizes
them before a new certificate and its capsule are committed. Failed attempts
do not create orphan capsules or an unbounded staged-owner list. Outside replay, ordinary non-cutoff
snapshots remain in the bounded, lossy cache. More than 1,728 same-height
non-cutoff side-branch writes therefore need not survive restart. An in-flight
verification/publication temporarily suppresses snapshot pruning. Once all
durable obligations clear, normal compaction may discard old snapshots and
sealed certificates. The design does not retain every historical CLSIG forever.

The normal admission floor needs no additional old block-body retention. Its
readiness record remains in ordinary operator snapshots until key mutation,
and pruned nodes retain the block-index ancestry used to check its reference.

The 1,728 full-list entries are a random-access availability and performance
window, not a rollback-depth limit. Every connected post-DIP3 child also writes
one branch-local inverse record to `evodb_dmn_inverse`. The record
binds the network genesis, child and parent identities, both stable DMN-state
hashes, the exact parent registration count, a chained history commitment, and
an inverse diff proportional to the DMNs changed by that block. It is written
asynchronously, then ordered by the same synchronous DMN/PQ barrier that must
precede publication of a durable UTXO best-block marker. `ReplayBlocks` uses the
same ordering.

Sequential disconnect verifies each link and reconstructs a missing parent
before mutating the PQ registry. An active disconnect also restores the one
older full snapshot entering the 1,728-entry random-access window before an
alternate branch can request a historical roster. Startup verifies the durable
tip seal and can reconstruct a contiguous missing window prefix. Missing,
conflicting, or unreadable records fail closed and require reindex; arbitrary
post-write LevelDB key deletion is detected when the affected link is used.
Fresh sync, full reindex, and `-reindex-chainstate` build the inverse database
inductively. Existing pre-journal datadirs cannot prove or backfill the pruned
prefix from the bounded full-list cache and must reindex once with this format.

The physical inverse and PQ snapshot histories are not append-only. Once an
active `ENFORCED_DURABLE_CHAINLOCK` authorizes irreversible maintenance, the
DMN store can prune an inverse prefix below an exact authenticated boundary.
The full boundary snapshot and its inverse closure remain durable, binding the
state hash, history commitment, and record hash. The PQ store similarly prunes
historical snapshot records below authenticated interval checkpoints whose
rooted lineage commitments and bounded erase manifests are verified before
deletion. Tree-ID namespace separation is reconstructed directly from each
commitment's deterministic tuple and therefore needs no retained history.

Both stores use the same versioned crash-durable `INTENT`/`WATERMARK` journal.
Bounded erase batches resume after restart, while malformed, non-monotonic, or
incompletely authenticated state fails closed. Replay floors, in-flight
finality verification or publication, ambiguous/off-branch finality, invalid
retained windows, and pre-DIP3 recovery veto destructive GC. The active and
recovery random-access windows and every fixed durable dependency survive.
Normal disk growth is therefore checkpointed and compacted; an unresolved
replay or finality obligation deliberately suspends deletion and may grow
without bound until that obligation clears.

This does not synthesize deleted Core history. Sequential rollback still needs
the corresponding `blk` and `rev` records, so the arbitrary-depth property is
for nodes that retain those records. Standard prune mode remains bounded by its
block/undo horizon except where a durable replay obligation installs its own
lower-only prune floor. Geth startup alignment rolls back only a Core suffix
that Geth never applied and does not emit Geth disconnects for that suffix. It
must not cross a durable ChainLock finality floor; if Geth is behind finalized
Core state, operators must rebuild or bootstrap Geth instead.

If Geth retained an exact applied height/hash pair ahead of Core's last coins
flush, Core keeps that pair pending while reconnecting its available ancestors.
Candidate selection is temporarily restricted to that exact prefix, even when
a competing branch has more work. Competing candidates remain available and
normal fork choice resumes as soon as a fresh, exact Geth status completes
reconciliation. Only the already-applied prefix suppresses external connect
notifications; normal local validation, durable finality checks, and certificate
acquisition continue. Missing block data or certificates leave recovery waiting
at its available prefix. Missing headers pause activation until their ancestry
is available, except that a fresh Core activates canonical genesis so startup
can open peer header acquisition. Public
readiness, new local signatures, mining templates, and snapshot activation wait
until Core reaches the pair and a fresh Geth status confirms it. A conflicting
applied pair or an attempted connection outside that prefix remains a local
recovery error, rather than marking its blocks consensus-invalid. Once Core
reaches the prefix, unavailable status is bounded by `-gethstartuptimeout`
(default 300 seconds, `0` means unlimited). Expiry stops startup and preserves
the pairing obligation; time spent acquiring the prefix does not count.

The separate `preseal_snapshot_window <= 1,728` deployment check remains
intentional. Before the first durable missing-certificate marker exists, all
four historical quorum rosters must be available by arbitrary block lookup.
The inverse journal supports sequential parent reconstruction and is not a
replacement for those random-access roster snapshots.

After base IBD, recovery follows Section 7.4. Ordinary catch-up is limited to
the current latest signable target on the active branch or a competing branch
that shares its `H - sign_lag` boundary. The independently selected B/E
historical capability can first cover an old marker prefix without advancing
finality. Without that coverage, an older uncovered marker can instead be
authenticated by its exact terminal `KEEP` or `ADVANCE` at
`T = C - 10`, or by a fully valid active-branch certificate at or above `C`
that descends through the terminal carrier. For the covering form, the node
recomputes the retained receipt range from the marker's recorded predecessor
state and requires the result to equal the candidate's indexed and signed
state. In either form, all 801 signatures are verified before the retained
carrier scan, and the marker revision remains part of the crash-durable
publication authorization described in Section 7.4.

Base Syscoin sync and enforcement of an already durable ChainLock continue
while the prefix is uncovered, but new signing is paused and the paired Geth
path skips all execution notifications from the earliest marker onward. It
fails closed rather than substituting a zero checkpoint. Once the exact or
covering certificate is fully verified and durably accepted, base finality
enforcement may resume even if Geth is absent. A verified PoW-history endpoint
can also release the covered prefix's historical-authentication gate without a
newer finality certificate; all suffix and local signer checks still apply.
New local ChainLock and payment-audit signatures additionally wait for active
execution recovery to finish and for a fresh Geth applied count/hash to cover
the exact active-chain signing target (the seal for an audit), including that
target's own NEVM block. An executed descendant on the same branch suffices;
a buffered acknowledgment does not. The signer rechecks execution and local
capability before consuming signing slots and before announcing its shares.
Certificate acquisition, verification, import and enforcement remain available
while this local signing gate is closed. The NEVM replay obligation remains
until Geth is available: Syscoin replays exact carrier values from the earliest
active boundary, proceeds beyond the authenticated terminal only through null
or individually verified receipts, and clears the marker only after Geth
reports the exact applied height and last Syscoin block hash and reaches the
active tip. Count alone is insufficient because an equal-height Geth state may
be on another branch. Disconnect/reorg notifications observe the same applied
boundary, and replay rechecks the exact branch around external notifications.

NEVM-connected miners with an active-branch receipt replay or payload-repair
obligation cannot create or receive cached block templates until execution
replay completes, even if public IBD has already finished, the missing
certificate has been authenticated, or repaired payload bytes are stored. The
check follows the active branch; an unrelated prospective marker or absence of
new finality certificates alone does not block templates.

Deferred replay explicitly flushes Geth's buffered connects before selecting
its starting pair and after each bounded batch. A flush uses `nevmcomms flush`
and requires the distinct `flushed` response, followed by an exact applied-pair
query; an older Geth's generic `ack` is insufficient. The final batch cannot
clear its marker until the reported pair matches. Marker-bound disconnects
also flush before querying ownership, so a buffered prefix from an interrupted
pass is accounted for before unwinding. Ordinary sync batching and read-only
status queries keep their existing behavior. Deferred recovery requires the
companion Geth flush support and classified connect results. Follow the paired
[NEVM upgrade order](nevm-zmq.md#upgrade-order): upgrade Core first, or stop
both processes and upgrade them together before resuming recovery.

The marker supplies authorization bounds, not the missing certificate. An
honest peer must still serve the receipt-selected B for historical coverage,
or the exact terminal or a valid covering certificate for the marker path.
The boundary permits future recovery signing during an outage, but cannot
replace unavailable certificate bytes or the required live signers. Unresolved
obligations can therefore pause progress while base Syscoin continues. Keeping recovery possible during
that outage intentionally permits unbounded block-file and DMN/PQ database
growth, and synchronous DMN persistence adds per-block I/O and latency. Disk
exhaustion or an fsync failure stops the affected transition fail-closed.

Old `CBTCCheckpointSig`, BLS BTCC shares, `BTCCSIG`, and aggregate BLS
verification are removed. The compact PQ receipt described above replaces the
legacy carrier proof. Public-network BTCC activation remains disabled until the
activation height, candidate schedule, and independent receipt assumption
boundary are assigned.

### 10.3 Payment-only participation audit

The payment audit discourages registered operators from collecting rewards
while remaining unavailable to the PQ finality network. It is deliberately not
PoSe: its state never changes `nPoSePenalty`, `nPoSeBanHeight`, deterministic
masternode validity, MNAUTH eligibility, quorum thresholds, or collateral
validity. Beginning at `A`, the exact parent registry must give a payee an
active global key and a `FROZEN_PRESENT` child root for the payment's target
epoch. Preparation and legacy payments below `A` are unchanged. Payment
probation then filters only that root-capable deterministic queue. If every
root-capable payee is withheld, selection falls back to the same root-capable
queue so an audit outage cannot remove its last payee. When the authenticated
post-activation state has no root-capable valid payee, blocks can still advance
the registry and restore eligibility. The ordinary coinbase allowance is then
the miner's `(subsidy + 3) / 4 + fees`, using integer division: the normal miner
subsidy share plus all transaction fees. The sentry subsidy remains unminted,
and no sentry seniority or minimum-payment top-up is created. With that full
allowance claimed, fees are transferred without being burned and ordinary net
issuance is `(subsidy + 3) / 4`, before any other burns. Required governance
payments remain separate and unchanged. Missing or unreadable eligibility state
is not an empty set and still fails closed. Normal parent-state payee selection
and the existing half-fee split resume as soon as an eligible operator exists;
registration alone need not satisfy the root cutoff.

One audit is attempted per 288-block epoch, about twelve hours at the nominal
2.5-minute spacing. Its subject is the newest frozen 400-member roster, not
every registered masternode. The epoch contains 24
retrospective response rows `A[0]..A[23]`, ten blocks apart. Every row is both
an eligible ChainLock target and a BTCC candidate; its observation deadline is
`A[i] + 20`. A subject's ordinary `ADVANCE` ChainLock share is its positive
response, so the subjects produce no extra signature type. A response is valid
only for the exact epoch, row, frozen descriptor, member slot, ordinary
ChainLock statement, and child-key proof.

Authenticated roster peers reconcile each open row with a fixed 125-byte
`PQPOSEHAVE` bitmap and 3,050-byte `PQPOSERESP` objects. A response is written
to the staging WAL before relay. At the deadline the store issues a real fsync
barrier, replaces raw shares with a checksummed local 400-bit summary, and
refuses later mutation. At most two raw rows are open and 24 summaries are
retained for the epoch. Restart discards a row that never reached its durable
freeze barrier; it never moves a deadline.

After all row deadlines, an ordinary strict-fresh `ADVANCE` target `K` commits
the Bitcoin anchor. Live K signing applies the configured candidate policy
with an effective maximum lag of 36 Bitcoin blocks. The audit seal `B` is the
first non-BTCC ChainLock target at least 240 Syscoin blocks after K. Before
signing the audit, each node rechecks K on the active Bitcoin chain, selects
the exact active Bitcoin header at `H(K)+37`, and requires at least six
confirmations (or the larger configured minimum). The audit seed is the exact
non-null BTCC receipt carried at `K+10`, not a retained copy of K's full
certificate. Its logical ID, target, and accepted cursor are reconstructed
from the branch-local receipt index and checked against the cumulative receipt
state; a null K+10 receipt means that epoch produces no audit. That future
Bitcoin hash, receipt-bound K, the network genesis, and the subject descriptor
select one already frozen row. An operator cannot wait for row selection and
then back-sign the selected old response.

The audit uses a separate purpose-domain scheduled SHRINCS certificate. For each
reporter child, signer and verifier validate the full payment-audit schedule and
derive `231 + (sealEpoch - childEpoch)` at the exact seal B; the four active
reporter epochs therefore use leaves 231 through 234. Its common statement
binds the exact K+10 receipt projection, the selected row and deadline, the
ordinary B statement, the subject descriptor and valid-member bitmap, and the
previous payment-state root.
Observation is deliberately not a common bitmap: every one of the 801 audit
signers carries its own frozen 400-bit report. This avoids fragmenting the
one-time audit slot when honest signers observed slightly different response
sets. Each audit share is 3,410 bytes. Each final report witness is exactly
1,270 bytes: one 50-byte report bitmap plus one 1,220-byte authenticated child
signature. The final `PQPOSECERT` is 1,019,543 bytes: exactly 267
reporter/signature witnesses from each of three selected active rosters,
announced and requested by exact witness ID.

Reporter-roster authorization is portable with the audit statement: it is
derived from `B`'s declared previous ChainLock on `B`'s branch, using the same
`0111`/`1111` prefix rule as the ordinary seal. Caching the full `B`
certificate does not widen that mask. `B` plus each retained response share
must name the unique eligible successor of its own declared predecessor before
crypto or staging. Audit shares from an unauthorized slot are discarded before
signature verification or signer-journal reservation, and the final audit
selection must be a subset of the derived mask.

For each subject and selected reporter roster, at least 134 positive reports
classify the subject online in that roster. The subject is online if any of the
three selected rosters reaches that threshold and missed only if none does.
With fewer than 134 positive reporters in every roster, a fully absent subject
cannot escape by choosing another valid 267-member witness. Delivery to at
least 267 reporters in any two of the four active rosters is unframeable under
any valid three-of-four mask, because every selected mask includes one of those
two rosters. Delivery in the 134..266 range remains a documented degraded
region in which witness selection can affect classification; it cannot create
two accepted states because the receipt binds one exact witness.

New misses apply only when at least 300 subject members that are still
consensus-valid classify online. A positive always clears that operator's
prior miss, even when the audit is otherwise inconclusive. A current-valid
subject missed by two consecutive conclusive audits reaches the capped miss
count of two and has payments withheld. One miss does not affect payments.
The state is keyed by collateral `proTxHash`; reconnecting, changing IP,
restarting, or deleting local runtime state cannot reset it.

Payment probation affects payment selection only. It never enters finality
membership or ordering, so withholding or recovery never removes or reorders an
operator in a frozen finality roster. Recovery from the capped two-miss state
sets payment eligibility to the positive receipt's carrier height, placing the
operator at the back of the deterministic payment queue. All 400 roster seats
continue to use the existing root-first, epoch-hash score, and collateral
ordering; probation state never enters that selection. Under an unbiased
epoch-score model, `N = 3000` confirmed, valid, root-capable candidates give
each operator a `400/3000` marginal selection rate and a 7.5-epoch/3.75-day
long-run mean roster-appearance interval. That expectation is not a consensus
timing guarantee, and payment withholding still requires two conclusive missed
appearances. Missing or inconclusive audits never create a bounded penalty or
recovery time.

The only on-chain audit data is `pqar || PaymentAuditReceipt`, a fixed
409-byte tagged segment (four-byte marker plus 405-byte receipt) placed before
the ordinary `btcr` receipt and optional `btcp` suffix. Each receipt slot from
the first carrier at least ten blocks after B until the next audit seal may
carry the oldest applicable audit; honest miners retry throughout the roughly
27/28-carrier window. Null is an explicit fail-open no-op and has an all-zero
bitmap. A non-null receipt names the logical ID, exact report-witness ID,
commitment hash, result hash, seal block, carrier height, next probation-state
root, and the appended 50-byte `online_members` bitmap. The receipt-state
accumulator hashes the entire canonical receipt, so the classified 400-member
bitmap is part of the on-chain hash-linked commitment.

Live validation requires the full `PQPOSECERT`: it verifies all 801 signatures,
rederives the exact subject roster, classifies the reports, requires
exact equality with `online_members`, and replays the transition against the
carrier parent's deterministic-MN and probation state. The receipt updates a
branch-local audit accumulator and hash-addressed probation state; later
ordinary ChainLocks sign both the cumulative receipt state and probation root.
Reorg undo is exact and branch-local, and payment selection reads the parent
state so the transition begins at the following payment. A missing live witness
defers only the dependent branch. Store or database corruption is a local error
and is never converted into peer misbehavior or permanent block invalidity.

If an exact requested historical audit is present but the ordinary seal needed
to derive its reporter rosters is no longer in the recent winner set, that
pending carrier owns one `PAYMENT_AUDIT_SEAL` request lane. The immutable audit
statement supplies the exact seal statement and logical ID. If its ordinary
authorization base is missing, the receiver follows the branch-selected base
identities through strictly decreasing heights in that same lane. For each
dependency, `GETCLSIG(id)` solicits an offer and `GETCLDATA` requests the
chosen witness. Its bytes must rebuild the ordinary branch-bound
authorization and pass all 801 signatures before they
become a verified authorization-only record. As dependencies become available,
the receiver retries the seal and then the exact audit witness. No peer may
substitute an unrelated old certificate or use the request as finality.
Publication rechecks the carrier, branch, source token, and exact request owner
at the fsync boundary. If recovery rosters were used, the atomic record also
retains their exact authenticated source universe. A replaced owner or stale
response cannot clear the current lane. If another path installed the
byte-identical seal during verification, the audit can retry from the local
record without a peer-failure cooldown.

Every audit-window owner and the authorization base named by its seal remain
servable until that window's exclusive carrier end. Expiry is clocked only by
the durable best ChainLock; an authorization-only or archive-only certificate
at a future height cannot age out older live dependencies. The fixed 128-record
cap exceeds the protocol maximum of simultaneously live owners and bases, and
startup imports are order-independent. Once durable finality crosses the
carrier end, ordinary bounded eviction may remove both records.

Historical IBD and marker-bound replay do not require an already pruned
1,019,543-byte certificate. If the full witness is absent, the node rederives
the subject roster from the historical snapshot, applies the committed
`online_members` bitmap, and requires both
the resulting probation root and cumulative receipt state to match the block
index. This compact replay is provisional, not quorum authentication. Before
publishing the provisional transition, the node fsyncs a checksummed pre-seal
containing the earliest carrier and predecessor receipt/probation roots, the
terminal carrier and receipt, and a monotonic revision. Active and prospective
branches have separate markers, and the block/DMN/PQ inputs needed to replay
either prefix remain protected from pruning.

Payment-audit NEVM replay can finish without a newer covering CLSIG when the
required ordinary proofs are available. The node first requests the exact
terminal audit. A fully verified ordinary seal, or an ordinary archive audit
whose admission verified that seal, authenticates the cumulative states at
the seal block. That block can serve as a local replay floor even if earlier
audit witnesses were pruned. The node still verifies the terminal audit's
exact receipt and probation transition and every later non-null receipt; a
seal alone does not verify its later audit. Without such a floor, retained
individual proofs can verify the missing prefix in order.

If the seal's ordinary authorization ancestry has also been pruned, a separate
historical path can verify the terminal audit for replay only. After base-block
sync and any snapshot background validation, the active branch independently
selects the existing PoW-history endpoint
`E = LatestEligibleChainLockTargetHeight(tip) - sign_lag`. The exact terminal
carrier must be at or below E, and E must remain above the actual durable
winner D, or the activation predecessor if D is absent. Accepted and durable
best identities must agree when selecting and publishing the proof. The
canonical carrier receipt, marker, branch provenance, indexed states, and
historical snapshots must all match. An audit that is still newer than E uses
the ordinary dependency path; once it becomes eligible, the scheduler releases
only that owner's stalled seal request and retries its exact audit witness.

This path uses the existing PoW-history trust assumption for the missing
ordinary authorization edges. It does not prove that those omitted edges were
signed. The full audit statement commits to its embedded seal statement, and
the receiver reconstructs canonical reporter and subject rosters, checks the
schedule, seed, ancestry and state roots, and verifies all 801 audit signatures.
After verification it rederives the same inputs with the active chain stable
and computes the exact probation transition. Before publishing replay authority,
it synchronously persists the complete audit in the separate
`llmq/pq-payment-audit-recovery` database. A failed write leaves replay blocked.
The resulting authority is a separate, immutable RAM-only replay proof. It never enters the ordinary audit archive or
ChainLock store, serves as an ordinary authorization base, supplies signing
authority, or authorizes GC. Historical ingress runs before ordinary archive
duplicate handling; a failed eligible historical verification cannot fall
through to ordinary admission.

The recovery database retains at most two full audit packages, with a fixed
manifest and checksums bound to genesis, exact witness, and carrier metadata.
These raw bytes carry no saved verification authority. They remain available
through the existing exact `GETPQPOSE`/`INV`/`GETDATA` flow after marker completion,
restart, and reindex. An outstanding marker retries its locally retained package
at the normal bounded request cadence, reconstructing current context and
verifying all 801 signatures again. A pending raw-only witness does not suppress
the ordinary network download when historical verification is not yet eligible.

Admitting a third fully verified package atomically replaces an unowned old
package: either its carrier is off the active branch, or a strictly later epoch's
verified embedded seal covers its exact active carrier. Both marker-owned
witnesses are protected. Obsolete branch packages are preferred, then the oldest
covered package, so the most recent preceding package remains available. This bounds retained raw data to
about 2.09 MB without advancing ordinary audit or probation GC. Separate raw
retirement requires an authenticated existing ordinary checkpoint covering the
exact active carrier; marker deletion alone never deletes the saved package.

The historical proof binds frozen E and its block hash, actual durable D,
the exact marker/carrier and receipt, both indexed receipt states, the
probation root, and the roster/probation/provenance source generations.
Descendant tip growth preserves frozen E; a changed supporting branch, durable
identity, marker revision, or source revokes the proof. Restart discards it and
any partial validation frontier, so an outstanding marker requires fresh
verification. A bounded scanner reads actual scheduled receipts, checks every
indexed accumulator and probation-root transition above the selected replay
floor through the active tip, and rejects unavailable or inconsistent suffix
data. Replay rechecks its proof
before external engine operations and finalization. It clears the durable
marker only after the engine flush and exact applied height/hash match the
active endpoint. Count alone or a null tail does not authorize completion.

Irreversible audit-prefix pruning still requires a descendant CLSIG verified
with all 801 signatures under ordinary deterministic rosters, on the accepted
active branch at or above the terminal carrier, descending through that carrier
and the durable predecessor, and signing the exactly recomputed cumulative
receipt state and probation root. A replay proof or marker cannot replace that
finality. After the covering CLSIG and reconstructed state are durable, the
node first forces the active chainstate to disk, ordering the DMN,
PQ-registry, payment-state, and UTXO best-block markers before any irreversible
GC. It then atomically persists a monotonic audit checkpoint and deletes every
full audit certificate at or below the checkpoint epoch; hash-addressed
probation-state GC follows as a separately committed, idempotent step. A crash
can therefore leave extra data to prune, but cannot restart below a state root
that GC already removed. The checkpoint binds the terminal carrier's receipt
epoch and cumulative hash to the covering winner's target height/hash and exact
logical/witness IDs; regressions and same-epoch conflicts fail closed. Reads,
admissions, and pins for the retired prefix are rejected, while the
live/uncovered suffix remains servable.

A completion record in the probation-state database binds the immutable
authenticated deletion boundary. The periodic finality scheduler therefore
does not flush chainstate, rewrite the archive, rescan probation state, or issue
an fsync when revisiting the same boundary, including under a newer authorizing
winner. One synchronous chainstate-and-GC sequence runs only when the boundary
advances or when a crash or `-reindex-chainstate` leaves that completion record
behind the durable archive checkpoint.

While a marker lacks the applicable verified coverage or replay proof, base
block sync and enforcement of an already durable ChainLock continue, as do
permitted inbound certificate verification and exact proof requests. New local
finality signing/publication, payment-audit production, fully authenticated
readiness, and paired NEVM execution from the provisional boundary remain
gated. A verified replay proof permits only the checked replay described above;
ordinary participation and signing checks still apply, and destructive GC
retains its separate durable-finality requirement. A crash, marker revision,
branch change, or failed state/checkpoint/certificate fsync cannot erase the
outstanding obligation or turn provisional state into ordinary authority.

Consequently, an already authorized participating node that restarts or falls
behind can recover through a covering CLSIG, retained ordinary proofs, or the
eligible terminal audit's historical replay proof. It need not retain a
permanent 1,019,543-byte-per-epoch audit archive. Recovery still requires the
chosen full certificate bytes and the historical inputs needed to verify them:
hash commitments cannot recreate pruned witnesses or unavailable snapshots.
If neither local storage nor reachable peers can supply an applicable proof,
or required historical inputs cannot be reconstructed, the node keeps its
obligation and waits.
Covered certificates remain prunable only under the durable checkpoint rules.

These paths do not release public activation or historical-replay quarantine.
A fresh, full-reindex, or snapshot-reconstruction node that is not yet
authorized to participate still needs the authenticated legacy handoff or
release checkpoint and complete replay before restoring/requesting
finality authority or becoming live. Null or inconclusive audits remain
fail-open no-ops for new misses.

The protocol proves possession and use of the registered child key during one
of 24 deadlines selected only later. It does not mathematically prove that an
operator ran a Bitcoin process continuously. The deterrent makes a free rider
remain ready for all 24 retrospective opportunities, while BTCC safety
continues to rely on the threshold of independent sentries that validate
`ADVANCE` against their Bitcoin views. Payment-audit activation is part of the
same currently unshipped PQ/BTCC consensus launch; no released chain contains
any payment-audit history.

## 11. Height-only activation and legacy replay

### 11.1 Activation boundary `A`

Each network assigns one consensus height:

```text
nPQActivationHeight = A   // first PQ-only block
```

The boundary has deliberately narrow meaning:

- Blocks below `A` replay legacy provider and quorum data through fixed-size
  opaque codecs. Their BLS/DKG cryptographic validity is assumed, while all
  non-BLS structure and deterministic state effects are still checked.
- Block `A` and every descendant use only PQ provider authorization,
  root-qualified payments, deterministic PQ rosters, and PQ finality rules.
- The same `A` requires [Frame proofs for NEVM mints](shrincs-payments.md#bridge-claims-at-activation).
  The Syscoin claim block determines eligibility. Pause new deposits and
  settle all legacy mints by `A-1`. From `A`, even a matching `TokenFreezeP2MR`
  event from a non-Frame transaction is insufficient.
- `A` alone carries no block hash or reconstructed-state root. The initial
  activation release uses locally validated legacy provenance. A subsequent
  bootstrap release may pin the now-known exact `A-1` block with
  `hashPQLegacyBootstrapBlock`. Fork choice above that authenticated legacy
  boundary remains valid-most-work until PQ finality constrains it.
- The configured initial predecessor height is `A-1`. Its hash is read from
  the fully validated candidate branch and checked against the captured local
  pin or optional release checkpoint, never selected by the first message
  observed on the network.
- The first fully verified certificate is written durably before enforcement.
  Its signed predecessor and target ancestry bind the actual branch. Invalid,
  incomplete, or merely first-seen data cannot pin a hash.
- If finality is unavailable at activation, base-chain mining and fork choice
  continue. Initialization advances at fixed four-epoch boundaries until a
  usable round obtains its real Bitcoin `H+37` value and threshold shares.
  Enrollment can continue after activation. The spork may remain disabled
  throughout the upgrade and be enabled when operators are ready.
- Destructive DMN/PQ history GC is disabled until a durable enforced winner
  exists. Thereafter normal branch snapshots, inverse undo, rooted checkpoint
  segments, and restart journals provide the authenticated pruning boundary.

Configuration checks require `A > 0`, `A >= DIP3`, registry preparation
strictly before `A`, the first round's snapshot coordinates at or below `A-1`,
and the first target after `A-1` to be the canonical phase-3 BTCC target. These
are schedule geometry requirements, not a requirement that those first snapshots
already contain PQ-enrolled operators. Regtest exposes only
`-pqactivationheight`; there are no migration block-hash or state-root options.
Public-network overrides remain forbidden and activation is release-disabled
until a complete profile is compiled for that network.
The optional legacy bootstrap hash is a separate release-authenticated trust
anchor. It remains null in the current public profiles; populating it without
a valid activation height is a configuration error. It is not inferred from
peers, a first certificate, or `defaultAssumeValid`, and `-checkpoints=0` cannot
disable it. It is excluded from the PQ certificate schema so later bootstrap
releases consume the same certificates as the initially migrated network.

The release-updatable BTCC receipt assumption `R` remains a separate exact
record containing a block hash, cursor, and cumulative receipt-state hash. It
does not become the ChainLock predecessor and need not be at or after `A`.
Before the first carrier it is valid only with the canonical empty state;
afterward it must land on an exact carrier and match the recomputed state. The
compiled assume-valid boundary must remain below `A` and strictly
below `R`.

This model adds no wire field or block-index serialization version. The local
finality schema commits `A-1`, all schedules, `R`, genesis, and the signature
profile, but no optional legacy bootstrap hash. A persisted winner carries its own
signed branch identity and is fully reverified on restart. Public profiles are
still disabled, so there is no released production database migration to infer.

### 11.2 Local activation handoff

The BLS-free binary can upgrade a datadir validated by the existing legacy
binary through `A-1`. Before resetting state, it records the old coins endpoint
and its exact `A-1` ancestor in the separate, fsynced `pq-upgrade` database.
Legacy database formats, fully validated block indexes, the matching persisted
masternode snapshot, and locally retained block files are required. This is
local deployment provenance, not consensus state or a configured activation
hash. A datadir already replayed by the BLS-free binary cannot supply it.

Before authorizing the automatic reset, preflight reads each complete framed
block record and checks its indexed identity, proof of work, transaction Merkle
root and witness commitment. For NEVM blocks it also binds the complete encoded
Ethereum header to the coinbase commitment, checks its transaction and receipt
roots, and recomputes the transaction trie, uncle-list hash and optional
withdrawals trie from the retained payload. These checks use the bytes already
read; they do not start Geth or add another disk pass. Truncated, malformed or
commitment-mismatched records therefore fail before coins are erased.
Interrupted preparation repeats this check while the original coins endpoint
remains; ordinary `REPLAY_READY` restarts do not scan history again. These are
disk-integrity checks under the captured legacy validation provenance, not a
second execution of Core scripts or Geth. They cannot guarantee subsequent
execution succeeds or protect against disk damage occurring after inspection.

- Stop the old node cleanly at `A-1`, then start the activation release with
  its complete deployment profile and pruning disabled. Keep consecutive,
  readable block files starting at `blk00000.dat`. Restore complete history
  before starting if the legacy node pruned any of it.
- A 5.1.3 index has no SHRINCS schedule. When legacy validation has already
  reached the start of preparation, the first launch automatically rebuilds
  the block index from the checked local files, along with chainstate and
  auxiliary indexes, and resets paired Geth. Cached validity decisions from
  the preparation period cannot carry over. Allow time for a full replay.
  Keep `pq-upgrade` and the block files in place. Restart the same release
  after interruption. The reindex marker remains set through block import
  and best-chain activation. A clean restart after completion reuses the
  rebuilt index.
- Replay is bound to the saved `A-1` branch. If the old node advanced beyond
  that boundary, its suffix is checked under PQ rules; its old validity flags
  do not authorize it. Participation is unlocked only after the rebuilt chain
  reaches the captured predecessor. A loaded tip at or above `A` must also
  carry block `A`'s complete PQ validation provenance. Geth bootstrap cannot
  carry the first rebuild past the captured legacy boundary.
- An empty datadir or reindex without captured legacy provenance starts in
  historical-replay quarantine. Mining, provider admission, MNAUTH, governance,
  PQ share/certificate traffic, certificate restoration, and ChainLock
  enforcement remain disabled until the handoff is authenticated. Without a
  compiled legacy bootstrap checkpoint this quarantine does not self-promote,
  even after block `A` or the first PQ certificate.
- With `hashPQLegacyBootstrapBlock` configured, fresh nodes first obtain its
  header ancestry, then replay the exact legacy prefix. The checkpoint does not
  supply UTXOs or deterministic-MN state: ordinary replay reconstructs them.
  Only after the active coins and auxiliary state have successfully applied
  `A-1` does the node durably pin that boundary and release the handoff gate.
  Header-only, connecting-but-unpublished, assumed-valid, and active-snapshot
  views cannot authorize this transition. A loaded post-activation tip also
  requires block `A`'s complete PQ validation provenance.
- Existing Geth alignment, historical PQ authentication, and IBD readiness
  remain independent gates. The legacy checkpoint itself needs no currently
  online Sentries, enabled ChainLock spork, or new certificate. Reindex must
  replay the prefix again before reopening participation. A conflicting saved
  pin or migration record fails before a requested database reset; it is not
  overwritten by a later release's checkpoint. An older sync-only chainstate
  whose prefix cannot be matched to known checkpoint ancestry requires
  `-reindex-chainstate` and its paired Geth rebuild.
  A loaded suffix missing full validation provenance at `A` requires the same
  rebuild with `-assumevalid=0`; waiting for more blocks cannot supply it.
- The imported `A-1` pin is a local transition checkpoint. This BLS-free process
  rejects any disconnection that would cross it, even before the first durable
  PQ ChainLock. Replacing the legacy prefix requires a separately validated
  legacy datadir; replay alone cannot replace the journal. Reorganizations strictly
  above `A-1` remain subject to the ordinary PoW and PQ-finality rules.
- A public all-sentinel profile remains sync-only and never advertises live
  authority. Regtest bypasses this deployment handoff so activation fixtures
  retain their existing behavior.

`A` must not be a superblock height. Historical replay intentionally does not
consume live governance authority before the pin, while the strong provenance
needed to unlock quarantine requires exact validation of block `A`; selecting
a superblock would make those requirements circular.

### 11.3 Opaque legacy codecs

Blocks and deterministic state below `A` still contain BLS-shaped fields.
The final implementation retains fixed-size opaque types only:

```text
LegacyBLSPublicKeyBytes  = 48 bytes
LegacyBLSSignatureBytes  = 96 bytes
```

The codecs preserve legacy/basic version selection, exact byte order,
serialization hashes, zero-byte null representation, dynamic bitsets, provider
payloads, final-commitment payloads, deterministic-MN state/diffs, and EvoDB
records. They never parse a curve point, perform subgroup/canonical checks, or
call a BLS library.

For blocks below `A`, compatibility replay assumes historical BLS/DKG
cryptographic validity. It still performs non-BLS deterministic state effects
needed by descendant consensus, including:

- provider registration/update/removal and uniqueness rules;
- bounded commitment height/hash/schedule and bitmap decoding;
- payments, confirmations, bans/revivals, and collateral removals; and
- byte-identical transaction, block, and state serialization.

Although legacy commitment cryptography is assumed, a node syncing from
genesis still reproduces the narrow deterministic `validMembers` PoSe
transition below `A`. Those bounded opaque bitmaps affect ban state, payee
eligibility, seniority, and therefore state needed to validate later blocks.
Replay performs no BLS operation and is
retired at `A`. Provider, collateral, payment, and PoSe state continues
normally into the post-activation deterministic-masternode list.

At and above `A`, legacy provider versions that require BLS, BLS final-commitment
coinbases, DKG messages, BLS recovered signatures, and BLS ChainLocks are
invalid or unsupported as specified by their layer. No post-activation code
path can deserialize a BLS field into a cryptographic object.

The final production build removes chiabls/dashbls, BLS workers, verification
vectors, secret shares, recovered-signature databases, DKG session code,
`QFCOMMITMENT`, DKG contribution/complaint/justification messages, BLS signing
RPCs, and DKG spork control. Old auxiliary DKG/vvec/secret-share databases use
retired namespaces and are ignored. Deterministic state databases must remain
readable through the opaque codecs.

## 12. Rollout versus final activation

PQ registration may continue after activation; pre-activation registration and
shadow operation are optional rollout preparation. This implementation is
BLS-free. Its current public-network parameters deliberately select an
all-sentinel compatibility-replay profile: legacy chain data remains replayable
for sync and reindex, but no legacy or PQ ChainLock finality service starts. It
is not an authoritative public-network upgrade, and supplying only part of a
public activation profile remains a startup error.

Regtest additionally exposes one explicit preparation-only configuration: the
registry/quorum schedule is complete, `-pqfinalitypreparation=1` is present,
and activation, BTCC candidate, and receipt-assumption fields remain
unassigned. That state constructs no finality store and cannot sign, accept,
restore, or enforce a PQ ChainLock.

### Upgrade and optional preparation

See the [5.1.3 Sentry upgrade guide](sentry-migration-5.1.3.md) for the
owner, hosting provider and self-hosted procedures at activation.

An existing validated legacy datadir captures its exact `A-1` predecessor and
rebuilds Core and paired Geth state through the migration described above.
Operators can then confirm their first PQ owner enrollment and register their
global SHRINCS operator and scheduled SHRINCS child root while ChainLocks remain disabled
by spork. A preexisting operator registration is retained. The first eligible snapshots
that include the new owner can select that operator. Sentries also need a registered
PQ voting delegate for rewards. Their deterministic MN
identities and historical commitments are reconstructed during replay.
PQ enrollment transactions extend that state on the upgraded chain.

Configure both seeds in the operator daemon's `syscoin.conf`. Set
`masternodeoperatorseed` to the 48-byte SHRINCS operator seed and
`masternodechainlockseed` to an independently generated 32-byte ChainLock
seed. Encode each nonzero seed as hex. Never derive the ChainLock seed
from the operator seed. The owner wallet authorizes
enrollment and retains its separate owner credential.

As registration reaches each round's cutoffs, later four-quorum sets become
usable. Once enough eligible operators supply threshold shares and the spork
allows signing, the current initialization round can establish PQ finality.
Nodes do not choose roster membership from their local peer counts or the time
they received the spork. Every node derives the same round and frozen snapshots
from the validated chain. Operators missing a round can join subsequent rounds.

The initial rollout does not need to predict `A-1`'s hash. After upgraded
Sentries establish finality, independently verify the common legacy boundary
using the legacy-validated chain and publish its exact hash in a subsequent
bootstrap release's chainparams. That release enables fresh datadirs through
the replay path above. Publishing this constant explicitly trusts that legacy
history; replay does not restore the removed BLS signature verification. A
separate deterministic-state root is unnecessary when all state is replayed.

Optional shadow operation can exercise key coverage, threshold shares, latency,
and restart recovery before enabling finality. A separate public preparation-only
profile would still require an explicitly supported release; the regtest profile
is not a public-network override. Such a release and four successful pre-activation
shadow epochs are not prerequisites for the migrated-datadir rollout.

The activation profile fixes the height, schedules, roster parameters, and
separate receipt assumption `R`. It does not predict a future block hash or state
root. Legacy BLS/DKG objects are replayed below `A`; none grants live authority
above `A`. Block `A` begins the new consensus rules independently of when the
first PQ finality certificate succeeds.

### Stage D: final BLS-free activation release

Publish the BLS-free activation release only with the complete manifest. Historical BLS data uses the isolated opaque decoder below `A`.
An existing sentry keeps its one-time ECDSA owner enrollment path after `A`. An existing legacy datadir can preserve its
validated `A-1` predecessor, rebuild locally, and follow valid-most-work history
until a fully verified durable PQ certificate establishes finality. A clean
BLS-free datadir remains quarantined until a bootstrap release supplies the
authenticated legacy checkpoint and its replay completes. An active snapshot
does not substitute for that replay. An
all-sentinel release remains a non-authoritative compatibility-replay/sync
build, and a partially populated public profile must never start. The future
preparation release must identify its no-finality profile explicitly rather
than weakening that partial-profile check.

The activation release requires protocol 70018 at the VERSION handshake,
including during initial sync. Upgrade all block peers at the handoff. Replace
any development build that advertised 70018 before supporting `blocknopoda`.
Quorum peers must also authenticate. There is no downgrade path back to BLS.

## 13. Failure behavior and safety invariants

The implementation must preserve these invariants:

1. There is exactly one deterministic descriptor per epoch and no miner- or
   network-chosen quorum commitment.
2. Epochs and child-key expiry advance on schedule even when finality stalls.
3. Active quorum membership and keys are frozen at their cutoff/snapshot.
4. A child key is authorized for one epoch, one profile, and exactly the
   scheduled leaf domain 0 through 234; leaves 235 through 255 are invalid.
5. A sentry never generates two child signatures from the same physical leaf.
6. A reorg cannot refund a journal entry or cross an accepted durable ChainLock.
7. A final CLSIG proves exactly 267 valid distinct slots in each of exactly
   three distinct active quorums for one common statement.
8. Failure to form a CLSIG affects finality/bridge liveness, not base-chain
   block validity or mining.
9. A missing scheduled BTC candidate keeps the prior cursor and does not stop a
   Syscoin ChainLock.
10. Historical base-chain replay depends on valid-most-work chain data below
    height `A`; there is no configured historical block or state commitment.
    Assuming pruned receipt certificates requires exact release-pinned `R`;
    resuming after a gap requires exact current-window block-predecessor
    chaining, bounded-current `CATCHUP`, or the exact-terminal/covering
    exception bound by a durable pre-seal marker. An older roster-state base is
    usable only when retained as a fully verified certificate and its result
    converges with a canonical projection from the current winner.
11. ECDSA alone cannot replace an already active global PQ key.
12. No final-production code path invokes BLS or DKG cryptography.
13. Every `LIVE` CLSIG names the exact locally durable block predecessor. Its
    roster-authorization base normally names that certificate; a higher
    same-branch statement may name an older exact verified base only when dual
    derivation preserves the current active authority and future-beacon state,
    apart from the candidate-bound null-carrier exception. Before the first
    certificate, normal `LIVE` names height `A-1`, the actual candidate-branch
    block at that height, and a null BTCC cursor.
    Trusted startup restoration may reinstall only this node's checksummed,
    fsynced winner; network `CATCHUP` is a distinct admission that authenticates
    either an ordinary certificate inside the current fork window or the
    marker-bound prolonged-outage proof described above.
14. An uncovered pre-seal never weakens base block validation. It pauses signing
    and paired Geth execution, durably retains the exact replay inputs, and
    permits base Syscoin sync to continue until an exact or covering certificate
    is supplied and verified.
15. An authoritative public finality deployment has a complete, internally
    consistent `A`/`R`, schedule, and roster profile. The current
    all-sentinel profile is non-authoritative compatibility replay/sync, and
    current partial public profiles fail startup. A future BLS-free public
    preparation profile must be explicitly defined as a complete no-finality
    rollout state; it is never inferred from a partial activation profile.
16. Payment-audit state is keyed by collateral identity and branch history.
    Process restart, connection churn, IP changes, and local cache loss never
    erase a miss, while an authenticated later positive may clear it.
17. Payment-audit results never mutate PoSe, deterministic-masternode validity,
    collateral validity, MNAUTH, or finality membership/order. Roster selection
    never consults probation state; at and after `A`, payment selection first requires
    the target epoch's frozen PQ child root, and an all-withheld fallback remains
    confined to that root-capable queue.
18. Compact payment-audit replay requires either verified covering finality or
    exact retained-proof verification, including the independently selected
    historical terminal-audit path when eligible. Historical replay authority
    is RAM-only, source-bound, and revoked before further replay on a changed
    boundary; it is never ordinary finality, signing, or GC authority. Its
    separately retained raw audit remains available for exact peer retrieval.
    Irreversible prefix pruning still requires a fully verified durable
    covering CLSIG. A marker or checkpoint is never quorum authority, and no
    covered full-audit prefix remains a permanent archive.

Expected failures are fail-closed:

| Failure | Required behavior |
| --- | --- |
| Missing/late child-root commitment or cache in a normal roster | Normal roster construction fails; epoch still advances and no filler is selected |
| Fewer than 300 valid roots after resolving a selected recovery roster | Recovery quorum unusable; no replacement, backfill, or lifetime extension |
| Fewer than 267 shares | That quorum cannot contribute; with exactly 300 valid recovery roots only 33 may be offline |
| Fewer than three usable active quorums | ChainLock finality and bridge pause; base chain continues |
| Detected signer-journal corruption or database failure | Default signer shuts down. A managed signer reports `JOURNAL_FAILED` and continues validating without voting. Preserve the journal and its ID file in both cases. |
| Same physical leaf with changed logical metadata or message | Return the exact cached original only; otherwise refuse |
| Unauthorized or mismapped child leaf | Refuse without reserving; never borrow a global or future child key |
| Child-root generation 16 reached | Preserve the root for key-only rotation; reject another root rotation or recovery |
| Missing scheduled BTCPREV candidate | Use `KEEP`; do not search older candidates |
| Malformed/oversize CLSIG | Reject before expensive verification/allocation |
| Context changes during verification | Discard result and rebuild against current snapshot |
| Missing `LIVE` predecessor | Reject normal admission; current `CATCHUP` admits only the latest signable target on the active branch or a branch sharing its `H - sign_lag` boundary after full validation |
| Missing live non-null BTCC receipt certificate | Hold one bounded, non-punitive block dependency and request its exact logical ID |
| Null K+10 BTCC receipt for a payment-audit anchor | Produce no audit for that epoch; never substitute K's retained certificate or the prior cursor |
| Missing historical BTCC receipt certificate during IBD | Fsync the earliest/terminal pre-seal and required snapshots, retain replay data, continue base Syscoin sync, and pause signing/Geth from the earliest carrier |
| Prolonged-outage recovery certificate absent or withheld | Keep requesting the exact terminal logical ID or a valid covering active-branch CLSIG; the marker alone grants no recovery, so signing/Geth remain paused while base sync continues |
| Old, off-branch, below-terminal, or wrong terminal certificate | Reject; a marker authorizes only its exact terminal `KEEP`/`ADVANCE` at `T=C-10` or an active-branch certificate covering its terminal carrier |
| Marker revision/branch changes across historical verification or fsync | Abort publication and rebuild; never persist a winner under a stale marker token |
| Replay marker survives a prolonged outage | Keep the lower-only block floor and retained DMN/PQ branch snapshots; accept unbounded disk growth and synchronous DMN write latency until recovery |
| Geth unavailable or reports the wrong applied hash | Keep the replay marker and skip paired execution notifications; never substitute a null checkpoint, while base Syscoin may continue |
| Replay/snapshot/index/certificate fsync fails or disk fills | Stop the affected transition and finality/signing fail-closed; never clear the marker or publish partially durable recovery |
| Audit has fewer than 300 current-valid positive subjects | Clear misses for classified-positive subjects only; add no misses |
| Subject has one conclusive audit miss | Persist miss count one; leave payments unchanged |
| Subject has two unrecovered conclusive audit misses | Cap at two and withhold payments until a later authenticated positive; never alter finality membership/order, quorum validity, or MNAUTH |
| Live payment-audit certificate is missing at a non-null carrier | Quarantine only the dependent branch, request the exact audit witness ID, and activate an available valid sibling |
| Full payment-audit certificate is absent during historical IBD/replay | Recompute the compact transition provisionally, fsync the active/prospective marker, continue base sync, and retain the obligation until covering finality or exact ordinary/historical proof verification permits replay |
| Covering payment-audit CLSIG is absent, off-branch, below-terminal, or invalid | Reject unusable coverage; use available exact ordinary proofs or an eligible terminal-audit historical replay proof, otherwise keep waiting. No replay-only proof permits prefix pruning |
| Terminal audit's ordinary seal/base ancestry is missing | Request exact branch-selected dependencies in decreasing height order; after base/snapshot validation and terminal carrier <= frozen E, the full audit may instead receive separate PoW-history replay verification |
| Historical audit fails signatures, receipt/branch/root checks, or loses its frozen E/D/source binding | Reject the invalid response without ordinary admission; a changed binding also revokes the replay proof and validation frontier. Retain the marker until current exact evidence permits replay |
| Required audit bytes, canonical carrier, or historical snapshots are unavailable | Keep the affected replay obligation; a cumulative hash cannot reconstruct missing proof bytes or local verification inputs |
| Payment-audit state, pre-seal, checkpoint, certificate, or prune-batch fsync fails | Keep the obligation and gates active; never publish provisional state, clear a marker, advance a checkpoint, or infer an empty audit |
| All root-capable valid payees are payment-withheld | Use the ordinary root-capable deterministic payee as the explicit liveness fallback |
| Authenticated state has no root-capable valid payee at or after `A` | Permit progression with the sentry subsidy unminted; pay the miner its normal subsidy share plus all fees, retain required governance payments, and create no sentry seniority or minimum-payment top-up |
| Root-capable payee state is unavailable or corrupt | Fail closed; never substitute the verified-empty payment rule |
| Regtest preparation profile supplies activation, candidate, or receipt fields | Fail startup; preparation has registry/quorum history only and no finality state |
| Partial public or full regtest deployment profile | Fail startup; never infer missing activation, receipt state, or schedule values |
| No durable winner yet | Continue ordinary valid-most-work fork choice and forbid destructive auxiliary-state GC |

## 14. Required test matrix

### Cryptographic and wire tests

- Cross-check stateless operator, owner, funding, voting spend, payment
  and collateral signatures using the same digest and key across roles.
  Each verifier must accept only the signature from its own domain.
- Cross-implementation vectors for SHA-256 SHRINCS key derivation, signing
  and verification at every authorized slot. Check the exact assigned index,
  complete path, public key, message and separation from every other role.
- Golden bytes for global registration, rotation, child commitments/proofs,
  MNAUTH, quorum descriptors, share transcripts, and final CLSIG.
- Exact size tests for the 660-byte compact signature, 1,220-byte authenticated
  signer, 694-byte warm live share, 1,254-byte cold live share, 34-byte repair
  request, 3,011-byte self-contained share, and 979,144-byte final CLSIG; reject
  one-byte-over, truncated, and length-confusion encodings.
- Bitmap tests for 266/267/268 bits, including non-byte-aligned residual bits,
  duplicate/reordered slots, selected masks with 2/3/4 bits, and non-zero
  unselected bitmaps.
- Cross-domain replay tests among global/root, MNAUTH, ChainLock, and provider
  operations.

### Deterministic state and quorum tests

- Roster/key-root agreement across implementations and architectures.
- Initial tx86 authorization requires both the current ECDSA-or-SHRINCS owner and the new
  SHRINCS key's proof of possession; active rotation requires the current SHRINCS key,
  while owner recovery is rejected before PQ revocation plus the full
  1,152-block delay.
- Preparation owner migration preserves historical operator/voting/payout
  state; migrated owners cannot fall back to ECDSA. At activation, root-bearing
  nodes without both an active SHRINCS owner record and an active PQ voting record
  are excluded from payments, including the audit fallback; late enrollment restores
  eligibility without replacing roots.
- Independent provider and unfunded owner wallets complete prepare/decode/sign/
  submit for both ECDSA and SHRINCS owners. Mutated requests or outputs, wrong
  owner wallets, invalid signatures, and stale owner versions are rejected.
- Owner rotation and branch rollback preserve exact key versions, and owner
  storage/dump/import remains separate from delegated voting authority.
- Registration immediately before/after cutoff; wrong depth/profile/cap,
  generation, first epoch, mismatched deterministic tree ID, and root encodings.
- Key-only and root-changing global rotation before/after cutoff, owner recovery
  delay, fresh-root enforcement, generation 15-to-16 acceptance,
  generation-17 rotation/recovery rejection, and losing-fork
  registration/rotation.
- Active/frozen root immutability after global rotation/revocation.
- Normal-roster 399/400 rooted boundaries, recovery-roster 299/300 valid-key
  boundaries, and networks with fewer than 400 eligible members.
- Fixed epoch advance when an epoch is unusable; no fallback to last successful
  quorum.
- Four-epoch bootstrap and all epoch-boundary/reorg positions. Bootstrap
  descriptors must authorize their exact base height/hash through `A-1`; epochs
  after bootstrap must authorize their exact roster snapshot through an
  accepted ChainLock, and neither path may accept a branch-derived substitute.
- Depth-16 tree build/cache round-trip, internal-node mutation with a recomputed
  file checksum, proof/public-key/sibling mutation, and refusal to build on a
  consensus or network-processing thread.
- Reject live CLSIGs naming an eligible but unaccepted predecessor, including
  the exact predecessor BTCC cursor mismatch case.
- Restart-import one checksummed durable latest winner only into an empty store,
  fully reverify its branch/rosters/signatures, and prove that P2P admission
  cannot invoke the import exception.
- Recovery-capsule tests compare raw-source and capsule-derived rosters after
  source pruning, retain each required registration-cutoff and signed-target
  snapshot, enforce the 134-source cap with atomic last-owner eviction, reject
  missing, mismatched, and orphaned startup capsules, and restart an
  authorization-only recovery audit seal from its exact persisted context.

### Signer journal tests

- Reserve-before-sign crash at every write/fsync boundary.
- Restart from `EMPTY`, `RESERVED`, and `SIGNED` states.
- Same-message retransmission returns byte-identical stored signature without a
  signer call.
- Competing block at the same absolute height is permanently refused.
- Reorg, reindex, chainstate rollback, restored datadir, and restored wallet do
  not roll the journal back.
- Heights that are ineligible, too early, too late, or not fully validated
  consume no leaf.
- Ordinary leaf mapping at ordinals 0 and 230, audit mapping at leaves 231
  through 234, refusal of leaves 235 through 255, and invalid schedule cases
  that consume no leaf.
- Same physical leaf with different logical purpose, height, or message
  conflicts; restart keeps both reserved and signed leaves consumed. Exercise
  the unreleased version-1 schema directly, with no usage tally or migration.
- Generic RPC and unauthenticated P2P input cannot invoke the child signer.

### ChainLock/finality tests

- Default CI P2P coverage must negotiate protocol 70018, enforce authenticated
  share admission, exercise CLSIG inventory/request tracking, and decode an
  exact 979,144-byte certificate with 801 authenticated signature slots
  without changing the 400/267/3-of-4 consensus geometry.
- Exactly 267 valid signatures in each of any three active quorums.
- Parallel verification produces identical results at every thread count.
- One bad signature at the beginning/middle/end of each quorum.
- Same logical statement with different valid witness subsets is non-conflicting;
  invalid witness caching does not suppress a valid witness.
- Conflicting statements, previous-ChainLock mismatch, stale context, unknown
  block, headers-only block, and block not valid through scripts.
- Ordinary targets that skip the first eligible successor of their declared
  predecessor are rejected in live, raw-storage, trusted-persistence import,
  archive, and catch-up admission. INITIALIZE alone may bind `A-1` to a later
  canonical bootstrap target, with empty prior receipt state and authority.
  Advancing into a new signing window expires the old collector and relay
  roster and creates the unique current view;
  accepting its winner clears stale statement variants while preserving any
  concurrently created exact-successor view.
- In-process ROTATE/fallback lifecycle coverage publishes the signing context
  through production refresh, completes outbound VERSION/VERACK and real
  SHRINCS MNAUTH, and delivers queued tip callbacks. Check stable collector
  and fallback state within the window, the fallback connection marked for
  retirement at expiry, and retirement of the old published context on refresh.
  The fixture supplies prevalidated chain/registry/parent state, a cached local
  share, and controlled fallback timing.
- Reorg before signing lag, during parallel verification, after witness receipt,
  and after accepted finality.
- Ordinary catch-up accepts exactly the latest signable active target or a
  competing target sharing its `H - sign_lag` boundary, and rejects an expired
  prior target, a future target, and a deeper fork, as well as admission before
  base sync, during incomplete snapshot validation, or with assume-valid above
  the receipt anchor. Marker
  cases do not widen this set except for the exact terminal or covering forms
  specified above.
- Historical admission verifies all 801 signatures before any retained-body or
  chain-age-dependent receipt I/O; an invalid first/middle/last signature
  performs no such scan. It then rechecks the exact branch, rosters, marker
  token, receipt state, and persistence order before publication.
- A fully authenticated catch-up object that fails only because of local disk,
  validation-state, or concurrent-context conditions does not punish its peer;
  exact `LIVE` predecessor chaining resumes after acceptance.
- After actual bounded archive eviction, a fresh node and a returning node
  select and verify the exact retained B, preserve their actual D while
  importing historical coverage, and accept an ordinary later C. During a
  separate prolonged outage with no completed newer C available, the returning
  operator must clear the historical signing gate, prepare its ordinary recovery
  context, and contribute actual local scheduled SHRINCS shares through the
  production signer and collector. Signing-context publication alone is not
  sufficient. Its actual D and the fresh receiver's absent finality must remain
  unchanged until an ordinary threshold certificate is accepted.
- Also return with the last receipted B already equal to D, replay a later
  superblock while masternode synchronization is genuinely incomplete, and
  require its bounds-only governance validation without modifying status bits.
  After base sync, scoped coverage with E above D must permit real local recovery
  shares before any newer CLSIG; D stays unchanged and prior journal burns remain
  preserved. Complete RECOVER, restart peerless, and accept the next normal round.
  Cover B below D, exact durable-identity mismatch, and frozen-E rebind separately,
  without weakening the forward-authority or live-suffix rejection checks.
- Complete the returning operator's recovery shares into an actual 801-signature
  certificate, preserving its contributions in the selected three quorum
  thresholds and verifying its fourth share as well. A bad witness must leave
  the fresh receiver's D absent and the operator's journal burns unchanged;
  the valid RECOVER becomes the exact first D. Restart without peers before
  producing another carrier, then receipt RECOVER and complete the next normal
  round. Cover both empty and obsolete initialization precommits in persistence.
- Verify each returning-operator contribution against the exact published
  recovery statement: the journal's operator, child epoch, and physical leaf
  must identify the scheduled slot; its signed message hash and stored signature
  must match the reconstructed signer-bound share transcript; and the child
  public key, outer proof, and scheduled SHRINCS signature must verify against the frozen
  root. Require production-collector acceptance of that same share, not only a
  non-empty journal or a signing log line.
- Historical coverage must reject a wrong receipt/B, signature, branch,
  endpoint state, or snapshot provenance. Missing governance or receipt
  validation above E must not fall back to historical coverage. Reorging E
  invalidates prepared work; normal descendant extension does not.
- Restart a durable C whose B exists only in a dedicated historical slot;
  reject a separately valid wrong B without promoting either historical
  record into ordinary authorization. Exercise exact-precommit atomic
  consumption, current/fallback carrier-based handoff, stale CAS, and corruption.
- Repeatedly interrupt fresh and returning imports across more than two exact
  receipt-selected bases, including peerless restart after each import. D must
  remain absent or unchanged until fully verified C atomically promotes the
  latest bootstrap B. Check protected serving dependencies, stale proof and
  actual-D rejection, role-bound corruption, and capsule retention/cleanup.
- With B already at or below D, preserve bootstrap while E remains uncovered.
  After ordinary C covers E, retain it through pending payment-checkpoint
  work, then retire only the local role without regressing READY or changing
  serving slots, finality, or replay markers. Reject stale winner/role CAS and
  verify a failed write preserves the restart evidence and retention floor.
- Rolling-refresh registry coverage retains 400 old registrations, authenticates
  400 newly registered operators and their group-bound readiness declarations,
  and reconstructs the frozen snapshot after dropping caches. Only the new
  ready population may enter all four refreshed rosters; stale, late, and
  wrong-branch declarations must not qualify. Independent work-commitment
  tests validate the proof before the registry test's validated-index seam.
- Handler coverage independently derives the fresh source, rejects a missing
  or revoked work carrier and forged candidate capability, rebases over an
  intervening unreceipted D, and requires RECOVER's receipt before NORMAL.
  Keep the source through the first normal rotation and until all recovery
  rosters drain. This handler test uses signature/persistence test seams;
  real-signature collector and peerless restart coverage is exercised by the
  separate integration and pruned-sync tests below.
- A previously seen B/C inventory remains downloadable only while it is an
  exact pending historical/catch-up request. An invalid witness must not
  cancel honest alternate providers; accepted finality or an expired context
  retires the request without widening receipt/archive admission.
- With a common durable base `S`, deliver a valid height-`H` `KEEP` certificate
  to only one store, then deliver a valid height-`H+5` statement based on `S`
  to both. The store that retained `H` must dual-derive the same active roster
  bundle, preserve every durable side-state floor, and converge on `H+5`.
  Reject a missing exact base, a divergent active/recovery source, an
  unrelated next-beacon mutation, and provisional-observation rollback without
  the exact candidate-bound reconciliation proof.
- Verification queue, per-peer bytes, duplicate flood, and cancellation DoS
  tests under ASan, UBSan, and TSan.
- End-to-end CPU, memory, and bandwidth benchmarks on minimum supported hardware
  with 801 valid signatures and adversarial invalid bundles.
- `pq_chainlock_integration_tests` deterministically constructs all four
  400-member rosters and completes production collector/verifier acceptance
  with 801 real scheduled SHRINCS signatures and the exact 979,144-byte wire
  object.
  `feature_pq_chainlocks.py` separately loads a checksummed, exact-branch
  regtest roster fixture, forwards real shares between authenticated peers,
  proves that 800 shares cannot publish a winner, and accepts only the 801st
  share through the production collector/verifier/store path. It then checks
  CLSIG retrieval, restart import, transaction finality, and rejection of a
  previously validated greater-work competing branch. Neither layer reduces
  the 400/267/3-of-4 geometry or injects a prebuilt final certificate.
- The pruned-sync returning-operator regression must use a real local SHRINCS
  key, production child-key derivation for every exercised epoch, normal cache
  loading and proof validation, the durable signer journal, and the production
  collector. Its deterministic-masternode/PQ registration population remains
  an exact-branch test fixture, and unused outer-tree leaves may be synthetic.
  This isolates real local signing after historical catch-up; it does not prove
  an actual masternode registration or complete operator-lifecycle flow.

### MNAUTH tests

- Inbound/outbound direction, challenge replay, version downgrade, nonce mix-up,
  wrong network/genesis, wrong proTxHash/key version, duplicate authentication,
  and key rotation disconnect.
- Actual-keyed-netgroup/global pre-verification limits, exact-registry-service-
  attributed proTxHash/keyed-netgroup/global initiator-signing limits, and
  authenticated-proTxHash/keyed-netgroup/global responder-signing limits that
  survive reconnect, plus bounded asynchronous verify/sign executor saturation
  and cancellation.
- Connection teardown during signing/verifying, reconnect-resistant signing
  admission, and cache correctness after reconnect.
- MNAUTH failure never changes consensus state.

### Payment-audit tests

- Twenty-four retrospective `ADVANCE` rows, exact row deadlines, strict-fresh
  `K`, the exact non-null K+10 BTCC receipt projection, exact active Bitcoin
  `H(K)+37`, the non-BTCC `B`, the bounded carrier window,
  `KEEP`/null-receipt/stale-Bitcoin-hash skips, and every epoch edge.
- Full-schedule audit mapping at `231 + (sealEpoch - childEpoch)` for leaves
  231 through 234, with wrong subject, seal, child epoch, candidate origin, and
  active-epoch count rejected before reservation.
- Capture valid row responses before their ordinary certificates exist,
  reconcile HAVE/RESP sets, fsync each local bitmap at its height deadline
  rather than local wall time, select only after all 24 rows are frozen, and
  reject duplicate, malformed, or context-invalid responses within fixed
  admission limits.
- Exact 400-member subject descriptor, 300-member conclusiveness gate, one miss
  remaining payable, second unrecovered miss withholding payment, and the
  all-withheld deterministic fallback.
- Failed payment-eligibility cache insertion preserves the list/index bijection,
  bounded size, and existing entries, publishes no partial result, and permits
  retry. A local lookup exception during block checking or connection is an
  availability error, never consensus-invalid. Authenticated empty eligibility
  after activation permits registry progression while leaving the sentry
  subsidy allocation unminted and paying all fees to the miner. Verify the
  reduced ordinary coinbase cap, fee conservation and subsidy rounding,
  unchanged governance payments, and restoration of normal
  payments after an authorized registration becomes root-capable.
- Probation state remains exact and branch-pinned but is absent from roster
  selection inputs. Snapshots that differ only in misses/withholding build
  byte-identical rosters, and a reorg restores probation and roster state
  independently.
- Exact full-roster selection above and below 400 root-capable candidates:
  preserve root-first ordering, rank all candidates by the existing
  epoch-hash score and collateral tie break, and take the first 400 without a
  predictable reserved suffix. Roster construction remains byte-identical
  when snapshots differ only in payment-probation state.
- A positive clearing one or two misses even when the overall audit is
  inconclusive; an absent or inconclusive audit never adds a miss.
- Exactly 267 audit signatures in each of exactly three active rosters, with
  one common base statement, 801 signer-bound report bitmaps, exact 134-of-267
  per-roster classification, and no common-bitmap convergence requirement.
- Exact 3,050-byte response, 3,410-byte share, 1,270-byte report witness, and
  1,019,543-byte final audit bounds; exact-witness-ID
  requested retrieval, at most four live unapplied witness candidates (one per
  three-of-four reporter mask), one-large-object-per-pass upload accounting,
  timeout, and wrong-ID handling.
- Exact 405-byte null/non-null receipt and 409-byte tagged coinbase segment,
  with the canonical 50-byte `online_members` suffix and fixed ordering before
  BTCC/BTCPREV. The null bitmap must be zero; unsupported versions, truncation,
  a mutated bitmap, certificate/bitmap disagreement, off-branch, stale-epoch,
  wrong-seal,
  wrong-root, and conflicting receipts are rejected. Differential accumulator
  tests prove that every bitmap bit changes the cumulative hash.
- Live carriers require and fully verify the exact certificate before applying
  the bitmap transition; missing-certificate branch quarantine/requeue, reorg
  undo, and local store corruption remain non-punitive.
- Synchronous restart of a miss/withheld state proves that process restart,
  database reopen, and connection churn cannot reset probation.
- Missing covered witnesses during IBD create checksummed active/prospective
  payment-audit pre-seals before provisional state is usable. Restart and reorg
  tests preserve the earliest carrier and predecessor roots, advance only the
  terminal carrier/receipt with a monotonic revision, retain every required
  block/DMN/PQ input, and fail closed at every marker/state fsync cut.
- A covering CLSIG must pass ordinary 801-signature verification, be the exact
  accepted active-branch descendant at/above the terminal carrier, and sign the
  recomputed cumulative receipt state and probation root. Wrong predecessor,
  off-branch/below-terminal targets, a marker alone, or either root mismatch
  cannot establish that finality coverage or authorize witness pruning.
- Retained ordinary terminal audits release an existing payment replay marker
  without newer finality. A verified ordinary seal or a previously admitted
  terminal audit supplies the seal-block floor when earlier audits are absent;
  the terminal receipt and actual suffix still require verification. Test
  wrong-branch seals, missing ancestry, intermediate accumulator/probation
  mismatches, partial scans, and restart with changed roster availability.
- Historical terminal-audit recovery retains the existing E cutoff, base-sync
  and snapshot guards, accepted/durable D agreement, canonical roster checks,
  and all 801 signatures. Use a matching on-chain witness ID with an invalid
  signature to prove that structural/ID checks are insufficient. Successful
  recovery leaves ordinary audit archives, authorization bases, durable
  finality, and GC checkpoints absent or unchanged.
- Through actual `INV`/`GETDATA`/`PQPOSECERT` handling, a terminal newer than E
  stages the ordinary seal dependency. Advancing the null tail until it is
  eligible clears only that owner's matching lane and emits one exact audit
  retry, without repeatedly resetting an in-flight request. An ordinary
  archive duplicate arriving during the download cannot bypass historical
  replay verification.
- Historical proofs and partial scan progress disappear on restart. Marker,
  roster, provenance, branch, and durable-boundary changes revoke the relevant
  replay authority; recheck after engine queries and before notifications or
  finalization. Failed flushes, wrong applied hashes, and wrong final endpoints
  preserve the marker and mining restriction even after all block notifications
  have been sent.
- Persist a fully verified historical audit before releasing replay, reopen
  without peers, and fully reverify the saved bytes. After marker completion
  and another reopen, serve byte-identical V1 payloads through actual
  `GETPQPOSE`/`INV`/`GETDATA` handling. A second receiver with fresh certificate
  stores must complete recovery using only that served payload. Already-validated
  chain history and a mock NEVM endpoint are explicit native fixture boundaries.
- Fill both recovery slots, then admit a third epoch through signed historical
  ingress without a durable finality winner. Retain the newer fallback, replace
  the oldest covered package, and preserve exact serving after restart. Check
  schema/genesis/corruption failures, exact revision checks, and synchronous
  batch failures that reopen with a coherent old or new manifest and payloads.
- Checkpoint tests bind the terminal receipt epoch/hash to the exact durable
  covering target and logical/witness IDs. Persist-and-prune is one synchronous
  batch; exact replay is idempotent, regressions and equal-epoch conflicts are
  rejected, every certificate/index at or below the boundary disappears, and
  the live suffix remains readable after crash/restart.
- An already participating roll-forward recovery reproduces the receipt and
  probation states with either later covering finality or the exact verified
  replay proofs above. Only the durable covering-finality path creates a GC
  checkpoint. Fresh sync, full reindex, `-reindex-chainstate`, and snapshot
  reconstruction remain subject to their separate public participation and
  quarantine-release requirements; none of these replay tests waives them.
- The six-epoch storage-bound regression seals and checkpoints five audit
  prefixes, rejects retrieval/admission/pinning of their retired epochs, and
  leaves only the sixth live/uncovered suffix after restart. This exercises the
  bounded-key lifecycle over a short horizon; a true multi-year storage and
  physical-compaction run remains required. Independently, restart accounting
  retains one durable best CLSIG plus at most one unsealed BTCC `ADVANCE`, with
  eight recent CLSIGs in the bounded RAM store.

The native payment-preseal cases in `pq_chainlock_handler_tests.cpp` begin at
an already-connected compact-receipt boundary with modeled validated indexes
and canonical historical snapshots. Ordinary archive cases model prior
signature admission. The historical cases generate 400 real SHRINCS epoch
keys and child proofs and verify all 801 terminal-audit signatures through the
real verifier, including PeerManager ingress, request accounting, probation
derivation, restart, and
the NEVM replay/mining gates. Their engine is a deterministic test double.
They do not establish cold public-peer synchronization, deployed snapshot
availability, or production Geth behavior. Those remain separate end-to-end
and availability requirements.

### BTCC/NEVM tests

- `KEEP` exactly repeats the prior cursor; malformed keep is rejected.
- `ADVANCE` references the exact ChainLocked ancestor and stored BTCPREV.
- Bad, stale, shallow, non-best-chain, competing-fork, duplicate, and
  non-descendant BTC candidates cause no advance.
- BTC backend outage still permits a ChainLock with `KEEP`.
- Deterministic candidate injection at lag on fresh sync, reindex, pruned nodes,
  and reorgs.
- Receipt-anchor records are all-or-none, are either the canonical empty state
  before the first carrier or land on an exact carrier, and reject a compiled
  assume-valid height above the boundary.
- A missing historical non-null receipt creates a checksummed pre-seal with
  the earliest carrier/predecessor state, terminal carrier/exact receipt, and
  increasing revision. A later missing receipt advances only the terminal;
  malformed, truncated, or incomplete state fails closed.
- The marker admits the exact terminal `KEEP` or `ADVANCE` at `T=C-10` as archive below
  the durable winner or catch-up above it, and admits a later certificate only
  when its active-branch target is at/above and descends through every uncovered
  marker terminal on that branch. Wrong logical ID/receipt, arbitrary old,
  below-terminal, off-branch, and losing prospective-branch certificates are
  rejected.
- Marker-authorized covering catch-up recomputes every retained receipt from
  the earliest marker's predecessor state through the candidate and rejects a
  missing body, malformed receipt, accumulator mismatch, assumed-valid index,
  or branch/context change.
- Crash cuts at the block-index, DMN, PQ, and certificate fsync boundaries
  never publish partial recovery. Mutating or promoting the marker between
  preparation and publication changes its token and forces a retry; the marker
  mutex pins the accepted revision through the snapshot/certificate barrier.
- A failed EvoDB value or tombstone batch keeps the exact staged chunk
  retryable; retry neither loses a snapshot update nor resurrects a pruned one.
- The replay block-prune floor can move only lower (including across a deep
  reorg), never forward on a terminal revision, and is removed only when the
  corresponding durable obligations clear.
- Replay snapshot recovery survives a null-receipt tail longer than the
  1,728-entry DMN cache and restart proves its oldest/newest states remain
  readable. Separately, more than 1,728 same-height non-cutoff side-branch writes
  cannot evict exact branch-local roster-cutoff DMN/PQ snapshots, while ordinary
  non-cutoff snapshots remain bounded and may be discarded. Maintenance keeps
  the protected persisted snapshots until replay/finality retention clears.
- A non-empty deterministic-MN chain writes an inverse link for every block,
  crosses the 1,728-full-snapshot horizon, flushes and restarts, then
  reconstructs exact parent hashes, IDs, registration count, unique-property
  transfers, payee/PoSe state, and the newly entering random-access boundary.
  Missing tip/interior links and conflicting persisted parents fail closed.
  A disk-backed Chainstate regression repeats the greater-than-1,728 rollback
  through `InvalidateBlock` and verifies the resulting DMN, PQ-registry, and
  payment-probation roots across restart without live 801-signature crypto.
- With the historical certificate withheld, base Syscoin reaches and validates
  its tip while signing and all paired Geth notifications after the earliest
  carrier remain paused. Supplying an exact or covering certificate resumes
  base finality independently of Geth, but no test may inject a certificate or
  treat the marker itself as quorum authority.
- Deferred NEVM replay starts at the earliest durable boundary, is idempotent
  in bounded batches, and clears only when Geth reports the exact applied
  `(height, last Syscoin block hash)`. Crash/reorg tests cover both active and
  prospective pre-seal markers and never substitute a zero checkpoint.
- Prolonged-outage tests exercise unbounded block/DMN/PQ retention accounting,
  synchronous DMN write-through failure, disk exhaustion, and post-recovery
  compaction; every storage failure remains local and fail-closed.
- NEVM candidate visibility is distinct from bridge promotion by the accepted
  live cursor.

### Migration and legacy tests

- Exact `A-1`, `A`, and `A+1` boundaries for every legacy and PQ payload,
  provider authorization rule, and root-qualified payment rule.
- Before the first winner, accept the valid-most-work branch without a
  configured hash; prove that first-seen invalid data cannot pin `A-1`, while a
  fully verified durable certificate binds its candidate ancestry.
- Prove that `INITIALIZE` uses the current canonical phase-3 target, with `A-1`
  as its exact predecessor and four independently frozen roster snapshots.
  Post-activation registrations may enter later rounds, but cannot alter an
  earlier round's membership or keys. Test expiry of PENDING and READY attempts,
  same-round anchor immutability, unchanged signer reservations, and exact
  historical receipts for older accepted initializers. Separately prove that
  durable-prior `RECOVER` follows its existing recovery schedule and authority
  rules.
- Exercise both orderings of locally accepted initialization rounds versus the
  first mined receipt. Require the exact verified import for reconciliation,
  preserve finalized ancestry and used signing leaves, retain older roster
  inputs through garbage collection, reopen around durable promotion, and
  continue through the recovery receipt into an ordinary certificate.
- Exercise higher-work pre-winner reorgs with `-checkpoints=0`, normal sync,
  headers-first sync, reindex, `-reindex-chainstate`, VerifyDB, roll-forward,
  and restart. After a winner is enforced, conflicting ancestry is rejected.
- Reject `A <= 0`, `A < DIP3`, preparation at or after `A`, `A-1` before an initial
  roster authorization point, a first post-`A-1` target that is not the
  canonical phase-3 BTCC target, and a non-null initial predecessor cursor.
- Differential replay below `A`: a legacy BLS build and opaque-codec build must
  produce identical transaction/block hashes, deterministic MN state, and PoSe
  state without consulting a release-pinned state root.
- Legacy/basic 48-byte and 96-byte golden vectors, including all-zero values,
  malformed non-curve bytes, state diffs, provider payloads, commitments, and
  existing EvoDB records. Opaque replay must never attempt curve validation.
- Existing datadir upgrade with retired DKG/vvec/secret-share databases.
- Old/new peer interoperability below `A` and deterministic rejection or
  ordinary-peer downgrade at and above `A`.
- Fresh genesis sync without an externally supplied deterministic-MN snapshot.
- Public all-sentinel parameters replay historical commitments and legacy
  provider payloads through sync/reindex while starting no ChainLock finality
  service; any current partial public profile fails startup.
- The future BLS-free public preparation profile starts from known chain data,
  admits registry/shadow operation without finality authority, completes four
  usable epochs without assigning an activation hash or state root. Regtest
  with no PQ argument stays disabled; explicit regtest preparation accepts only
  registry/quorum fields and proves
  that no finality store/signing/admission/enforcement exists; full regtest
  activation requires complete `A`, `R`, and schedule fields.

## 15. Unresolved deployment constants and activation blockers

The following must be resolved in code and release artifacts before activation:

- each supported public network's future activation height `A`;
- the receipt assumption `R` and independently reproduced cursor/accumulator,
  without imposing an artificial `R >= A` ordering;
- `PQ_EPOCH_ORIGIN`, registration cutoff lag, snapshot lag, and the precise
  first eligible ChainLock height after `A-1`, including proof that `A-1` covers
  every initially active roster authorization point and precedes the first
  BTCC candidate source;
- global-key registration start height and, if a separate shadow rollout is
  used, its start height;
- maximum future registry horizon and transaction fee/relay policy for the
  largest tx86 payload of 17,659 bytes,
- independent vectors and platform tests for every stateless and compact
  signing domain in the pinned SHA-256 SHRINCS implementation,
- independent review of the exact scheduled SHRINCS construction, its SHA-256
  and HMAC-SHA256 domains, 48-byte epoch key, 660-byte signature,
  explicit 235-leaf schedule, KAT hashes, source revision, bounded-use argument,
  and audit results;
- production resource targets for the fixed protocol-70018 share/CLSIG relay,
  verification caches, and bounded worker pools;
- production resource bounds and independent review for the payment-audit
  compact-replay, active/prospective pre-seal, covering-CLSIG checkpoint, and
  atomic pruning lifecycle, including proof that normal multi-year operation
  retains only a live/uncovered certificate suffix rather than accumulating
  1,019,543 bytes every epoch;
- operational sizing, alerts, and recovery tests for synchronous replay-snapshot
  writes and the intentionally unbounded block/DMN/PQ retention during a
  prolonged certificate or Geth outage;
- independent review and whole-chain soak evidence for the implemented
  restart-safe deterministic-MN inverse journal. With the corresponding Core
  block and undo records retained, sequential post-DIP3 rollback reconstructs
  DMN parents beyond the bounded 1,728-full-snapshot window; a missing or
  corrupt link fails closed and requires reindex. Retain the non-empty deep
  rollback/restart and disk-backed Chainstate root regressions. Standard prune
  mode remains bounded by retained `blk`/`rev` data, while live replay markers
  separately retain ranges owned by their durable obligations;
- a frozen inverse-journal encoder/decoder and explicit format migration or
  reindex policy before any deterministic-MN record/state layout changes; the
  current field mask rejects later state fields, but mutable DMN serializers
  must never acquire new disk meaning under the existing schema number;
- operational sizing, metrics, alerts, corruption drills, and adversarial soak
  evidence for the implemented journaled DMN-inverse and rooted PQ-snapshot GC.
  Validate normal update rates, mass-PoSe/state-update amplification, bounded
  batch restart, moving-tip progress, and every finality/replay veto; never
  reduce retained rollback history to the 1,728 full-snapshot cache horizon;
- recovery-capsule RAM and disk sizing at the 6,554,027-byte encoded per-source
  maximum and the 134-source ownership ceiling (878,239,618 bytes, about
  838 MiB, before database and container overhead);
- production benchmark calibration, independent review, metrics/alert policy,
  and adversarial soak evidence for the implemented bounded asynchronous
  MNAUTH executors, reconnect-resistant actual-keyed-netgroup/global
  pre-verification admission, exact-registry-service-attributed initiator-signing
  admission, and authenticated-proTxHash responder-signing admission, covering
  latency, queue depth, in-flight work, executor saturation, reconnect drops,
  and rate-limit drops;
- network-specific BTCC candidate origin, initial/assumption cursor, and
  compatibility of the consumer-facing header-proof/checkpoint interface;
- bridge behavior before the first valid live PQ CLSIG;
- reproducible real-chain migration evidence: differential replay below `A`
  comparing a known-good pre-migration release and the opaque-codec build,
  upgrade of an existing datadir containing retired DKG/vvec/secret-share
  databases, proof that `A-1` covers the first round's snapshot coordinates,
  and independent reproduction of `R` from public chain data;
- delayed initialization evidence: empty first-round PQ membership, enrollment
  after activation, spork enablement after several missed rounds, durable restart,
  and agreement on the first receipted authority; and
- the single-signer backup and recovery procedure for scheduled child-key
  journals, including rotation to a fresh child-tree generation after loss.

The subsequent fresh-node bootstrap release additionally requires the exact
`A-1` hash, independently authenticated after the migrated-node rollout
establishes finality. Validate public-network replay, restart, reindex,
wrong-prefix and snapshot handling, plus independent engine/history readiness,
against the final deployment parameters before publishing that release.

The depth-16 outer commitment provides the fixed epoch horizon described above.
Each active epoch signing cache retains 256 leaf commitments and 255 internal commitments at 32 bytes each, totaling 16,352 bytes of Merkle nodes.

Activation remains disabled until the complete Section 14 matrix passes on all
supported platforms, the payment-audit replay/checkpoint rules receive
independent consensus/security review, the scheduled SHRINCS construction
receives independent cryptographic review, and the 801-signature/proof verifier
and 979,144-byte relay path meet explicit resource targets. Shadow success
alone is not cryptographic validation.

## 16. References and security caveat

- [Pinned SHRINCS implementation](https://github.com/AppliedPQC/shrincs-rs/tree/e4b37e8c7536ae54f616f55d7e5f73970ad18918).
- [SHRINCS security analysis](https://github.com/SHRINCS/Security-Analysis/tree/1507370cb408d53e527c4411de88079adf7f2972).

- Dash, [DIP-0008: ChainLocks](https://github.com/dashpay/dips/blob/master/dip-0008.md), for the ancestry-finality model from which the existing Syscoin flow derives.

The scheduled composition, its 235-use bound and the raw multi-quorum
protocol require independent review. Matching test vectors alone cannot
establish a security level for this profile.
