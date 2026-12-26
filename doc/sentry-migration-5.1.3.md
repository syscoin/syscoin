# Upgrade an existing 5.1.3 Sentry

Keep the **same registration, collateral and seniority**. Leave the collateral
locked. The owner authorizes the new keys for the existing `proTxHash`.
There is no new registration or collateral transfer in this procedure.

Use the activation release for your network. **A** is its published activation
height. **A−1** is the last block validated under the old rules. Use actual
heights in commands. The examples below show Core RPC methods and arguments.
Select the right network and wallet before running them.

| Who | What to do |
| --- | --- |
| Hosted owner, including NodeHub or Allnodes customers | Confirm the provider supports the upgrade. Keep the owner wallet. Enroll the owner and voter, inspect the provider's request, then sign it locally. |
| Hosting provider | Upgrade each server. Generate a distinct pair of secrets per Sentry, pay the registration fee, collect the owner's authorization and submit it. |
| Self-hosted owner | Do both jobs. Keep the spending wallet separate from the running Sentry. You can use the same request and signature flow locally. |

## 1. Before the upgrade

**Owner.** On 5.1.3, run `protx_info_wallet <proTxHash>`. If you need to
find the registration, use `protx_list_wallet 2`. Avoid detail level 1 on
5.1.3 because it can reveal a voting secret. Record the registration hash,
collateral outpoint and height, registration height, service, payout
and `state.ownerAddress`.

Run `getwalletinfo` in the owner wallet. Check that `private_keys_enabled`
is true and `external_signer` is false. Run `getaddressinfo <ownerAddress>`
and confirm the wallet holds the existing ECDSA owner key locally. A
watch-only entry can appear in the ownership report. If the key is
missing, recover the owner wallet first. The collateral key, payout
address and old BLS operator key cannot authorize enrollment. Leave
separately held collateral in place. Back up the complete owner wallet
and set aside confirmed, spendable SYS for fees.

**Host and wallet operators.** Plan the handoff for every Core node,
including the owner's wallet node and the provider's fee wallet node.
The Sentry normally disables its wallet. One synchronized wallet-enabled
Core node can serve several hosted registrations. Keep a fully
validated, unpruned 5.1.3 data directory with complete block files and the
matching deterministic masternode database. Finish any snapshot validation.
Allow space and time for a local rebuild of Core and paired Sysgeth. Arrange
a clean stop at A−1 and disable automatic restarts of the old service.
If still below A−1, you can start 5.1.3 with `-stopatheight=<height>`
using the numeric height of A−1. This requests shutdown when a new tip
reaches or exceeds that height. Verify where the node actually stopped.

## 2. Hand off at A−1

1. Stop 5.1.3 cleanly at A−1. Verify the height and block hash against an
   independent synchronized node. Wait for Core and Sysgeth to exit.
   Preserve a cold backup of the full data directory, any separate block
   or engine storage, configuration and wallets. Remove any temporary
   `-stopatheight` setting before starting the upgrade.
2. Install the matching Core and Sysgeth release. Remove
   `masternodeblsprivkey` from configuration, included files and service
   arguments. A stale configuration can leave an ordinary node running.
   An obsolete startup argument can stop startup and appear in error logs.
3. Start the upgrade against the **same** legacy directory with pruning
   disabled. Do not wipe the directory or force a reindex first. Core
   checks the retained block files and saves the boundary in `pq-upgrade`.
   Allow time for the automatic full block index and chainstate rebuild
   and the paired Sysgeth reset. If interrupted, preserve the journal and
   block files and restart the same release with pruning still disabled.
   A fresh directory needs a release with the verified historical
   checkpoint before it can participate.
4. Wait for sync and confirm the A−1 hash again with `getblockhash <height>`.
   On the Sentry, verify that the managed Sysgeth is running and paired.
   Check `protx_capabilities` on each node. Compare `network`, `genesisHash`,
   `activationHeight` and the block hash at a common height. For this
   activation handoff, check that `preparationActive`, `shrincsOwnerActive`
   and `pqActive` are true for the next block before proceeding.

If preflight reports missing history or a conflicting boundary, stop and
resolve it against your complete validated legacy backup. Never delete a
migration record to bypass a mismatch. See [Local activation handoff](pq-chainlocks.md#112-local-activation-handoff).

## 3. Owner enrolls the new owner and voter

Read `protx_info <proTxHash>` first. Continue with first enrollment only if
`state.ownerKeyType` is `ecdsa` and there is no pending enrollment.
If it already says `shrincs-sha256`, check `listpqkeys` for the current
owner and skip enrollment. A repeated update can change the owner. If
only the voter is missing, use `protx_update_owner <proTxHash> "" <ownerFeeAddress> <votingAddress>`
and verify the automatically rotated owner afterward.

Unlock the owner wallet to create the owner address. The voter can use
that wallet or a separate voting wallet. In a separate wallet, check the
same two `getwalletinfo` fields and unlock it before generating the voting
key. Each command returns a P2MR address. If delegating, obtain only the
voting address from the delegate.

```text
protx_generate_owner_key
protx_generate_voting_key
```

Each key holder, including any voting delegate, should run
`backupwallet <destination>` locally after generating the keys. An older
backup or a descriptor export cannot recover these independent keys.
In the owner wallet, substitute the two returned addresses and a funded
payment address it controls. The existing owner signs this one-time
transition.

```text
protx_update_owner <proTxHash> <newOwnerAddress> <ownerFeeAddress> <votingAddress>
```

Leave the optional collateral arguments out. Save the transaction ID and
wait for confirmation. Check `protx_info <proTxHash>` for
`state.ownerKeyType` equal to `shrincs-sha256`, the new owner and voting
addresses, `pqOwnerKeyVersion` and `pqVotingCommitment`. The top-level
`confirmations` field measures collateral age. Check the enrollment
transaction itself. The legacy owner loses management authority when the
new owner takes effect.

## 4. Host prepares the operator request

Check `protx_operator_key_info <proTxHash> true`. If the intended operator
is active on the original signer with both seeds and uninterrupted
journal state, skip key creation and registration. Verify the configuration
and continue to step 6. Stop on an unexpected key, revocation or uncertain
journal history. For a previously managed signer, check the off-host
reservation before following the replacement procedure in step 6.
Never run a second signer with the same seeds.

Run `protx_generate_operator_keypair` privately on a wallet-enabled Core
installation. **The RPC does not save the two secrets.** Secure both
immediately and configure them on exactly one active signer. In its
restricted `syscoin.conf`, use the values below.

```ini
masternodeoperatorseed=<operatorKey from generation, 48 bytes as hex>
masternodechainlockseed=<chainlockSeed from generation, 32 bytes as hex>
```

**Choose the recovery policy before the first start with those seeds.**
Hosts that replace machines from snapshots can set `pqsignerreservations=1`
in the same file. Follow the [managed signing procedure](shrincs-operator-profile.md#hosted-signing-with-an-off-host-height-reservation).
Keep one durable signing height per Sentry outside the server, alongside
the protected seeds. Every start needs a new grant. A provider must commit
the height before the RPC, even if a whole group is reserved in one
database transaction. Without that integration, use the default mode
and preserve the current signing journal.

Keep the independently generated seeds private. Never send them to the
owner or paste them into support tickets, shell arguments or logs. The
operator seed and the public operator key are both 48 bytes. Identify
them by their field names.

Keep the Sentry listening, unpruned and able to handle at least 125
connections. Check NEVM and verify the registered service address matches
the local service and is reachable from the host. The activated Sentry
requires a working Bitcoin header backend at startup. Install the release's
pinned `btcheadernode` binaries or configure `-btcheadermanaged=0` with a
valid `-btcheadercmd` executable and literal `-btcheaderarg` values.
Restart with the new configuration. Preserve signing state from this first
startup, even before voting.

**Providers handling several Sentries.** Use a separately funded fee
address for each outstanding request, or wait for confirmation before
reusing an address. Preparation selects inputs without reserving them.
Two requests using the same address can select the same coins. For P2MR
fees, use a wallet PAYMENT address with confirmed, spendable funds.

Unlock the provider's fee wallet on its synchronized node. Prepare locally
through a private RPC client. For `syscoin-cli -stdin protx_register_operator_prepare`,
supply four lines from a protected, non-echoing input source and end with
EOF. The CLI does not hide typed input.

1. Existing `proTxHash`
2. Private `operatorKey`
3. Private `chainlockSeed`
4. Provider's funded fee address

Give the owner the returned `request`. Provide the **public** fields listed
in step 5 through an authenticated provider channel for comparison.
Tree construction can take time. Keep the chosen fee inputs unspent and
complete the exchange promptly.

## 5. Owner verifies and authorizes, then host submits

**Owner.** Run `protx_decode_operator_request <request>` locally. Check
the network genesis, registration hash, current owner address and version.
For first enrollment, `operation` must be `register`. Compare
`operatorPublicKey`, `chainlockRoot`, key version, tree generation and first
epoch with the intended provider's details. Stop on any difference.

Unlock the owner wallet and sign only the reviewed request. Omit the
optional successor so the wallet keeps control as the owner address rotates.

```text
protx_register_operator_sign <request>
```

Return only the authorization hex. If the request changes, decode and
review it again. **Host.** Submit the exact pair from the unlocked
provider wallet used for preparation.

```text
protx_register_operator_submit <request> <authorization>
```

Save the transaction ID and wait for confirmation. If the schedule changes,
the fee inputs are spent or the owner rotates, check whether the original
confirmed before preparing, reviewing and signing a fresh request.

Self-hosters who keep both roles in one secure wallet process may use
`protx_register_operator_key` with the same four private-input arguments
as preparation. Use one flow only.

## 6. Verify the same Sentry

- **Both** compare `protx_info <proTxHash>` against the original collateral
  outpoint, `state.collateralHeight`, registration height, service and
  payout. Check the voter.
  A routine migration needs no service update. An empty NEVM address in
  `protx_update_service` can clear an existing mapping.
- **Owner** checks the current owner address and version after rotation
  against `listpqkeys` associations. Keep an up-to-date wallet backup.
- **Host and owner** check `protx_operator_key_info <proTxHash> true`.
  Expect `active=true`, `revokedHeight=0`, the approved public key and
  version. Match `publicKey` with `operatorPublicKey` from the approved
  request and `globalShrincsPublicKey` from the signer's startup log.
  The 80-byte `childKeyCommitment` includes the root. To compare it with
  `chainlockRoot`, reverse the last 32 bytes into display order.
- **Host** checks `masternode_status` on the signer. For
  `WAITING_FOR_PROTX`, check registration, operator identity and sync.
  For `WAITING_FOR_PQ_OWNER`, check owner enrollment. `READY` confirms
  local readiness. For a managed signer, check `signingReservation` and
  use `getpqsignerreservation` to confirm that the next eligible target is
  inside the grant. Verify child-key preparation and actual participation
  when selected.
- **Both** confirm actual payment at the agreed address. Payment eligibility
  can start later. A valid Sentry needs active PQ owner and voting keys
  and a child root frozen for the payment epoch. Check
  `paymentAudit.paymentWithheld` and `state.lastPaidHeight`. A separate
  operator share also requires a nonzero `operatorReward` and
  `state.operatorPayoutAddress`.

Block A starts the new rules. The first successful PQ ChainLock may come
later as rosters fill and signing is enabled. Missing an initial snapshot
does not require a new Sentry registration.

**From first signer startup**, keep `llmq/pq-signer-journal` and
`pq-signer-journal.id` together in the network data directory. Never start
a cloned signer or restore old signing state.

**Replacing a lost server.** If managed signing covered every vote from
first use and the off-host record survived, permanently fence the old
server and its grant issuer. Start a clean node with the same two seeds
and `pqsignerreservations=1`. Verify the active identity, update the
service address if needed and grant only heights above the previous
off-host ceiling. The customer does not need to sign again for this
replacement. Follow the [managed signing procedure](shrincs-operator-profile.md#hosted-signing-with-an-off-host-height-reservation).

Without that record, lost or uncertain journal history requires a fresh
child seed and a new effective commitment before voting. Ordinary operator
rotation preserves the existing child root unless a replacement seed is
supplied. See [signer recovery](shrincs-operator-profile.md).
