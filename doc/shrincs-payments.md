# Native SHA-256 SHRINCS payment schedule

Mainnet and testnet have no scheduled PQ preparation or activation height in
this revision. Both parameters default to `INT_MAX`, which disables the
corresponding phase. A public rollout requires reviewed network parameters.

## Which block enables what

Let P be the positive PQ preparation height, A the PQ activation height, and
S the latest of P, SegWit and DIP0003. A disabled prerequisite keeps S
disabled. The table applies to a candidate block at height h.

| Capability | First eligible block | Field in `getblockchaininfo.p2mr` |
|---|---|---|
| PQ preparation | P | `preparationActive` |
| Native SHRINCS payment verification | S | `shrincsPaymentActive` |
| SHRINCS Sentry owner verification | S | `shrincsOwnerActive` |
| Mandatory P2MR bridge policy and Frame-only NEVM mints | A | `bridgeRequiresP2MR` |

Core selects the payment, owner and typed Sentry flags together in
[`PaymentVerificationFlagsAtHeight`](../src/script/p2mr.cpp). Preparation
can start before both witness suites are usable on regtest. Regtest uses
the same height rule with its own parameters. An active suite does not
establish that a particular wallet can create a signature.

The [chain information RPC](../src/rpc/blockchain.cpp) reports the **next**
block, h = tip + 1. Check the full `genesisHash`, `nextBlockHeight` and
applicable flag on the selected chain. When payment verification is active,
the RPC also returns `paymentSignatureSuite` equal to `shrincs-sha256-v1`.
Otherwise the field is absent. A zero `bridgeActivationHeight` indicates
that A is unscheduled. Never infer the bridge requirement from the payment
suite, a node version or an address prefix.

## Bridge claims at activation

The Syscoin **claim height** determines which proof Core accepts. Before A,
Core uses the historical mint rules. A legacy freeze must be claimed by A−1.
A pending claim in the mempool does not meet that deadline.

Starting at A, a NEVM-to-Syscoin mint requires a type `0x06` Frame transaction
and its type `0x06` receipt at the same trie index. A successful `SENDER`
call to the V2 vault must match its `TokenFreezeP2MR` event, including the
sender, amount and nonzero 32-byte payment commitment. A deposit from an
externally owned account cannot qualify even if it emits that event. Core
derives the network's `0xc4` payment root from the commitment and uses the
canonical Frame transaction ID for replay protection. Neither the retired
`0xc2` root nor a Sentry role root matches the payout.

The launch vault accepts only native SYS in this path and credits SYSX.
General Frame calls can still transact with token contracts. Support for an
asset in the proof format does not open deposits for that asset.

For a token-capable V2 vault, Core relies on the authenticated vault event
for the registered GUID and scaled ERC-20 amount. It does not query token
decimals or the underlying reserves. Before enabling a token, ensure every
permitted burn quantity converts exactly to its underlying units and the
destination can receive them. For example, scaling a six-decimal token up
to eight decimals would make a burn of one allocation unit unpayable.

For ERC-721 and ERC-1155, the GUID combines the contract registry
ID in the low 32 bits and its token index in the high 32 bits. Quantities
remain unscaled. Preserve both registry mappings on a vault upgrade. Only
SYSX converts to native SYS on the UTXO side.

Before A, pause new deposits and confirm that all outstanding legacy mints
have settled on Syscoin. Coordinate the NEVM vault and wallet rollout with
the same Syscoin deadline. The V2 vault and canonical receipt rules must
already be in force for Core to accept a Frame mint. There is no second
Syscoin activation height for Frames. The [bridge regression](../src/test/nevm_tests.cpp)
checks both sides of A and spends the minted allocation with the regtest
wallet's SHRINCS payment key.

## Scope

Payments, owner spends, voting-key spends and cold collateral use the
depth-one `0xc4` spending leaf. Each role has a separate commitment and
signing domain. Once typed rules apply, the retired `0xc2` opening fails.
Provider owner authorization uses suite `0xc6`. See the [operator
profile](shrincs-operator-profile.md) for peer and scheduled signatures.

The [RPC capability test](../test/functional/rpc_protx_capabilities.py)
checks the boundary and a rescheduled regtest. The [wallet test](../test/functional/wallet_pq_keys.py)
also covers both flags being active while the bridge requirement is off.
