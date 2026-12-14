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
| Mandatory P2MR bridge policy | A | `bridgeRequiresP2MR` |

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

The Syscoin **claim height** selects the format. A legacy freeze must be
claimed by A−1. From A onward Core requires an authenticated
`TokenFreezeP2MR` event. It takes the nonzero 32-byte payment commitment
from the event and derives the network's `0xc4` payment root. Neither a
retired `0xc2` root nor a Sentry role root matches that payout.

The vault selects its event format at the NEVM deposit block. Coordinate
the vault schedule with A and allow outstanding legacy claims to settle
before the switch. The [bridge regression](../src/test/nevm_tests.cpp)
checks both sides of A and spends the resulting allocation with the same
regtest payment key as the wallet fixture.

## Scope

Payments, owner spends, voting-key spends and cold collateral use the
depth-one `0xc4` spending leaf. Each role has a separate commitment and
signing domain. Once typed rules apply, the retired `0xc2` opening fails.
Provider owner authorization uses suite `0xc6`. See the [operator
profile](shrincs-operator-profile.md) for peer and scheduled signatures.

The [RPC capability test](../test/functional/rpc_protx_capabilities.py)
checks the boundary and a rescheduled regtest. The [wallet test](../test/functional/wallet_pq_keys.py)
also covers both flags being active while the bridge requirement is off.
