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

Core selects both SHRINCS verification flags together in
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

## Scope

The SHA-256 payment opening uses the depth-one `0xc4` leaf. The existing
SLH-DSA `0xc2` opening remains separate. Sentry operator, P2P and ChainLock
authorization have their own rules. Verify wallet support for the chosen
role and suite before creating or funding a release-profile address.

The [RPC capability test](../test/functional/rpc_protx_capabilities.py)
checks the boundary and a rescheduled regtest. The [wallet test](../test/functional/wallet_pq_keys.py)
also covers both flags being active while the bridge requirement is off.
