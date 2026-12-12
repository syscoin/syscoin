# Native SHA-256 SHRINCS payment schedule

Core has a disabled-by-default compiled release profile for ordinary native
P2MR payment spends. No public chain sets an activation height in this change.
A later reviewed network-parameter change must set a positive height no earlier
than both P2MR preparation and Segwit. The experimental regtest switch remains
separate and cannot enable this release profile.

The release profile reuses the audited depth-one payment opening, script leaf
`0xc4`, key commitment domain and signature formats of the SHA-256 prototype.
It does not replace the existing SLH-DSA verifier for depth-one `0xc2`
payments or authorities, or activate any SHRINCS Sentry owner, P2P signing,
or ChainLock authentication. The regtest owner switch remains independent.

At the tip, `getblockchaininfo.p2mr` reports the genesis hash, the next block
height and whether the next block enforces SHRINCS payment spends.
`paymentSignatureSuite: "shrincs-sha256-v1"` appears only when the compiled
release profile is active for that next block. It is absent on the experimental
regtest profile, even if `shrincsPaymentActive` is true. Do not derive release
capability from a node version, an address prefix, or the regtest boolean.

Do not create or fund release-profile addresses until verified activation.
BIP360's consensus handling of reserved leaf/depth combinations is unchanged;
relay refusal before activation is not consensus spend protection.

This change is spend-verification groundwork. It does not add a Core wallet
ordinary SHRINCS key/address-generation path, change any wallet default, or
change the rules for bridge payment openings or return payout reconstruction.
Each requires separate review and qualification before deployment.
