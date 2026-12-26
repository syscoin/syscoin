// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.
#ifndef SYSCOIN_TEST_DATA_SHRINCS_SCHEDULED_SHARE_VECTOR_H
#define SYSCOIN_TEST_DATA_SHRINCS_SCHEDULED_SHARE_VECTOR_H

// AppliedPQC/shrincs-rs 0ba917d9 with Core's grind-padding patch.
// keygen([0x94; 48], Structure::balanced(8)); digest is SHA256 of
// ASCII "isolated benchmark challenge" || BE64(7); sign with counter 234
// and context SYS_SENTRY_SHRINCS_SCHEDULED_V1.
namespace shrincs_scheduled_share_vector {
inline constexpr auto KEY =
    "949494949494949494949494949494947121fba142e293cbf43ad4a77f9f015c58209f744bd4b6fec8e14cd811d7797c";
inline constexpr auto DIGEST =
    "e879f09d4001ab72d2edd5244442be9d7a09377e4b1f7b031ea712a176a65d15";
inline constexpr auto COMPACT =
    "f740548bf1b42f8898e82dc9be82c564baea000d42ac96d10181530669a47d07d865fa37f669382db1d490fb4de19cf8"
    "ebd7c845996a944334666902a4393e6e0a915f2bb838918436408fa8ca50db77579a1efa53dbcd2be141d321d30eef76"
    "4053e8374dd08b9892288afedf96d7820337bcafeb647fd1b838f21151072986068750f1eed619a76ba6141aba2040c4"
    "0479c77b056b8ea27f00cf59f9f6a142bac5cb835614a727a9f73d8818e32bd2184531a14e2c2aa3c7868cf55a018064"
    "cf8630a9a1f1f810ce2553c7c3f6c1fe9f5454d5b053dfff51acddbb9d8b98cb44772f1ccac91a9a051fc8e19df6b1a1"
    "d4f15ba3337f707caa6ed74a5afbda0e67ef9436075cf66087428617931a2b74bae4853a83ecfe9e26865ec3160a27ad"
    "de7be379eaaec7cb6b18426752ba08773883b9af65e00d7d13ae23f5e6431b8a32d506b34ecb4a10a298d0cba0da53e8"
    "b8476a616e73601958d8e2e48f7f969d704969f8aa458da5d7e24cff72a09d3e935a9facfeaaee2b5f350f25bed72382"
    "ac56edb97b0027cb0b42933992aff477df030d7dbc652857b64815a05506fe1be93d5dd60b38d6e0cc32492adf0d8f1d"
    "9f169bf9d16e736fccb1ede3d5b9ad10a5fd3ff1a7bfe22ed6404ca31c53819c68f9303782349aad0d39837136495c5c"
    "73c7f5cf44391ef5e93854933df9e0677620ff79a67a7f759674d247e1eb23ed0ae6dfe38b73e3901f2acb5b58a3ff5c"
    "f3ddabf945cced9a3d761e1527ccc0c5940426dad1d940d093832b7771694178352888e78387777ca019df2ae4a895da"
    "a7e6fc38b8300d8d11700b3ab8669790f81272c18947615c30d54b5c8518ad1f968cf5a5a03b8c9d2c9f3041e34ce6d2"
    "b7c482ad86a6bee4b8437ac4e9de4185bf366d27aaf46b19d77e30ca809d8ed7f9a888ad";
} // namespace shrincs_scheduled_share_vector
#endif
