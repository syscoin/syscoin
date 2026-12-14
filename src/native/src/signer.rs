// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying file COPYING.
use sha2::{Digest, Sha256 as Engine};
use shrincs::{
    adrs::Adrs,
    hash::{HashSuite, Sha256},
    Shrincs, Structure,
};
use std::cell::RefCell;

struct NativeSha256;
type Signer = Shrincs<NativeSha256>;

impl HashSuite for NativeSha256 {
    const NAME: &'static str = Sha256::NAME;
    const SEED_PAD: usize = Sha256::SEED_PAD;

    fn digest(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = Engine::new();
        for part in parts {
            h.update(part);
        }
        h.finalize().into()
    }

    fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        Sha256::mac(key, parts)
    }

    fn f(pk_seed: &[u8], adrs: &Adrs, node: &[u8]) -> [u8; 16] {
        // Only the first SHA-256 block (public seed and zero padding) repeats.
        // Every step hashes its own address and node, including across key changes.
        thread_local! {
            static PREFIX: RefCell<Option<([u8; 16], Engine)>> = const { RefCell::new(None) };
        }
        let Ok(seed) = <&[u8; 16]>::try_from(pk_seed) else {
            return Sha256::f(pk_seed, adrs, node);
        };
        let state = PREFIX.with_borrow_mut(|last| {
            if let Some((key, h)) = last {
                if key == seed {
                    return h.clone();
                }
            }
            let h = Engine::new()
                .chain_update(seed)
                .chain_update([0; Self::SEED_PAD]);
            *last = Some((*seed, h.clone()));
            h
        });
        let hash = state
            .chain_update(adrs.as_bytes())
            .chain_update(node)
            .finalize();
        let mut result = [0; 16];
        result.copy_from_slice(&hash[..16]);
        result
    }
}

/// # Safety
/// Core supplies live, disjoint fixed-size arrays. The wallet has consumed its
/// exclusive slot reservation before requesting a short signature.
#[no_mangle]
pub unsafe extern "C" fn syscoin_shrincs_owner_sign(
    seed: *const [u8; 48],
    digest: *const [u8; 32],
    operation: u8,
    public_key: *mut [u8; 48],
    output: *mut [u8; 5777],
) -> usize {
    let (ctx, counter): (&[u8], Option<u64>) = match operation {
        0 => (&[], None),
        1 => (b"SYS_SENTRY_SHRINCS_OWNER_V1", None),
        2 => (b"SYS_SENTRY_SHRINCS_OWNER_V1", Some(0)),
        3 => (b"SYS_P2MR_SHRINCS_OWNER_DEV", None),
        4 => (b"SYS_P2MR_SHRINCS_OWNER_DEV", Some(0)),
        _ => return 0,
    };
    if seed.is_null()
        || public_key.is_null()
        || (operation != 0 && (digest.is_null() || output.is_null()))
    {
        return 0;
    }
    // SAFETY: the caller keeps these nonaliasing arrays alive throughout key derivation and signing.
    let Ok((mut sk, pk)) = Signer::keygen(unsafe { &*seed }, Structure::unbalanced(8)) else {
        return 0;
    };
    let result = if operation == 0 {
        1
    } else {
        match Signer::sign(unsafe { &*digest }, ctx, &sk, counter, None) {
            Ok(sig) if sig.len() == if counter.is_some() { 548 } else { 5777 } => {
                unsafe { (&mut *output)[..sig.len()].copy_from_slice(&sig) };
                sig.len()
            }
            _ => 0,
        }
    };
    cleanse(&mut sk);
    if result != 0 {
        unsafe { *public_key = pk };
    }
    result
}

/// Domain-separated Sentry operator key derivation and stateless signing.
/// Operation 0 derives the public key and 1 signs the caller's 32-byte,
/// purpose-bound digest. There is no state index, counter, or short-signing
/// interface. The genesis bytes are used as stored by Core, not display hex.
///
/// # Safety
/// C++ supplies exact-size live arrays; writable arrays never alias any
/// argument. digest/output are required only for operation 1.
#[no_mangle]
pub unsafe extern "C" fn syscoin_shrincs_operator_sign(
    credential_seed: *const [u8; 48],
    genesis: *const [u8; 32],
    digest: *const [u8; 32],
    operation: u8,
    public_key: *mut [u8; 48],
    output: *mut [u8; 5777],
) -> usize {
    if !matches!(operation, 0 | 1)
        || credential_seed.is_null()
        || genesis.is_null()
        || public_key.is_null()
        || (operation == 1 && (digest.is_null() || output.is_null()))
    {
        return 0;
    }
    let credential_seed = unsafe { &*credential_seed };
    let genesis = unsafe { &*genesis };
    if credential_seed.iter().all(|b| *b == 0) || genesis.iter().all(|b| *b == 0) {
        return 0;
    }
    let domain = b"SYS_SENTRY_SHRINCS_OPERATOR_SEED_V1";
    let mut first = Sha256::mac(credential_seed, &[domain, genesis, &[0]]);
    let mut last = Sha256::mac(credential_seed, &[domain, genesis, &[1]]);
    let mut seed = [0u8; 48];
    seed[..32].copy_from_slice(&first);
    seed[32..].copy_from_slice(&last[..16]);
    cleanse(&mut first);
    cleanse(&mut last);
    let derived = Signer::keygen(&seed, Structure::unbalanced(6));
    cleanse(&mut seed);
    let Ok((mut sk, pk)) = derived else {
        return 0;
    };
    let n = if operation == 0 {
        1
    } else {
        match Signer::sign(
            unsafe { &*digest },
            b"SYS_SENTRY_SHRINCS_OPERATOR_V1",
            &sk,
            None,
            None,
        ) {
            Ok(sig) if sig.len() == 5777 && sig[0] == 0xff => {
                unsafe { (&mut *output).copy_from_slice(&sig) };
                sig.len()
            }
            _ => 0,
        }
    };
    cleanse(&mut sk);
    if n != 0 {
        unsafe { *public_key = pk };
    }
    n
}

fn cleanse(bytes: &mut [u8]) {
    for byte in bytes {
        // Prevent the compiler from eliding final writes of secret material.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null;

    #[test]
    fn prepared_chain_matches_each_reference_hash() {
        let mut adrs = Adrs::new();
        let mut node = [0x53; 16];
        for seed in [[0x36; 16], [0x72; 16], [0x36; 16]] {
            for index in 0..15 {
                adrs.set_payload2(index);
                let next = NativeSha256::f(&seed, &adrs, &node);
                assert_eq!(next, Sha256::f(&seed, &adrs, &node));
                node = next;
            }
        }
    }

    #[test]
    fn owner_signatures_match_reference_bytes() {
        let seed = [0x2c; 48];
        let digest = [0x71; 32];
        let (mut sk, pk) = shrincs::keygen(&seed, Structure::unbalanced(8)).unwrap();
        for op in 1..=4 {
            let mut out = [0; 5777];
            let mut public = [0; 48];
            // SAFETY: the test holds four distinct, correctly sized arrays.
            let size =
                unsafe { syscoin_shrincs_owner_sign(&seed, &digest, op, &mut public, &mut out) };
            assert_eq!(public, pk);
            let ctx: &[u8] = if op <= 2 {
                b"SYS_SENTRY_SHRINCS_OWNER_V1"
            } else {
                b"SYS_P2MR_SHRINCS_OWNER_DEV"
            };
            let expected =
                shrincs::sign(&digest, ctx, &sk, (op % 2 == 0).then_some(0), None).unwrap();
            assert_eq!(&out[..size], expected.as_slice());
        }
        cleanse(&mut sk);
    }

    #[test]
    fn operator_signs_distinct_digests_without_short_mode() {
        let seed = [0x56; 48];
        let genesis = [0x44; 32];
        let mut net2 = genesis;
        net2[0] ^= 1;
        let digest = [0x23; 32];
        let mut digest2 = digest;
        digest2[0] ^= 1;
        let mut first = [0u8; 5777];
        let mut second = [0u8; 5777];
        let mut key = [0u8; 48];
        let mut sigkey = key;
        let mut other = key;
        let mut owner = key;
        unsafe {
            assert_eq!(
                syscoin_shrincs_operator_sign(
                    &seed,
                    &genesis,
                    null(),
                    0,
                    &mut key,
                    std::ptr::null_mut()
                ),
                1
            );
            assert_eq!(
                syscoin_shrincs_owner_sign(&seed, &digest, 0, &mut owner, &mut first),
                1
            );
            assert_ne!(key, owner);
            assert_eq!(
                syscoin_shrincs_operator_sign(
                    &seed,
                    &net2,
                    null(),
                    0,
                    &mut other,
                    std::ptr::null_mut()
                ),
                1
            );
            assert_ne!(key, other);
            assert_eq!(
                syscoin_shrincs_operator_sign(&seed, &genesis, &digest, 1, &mut sigkey, &mut first),
                first.len()
            );
            assert_eq!(sigkey, key);
            assert_eq!(
                syscoin_shrincs_operator_sign(
                    &seed,
                    &genesis,
                    &digest2,
                    1,
                    &mut sigkey,
                    &mut second
                ),
                second.len()
            );
            assert_eq!(sigkey, key);
            assert_eq!(
                syscoin_shrincs_operator_sign(
                    &seed,
                    &genesis,
                    &digest,
                    2,
                    &mut sigkey,
                    &mut second
                ),
                0
            );
        }
        let ctx = b"SYS_SENTRY_SHRINCS_OPERATOR_V1";
        assert_eq!(first[0], 0xff);
        assert_eq!(second[0], 0xff);
        assert!(shrincs::verify(&digest, &first, ctx, &key));
        assert!(shrincs::verify(&digest2, &second, ctx, &key));
        assert!(!shrincs::verify(&digest, &second, ctx, &key));
        assert!(!shrincs::verify(&digest2, &second, ctx, &other));
        assert!(!shrincs::verify(
            &digest2,
            &second,
            b"SYS_SENTRY_SHRINCS_OWNER_V1",
            &key
        ));
    }
}
