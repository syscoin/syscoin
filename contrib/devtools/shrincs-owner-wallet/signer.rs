use shrincs::{keygen, sign, Structure};

/// The Core wallet supplies fixed, nonaliasing arrays for this in-process interface.
/// The caller consumes its exclusive short-signature reservation before making this call.
#[no_mangle]
pub unsafe extern "C" fn syscoin_shrincs_owner_sign(
    seed: *const [u8; 48], digest: *const [u8; 32], operation: u8,
    public_key: *mut [u8; 48], output: *mut [u8; 5777],
) -> usize {
    let (ctx, counter): (&[u8], Option<u64>) = match operation {
        0 => (&[], None),
        1 => (b"SYS_SENTRY_SHRINCS_OWNER_V1", None),
        2 => (b"SYS_SENTRY_SHRINCS_OWNER_V1", Some(0)),
        3 => (b"SYS_P2MR_SHRINCS_OWNER_DEV", None),
        4 => (b"SYS_P2MR_SHRINCS_OWNER_DEV", Some(0)),
        _ => return 0,
    };
    // SAFETY: the C++ wrapper supplies an immutable 48-byte seed and unique writable output.
    let Some((mut sk, pk)) = keygen(unsafe { &*seed }, Structure::unbalanced(8)) else { return 0; };
    unsafe { *public_key = pk };
    let result = if operation == 0 { 1 } else {
        // SAFETY: the digest and output sizes are part of the C ABI contract.
        match sign(unsafe { &*digest }, ctx, &sk, counter, None) {
            Some(sig) if sig.len() <= 5777 => {
                unsafe { (&mut *output)[..sig.len()].copy_from_slice(&sig) };
                sig.len()
            }
            _ => 0,
        }
    };
    for byte in &mut sk {
        // SAFETY: prevent dead-store elimination of writes to the locally derived secret.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    result
}

/// Domain-separated Sentry operator key derivation and stateless signing.
/// Operation 0 derives the public key; 1 signs the caller's 32-byte,
/// purpose-bound digest. There is no state index, counter, or short-signing
/// interface. The genesis bytes are used as stored by Core, not display hex.
///
/// # Safety
/// C++ supplies exact-size live arrays; writable arrays never alias any
/// argument. digest/output are required only for operation 1.
#[no_mangle]
pub unsafe extern "C" fn syscoin_shrincs_operator_sign(
    credential_seed: *const [u8; 48], genesis: *const [u8; 32],
    digest: *const [u8; 32], operation: u8,
    public_key: *mut [u8; 48], output: *mut [u8; 5777],
) -> usize {
    use shrincs::hash::{HashSuite, Sha256};
    if !matches!(operation, 0 | 1) || credential_seed.is_null() ||
        genesis.is_null() || public_key.is_null() ||
        (operation == 1 && (digest.is_null() || output.is_null())) {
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
    let derived = keygen(&seed, Structure::unbalanced(6));
    cleanse(&mut seed);
    let Some((mut sk, pk)) = derived else { return 0; };
    let n = if operation == 0 {
        1
    } else {
        match sign(unsafe { &*digest }, b"SYS_SENTRY_SHRINCS_OPERATOR_V1", &sk, None, None) {
            Some(sig) if sig.len() == 5777 && sig[0] == 0xff => {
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
        use shrincs::{adrs::Adrs, hash::{HashSuite, Sha256}};
        let mut adrs = Adrs::new();
        let mut node = [0x53; 16];
        for seed in [[0x36; 16], [0x72; 16]] {
            let step = Sha256::chain_step(&seed);
            for index in 0..15 {
                adrs.set_payload2(index);
                let next = step(&adrs, &node);
                assert_eq!(next, Sha256::f(&seed, &adrs, &node));
                node = next;
            }
        }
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
            assert_eq!(syscoin_shrincs_operator_sign(&seed, &genesis, null(), 0, &mut key, std::ptr::null_mut()), 1);
            assert_eq!(syscoin_shrincs_owner_sign(&seed, &digest, 0, &mut owner, &mut first), 1);
            assert_ne!(key, owner);
            assert_eq!(syscoin_shrincs_operator_sign(&seed, &net2, null(), 0, &mut other, std::ptr::null_mut()), 1);
            assert_ne!(key, other);
            assert_eq!(syscoin_shrincs_operator_sign(&seed, &genesis, &digest, 1, &mut sigkey, &mut first), first.len());
            assert_eq!(sigkey, key);
            assert_eq!(syscoin_shrincs_operator_sign(&seed, &genesis, &digest2, 1, &mut sigkey, &mut second), second.len());
            assert_eq!(sigkey, key);
            assert_eq!(syscoin_shrincs_operator_sign(&seed, &genesis, &digest, 2, &mut sigkey, &mut second), 0);
        }
        let ctx = b"SYS_SENTRY_SHRINCS_OPERATOR_V1";
        assert_eq!(first[0], 0xff);
        assert_eq!(second[0], 0xff);
        assert!(shrincs::verify(&digest, &first, ctx, &key));
        assert!(shrincs::verify(&digest2, &second, ctx, &key));
        assert!(!shrincs::verify(&digest, &second, ctx, &key));
        assert!(!shrincs::verify(&digest2, &second, ctx, &other));
        assert!(!shrincs::verify(&digest2, &second, b"SYS_SENTRY_SHRINCS_OWNER_V1", &key));
    }
}
