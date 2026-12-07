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
