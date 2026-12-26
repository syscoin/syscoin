mod signer;

use full_statement_verifier::{native_count::Count, native_sidecar};
use std::{io, panic::catch_unwind, slice, thread};

fn verify(proof: &[u8]) -> Option<[u8; 64]> {
    let (output, raw) = native_sidecar::verify(proof)?;
    let (state, _) = Count::decode(raw);
    if !matches!(state, [0, rounds, 0, 3] if rounds > 0) {
        return None;
    }
    // Commit to the verified recursion identity followed by the application statement.
    let mut bytes = [0u8; 64];
    for (word, dst) in output[8..]
        .iter()
        .chain(&output[..8])
        .zip(bytes.as_chunks_mut::<4>().0)
    {
        *dst = word.to_le_bytes();
    }
    Some(bytes)
}

// Keep these discriminants in sync with native/proof.h.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeProofResult {
    Invalid = 0,
    Valid = 1,
    Unavailable = 2,
}

fn verifier_output(
    result: thread::Result<io::Result<Option<[u8; 64]>>>,
) -> Result<[u8; 64], NativeProofResult> {
    match result {
        Ok(Ok(Some(bytes))) => Ok(bytes),
        // Failure to allocate the worker is local. No proof verdict was obtained.
        Ok(Err(_)) => Err(NativeProofResult::Unavailable),
        Ok(Ok(None)) | Err(_) => Err(NativeProofResult::Invalid),
    }
}

/// # Safety
/// The caller keeps len immutable bytes alive and provides 64 disjoint writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sysnat_verify_status(
    data: *const u8,
    len: usize,
    out: *mut u8,
) -> NativeProofResult {
    if data.is_null() || out.is_null() || len == 0 || len > 2 << 20 {
        return NativeProofResult::Invalid;
    }
    // SAFETY: the borrowed sidecar remains alive until the scoped verifier joins.
    let proof = unsafe { slice::from_raw_parts(data, len) };
    let result = catch_unwind(|| {
        thread::scope(|scope| {
            // The generated algebraic checks require more stack than a Core check worker.
            thread::Builder::new()
                .stack_size(1 << 27)
                .spawn_scoped(scope, || verify(proof))
                .map(|worker| worker.join().unwrap_or(None))
        })
    });
    match verifier_output(result) {
        Ok(bytes) => {
            // SAFETY: the caller has reserved 64 bytes distinct from the verifier output.
            unsafe { out.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
            NativeProofResult::Valid
        }
        Err(status) => status,
    }
}

/// Preserve the boolean ABI for standalone readers.
///
/// # Safety
/// The caller must satisfy the same requirements as `sysnat_verify_status`.
#[no_mangle]
pub unsafe extern "C" fn sysnat_verify(data: *const u8, len: usize, out: *mut u8) -> bool {
    // SAFETY: the pointer and lifetime requirements are identical.
    unsafe { sysnat_verify_status(data, len, out) == NativeProofResult::Valid }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_start_failure_has_no_proof_verdict() {
        let busy = io::Error::from(io::ErrorKind::WouldBlock);
        assert_eq!(
            verifier_output(Ok(Err(busy))),
            Err(NativeProofResult::Unavailable)
        );
        assert_eq!(
            verifier_output(Ok(Ok(None))),
            Err(NativeProofResult::Invalid)
        );
        let bytes = [7; 64];
        assert_eq!(verifier_output(Ok(Ok(Some(bytes)))), Ok(bytes));
    }
}
