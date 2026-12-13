use full_statement_verifier::{
    native140::verify_unified_circuit_recursion_layer, native_count::Count,
    verifier_common::errors::DebugErrorCreator,
};
use std::{panic::catch_unwind, slice, thread};

fn verify(proof: &[u8]) -> Option<[u8; 64]> {
    let mut words = proof
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes);
    let (output, raw) =
        verify_unified_circuit_recursion_layer::<_, DebugErrorCreator, false>(&mut words).ok()?;
    let (state, _) = Count::decode(raw);
    if words.len() != 0 || !matches!(state, [0, rounds, 0, 3] if rounds > 0) {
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

/// # Safety
/// The caller keeps len immutable bytes alive and provides 64 disjoint writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sysnat_verify(data: *const u8, len: usize, out: *mut u8) -> bool {
    if data.is_null() || out.is_null() || len == 0 || len > 2 << 20 || !len.is_multiple_of(4) {
        return false;
    }
    // SAFETY: the borrowed sidecar remains alive until the scoped verifier joins.
    let proof = unsafe { slice::from_raw_parts(data, len) };
    let result = catch_unwind(|| {
        thread::scope(|scope| {
            // The generated algebraic checks require more stack than a Core check worker.
            thread::Builder::new()
                .stack_size(1 << 27)
                .spawn_scoped(scope, || verify(proof))
                .ok()?
                .join()
                .ok()?
        })
    });
    let Ok(Some(bytes)) = result else {
        return false;
    };
    // SAFETY: the caller has reserved 64 bytes distinct from the verifier output.
    unsafe { out.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
    true
}
