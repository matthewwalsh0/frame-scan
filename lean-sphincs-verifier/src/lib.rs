//! Raw WebAssembly exports of leanSPHINCS verification: no bindgen, the caller writes inputs through `alloc`.

use lean_sphincs::{verify, LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, PUB_KEY_SIZE, SIG_SIZE};

/// Allocate `len` bytes and return a pointer the caller writes inputs to.
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Free a buffer returned by `alloc`.
///
/// # Safety
/// `ptr` and `len` must come from one `alloc` call.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len));
}

/// Public key size in bytes.
#[no_mangle]
pub extern "C" fn public_key_size() -> usize {
    PUB_KEY_SIZE
}

/// Message size in bytes.
#[no_mangle]
pub extern "C" fn message_size() -> usize {
    MESSAGE_LEN
}

/// Signature size in bytes.
#[no_mangle]
pub extern "C" fn signature_size() -> usize {
    SIG_SIZE
}

/// Verify a signature of a `MESSAGE_LEN`-byte message, returning 1 if valid.
///
/// # Safety
/// `public_key` must hold `PUB_KEY_SIZE` bytes, `message` `MESSAGE_LEN` and `signature` `SIG_SIZE`.
#[no_mangle]
pub unsafe extern "C" fn verify_signature(public_key: *const u8, message: *const u8, signature: *const u8) -> u32 {
    let pk = LeanSphincsPublicKey::from_bytes(&*(public_key as *const [u8; PUB_KEY_SIZE]));
    let message = &*(message as *const [u8; MESSAGE_LEN]);
    let sig = LeanSphincsSignature::from_bytes(&*(signature as *const [u8; SIG_SIZE]));
    u32::from(verify(&pk, message, &sig))
}
