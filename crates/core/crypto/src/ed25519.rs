// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub const ED25519_PUBLIC_KEY_SIZE: usize = 32;

pub const ED25519_SIGNATURE_SIZE: usize = 64;

/// Largest message [`sig_verify`] accepts, so a small fixed message is not handed an unbounded one. [`sig_verify_message`] has no cap.
pub const MAX_VERIFY_MESSAGE_SIZE: usize = 4096;

/// Whether `key` is a point whose signatures only its secret makes: one of small order is not.
pub fn usable_key(key: &[u8; ED25519_PUBLIC_KEY_SIZE]) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|k| !k.is_weak())
}

/// Verify `firmware_data` under `trusted_key` (RFC 8032, no pre-hash).
pub fn sig_verify(
    trusted_key: &[u8; ED25519_PUBLIC_KEY_SIZE],
    signature: &[u8; ED25519_SIGNATURE_SIZE],
    firmware_data: &[u8],
) -> bool {
    if firmware_data.len() > MAX_VERIFY_MESSAGE_SIZE {
        return false;
    }
    sig_verify_message(trusted_key, signature, firmware_data)
}

pub fn sig_verify_message(
    trusted_key: &[u8; ED25519_PUBLIC_KEY_SIZE],
    signature: &[u8; ED25519_SIGNATURE_SIZE],
    message: &[u8],
) -> bool {
    let vk = match ed25519_dalek::VerifyingKey::from_bytes(trusted_key) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sig = ed25519_dalek::Signature::from_bytes(signature);
    // `verify_strict` rejects a non-canonical point or scalar.
    vk.verify_strict(message, &sig).is_ok()
}

/// Public key of the secret `seed` (RFC 8032 section 5.1.5).
pub fn public_from_seed(seed: &[u8; 32]) -> [u8; ED25519_PUBLIC_KEY_SIZE] {
    ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Sign `message` with the secret `seed` (RFC 8032: deterministic, so no randomness is needed).
pub fn sign_message(seed: &[u8; 32], message: &[u8]) -> [u8; ED25519_SIGNATURE_SIZE] {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(seed).sign(message).to_bytes()
}
