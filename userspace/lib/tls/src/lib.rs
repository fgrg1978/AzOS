// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pin trust only, no system CA store. getrandom 0.2 has no `azos` backend, and only the linking binary may register one.
#![forbid(unsafe_code)]

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;
use rustls_rustcrypto::sign;

mod der;
pub mod client;
pub mod http;
pub mod pin;
#[cfg(feature = "packages")]
pub mod remote;
pub mod rows;
pub mod server;
pub mod time;
pub mod verify;

/// rustcrypto provider whose loader refuses an RSA private key.
/// `deny.toml` ignores RUSTSEC-2023-0071 because `rsa` only verifies here, and `with_single_cert` would otherwise try RSA first.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { key_provider: &NoRsaKeys, ..rustls_rustcrypto::provider() })
}

/// ECDSA (P-256, P-384) or Ed25519, never RSA. One loader for every crate the RUSTSEC-2023-0071 exception covers.
#[derive(Debug)]
pub struct NoRsaKeys;

impl rustls::crypto::KeyProvider for NoRsaKeys {
    fn load_private_key(&self, der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        #[cfg(feature = "canary-rsa-keys")]
        return rustls_rustcrypto::provider().key_provider.load_private_key(der);
        #[cfg(not(feature = "canary-rsa-keys"))]
        sign::any_ecdsa_type(&der).or_else(|_| sign::any_eddsa_type(&der))
    }
}
