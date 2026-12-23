// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pin trust only, no system CA store. getrandom 0.2 has no `azos` backend, and only the linking binary may register one.
#![forbid(unsafe_code)]

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;
use rustls::{NamedGroup, SignatureScheme};
use rustls_rustcrypto::sign;

mod der;
pub mod client;
pub mod http;
pub mod pin;
pub mod pq;
#[cfg(feature = "packages")]
pub mod remote;
pub mod rows;
pub mod seed;
pub mod server;
pub mod time;
pub mod verify;

/// The rustcrypto provider cut to X25519 and Ed25519: its P-256/P-384 scalar arithmetic is not constant time
/// (RUSTSEC-2026-0387), and its RSA keys fall under RUSTSEC-2023-0071.
pub fn provider() -> Arc<CryptoProvider> {
    let p = rustls_rustcrypto::provider();
    if cfg!(any(feature = "canary-nist", feature = "canary-pq-groups")) {
        return Arc::new(CryptoProvider { key_provider: &Ed25519Keys, ..p });
    }
    let ed25519 = p.signature_verification_algorithms.mapping.iter().find(|(s, _)| *s == SignatureScheme::ED25519).expect("the provider verifies Ed25519");
    Arc::new(CryptoProvider {
        kx_groups: p.kx_groups.into_iter().filter(|g| g.name() == NamedGroup::X25519).collect(),
        signature_verification_algorithms: WebPkiSupportedAlgorithms { all: ed25519.1, mapping: std::slice::from_ref(ed25519) },
        key_provider: &Ed25519Keys,
        ..p
    })
}

/// Loads Ed25519 private keys only.
#[derive(Debug)]
struct Ed25519Keys;

impl rustls::crypto::KeyProvider for Ed25519Keys {
    fn load_private_key(&self, der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        #[cfg(feature = "canary-rsa-keys")]
        return rustls_rustcrypto::provider().key_provider.load_private_key(der);
        #[cfg(feature = "canary-nist")]
        return sign::any_ecdsa_type(&der).or_else(|_| sign::any_eddsa_type(&der));
        #[cfg(not(any(feature = "canary-rsa-keys", feature = "canary-nist")))]
        sign::any_eddsa_type(&der)
    }
}
