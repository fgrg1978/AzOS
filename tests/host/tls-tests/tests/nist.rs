// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No P-256 or P-384 operation runs on a secret: the provider's scalar arithmetic for them is not constant time (RUSTSEC-2026-0387).
//! Each refusal has the same setup with an X25519 and Ed25519 peer that succeeds.
//! **Canary `canary-nist`:** the provider keeps the NIST groups and ECDSA, and every test here fails.

mod common;

use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

use azos_tls::verify::PinnedVerifier;
use azos_tls::{client, http, server};
use common::*;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, NamedGroup, ServerConfig, SupportedProtocolVersion};

const NIST: [NamedGroup; 2] = [NamedGroup::secp256r1, NamedGroup::secp384r1];
const X25519: [NamedGroup; 1] = [NamedGroup::X25519];

fn upstream(groups: &[NamedGroup]) -> Arc<CryptoProvider> {
    let p = rustls_rustcrypto::provider();
    Arc::new(CryptoProvider { kx_groups: p.kx_groups.into_iter().filter(|g| groups.contains(&g.name())).collect(), ..p })
}

fn key(der: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from(PrivatePkcs8KeyDer::from(der.to_vec()))
}

fn upstream_server(groups: &[NamedGroup], cert: &[u8], key_der: &[u8]) -> SocketAddr {
    let config = ServerConfig::builder_with_details(upstream(groups), at(NOW))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert.to_vec())], key(key_der))
        .expect("server config");
    serve_config(Arc::new(config), Reply::Ok(body(100))).0
}

fn upstream_client(groups: &[NamedGroup], version: &'static SupportedProtocolVersion) -> Arc<ClientConfig> {
    let p = upstream(groups);
    let verifier = PinnedVerifier::new(&[pin_of(GOOD_PIN)], p.signature_verification_algorithms);
    let config = ClientConfig::builder_with_details(p, at(NOW)).with_protocol_versions(&[version]).unwrap();
    Arc::new(config.dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth())
}

fn ours(pin: &str) -> Arc<ClientConfig> {
    client::config(&[pin_of(pin)], at(NOW), true).unwrap()
}

fn our_server() -> SocketAddr {
    serve(GOOD, GOOD_KEY, at(NOW), Reply::Ok(body(100))).0
}

fn fetch(config: Arc<ClientConfig>, addr: SocketAddr) -> std::io::Result<Vec<u8>> {
    let mut tls = client::connect(config, NAME, TcpStream::connect(addr)?)?;
    let mut buf = vec![0u8; 400];
    let n = http::get(&mut tls, NAME, "/x", &mut buf).map_err(std::io::Error::other)?;
    buf.truncate(n);
    Ok(buf)
}

fn assert_refused(r: std::io::Result<Vec<u8>>) {
    let e = r.expect_err("the handshake must be refused");
    assert!(client::tls_error(&e).is_some(), "a TLS error, not {e}");
}

#[test]
fn ecdsa_key_is_refused() {
    let config = |cert: &[u8], k: &[u8]| server::config(vec![CertificateDer::from(cert.to_vec())], key(k), at(NOW)).map(|_| ());
    config(GOOD, GOOD_KEY).expect("an Ed25519 key is accepted");
    config(ECDSA, ECDSA_KEY).expect_err("an ECDSA P-256 key must be refused");
}

#[test]
fn ecdsa_server_is_refused() {
    assert_eq!(fetch(ours(GOOD_PIN), upstream_server(&X25519, GOOD, GOOD_KEY)).expect("an Ed25519 server"), body(100));
    assert_refused(fetch(ours(ECDSA_PIN), upstream_server(&X25519, ECDSA, ECDSA_KEY)));
}

#[test]
fn nist_only_server_is_refused() {
    assert_eq!(fetch(ours(GOOD_PIN), upstream_server(&X25519, GOOD, GOOD_KEY)).expect("an X25519 server"), body(100));
    assert_refused(fetch(ours(GOOD_PIN), upstream_server(&NIST, GOOD, GOOD_KEY)));
}

fn nist_client_is_refused(version: &'static SupportedProtocolVersion) {
    assert_eq!(fetch(upstream_client(&X25519, version), our_server()).expect("an X25519 client"), body(100));
    assert_refused(fetch(upstream_client(&NIST, version), our_server()));
}

#[test]
fn nist_tls13_client_is_refused() {
    nist_client_is_refused(&TLS13);
}

#[test]
fn nist_tls12_client_is_refused() {
    nist_client_is_refused(&TLS12);
}
