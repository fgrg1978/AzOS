// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RFC 7250 raw public keys for the QUIC handshake. This layer does not authenticate the peer: Noise IK (`azos_rpc::chan`) does.
//! The topology pins X25519 keys (they cannot sign a TLS `CertificateVerify`), and a raw public key has no dates (an unset clock reads 1970).

use std::sync::Arc;

use quinn_proto::crypto;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature_with_raw_key, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{DigitallySignedStruct, Error, SignatureScheme};

use crate::crypto::{NoInitialCipherSuite, QuicClientConfig, QuicServerConfig};
use crate::suite;

/// PKCS#8 v1 DER of an Ed25519 key up to the 32-byte seed (RFC 8410).
const PKCS8_PREFIX: [u8; 16] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
/// SubjectPublicKeyInfo DER of an Ed25519 key up to the 32-byte public key (RFC 8410).
const SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

/// The QUIC name the client states; raw public keys carry no name to check.
pub const SERVER_NAME: &str = "azos-rpc";

/// The TLS key of one QUIC endpoint: an Ed25519 key made for this run.
#[derive(Clone)]
pub struct Identity {
    key: Arc<dyn SigningKey>,
    spki: Vec<u8>,
}

impl Identity {
    pub fn from_seed(seed: &[u8; 32]) -> Result<Identity, Error> {
        let public = ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes();
        let mut pkcs8 = PKCS8_PREFIX.to_vec();
        pkcs8.extend_from_slice(seed);
        let key = suite::provider().key_provider.load_private_key(PrivatePkcs8KeyDer::from(pkcs8).into())?;
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(&public);
        Ok(Identity { key, spki })
    }

    /// A key from the system's entropy (on a device, the kernel's pool).
    pub fn generate() -> Result<Identity, Error> {
        let mut seed = [0u8; 32];
        getrandom04::fill(&mut seed).map_err(|e| Error::General(format!("entropy: {e}")))?;
        let id = Identity::from_seed(&seed);
        seed.fill(0);
        id
    }

    /// The public key as the peer sees it: SubjectPublicKeyInfo DER.
    pub fn spki(&self) -> &[u8] {
        &self.spki
    }
}

/// Accepts the server's raw public key after checking the handshake signature with it.
#[derive(Debug)]
struct RawKeyVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for RawKeyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // The key is judged by the signature that follows ([`Self::verify_tls13_signature`]), not here.
        if !intermediates.is_empty() {
            return Err(Error::General("a raw public key has no chain".into()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("QUIC is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature_with_raw_key(message, &SubjectPublicKeyInfoDer::from(cert.as_ref()), dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

pub fn client_crypto() -> Result<Arc<dyn crypto::ClientConfig>, Error> {
    client_crypto_with(suite::provider())
}

/// [`client_crypto`] over `provider` (QUIC-capable suites: [`suite::provider`]).
pub fn client_crypto_with(provider: Arc<CryptoProvider>) -> Result<Arc<dyn crypto::ClientConfig>, Error> {
    let verifier = Arc::new(RawKeyVerifier { algs: provider.signature_verification_algorithms });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    let q = QuicClientConfig::new(Arc::new(config)).map_err(|NoInitialCipherSuite| Error::General("no QUIC initial suite".into()))?;
    Ok(Arc::new(q))
}

pub fn server_crypto(identity: &Identity) -> Result<Arc<dyn crypto::ServerConfig>, Error> {
    server_crypto_with(suite::provider(), identity)
}

/// [`server_crypto`] over `provider` (QUIC-capable suites: [`suite::provider`]).
pub fn server_crypto_with(provider: Arc<CryptoProvider>, identity: &Identity) -> Result<Arc<dyn crypto::ServerConfig>, Error> {
    let certified = CertifiedKey::new(vec![CertificateDer::from(identity.spki.clone())], identity.key.clone());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(Arc::new(certified))));
    config.send_tls13_tickets = 0;
    let q = QuicServerConfig::new(Arc::new(config)).map_err(|NoInitialCipherSuite| Error::General("no QUIC initial suite".into()))?;
    Ok(Arc::new(q))
}
