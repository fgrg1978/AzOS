// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A pin is the SHA-256 of a server's SubjectPublicKeyInfo: a key, so the certificate can be renewed and the next key listed as a second pin before the old one retires.
//! There is no system CA store and no way to ask for one. A client with no pin has nobody it trusts.

use rustls::pki_types::CertificateDer;
use rustls::server::ParsedCertificate;
use sha2::{Digest, Sha256};

pub type Pin = [u8; 32];

/// The pin of a certificate webpki has parsed: the SubjectPublicKeyInfo the handshake signature is then verified against.
pub fn of_parsed(cert: &ParsedCertificate<'_>) -> Pin {
    Sha256::digest(cert.subject_public_key_info().as_ref()).into()
}

pub fn of_certificate(cert_der: &[u8]) -> Option<Pin> {
    ParsedCertificate::try_from(&CertificateDer::from(cert_der)).ok().map(|c| of_parsed(&c))
}

pub fn from_hex(s: &str) -> Option<Pin> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nibble = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut pin = [0u8; 32];
    for (i, o) in pin.iter_mut().enumerate() {
        *o = nibble(b[2 * i])? << 4 | nibble(b[2 * i + 1])?;
    }
    Some(pin)
}

pub fn to_hex(pin: &Pin) -> String {
    pin.iter().map(|b| format!("{b:02x}")).collect()
}
