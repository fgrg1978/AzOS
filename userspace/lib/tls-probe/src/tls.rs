// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! On `*-unknown-azos`, `SystemTime::now` is the vDSO clock: 1970 plus uptime until NTP sets it.
//! Loopback uses [`FixedTime`]. An unsynced [`DeviceTime`] fails the handshake with "certificate not valid yet".

use std::fmt;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::{ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection};

/// Server name the fixtures' leaf certificate is issued for.
pub const SERVER_NAME: &str = "probe.azos";

/// 2026-10-17 00:00:00 UTC, inside the fixtures' validity.
pub const FIXED_UNIX_SECS: u64 = 1_792_195_200;

/// Test CA, the only trust anchor.
const CA_DER: &[u8] = include_bytes!("../pki/ca.der");
/// Leaf for [`SERVER_NAME`], signed by the CA.
const LEAF_DER: &[u8] = include_bytes!("../pki/leaf.der");
/// Leaf ECDSA P-256 key, PKCS#8.
const LEAF_KEY_DER: &[u8] = include_bytes!("../pki/leaf_key.der");

#[derive(Debug)]
pub struct FixedTime;

impl TimeProvider for FixedTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(std::time::Duration::from_secs(FIXED_UNIX_SECS)))
    }
}

/// System clock. On azos, the vDSO real-time clock.
#[derive(Debug)]
pub struct DeviceTime;

impl TimeProvider for DeviceTime {
    fn current_time(&self) -> Option<UnixTime> {
        SystemTime::now().duration_since(UNIX_EPOCH).ok().map(UnixTime::since_unix_epoch)
    }
}

/// True once the clock reads 2026-01-01 or later. Unset, it reads 1970 plus the uptime.
pub fn clock_is_set() -> bool {
    SystemTime::now().duration_since(UNIX_EPOCH).is_ok_and(|d| d.as_secs() >= 1_767_225_600)
}

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls_rustcrypto::provider())
}

/// Client that trusts the test CA only.
pub fn client_config(time: Arc<dyn TimeProvider>) -> Result<Arc<ClientConfig>, rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(CA_DER)).map_err(|e| rustls::Error::General(format!("trust anchor: {e}")))?;
    Ok(Arc::new(
        ClientConfig::builder_with_details(provider(), time)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

/// Server with the fixtures' leaf certificate and key.
pub fn server_config(time: Arc<dyn TimeProvider>) -> Result<Arc<ServerConfig>, rustls::Error> {
    let chain = vec![CertificateDer::from(LEAF_DER)];
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(LEAF_KEY_DER));
    Ok(Arc::new(
        ServerConfig::builder_with_details(provider(), time)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?,
    ))
}

#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub version: String,
    pub suite: String,
    pub client_wire: usize,
    pub server_wire: usize,
    pub request: Vec<u8>,
    pub reply: Vec<u8>,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} ({} B up, {} B down, {} B echoed)",
            self.version,
            self.suite,
            self.client_wire,
            self.server_wire,
            self.reply.len()
        )
    }
}

fn flow(from: &mut Connection, to: &mut Connection) -> Result<usize, String> {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire).map_err(|e| format!("write_tls: {e}"))?;
    }
    let mut rest = wire.as_slice();
    while !rest.is_empty() {
        let n = to.read_tls(&mut rest).map_err(|e| format!("read_tls: {e}"))?;
        to.process_new_packets().map_err(|e| format!("process_new_packets: {e}"))?;
        if n == 0 {
            return Err("the receiver took no bytes".into());
        }
    }
    Ok(wire.len())
}

pub fn loopback(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    name: &str,
    request: &[u8],
) -> Result<Outcome, String> {
    let server_name = ServerName::try_from(name.to_owned()).map_err(|e| format!("server name: {e}"))?;
    let mut c: Connection = ClientConnection::new(client, server_name).map_err(|e| format!("client: {e}"))?.into();
    let mut s: Connection = ServerConnection::new(server).map_err(|e| format!("server: {e}"))?.into();
    let (mut up, mut down) = (0, 0);
    for _ in 0..16 {
        if !c.is_handshaking() && !s.is_handshaking() {
            break;
        }
        up += flow(&mut c, &mut s)?;
        down += flow(&mut s, &mut c)?;
    }
    if c.is_handshaking() || s.is_handshaking() {
        return Err("the handshake did not finish in 16 flights".into());
    }
    let version = format!("{:?}", c.protocol_version().ok_or("no protocol version")?);
    let suite = format!("{:?}", c.negotiated_cipher_suite().ok_or("no cipher suite")?.suite());

    c.writer().write_all(request).map_err(|e| format!("client write: {e}"))?;
    up += flow(&mut c, &mut s)?;
    let mut got = vec![0u8; request.len()];
    s.reader().read_exact(&mut got).map_err(|e| format!("server read: {e}"))?;
    s.writer().write_all(&got).map_err(|e| format!("server write: {e}"))?;
    down += flow(&mut s, &mut c)?;
    let mut reply = vec![0u8; request.len()];
    c.reader().read_exact(&mut reply).map_err(|e| format!("client read: {e}"))?;
    Ok(Outcome { version, suite, client_wire: up, server_wire: down, request: got, reply })
}

/// Fixtures' loopback at [`FixedTime`].
pub fn self_test(request: &[u8]) -> Result<Outcome, String> {
    let time: Arc<dyn TimeProvider> = Arc::new(FixedTime);
    let client = client_config(time.clone()).map_err(|e| e.to_string())?;
    let server = server_config(time).map_err(|e| e.to_string())?;
    loopback(client, server, SERVER_NAME, request)
}

/// Client over a byte stream: handshake, write `request`, read until close or `limit`. Trust is the test CA.
pub fn fetch<S: Read + Write>(
    stream: &mut S,
    name: &str,
    request: &[u8],
    limit: usize,
    time: Arc<dyn TimeProvider>,
) -> io::Result<Vec<u8>> {
    let config = client_config(time).map_err(|e| io::Error::other(e.to_string()))?;
    let server_name = ServerName::try_from(name.to_owned()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let mut conn = ClientConnection::new(config, server_name).map_err(|e| io::Error::other(e.to_string()))?;
    let mut tls = rustls::Stream::new(&mut conn, stream);
    tls.write_all(request)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while out.len() < limit {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            // A close without close_notify ends the reply as well.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}
