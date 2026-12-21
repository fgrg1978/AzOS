// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Development fetch for a `tftp=` source. The installer verifies the downloaded package against the
//! signed topology and applies its usual admission checks.
//! The existing `PKGD.ELF` seccomp profile permits the UDP socket operations.

use std::cell::RefCell;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use azos_packages::{FetchErr, Remote};
use azos_tftp::client::{tftp_fetch, Pacing, TftpFetchError, UdpTransport};
use azos_tftp::{TFTP_BLOCK_SIZE, TFTP_MAX_FILENAME_BYTES, TFTP_PORT};

/// How long one wait for a datagram lasts: the unit [`Pacing`] counts in.
const WAIT: Duration = Duration::from_millis(250);
/// Silent waits before the last datagram is sent again (one second).
const RESEND_AFTER: u32 = 4;
/// Resends in a row, without a block arriving, before the fetch gives up.
const MAX_RESENDS: u32 = 8;
/// Extra waits for silence on a lossy path, past a few tries per block.
const SLACK_POLLS: u32 = 2_000;
/// How long the whole fetch may take, from the request to the last block.
const TOTAL: Duration = Duration::from_secs(120);

/// Why rows are not a TFTP source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowError {
    /// Not UTF-8.
    Encoding,
    /// A line without `=` or with an unknown key (the line number, from 1).
    Line(usize),
    /// A key given twice (the line number of the second).
    Duplicate(usize),
    /// A required row is missing.
    Missing(&'static str),
    /// A value that does not parse.
    Value(&'static str),
}

/// A TFTP source: the server to ask and the file to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub server: SocketAddrV4,
    pub file: String,
}

fn rows_of(text: &[u8]) -> Option<impl Iterator<Item = (usize, &str)>> {
    let text = std::str::from_utf8(text).ok()?;
    Some(text.lines().enumerate().map(|(i, l)| (i + 1, l.split('#').next().unwrap_or("").trim())).filter(|(_, l)| !l.is_empty()))
}

/// Select TFTP when the UTF-8 rows contain a `tftp` key. [`Source::parse`] validates the selected source.
pub fn is_tftp(text: &[u8]) -> bool {
    rows_of(text).is_some_and(|mut rows| rows.any(|(_, l)| l.split_once('=').is_some_and(|(k, _)| k.trim() == "tftp")))
}

impl Source {
    /// The same server for the file `name` in the directory of `file`.
    pub fn sibling(&self, name: &str) -> Source {
        let dir = self.file.rfind('/').map_or("", |i| &self.file[..=i]);
        Source { file: format!("{dir}{name}"), ..self.clone() }
    }

    /// The source the rows in `text` describe.
    pub fn parse(text: &[u8]) -> Result<Self, RowError> {
        let rows = rows_of(text).ok_or(RowError::Encoding)?;
        let (mut server, mut file) = (None, None);
        let mut seen: Vec<&str> = Vec::new();
        for (n, line) in rows {
            let (key, value) = line.split_once('=').ok_or(RowError::Line(n))?;
            let (key, value) = (key.trim(), value.trim());
            if seen.contains(&key) {
                return Err(RowError::Duplicate(n));
            }
            seen.push(key);
            match key {
                "tftp" => {
                    // An address alone is the well-known port.
                    server = Some(
                        value
                            .parse::<SocketAddrV4>()
                            .or_else(|_| value.parse::<Ipv4Addr>().map(|ip| SocketAddrV4::new(ip, TFTP_PORT)))
                            .map_err(|_| RowError::Value("tftp"))?,
                    )
                }
                "file" => {
                    // A non-empty printable ASCII name with no space, short enough for one request.
                    let ok = !value.is_empty() && value.len() <= TFTP_MAX_FILENAME_BYTES && value.bytes().all(|b| b.is_ascii_graphic());
                    file = Some(ok.then(|| value.to_owned()).ok_or(RowError::Value("file"))?)
                }
                _ => return Err(RowError::Line(n)),
            }
        }
        Ok(Self { server: server.ok_or(RowError::Missing("tftp"))?, file: file.ok_or(RowError::Missing("file"))? })
    }
}

/// The socket stays unconnected so the server can reply from its own port.
/// Each receive has a [`WAIT`] timeout. No new receive starts after `end`.
struct StdUdp {
    sock: RefCell<Option<UdpSocket>>,
    end: Instant,
}

impl UdpTransport for StdUdp {
    fn bind(&self) -> i32 {
        match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
            Ok(s) if s.set_read_timeout(Some(WAIT)).is_ok() => {
                *self.sock.borrow_mut() = Some(s);
                0
            }
            _ => -1,
        }
    }

    fn unbind(&self, _sock: usize) {
        *self.sock.borrow_mut() = None;
    }

    fn sendto(&self, _sock: i32, dst_ip: &[u8; 4], dst_port: u16, data: &[u8]) -> i32 {
        match self.sock.borrow().as_ref() {
            Some(s) if s.send_to(data, SocketAddr::from((*dst_ip, dst_port))).is_ok() => 0,
            _ => -1,
        }
    }

    fn recvfrom(&self, _sock: i32, buf: &mut [u8], src_ip: &mut [u8; 4], src_port: &mut u16) -> i32 {
        // Past the deadline, do not wait. The loop sees silence and stops after its resends.
        if Instant::now() >= self.end {
            return -1;
        }
        match self.sock.borrow().as_ref().map(|s| s.recv_from(buf)) {
            Some(Ok((n, SocketAddr::V4(from)))) => {
                *src_ip = from.ip().octets();
                *src_port = from.port();
                n as i32
            }
            // A timeout is the ordinary silence; any other error reads the same.
            _ => 0,
        }
    }

    fn poll(&self) {}
}

/// A [`Remote`] over TFTP, with the time a whole fetch may take.
pub struct TftpRemote {
    /// From the request to the last block. A caller may set a shorter cap.
    pub total: Duration,
}

impl TftpRemote {
    /// A fetch is cut off after two minutes.
    pub const fn new() -> Self {
        Self { total: TOTAL }
    }
}

impl Remote for TftpRemote {
    fn get(&mut self, rows: &[u8], buf: &mut [u8]) -> Result<usize, FetchErr> {
        let source = Source::parse(rows).map_err(|_| FetchErr::Rows)?;
        self.fetch(&source, buf)
    }

    fn get_sibling(&mut self, rows: &[u8], name: &str, buf: &mut [u8]) -> Result<usize, FetchErr> {
        if !azos_packages::sibling_name_ok(name) {
            return Err(FetchErr::Rows);
        }
        let source = Source::parse(rows).map_err(|_| FetchErr::Rows)?;
        self.fetch(&source.sibling(name), buf)
    }
}

impl TftpRemote {
    fn fetch(&mut self, source: &Source, buf: &mut [u8]) -> Result<usize, FetchErr> {
        let blocks = (buf.len() / TFTP_BLOCK_SIZE + 1) as u32;
        let pacing = Pacing {
            // A wait per block, with room for a few repeats, and the silences.
            max_polls: blocks.saturating_mul(3).saturating_add(SLACK_POLLS),
            resend_after: RESEND_AFTER,
            max_resends: MAX_RESENDS,
        };
        let net = StdUdp { sock: RefCell::new(None), end: Instant::now() + self.total };
        tftp_fetch(&net, source.server.ip().octets(), source.server.port(), &source.file, buf, pacing).map_err(|e| match e {
            TftpFetchError::Encode(_) => FetchErr::Rows,
            TftpFetchError::BufferOverflow => FetchErr::TooLarge,
            TftpFetchError::SocketBindFailed | TftpFetchError::SendFailed | TftpFetchError::NoReply => FetchErr::Connect,
            // The server refused (no such file, access violation), not a package.
            TftpFetchError::ServerError(_) => FetchErr::Status,
            TftpFetchError::OutOfOrderBlock { .. } | TftpFetchError::PollBudgetExhausted => FetchErr::Io,
        })
    }
}

/// HTTPS, and TFTP when `TFTP` (`PKG_FETCH_TFTP`) is set and the rows name a server.
/// With `TFTP` false, a `tftp=` row is an unknown key and is refused.
pub struct Sources<H: Remote, const TFTP: bool> {
    pub https: H,
    pub tftp: TftpRemote,
}

impl<H: Remote, const TFTP: bool> Sources<H, TFTP> {
    pub fn new(https: H) -> Self {
        Self { https, tftp: TftpRemote::new() }
    }
}

impl<H: Remote, const TFTP: bool> Remote for Sources<H, TFTP> {
    fn get(&mut self, rows: &[u8], buf: &mut [u8]) -> Result<usize, FetchErr> {
        if TFTP && is_tftp(rows) {
            self.tftp.get(rows, buf)
        } else {
            self.https.get(rows, buf)
        }
    }

    fn get_sibling(&mut self, rows: &[u8], name: &str, buf: &mut [u8]) -> Result<usize, FetchErr> {
        if TFTP && is_tftp(rows) {
            self.tftp.get_sibling(rows, name, buf)
        } else {
            self.https.get_sibling(rows, name, buf)
        }
    }
}
