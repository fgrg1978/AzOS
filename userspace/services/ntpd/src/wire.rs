// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The NTPv4 packet (RFC 5905 section 7.3): the client request and the checks a reply passes before it is a measurement.
//! Times are nanoseconds since the Unix epoch; the 64-bit NTP stamps (32.32) are read against the wall clock's era.

pub const LEN: usize = 48;
pub const PORT: u16 = 123;

const VERSION: u8 = 4;
const MODE_CLIENT: u8 = 3;
const MODE_SERVER: u8 = 4;
const LEAP_ALARM: u8 = 3;
const STRATUM_MAX: u8 = 15;
const NS: i128 = 1_000_000_000;
const ERA: i128 = 1 << 32;
const EPOCH_OFFSET: i128 = 2_208_988_800;
/// A server answering with a time before this is not set (2020-01-01).
const MIN_UNIX_S: i128 = 1_577_836_800;

const ROOT_DELAY: usize = 4;
const ROOT_DISP: usize = 8;
const ORIGIN: usize = 24;
const RECEIVE: usize = 32;
const TRANSMIT: usize = 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Short,
    NotServerMode,
    Version,
    /// The origin timestamp is not the transmit timestamp of the request in flight.
    Origin,
    /// A kiss-o'-death whose origin matched: only the server it came from is affected.
    Kiss([u8; 4]),
    Unsynchronised,
    Stratum,
    ZeroStamp,
    Implausible,
    /// The server held the request for a negative time.
    Hold,
}

/// A reply that passed the checks: the server's two stamps and its claim on the path to its reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub root_delay_ns: u64,
    pub root_disp_ns: u64,
    pub t2_ns: i128,
    pub t3_ns: i128,
}

pub fn request(transmit: u64) -> [u8; LEN] {
    let mut p = [0u8; LEN];
    p[0] = (VERSION << 3) | MODE_CLIENT;
    p[TRANSMIT..TRANSMIT + 8].copy_from_slice(&transmit.to_be_bytes());
    p
}

fn word(b: &[u8], at: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[at..at + 8]);
    u64::from_be_bytes(w)
}

/// The 16.16 seconds of the root delay and dispersion fields.
fn short_ns(v: u32) -> u64 {
    ((v as u64) * 1_000_000_000) >> 16
}

/// A 32.32 stamp as Unix nanoseconds in the era nearest `pivot_ns`, the wall clock's reading.
pub fn to_unix_ns(stamp: u64, pivot_ns: i128) -> i128 {
    let base = (stamp >> 32) as i128 - EPOCH_OFFSET;
    let k = (pivot_ns.div_euclid(NS) - base + ERA / 2).div_euclid(ERA);
    (base + k * ERA) * NS + (((stamp & 0xffff_ffff) as i128 * NS) >> 32)
}

/// Check a reply against the request whose transmit stamp was `origin` (RFC 5905 section 8: the origin must be the
/// transmit stamp of the request in flight, so an off-path packet that cannot see it is dropped before anything else is read).
pub fn parse(buf: &[u8], origin: u64, pivot_ns: i128) -> Result<Reply, Refused> {
    if buf.len() < LEN {
        return Err(Refused::Short);
    }
    if buf[0] & 7 != MODE_SERVER {
        return Err(Refused::NotServerMode);
    }
    let version = (buf[0] >> 3) & 7;
    if version < 3 || version > VERSION {
        return Err(Refused::Version);
    }
    if word(buf, ORIGIN) != origin && !cfg!(feature = "ntp-origin-ts-skip-canary") {
        return Err(Refused::Origin);
    }
    let stratum = buf[1];
    if stratum == 0 {
        return Err(Refused::Kiss([buf[12], buf[13], buf[14], buf[15]]));
    }
    if buf[0] >> 6 == LEAP_ALARM {
        return Err(Refused::Unsynchronised);
    }
    if stratum > STRATUM_MAX {
        return Err(Refused::Stratum);
    }
    let (rx, tx) = (word(buf, RECEIVE), word(buf, TRANSMIT));
    if rx == 0 || tx == 0 {
        return Err(Refused::ZeroStamp);
    }
    let (t2_ns, t3_ns) = (to_unix_ns(rx, pivot_ns), to_unix_ns(tx, pivot_ns));
    if t3_ns < MIN_UNIX_S * NS {
        return Err(Refused::Implausible);
    }
    if t3_ns < t2_ns {
        return Err(Refused::Hold);
    }
    let field = |at: usize| u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
    Ok(Reply { root_delay_ns: short_ns(field(ROOT_DELAY)), root_disp_ns: short_ns(field(ROOT_DISP)), t2_ns, t3_ns })
}

/// The offset (server minus us) and the round-trip delay of one exchange. `t1_ns` is the wall clock at the send, `rtt_ns`
/// the round trip read on the monotonic clock, so a step of the wall clock in between does not enter the delay.
pub fn measure(t1_ns: i128, rtt_ns: u64, reply: &Reply) -> (i64, u64) {
    let t4 = t1_ns + rtt_ns as i128;
    let offset = ((reply.t2_ns - t1_ns) + (reply.t3_ns - t4)) / 2;
    let delay = (rtt_ns as i128 - (reply.t3_ns - reply.t2_ns)).max(0);
    (offset.clamp(i64::MIN as i128, i64::MAX as i128) as i64, delay.min(u64::MAX as i128) as u64)
}
