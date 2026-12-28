// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The AzOS NTP daemon (Kconfig NTPD). It asks the servers its Kconfig names over UDP from a random port with a random
//! transmit stamp, keeps the replies that answer the request, and offers the measurement of the servers that agree to the
//! kernel's `Clock` interface (source NTP). The kernel parses no NTP and bounds what a measurement can move.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod pace;
mod select;
mod servers;
mod wire;

use azos_abi::invoke::{pledge_case, pledge_class, CLASS_NET, CLASS_READ, CLASS_WRITE};
use azos_abi::net::SockAddr;
use azos_abi::syscall_nr::CASE_BLOCK_WAKE;
use azos_abi::time::ClockId;
use azos_libsys as sys;
use core::fmt::Write;
use servers::{Heard, Servers};
use wire::Refused;
use sys::dev::{ClockCall, ClockClient, Ep};

const IDLE_MS: u64 = 1;
/// How long a round waits for the answers (RFC 4330 leaves it to the client).
const WINDOW_NS: u64 = 2_000_000_000;
const RETRY_MS: u64 = 1_000;
const BIND_TRIES: usize = 8;
const REPLY_MAX: usize = 128;
const BURST: usize = 8;

const STEADY: u32 = pledge_case(CASE_BLOCK_WAKE) | pledge_class(CLASS_READ) | pledge_class(CLASS_WRITE) | pledge_class(CLASS_NET);

struct Line {
    b: [u8; 160],
    n: usize,
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let k = s.len().min(self.b.len() - self.n);
        self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
        self.n += k;
        Ok(())
    }
}

fn say(args: core::fmt::Arguments<'_>) {
    let mut l = Line { b: [0; 160], n: 0 };
    let _ = l.write_fmt(args);
    let _ = l.write_str("\n");
    let _ = sys::console_write(sys::STDOUT, &l.b[..l.n]);
}

fn wall() -> i128 {
    sys::clock_now(ClockId::REAL).map_or(0, |t| t as i128)
}

fn draw(buf: &mut [u8]) -> bool {
    sys::rand::fill(buf).is_ok()
}

/// A UDP socket on a port drawn at random from the ephemeral range, so a forger cannot guess where the answer goes (RFC 9109).
fn open() -> sys::HandleWord {
    let (lo, hi) = (azos_limits::TCP_EPHEMERAL_PORT_MIN as u32, azos_limits::TCP_EPHEMERAL_PORT_MAX as u32);
    let mut told = false;
    loop {
        if sys::net::address().is_ok_and(|ip| ip != 0) {
            for _ in 0..BIND_TRIES {
                let mut r = [0u8; 4];
                if !draw(&mut r) {
                    break;
                }
                let port = lo + u32::from_le_bytes(r) % (hi - lo + 1);
                if let Ok(cap) = sys::net::datagram(&SockAddr::v4([0, 0, 0, 0], port as u16)) {
                    return cap.into_raw();
                }
            }
            if !told {
                told = true;
                say(format_args!("[ntpd] cannot open a UDP port (no entropy yet, or none free): retrying"));
            }
        }
        sys::sleep(RETRY_MS);
    }
}

fn reason(why: Refused) -> &'static str {
    match why {
        Refused::Short => "short",
        Refused::NotServerMode => "not a server reply",
        Refused::Version => "version",
        Refused::Origin => "origin",
        Refused::Kiss(_) => "kiss-o'-death",
        Refused::Unsynchronised => "server unsynchronised",
        Refused::Stratum => "stratum",
        Refused::ZeroStamp => "zero stamp",
        Refused::Implausible => "time before 2020",
        Refused::Hold => "negative hold time",
    }
}

fn receive(sock: sys::HandleWord, servers: &mut Servers) {
    let mut buf = [0u8; REPLY_MAX];
    for _ in 0..BURST {
        let mut from = SockAddr::v4([0; 4], 0);
        let Ok(n @ 1..) = sys::net::recv_from(sock, &mut buf, Some(&mut from)) else { return };
        let mono_ns = sys::vdso_now_ns();
        let ip = [from.addr[0], from.addr[1], from.addr[2], from.addr[3]];
        let port = u16::from_be_bytes(from.port);
        if from.family != azos_abi::net::FAMILY_V4 {
            continue;
        }
        match servers.hear(ip, port, &buf[..(n as usize).min(REPLY_MAX)], mono_ns) {
            Heard::Measured { id, offset_ns, delay_ns } => say(format_args!("[ntpd] server {:?}: offset {} ns, delay {} ns", servers.addr(id as usize), offset_ns, delay_ns)),
            Heard::Dropped(id) => say(format_args!("[ntpd] server {:?} refuses us (DENY or RSTR): not asked again", servers.addr(id as usize))),
            Heard::Slowed(id) => say(format_args!("[ntpd] server {:?} asks for a slower poll", servers.addr(id as usize))),
            Heard::Refused(Refused::Origin) | Heard::Stray => {}
            Heard::Refused(why) => say(format_args!("[ntpd] reply of {:?} refused: {}", ip, reason(why))),
        }
    }
}

/// One round: ask every due server, collect the answers for a window, select. `true` when a measurement was offered.
fn round(sock: sys::HandleWord, servers: &mut Servers, clock: &mut ClockClient<Ep>, min_sources: usize) -> bool {
    servers.begin();
    for i in 0..servers.len() {
        if !servers.due(i) {
            continue;
        }
        let mut r = [0u8; 8];
        if !draw(&mut r) {
            continue;
        }
        let origin = u64::from_le_bytes(r);
        if origin == 0 {
            continue;
        }
        let (t1_wall, t1_mono) = (wall(), sys::vdso_now_ns());
        if sys::net::send_to(sock, &wire::request(origin), &SockAddr::v4(servers.addr(i), wire::PORT)).is_ok_and(|n| n > 0) {
            servers.sent(i, origin, t1_wall, t1_mono);
        }
    }
    let deadline = sys::vdso_now_ns().saturating_add(WINDOW_NS);
    while servers.waiting() && sys::vdso_now_ns() < deadline {
        receive(sock, servers);
        sys::sleep(IDLE_MS);
    }
    let mut cands = [select::Candidate::NONE; select::MAX];
    let n = servers.candidates(&mut cands);
    let Some(chosen) = select::select(&cands[..n], min_sources) else {
        say(format_args!("[ntpd] no measurement: {} of {} servers answered, too few agree", n, servers.len()));
        return false;
    };
    let source = sys::dev::clock::SOURCE_NTP;
    let how = match sys::dev::value(clock.sample(chosen.offset_ns, chosen.delay_ns, source)) {
        Ok(sys::dev::clock::SLEWED) => "slewed",
        Ok(sys::dev::clock::STEPPED) => "stepped",
        Ok(sys::dev::clock::FILTERED) => "filtered",
        Err(sys::dev::outcome::REFUSED) => "refused",
        _ => "failed",
    };
    say(format_args!("[ntpd] {} servers agree; {:?} offset {} ns: {} ({} of {} servers answered)",
        chosen.survivors, servers.addr(chosen.id as usize), chosen.offset_ns, how, n, servers.len()));
    true
}

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    say(format_args!("[ntpd] AzOS NTP daemon"));
    let Some((list, n)) = servers::parse_list(azos_limits::NTPD_SERVERS.as_bytes()) else {
        say(format_args!("[ntpd] NTPD_SERVERS is not a list of dotted-quad addresses: not running"));
        sys::exit(0);
    };
    if n == 0 {
        say(format_args!("[ntpd] NTPD_SERVERS names no server: not running"));
        sys::exit(0);
    }
    let Some(ep) = sys::dev::lookup(sys::dev::key::CLOCK, sys::dev::clock::SOURCE_NTP) else {
        say(format_args!("[ntpd] the row holds no clock endpoint: nothing to steer, not running"));
        sys::exit(0);
    };
    let mut servers = Servers::new(&list[..n]);
    let mut clock = ClockClient::new(Ep(ep));
    let sock = open();
    if sys::domain::pledge(STEADY).is_err() {
        say(format_args!("[ntpd] cannot narrow to the steady state: running with the full call set"));
    }
    let interval = azos_limits::NTPD_INTERVAL_S as u64;
    let min_sources = azos_limits::NTPD_MIN_SOURCES as usize;
    let mut pace = pace::Pace::new();
    loop {
        let measured = round(sock, &mut servers, &mut clock, min_sources);
        sys::sleep(pace.after(measured, interval) * 1000);
    }
}
