// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PTP slave. Follow the best master and pass each measurement to `Clock::sample` (source PTP). Slew, step, and filter belong to the kernel. No `ptp_domain` on the `[clock]` row: say so and exit.
//! IEEE 1588 over Ethernet (Annex F, EtherType 0x88F7) when the kernel hands over the NIC queue the row grants. Otherwise UDP group 224.0.1.129, port 319 for event messages and 320 for general ones. Queue stamps come from the driver. UDP stamps are read after the socket returns, so the poll period bounds them.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod bmc;
mod l2;
mod link;
mod masters;
mod port;
mod queue;
mod wire;

use azos_abi::invoke::{pledge_case, pledge_class, CLASS_NET, CLASS_READ, CLASS_WRITE};
use azos_abi::syscall_nr::CASE_BLOCK_WAKE;
use azos_abi::time::ClockId;
use azos_inspect_lib::Inspector;
use azos_libsys as sys;
use core::fmt::Write;
use masters::Masters;
use port::{Config, Event, Host, Port, Sampled};
use sys::dev::{ClockCall, ClockClient, Ep};

const IDLE_MS: u64 = 1;
/// Datagrams drained from one socket before the other is served.
const BURST: usize = 8;
const RX_MAX: usize = 512;
const RETRY_MS: u64 = 1_000;

/// Calls kept once setup finishes: block/wake (idle sleep, the clock sample) and the data path (console, the uptime fallback, datagrams). Lookup, close, derive, `openat`, and any other authority change stay out. `DOMAIN_PLEDGE` drops them for good.
const STEADY: u32 = pledge_case(CASE_BLOCK_WAKE) | pledge_class(CLASS_READ) | pledge_class(CLASS_WRITE) | pledge_class(CLASS_NET);

struct Line {
    b: [u8; 160],
    n: usize,
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let room = self.b.len() - self.n;
        let k = s.len().min(room);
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

/// `ptp_domain` from the `[clock]` row (`MemObj inspect.clock`). `None` when the row declares none, or the view cannot be read.
fn read_domain() -> Option<u64> {
    let m = sys::inspect_map(azos_abi::cap::SHM_INSPECT_CLOCK).ok()?;
    // SAFETY: the mapping lives as long as the task, read-only, and the kernel writes it only with aligned 64-bit stores.
    let mut tree = unsafe { Inspector::from_mapped(m, None) }.ok()?;
    tree.read_u64("clock/ptp_domain").ok()?
}

/// A list of grandmaster identities from the `[clock]` view: empty when the row lists none, `None` when the node is there and holds no readable identity.
fn read_identities(tree: &mut Inspector<'_>, path: &str) -> Option<([masters::Identity; masters::MAX], usize)> {
    let mut out = [[0u8; 8]; masters::MAX];
    match tree.read(path) {
        Ok(None) => Some((out, 0)),
        Ok(Some((_, azos_inspect_lib::Value::Str(s)))) => match masters::parse_list(s.as_bytes(), &mut out) {
            0 => None,
            n => Some((out, n)),
        },
        _ => None,
    }
}

/// `clock/masters` and `clock/trusted` of the `[clock]` view. A list that is declared and cannot be read follows no grandmaster and trusts none.
fn read_masters() -> Masters {
    let Ok(m) = sys::inspect_map(azos_abi::cap::SHM_INSPECT_CLOCK) else { return Masters::NONE };
    // SAFETY: as in `read_domain`.
    let Ok(mut tree) = (unsafe { Inspector::from_mapped(m, None) }) else { return Masters::NONE };
    let Some((listed, n)) = read_identities(&mut tree, "clock/masters") else { return Masters::NONE };
    let (trusted, t) = read_identities(&mut tree, "clock/trusted").unwrap_or(([[0; 8]; masters::MAX], 0));
    Masters::new(&listed[..n], &trusted[..t])
}

enum Link {
    Eth(queue::Queue),
    /// Two group sockets: `event` on the event port, `general` on the general port.
    Udp { event: sys::HandleWord, general: sys::HandleWord },
}

struct Env {
    clock: ClockClient<Ep>,
    /// The `clock.ptp.pinned` endpoint, when the row holds it.
    pinned: Option<ClockClient<Ep>>,
    link: Link,
}

fn wall() -> i128 {
    sys::clock_now(ClockId::REAL).map_or(0, |t| t as i128)
}

fn wall_of(stamp_ns: u64) -> i128 {
    l2::wall_of(stamp_ns, wall(), sys::vdso_now_ns())
}

impl Host for Env {
    fn send(&mut self, msg: &[u8]) -> Option<i128> {
        // Delay_Req is the only transmit.
        match &mut self.link {
            // Queue stamp is monotonic; turn it into wall time.
            Link::Eth(q) => q.send(msg).map(wall_of),
            Link::Udp { event, .. } => {
                // Event message, so it leaves on port 319. Stamp it as late as the call allows.
                let t = wall();
                sys::net::send_to(*event, msg, &sys::SockAddr::v4(link::GROUP, link::PORT_EVENT)).is_ok_and(|n| n > 0).then_some(t)
            }
        }
    }

    fn sample(&mut self, offset_ns: i64, delay_ns: u64, trusted: bool) -> Sampled {
        let (clock, source) = match (&mut self.pinned, trusted) {
            (Some(pinned), true) => (pinned, sys::dev::clock::SOURCE_PTP_PINNED),
            _ => (&mut self.clock, sys::dev::clock::SOURCE_PTP),
        };
        match sys::dev::value(clock.sample(offset_ns, delay_ns, source)) {
            Ok(sys::dev::clock::SLEWED) => Sampled::Slewed,
            Ok(sys::dev::clock::STEPPED) => Sampled::Stepped,
            Ok(sys::dev::clock::FILTERED) => Sampled::Filtered,
            Err(sys::dev::outcome::REFUSED) => Sampled::Refused,
            _ => Sampled::Failed,
        }
    }

    fn event(&mut self, e: Event) {
        match e {
            Event::Master(id) => say(format_args!("[ptpd] following grandmaster {:02x?}", id)),
            Event::MasterLost => say(format_args!("[ptpd] master lost")),
            Event::NoUtc => say(format_args!("[ptpd] master states no valid UTC offset on the PTP timescale: no sample")),
            Event::Ignored(id) => say(format_args!("[ptpd] grandmaster {:02x?} is not in the [clock] row's masters: ignored", id)),
            Event::Sample { offset_ns, delay_ns, how } => {
                say(format_args!("[ptpd] offset {} ns, round trip {} ns: {:?}", offset_ns, delay_ns, how))
            }
        }
    }
}

fn udp(port: u16) -> Option<sys::HandleWord> {
    let cap = sys::net::datagram(&sys::SockAddr::v4([0, 0, 0, 0], port)).ok()?;
    sys::net::join(&cap, link::GROUP).ok()?;
    Some(cap.into_raw())
}

/// Both sockets, and a clock identity from the node's address. Wait for an address and retry a busy port: `OnFailure` would only restart that same wait.
fn open() -> (sys::HandleWord, sys::HandleWord, [u8; 8]) {
    let mut told = false;
    loop {
        let ip = sys::net::address().unwrap_or(0);
        if ip != 0 {
            if let Some(event) = udp(link::PORT_EVENT) {
                if let Some(general) = udp(link::PORT_GENERAL) {
                    return (event, general, link::ip_identity(ip.to_be_bytes()));
                }
                let _ = sys::caps::close(event);
            }
            if !told {
                told = true;
                say(format_args!("[ptpd] cannot open ports 319 and 320 (taken?): retrying"));
            }
        }
        sys::sleep(RETRY_MS);
    }
}

fn drain(env: &mut Env, port: &mut Port) -> bool {
    if matches!(env.link, Link::Eth(_)) {
        let mut f = [0u8; queue::FRAME_MAX];
        let mut any = false;
        for _ in 0..2 * BURST {
            let got = match &mut env.link {
                Link::Eth(q) => q.recv(&mut f),
                Link::Udp { .. } => None,
            };
            let Some((n, stamp)) = got else { break };
            any = true;
            if let Some(msg) = l2::message(&f[..n]) {
                port.rx(env, stamp, wall_of(stamp), msg);
            }
        }
        return any;
    }
    let Link::Udp { event, general } = env.link else { return false };
    let mut buf = [0u8; RX_MAX];
    let mut any = false;
    for sock in [event, general] {
        for _ in 0..BURST {
            let Ok(n @ 1..) = sys::net::recv_from(sock, &mut buf, None) else { break };
            // Read the arrival time before anything else, so later work stays out of the stamp.
            let (now, t_rx) = (sys::vdso_now_ns(), wall());
            any = true;
            port.rx(env, now, t_rx, &buf[..n]);
        }
    }
    any
}

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    say(format_args!("[ptpd] AzOS PTP daemon"));
    let Some(domain) = link::domain_of(read_domain()) else {
        say(format_args!("[ptpd] the [clock] row declares no ptp_domain: this node takes no part in PTP"));
        sys::exit(0);
    };
    let Some(ep) = sys::dev::lookup(sys::dev::key::CLOCK, sys::dev::clock::SOURCE_PTP) else {
        say(format_args!("[ptpd] the row holds no clock endpoint: nothing to steer, not running (a topology to fix, not a failure to restart)"));
        sys::exit(0);
    };
    let (link, identity) = match queue::Queue::open(azos_limits::PTPD_RING_SLOTS as u32) {
        Ok(q) => {
            say(format_args!(
                "[ptpd] domain {}, IEEE 1588 over Ethernet on the row's NIC queue ({:02x?}), stamped at the driver",
                domain, q.mac
            ));
            let id = l2::mac_identity(q.mac);
            (Link::Eth(q), id)
        }
        Err(why) => {
            match why {
                queue::Unused::NotGranted => {}
                queue::Unused::NoMemory => say(format_args!("[ptpd] no memory for the NIC queue's rings: UDP instead")),
                queue::Unused::Refused(e) => say(format_args!("[ptpd] the kernel keeps the row's NIC queue (rc={}): UDP instead", -(e.code() as isize))),
            }
            let (event, general, identity) = open();
            say(format_args!("[ptpd] domain {}, IEEE 1588 over UDP", domain));
            (Link::Udp { event, general }, identity)
        }
    };
    let pinned = sys::dev::lookup(sys::dev::key::CLOCK, sys::dev::clock::SOURCE_PTP_PINNED).map(|ep| ClockClient::new(Ep(ep)));
    let mut env = Env { clock: ClockClient::new(Ep(ep)), pinned, link };
    let mut port = Port::new(Config { domain, identity, masters: read_masters() });
    // Setup is done: queue or sockets, the clock endpoint, the console. Narrow to `STEADY`. A failed pledge leaves the call set as wide as it was.
    if sys::domain::pledge(STEADY).is_err() {
        say(format_args!("[ptpd] cannot narrow to the steady state: running with the full call set"));
    }
    loop {
        let got = drain(&mut env, &mut port);
        port.tick(&mut env, sys::vdso_now_ns());
        if !got {
            match &mut env.link {
                Link::Eth(q) => q.wait(IDLE_MS),
                Link::Udp { .. } => sys::sleep(IDLE_MS),
            }
        }
    }
}
