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
mod port;
mod queue;
mod wire;

use azos_abi::invoke::{pledge_case, pledge_class, CLASS_NET, CLASS_READ, CLASS_WRITE};
use azos_abi::syscall_nr::CASE_BLOCK_WAKE;
use azos_abi::time::ClockId;
use azos_inspect_lib::Inspector;
use azos_libsys as sys;
use core::fmt::Write;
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

enum Link {
    Eth(queue::Queue),
    /// Two group sockets: `event` on the event port, `general` on the general port.
    Udp { event: u32, general: u32 },
}

struct Env {
    clock: ClockClient<Ep>,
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
                (sys::sendto_typed(*event, msg, Some(&sys::SockAddr::v4(link::GROUP, link::PORT_EVENT))) > 0).then_some(t)
            }
        }
    }

    fn sample(&mut self, offset_ns: i64, delay_ns: u64) -> Sampled {
        match sys::dev::value(self.clock.sample(offset_ns, delay_ns, sys::dev::clock::SOURCE_PTP)) {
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
            Event::Sample { offset_ns, delay_ns, how } => {
                say(format_args!("[ptpd] offset {} ns, round trip {} ns: {:?}", offset_ns, delay_ns, how))
            }
        }
    }
}

fn udp(port: u16) -> Option<u32> {
    let cap = sys::socket_typed(sys::SocketKind::UDP4, None);
    if cap < 0 {
        return None;
    }
    let cap = cap as u32;
    if sys::bind_typed(cap, &sys::SockAddr::v4([0, 0, 0, 0], port)) < 0 || sys::mcast_join_typed(cap, link::GROUP) < 0 {
        let _ = sys::close_typed(cap);
        return None;
    }
    Some(cap)
}

/// Both sockets, and a clock identity from the node's address. Wait for an address and retry a busy port: `OnFailure` would only restart that same wait.
fn open() -> (u32, u32, [u8; 8]) {
    let mut told = false;
    loop {
        let ip = sys::net_getip();
        if ip > 0 {
            if let Some(event) = udp(link::PORT_EVENT) {
                if let Some(general) = udp(link::PORT_GENERAL) {
                    return (event, general, link::ip_identity((ip as u32).to_be_bytes()));
                }
                let _ = sys::close_typed(event);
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
            let n = sys::recvfrom_typed(sock, &mut buf, None);
            if n <= 0 {
                break;
            }
            // Read the arrival time before anything else, so later work stays out of the stamp.
            let (now, t_rx) = (sys::vdso_now_ns(), wall());
            any = true;
            port.rx(env, now, t_rx, &buf[..n as usize]);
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
    let Some(ep) = sys::dev::lookup(sys::dev::key::CLOCK, 0) else {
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
    let mut env = Env { clock: ClockClient::new(Ep(ep)), link };
    let mut port = Port::new(Config { domain, identity });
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
