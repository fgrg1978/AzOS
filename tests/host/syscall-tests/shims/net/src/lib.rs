// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_net`. `socket.rs` and the modules it needs are the real stack, pulled by `#[path]`. The NIC calls are `todo!()`.

// The driver class crates the compiled sources name, all served by the
// one host stand-in `beh_test_drivers`.
extern crate beh_test_drivers as azos_records;
extern crate beh_test_drivers as azos_wcet;
extern crate beh_test_drivers as azos_time;

#[path = "../../../../../../crates/net/stack/src/checksum.rs"]
mod checksum;

#[expect(dead_code, reason = "The socket harness mounts Ethernet without a live interface")]
#[path = "../../../../../../crates/net/stack/src/ethernet.rs"]
mod ethernet;

#[expect(dead_code, reason = "The socket harness includes ARP without a live Ethernet device")]
#[path = "../../../../../../crates/net/stack/src/arp.rs"]
mod arp;

#[expect(dead_code, reason = "The socket harness includes multicast handling without joining a live network")]
#[path = "../../../../../../crates/net/stack/src/igmp.rs"]
mod igmp;

// `pub`: the NIC-queue tests attach interfaces to the real registry.
#[path = "../../../../../../crates/net/stack/src/ip.rs"]
pub mod ip;

pub use ip::{IfIndex, MAX_IFS};

/// The real rules of who may take a NIC queue and of the receive pass's turn
/// (`syscall/src/nicq.rs` takes and gives back through it).
#[path = "../../../../../../crates/net/stack/src/nic_queue.rs"]
pub mod nic_queue;

use azos_drv_api::net::NetError;
use std::sync::atomic::Ordering::SeqCst;

/// What a kick asked of the NIC, in order: the shim's record of
/// `crate::nic_queue_send`, `nic_queue_batch` and `nic_queue_flush`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NicqOp {
    Send(IfIndex, Vec<u8>),
    Batch(IfIndex, bool),
    Flush(IfIndex),
}

static NICQ_LOG: std::sync::Mutex<Vec<NicqOp>> = std::sync::Mutex::new(Vec::new());

fn nicq_log(op: NicqOp) {
    NICQ_LOG.lock().unwrap_or_else(|e| e.into_inner()).push(op);
}

/// `crate::nic_queue_send` (`lib.rs`), with the NIC replaced by a record of
/// what was sent: the real refusal of a queue that is not taken, then the
/// frame kept for the test. Past the room [`shim_nicq_room`] left, the NIC has none.
pub fn nic_queue_send(ifindex: IfIndex, frame: &[u8], stamped: bool) -> Result<Option<u32>, NetError> {
    if !nic_queue::taken(ifindex) {
        return Err(NetError::NotReady);
    }
    if NICQ_ROOM.fetch_update(SeqCst, SeqCst, |r| r.checked_sub(1)).is_err() {
        return Err(NetError::QueueFull);
    }
    nicq_log(NicqOp::Send(ifindex, frame.to_vec()));
    if let Some(hook) = *NICQ_ON_SEND.lock().unwrap_or_else(|e| e.into_inner()) {
        hook();
    }
    // As the driver: a number for the frame that asks, if the NIC stamps.
    Ok((stamped && nic_queue_stamps(ifindex)).then(|| NICQ_TICKETS.fetch_add(1, SeqCst) + 1))
}

static NICQ_TICKETS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

static NICQ_ROOM: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);

/// Test-only: the NIC takes `n` more frames, then its ring is full.
pub fn shim_nicq_room(n: usize) {
    NICQ_ROOM.store(n, SeqCst);
}

static NICQ_ON_SEND: std::sync::Mutex<Option<fn()>> = std::sync::Mutex::new(None);

/// Test-only: run `hook` after each frame [`nic_queue_send`] records (none: `None`).
pub fn shim_on_nicq_send(hook: Option<fn()>) {
    *NICQ_ON_SEND.lock().unwrap_or_else(|e| e.into_inner()) = hook;
}

/// `crate::nic_queue_batch_begin`: the NIC number of interface `i` is `i - 1`.
pub fn nic_queue_batch_begin(ifindex: IfIndex) -> Option<usize> {
    if !nic_queue::taken(ifindex) {
        return None;
    }
    nicq_log(NicqOp::Batch(ifindex, true));
    Some(ifindex as usize - 1)
}

/// `crate::nic_queue_batch_end`: by NIC number, with no look at the queue.
pub fn nic_queue_batch_end(nic: usize) {
    nicq_log(NicqOp::Batch(nic as IfIndex + 1, false));
    let hook = *NICQ_ON_END.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(f) = hook {
        f();
    }
}

static NICQ_ON_END: std::sync::Mutex<Option<fn()>> = std::sync::Mutex::new(None);

/// Test-only: run `hook` when a drain is done with its frames and still has the ring (none: `None`).
pub fn shim_on_nicq_batch_end(hook: Option<fn()>) {
    *NICQ_ON_END.lock().unwrap_or_else(|e| e.into_inner()) = hook;
}

/// `crate::nic_queue_flush`.
pub fn nic_queue_flush(ifindex: IfIndex) {
    if nic_queue::taken(ifindex) {
        nicq_log(NicqOp::Flush(ifindex));
    }
}

/// `crate::nic_queue_left_at`: the frame left when the test said it does.
pub fn nic_queue_left_at(_ifindex: IfIndex, ticket: u32) -> Option<u64> {
    assert_eq!(ticket, NICQ_TICKETS.load(SeqCst), "the number of another frame");
    Some(NICQ_LEFT.load(SeqCst)).filter(|&t| t != 0)
}

/// `crate::nic_queue_stamps`: a NIC the test gave a departure time stamps.
pub fn nic_queue_stamps(_ifindex: IfIndex) -> bool {
    NICQ_LEFT.load(SeqCst) != 0
}

static NICQ_LEFT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Test-only: when the NIC says every stamped frame left, in ns. 0: it does not stamp.
pub fn shim_nicq_left(ns: u64) {
    NICQ_LEFT.store(ns, SeqCst);
}

/// Test-only: everything a kick asked of the NIC since the last call.
pub fn shim_take_nicq_log() -> Vec<NicqOp> {
    std::mem::take(&mut *NICQ_LOG.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Test-only: the frames [`nic_queue_send`] put on a NIC since the last call.
pub fn shim_take_nicq_sent() -> Vec<(IfIndex, Vec<u8>)> {
    shim_take_nicq_log()
        .into_iter()
        .filter_map(|op| match op {
            NicqOp::Send(i, f) => Some((i, f)),
            _ => None,
        })
        .collect()
}

// `ip.rs` calls the packet-filter hooks.
#[expect(dead_code, reason = "The socket harness includes packet filters without every kernel caller")]
#[path = "../../../../../../crates/net/stack/src/filter.rs"]
mod filter;

#[expect(dead_code, reason = "The socket harness includes IPv6 parsing without a live interface")]
#[path = "../../../../../../crates/net/stack/src/ipv6.rs"]
mod ipv6;

// `pub`: the `Net` interface's `resolve` (`syscall/src/net_host.rs`) calls
// `dns::resolve_with_yield`.
#[path = "../../../../../../crates/net/stack/src/dns.rs"]
pub mod dns;

// `pub`: the clock discipline's feed (`syscall/src/clock.rs`) takes `ntp::Exchange`,
// and `Net::ntp_status` reads `ntp::status`.
#[path = "../../../../../../crates/net/stack/src/ntp.rs"]
pub mod ntp;

#[expect(dead_code, reason = "The TCP shim imports sequence arithmetic without every transport path")]
#[path = "../../../../../../crates/net/stack/src/seq.rs"]
mod seq;

#[expect(dead_code, reason = "The socket harness drives UDP without a live device")]
#[path = "../../../../../../crates/net/stack/src/udp.rs"]
mod udp;

#[expect(dead_code, reason = "The socket harness drives TCP without a live device")]
#[path = "../../../../../../crates/net/stack/src/tcp.rs"]
mod tcp;

/// N7 waiter queues (`sys_accept` arms `TCP_WAITERS`). No hooks are
/// registered here, so every wait is the caller's fallback, as before.
#[path = "../../../../../../crates/net/stack/src/wait.rs"]
pub mod wait;

#[path = "../../../../../../crates/net/stack/src/socket.rs"]
pub mod socket;

// The real, callable surface `handlers.rs` uses at the crate root.
pub use socket::{
    socket_bind, socket_listen_bound, socket_listen_bound_backlog, socket_create_owned, socket_accept_owned, socket_open,
    socket_send, socket_recv, socket_close, socket_owner, socket_move_owner, socket_give_back, OwnerMove, SockAddr, MAX_SOCKETS,
    SOCK_OWNER_KERNEL,
};

pub fn net_info() {
    shim_fwd::hit("net_info".into(), |_| ())
}
pub fn net_ping(dst_ip: [u8; 4]) -> i32 {
    shim_fwd::hit(format!("net_ping {dst_ip:?}"), |f| f.ping)
}
/// `todo!()` unless a test armed it with [`shim_arm_net_poll`]; armed, it
/// only counts (`sys_accept` polls once per look).
pub fn net_poll() {
    let mut g = NET_POLLS.lock().unwrap_or_else(|e| e.into_inner());
    match g.as_mut() {
        Some(n) => *n += 1,
        None => todo!("NIC stand-in: not reached by any test in this crate"),
    }
}

static NET_POLLS: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

/// Test-only: pin the stack's clock at `t` ticks (`None`: the host's clock).
pub fn shim_pin_clock(t: Option<u64>) {
    match t {
        Some(t) => beh_test_drivers::clint::set_test_time(t),
        None => beh_test_drivers::clint::clear_test_time(),
    }
}

/// Test-only: the stack's TCP takes this node's addresses, as `net_init` gives them, with no connection left over. The table
/// is one for the whole suite and small: what an earlier test left open would refuse a later one its connect.
pub fn shim_tcp_init(mac: [u8; 6], ip: [u8; 4]) {
    use tcp::TcpState::*;
    for port in (1..=u16::MAX).filter(|&p| tcp::port_in_use(p)) {
        while let Some(h) = tcp::TcpHandle::find(port, Listen) {
            h.close();
        }
        for state in [SynSent, SynRcvd, Established, FinWait1, FinWait2, CloseWait, LastAck, TimeWait] {
            while let Some(h) = tcp::TcpHandle::find(port, state) {
                h.abort();
            }
        }
    }
    tcp::init(mac, ip);
}

/// No net-poll task here: the recv/accept syscalls drain inline (N8).
pub fn poller_running() -> bool { false }

/// Test-only control surface: make [`net_poll`] count from 0 (`false`: back
/// to `todo!()`).
pub fn shim_arm_net_poll(armed: bool) {
    *NET_POLLS.lock().unwrap_or_else(|e| e.into_inner()) = if armed { Some(0) } else { None };
}

/// Test-only control surface: polls counted since [`shim_arm_net_poll`].
pub fn shim_net_polls() -> Option<u64> {
    *NET_POLLS.lock().unwrap_or_else(|e| e.into_inner())
}
pub fn net_set_ip(_ip: [u8; 4], _mask: [u8; 4], _gw: [u8; 4]) -> bool {
    todo!("NIC stand-in: not reached by any test in this crate")
}
/// Default-route stand-in (ip.rs routes off-subnet traffic via the gateway).
pub fn net_get_gateway() -> [u8; 4] {
    shim_fwd::hit("net_get_gateway".into(), |f| f.gateway)
}
pub fn net_get_ip() -> [u8; 4] {
    shim_fwd::hit("net_get_ip".into(), |f| f.ip)
}
/// `crate::net_tx_batch_begin`/`_end` as `tcp.rs` sees them (the virtio-net
/// TX doorbell batch): nothing to batch here.
pub struct TxBatch;
pub fn net_tx_batch_begin() -> TxBatch {
    TxBatch
}
pub fn net_tx_batch_end(_: TxBatch) {}

/// No NIC here has a multicast filter.
fn rx_filter_changed() {}


pub fn net_get_mac() -> [u8; 6] {
    shim_fwd::hit("net_get_mac".into(), |f| f.mac)
}
pub fn net_raw_send(frame: &[u8]) -> i32 {
    shim_fwd::hit(format!("net_raw_send {}", frame.len()), |_| 0)
}
pub fn net_get_mask() -> [u8; 4] {
    shim_fwd::hit("net_get_mask".into(), |f| f.mask)
}

/// Socket syscall tests run with a seeded network source.
pub fn net_random_fill(buf: &mut [u8]) -> bool {
    use azos_crypto::{entropy::SEED_BYTES, rng::Rng};
    static RNG: Rng = Rng::new();
    static SEED: std::sync::Once = std::sync::Once::new();
    SEED.call_once(|| RNG.mix(None, &[0x5A; SEED_BYTES], SEED_BYTES));
    RNG.draw(None, buf, false)
}
pub fn net_random_installed() -> bool { true }

/// An armed recorder for the NIC queries the info syscalls forward to.
/// Unarmed, each is the NIC stand-in's `todo!()` exactly as before, so a
/// test that reaches the NIC without meaning to still panics.
/// `harness.rs::reset_state` disarms it.
pub mod shim_fwd {
    use std::sync::Mutex;

    #[derive(Default, Debug)]
    pub struct Fwd {
        pub ip: [u8; 4],
        pub mac: [u8; 6],
        pub mask: [u8; 4],
        pub gateway: [u8; 4],
        pub ping: i32,
        pub log: Vec<String>,
    }

    static ARMED: Mutex<Option<Fwd>> = Mutex::new(None);

    pub fn arm(f: Fwd) {
        *ARMED.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    pub fn disarm() -> Option<Fwd> {
        ARMED.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    pub(crate) fn hit<R>(what: String, f: impl FnOnce(&Fwd) -> R) -> R {
        let mut g = ARMED.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_mut() {
            Some(a) => {
                a.log.push(what);
                f(a)
            }
            None => todo!("NIC stand-in: not reached by any test in this crate"),
        }
    }
}
