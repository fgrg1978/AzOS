// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

//! Polled stack: Ethernet, ARP, IPv4, ICMP, UDP, TCP, and a BSD-style socket API. Call `net_poll` from a timer tick or the shell.

pub mod ethernet;
pub mod arp;
pub mod checksum;
pub mod ip;
pub mod filter;
pub mod ipv6;
pub mod igmp;
pub mod udp;
#[cfg(any(feature = "estop-ingress-eth", feature = "estop-ingress-udp"))]
pub mod estop_tap;
pub mod seq;
pub mod tcp;
pub mod wait;
// One receive pass at a time (`net_poll`'s owner bit).
pub mod rx_owner;
// An interface whose NIC queue a ring-3 program took (`ty::NIC_QUEUE`).
pub mod nic_queue;
pub mod rx_filter;
pub mod socket;
#[expect(dead_code, reason = "the DHCP header map includes fields the client leaves untouched")]
pub mod dhcp;
pub mod dns;
pub mod ntp;

use azos_drv_net::net_queue::{self, RxFilter};
pub use net_queue::{NetError, TxBatch};

azos_common::ro_hook! {
    /// Where the stack's random bytes come from, installed by the kernel at boot.
    static RANDOM_SOURCE: fn(&mut [u8]) -> bool;
}
/// Install the boot source. It fills every nonempty slice and reports whether the pool is seeded.
/// An empty slice only queries readiness.
pub fn set_random_source(f: fn(&mut [u8]) -> bool) {
    RANDOM_SOURCE.set(f);
}

/// The boot source is installed: [`net_random_fill`] may be called.
pub fn net_random_installed() -> bool {
    RANDOM_SOURCE.is_set()
}

/// Draw from the kernel generator and return its seeded status.
pub fn net_random_fill(buf: &mut [u8]) -> bool {
    let fill = RANDOM_SOURCE.get().expect("network entropy source must be installed before use");
    fill(buf)
}

pub use socket::{
    socket_tcp_conn,
    socket_create, socket_bind, socket_connect,
    socket_listen, socket_listen_bound, socket_listen_bound_backlog, socket_accept,
    socket_send, socket_recv, socket_close,
    SockAddr, socket_open,
    socket_create_owned, socket_accept_owned, socket_owner, socket_move_owner, socket_give_back, OwnerMove,
    socket_release_all, SOCK_OWNER_KERNEL, MAX_SOCKETS,
    // Kernel-owned raw sockets: `ETH_P_ALL` is every EtherType, and `socket_bind`'s `port` is the interface.
    socket_create_packet, ETH_P_ALL,
};

pub use ip::{Iface, IfIndex, Egress, Route, RouteError, MAX_IFS, PRIMARY_IF};

pub use ipv6::{
    ipv6_init, ipv6_link_local, ipv6_ready, udpv6_send,
    opaque_addr, pseudo_checksum,
    ETH_TYPE_IPV6, IPV6_HDR_SIZE,
};

/// Default QEMU user-net (10.0.2.0/24).
pub const DEFAULT_IP:      [u8; 4] = [10, 0, 2, 15];
pub const DEFAULT_GATEWAY: [u8; 4] = [10, 0, 2, 2];
pub const DEFAULT_MASK:    [u8; 4] = [255, 255, 255, 0];

/// The interface that owns the frame's source MAC, else the primary.
fn tx_link(frame: &[u8]) -> Option<(IfIndex, Iface)> {
    let mac = frame.get(6..12).and_then(|m| <&[u8; 6]>::try_from(m).ok());
    let ifindex = mac.and_then(ip::iface_by_mac).unwrap_or(PRIMARY_IF);
    ip::iface_get(ifindex).map(|i| (ifindex, i))
}

/// Send a raw Ethernet frame on the interface its source MAC names. Refused while a ring-3 program holds that queue. Its length, [`ip::SEND_FULL`], or -1.
pub fn net_raw_send(frame: &[u8]) -> i32 {
    let Some((ifindex, link)) = tx_link(frame) else { return -1 };
    if !nic_queue::stack_may_send(ifindex) {
        return -1;
    }
    match net_queue::submit(link.nic as usize, frame) {
        Ok(n) => {
            // May have started the ring's budget clock: the poller has to look within `reap_tx`'s cadence.
            tcp::note_tx_sent(net_queue::tx_look_ticks());
            n as i32
        }
        Err(NetError::QueueFull) => ip::SEND_FULL,
        Err(_) => -1,
    }
}

fn taken_nic(ifindex: IfIndex) -> Option<usize> {
    if !nic_queue::taken(ifindex) {
        return None;
    }
    ip::iface_get(ifindex).filter(|i| i.attached()).map(|l| l.nic as usize)
}

/// Post `frame` on a queue a ring-3 program holds: the path [`net_raw_send`] refuses the stack.
/// `NotReady` when the queue is not taken or the interface has no NIC, else the NIC's own refusal.
/// `stamped`: the NIC should say when it leaves. The number [`nic_queue_left_at`] takes, if it will.
pub fn nic_queue_send(ifindex: IfIndex, frame: &[u8], stamped: bool) -> Result<Option<u32>, NetError> {
    let nic = taken_nic(ifindex).ok_or(NetError::NotReady)?;
    if stamped {
        return net_queue::submit_stamped(nic, frame);
    }
    net_queue::submit(nic, frame).map(|_| None)
}

/// Whether the NIC of `ifindex` stamps frames itself.
pub fn nic_queue_stamps(ifindex: IfIndex) -> bool {
    taken_nic(ifindex).is_some_and(net_queue::stamps)
}

/// Open a batch on a taken queue. Frames posted until [`nic_queue_batch_end`] share a doorbell. Returns the NIC number.
pub fn nic_queue_batch_begin(ifindex: IfIndex) -> Option<usize> {
    let nic = taken_nic(ifindex)?;
    net_queue::batch_begin(nic);
    Some(nic)
}

/// Close the batch [`nic_queue_batch_begin`] opened on NIC `nic`.
/// The queue may have returned to the stack, and the batch must not stay open on the stack's NIC.
/// Its doorbell may have started the ring's budget clock ([`net_raw_send`]): told once, after it, since a poller woken earlier finds
/// nothing to watch.
pub fn nic_queue_batch_end(nic: usize) {
    net_queue::batch_end(nic);
    tcp::note_tx_sent(net_queue::tx_look_ticks());
}

/// Doorbell a taken queue's NIC now. A frame that asked for a departure stamp must not wait for the batch.
pub fn nic_queue_flush(ifindex: IfIndex) {
    if let Some(nic) = taken_nic(ifindex) {
        net_queue::flush(nic);
    }
}

/// When the frame `ticket` left, by the NIC's stamp, in monotonic ns. Waits a bounded time.
pub fn nic_queue_left_at(ifindex: IfIndex, ticket: u32) -> Option<u64> {
    net_queue::tx_left_at(taken_nic(ifindex)?, ticket)
}

/// Something changed what an interface has to receive: ask its NIC for exactly that. Called with no lock held.
/// One at a time, so an older set is never written over a newer one.
pub(crate) fn rx_filter_changed() {
    static WRITING: azos_sync::SpinLock<()> = azos_sync::SpinLock::new(());
    let _one = WRITING.lock();
    for ifindex in 1..=MAX_IFS as IfIndex {
        let Some(link) = ip::iface_get(ifindex).filter(|i| i.attached()) else { continue };
        let wanted = rx_filter::wanted(ifindex);
        let filter = wanted.as_ref().map_or(RxFilter::AllMulticast, |g| RxFilter::Groups(g.macs()));
        net_queue::set_rx_filter(link.nic as usize, filter);
    }
}

/// Start the stack. The transport (VirtIO net, the DesignWare MAC, an Intel NIC, or a USB one) must already be up.
pub fn net_init() {
    // Number the NICs once. Sends and the receive pass read that table instead of probing per frame.
    let nics = net_queue::select();

    // Keep an address configured before the probe (CONFIG.INI). Otherwise the QEMU default.
    if ip::iface_get(PRIMARY_IF).is_none() {
        ip::iface_configure(PRIMARY_IF, DEFAULT_IP, DEFAULT_MASK, DEFAULT_GATEWAY);
        ip::iface_assume(PRIMARY_IF);
    }
    for nic in 0..nics {
        let mac = net_queue::mac(nic);
        if ip::iface_attach(nic as u8, mac, ip::ETH_MTU as u16, link_local_of(&mac)).is_none() {
            azos_records::kprintln!("[NET] NIC {} left unused: NET_MAX_INTERFACES ({}) reached",
                nic, MAX_IFS);
        }
    }

    if ip::iface_get(PRIMARY_IF).is_some_and(|i| i.attached()) {
        primary_up();
        if nics > 1 {
            azos_records::kprintln!("[NET] {} interfaces up", ip::iface_count());
        }
    }
    rx_filter_changed();
}

/// All zero until the entropy pool is seeded: an RFC 7217 identifier needs its key.
fn link_local_of(mac: &[u8; 6]) -> [u8; 16] {
    ipv6::opaque_addr(&ipv6::LINK_LOCAL_PREFIX, mac, 0).map_or([0; 16], |(a, _)| a)
}

fn primary_up() {
    let Some(cfg) = ip::iface_get(PRIMARY_IF).filter(|i| i.attached()) else { return };
    tcp::init(cfg.mac, cfg.ip);
    ipv6::ipv6_init(&cfg.mac);
    let ll = ipv6::ipv6_link_local();
    azos_records::kprintln!(
        "[NET] Stack ready — IP: {}.{}.{}.{}, GW: {}.{}.{}.{}",
        cfg.ip[0], cfg.ip[1], cfg.ip[2], cfg.ip[3],
        cfg.gateway[0], cfg.gateway[1], cfg.gateway[2], cfg.gateway[3],
    );
    if !ipv6::ipv6_ready() {
        azos_records::kprintln!("[NET] IPv6 waits for a seeded entropy pool");
        return;
    }
    azos_records::kprintln!(
        "[NET] IPv6 link-local: {:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:\
         {:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
        ll[0],ll[1],ll[2],ll[3],ll[4],ll[5],ll[6],ll[7],
        ll[8],ll[9],ll[10],ll[11],ll[12],ll[13],ll[14],ll[15]
    );
}

/// Attach NIC `nic` after [`net_init`] numbered the others (a USB network function, `net_queue::register_usb`). A replug keeps its interface and takes the MAC it states now.
/// The first NIC becomes the primary and starts TCP and IPv6. The interface number survives the NIC leaving. `None` when the table is full.
pub fn net_nic_added(nic: usize) -> Option<IfIndex> {
    let primary_was_up = ip::iface_get(PRIMARY_IF).is_some_and(|i| i.attached());
    let mac = net_queue::mac(nic);
    let ifindex = ip::iface_attach(nic as u8, mac, ip::ETH_MTU as u16, link_local_of(&mac));
    match ifindex {
        None => azos_records::kprintln!("[NET] NIC {} left unused: NET_MAX_INTERFACES ({}) reached", nic, MAX_IFS),
        Some(PRIMARY_IF) if !primary_was_up => primary_up(),
        Some(_) => {}
    }
    rx_filter_changed();
    // The adapter may come back with another MAC, and the peers still send to the last one.
    if let Some(n) = ifindex { arp::announce(n); }
    ifindex
}

/// NIC `nic` is gone (`net_queue::unregister_usb`). The interface it had, whose queue its holders may no longer take.
pub fn net_nic_removed(nic: usize) -> Option<IfIndex> {
    ip::iface_left(nic as u8)
}

/// Drain up to `NET_RX_DRAIN_PER_POLL` frames on each interface, as one TX batch: replies and re-posted buffers share a doorbell at the end.
/// `true` when the budget ran out with frames possibly still queued. Poll again: with RX interrupts off for the drain, another one will not come.
pub fn net_poll() -> bool {
    // One pass at a time. A caller that finds one running returns. The owner runs another pass for it.
    net_poll_queue(0)
}

/// [`net_poll`] of one receive queue of every NIC that has it. Passes of different queues run side by side: a NIC keeps a flow in one
/// queue, so its segments still have one consumer. Queue 0 also looks at the transmit rings.
pub fn net_poll_queue(queue: usize) -> bool {
    let pass = || net_poll_pass(queue);
    if azos_limits::CANARY_RUNTIME && RX_OWNER_BYPASS.load(core::sync::atomic::Ordering::Relaxed) {
        return pass();
    }
    RX_OWNER.get(queue).is_some_and(|o| o.run(pass))
}

static RX_OWNER: [rx_owner::PassOwner; net_queue::RX_QUEUES] = [const { rx_owner::PassOwner::new() }; net_queue::RX_QUEUES];

/// Runtime canary `net-rx-two-consumers` (Kconfig `CANARY_RUNTIME` only): every `net_poll` drains on its own.
static RX_OWNER_BYPASS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `net-rx-two-consumers` canary. Inert unless `CANARY_RUNTIME`.
pub fn set_rx_owner_bypass(on: bool) {
    RX_OWNER_BYPASS.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// Runtime canary `net-rx-copy` (Kconfig `CANARY_RUNTIME` only): the receive pass copies each frame out under the driver lock.
static RX_COPY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `net-rx-copy` canary. Inert unless `CANARY_RUNTIME`.
pub fn set_rx_copy(on: bool) {
    RX_COPY.store(on, core::sync::atomic::Ordering::Relaxed);
}

static RX_PASS_CYCLES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static RX_PASS_FRAMES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Frames each queue's passes took.
static RX_QUEUE_FRAMES: [core::sync::atomic::AtomicU64; net_queue::RX_QUEUES] = [const { core::sync::atomic::AtomicU64::new(0) }; net_queue::RX_QUEUES];

pub fn rx_queue_frames(queue: usize) -> u64 {
    RX_QUEUE_FRAMES.get(queue).map_or(0, |n| n.load(core::sync::atomic::Ordering::Relaxed))
}

/// `net_poll` calls that found a pass in progress and left a request instead of draining.
pub fn rx_pass_contended() -> u64 {
    RX_OWNER.iter().map(|o| o.contended()).sum()
}

/// The net-poll task has started ([`wait::note_poller_started`]): it then consumes the receive path, and another task's `net_poll` only enqueues a request.
pub fn poller_running() -> bool {
    wait::poller_started()
}

/// Each interface gets a full drain budget, so one flood cannot starve another. Packet sockets see the frame before the EtherType handler.
fn net_poll_pass(queue: usize) -> bool {
    /// Cap a flood so other tasks still run: `CONFIG_NET_RX_DRAIN_PER_POLL`, 64 by default, about one line-rate burst.
    const MAX_DRAIN_PER_CALL: usize = azos_limits::NET_RX_DRAIN_PER_POLL;

    let t0 = azos_wcet::read_cycles();
    let mut drained = 0usize;
    let mut budget_hit = false;
    // The TX rings' budget (`NET_TX_TIMEOUT_MS`) is checked every pass. A send alone looks too seldom (`TxWatch`).
    if queue == 0 {
        tcp::set_tx_watch_due(net_queue::reap_tx());
        if net_queue::tx_room_again() {
            wait::TCP_WAITERS.notify();
        }
    }
    let batch = net_tx_batch_begin();
    for ifindex in 1..=MAX_IFS as IfIndex {
        let Some(link) = ip::iface_get(ifindex).filter(|i| i.attached()) else { continue };
        let (mac, addr, nic) = (link.mac, link.ip, link.nic as usize);
        if queue >= net_queue::queues(nic) {
            continue;
        }
        // A queue a ring-3 program took: its frames go to the program, and the stack sees none of them.
        let mut recv = |max: usize, f: &mut dyn FnMut(&[u8])| net_queue::reap_rx_on(nic, queue, max, f);
        if let Some(taken) = nic_queue::pass(ifindex, MAX_DRAIN_PER_CALL, &|| net_queue::rx_came_at(nic, queue), &mut recv) {
            drained += taken;
            budget_hit |= taken == MAX_DRAIN_PER_CALL;
            continue;
        }
        let mut handle = |frame: &[u8]| {
            // A driver takes a VLAN tag's 4 bytes more than the stack's MTU, and the stack parses no tag.
            if frame.len() > ethernet::ETH_FRAME_MAX {
                return;
            }
            socket::packet_rx(ifindex, frame);
            if let Some((hdr, payload)) = ethernet::parse(frame) {
                let ours = ethernet::for_host(&hdr.dst, &mac);
                match hdr.ethertype() {
                    ethernet::ETH_TYPE_ARP if ours => arp::handle(payload, &mac, &addr),
                    ethernet::ETH_TYPE_IP if ours => ip::handle_wire(payload, &mac, &addr, &hdr.dst),
                    // IPv6 is one global address on the primary interface. Another link has no stack to deliver to.
                    ethernet::ETH_TYPE_IPV6 if ours && ifindex == PRIMARY_IF =>
                        ipv6::ipv6_rx(payload, payload.len()),
                    #[cfg(feature = "estop-ingress-eth")]
                    estop_tap::ETH_TYPE_AZES => estop_tap::eth_rx(ifindex, hdr, payload),
                    _                       => {}
                }
            }
        };
        let mut taken = 0usize;
        if azos_limits::CANARY_RUNTIME && RX_COPY.load(core::sync::atomic::Ordering::Relaxed) {
            // `net-rx-copy` canary: one copy into a stack buffer per frame.
            let mut buf = [0u8; ethernet::ETH_FRAME_MAX];
            while taken < MAX_DRAIN_PER_CALL {
                let mut n = 0;
                net_queue::reap_rx_on(nic, queue, 1, &mut |frame| {
                    n = frame.len().min(buf.len());
                    buf[..n].copy_from_slice(&frame[..n]);
                });
                if n == 0 { break; }
                taken += 1;
                handle(&buf[..n]);
            }
        } else {
            while taken < MAX_DRAIN_PER_CALL {
                let n = net_queue::reap_rx_on(nic, queue, MAX_DRAIN_PER_CALL - taken, &mut handle);
                if n == 0 { break; }
                taken += n;
            }
        }
        drained += taken;
        budget_hit |= taken == MAX_DRAIN_PER_CALL;
    }
    if drained != 0 {
        // Drain plus protocol work, per frame (`ifconfig`). Cycles on riscv64 (instructions under -icount), TSC ticks on x86_64, 0 on aarch64 without PMUv3.
        let dt = azos_wcet::read_cycles().wrapping_sub(t0);
        RX_PASS_CYCLES.fetch_add(dt, core::sync::atomic::Ordering::Relaxed);
        RX_PASS_FRAMES.fetch_add(drained as u64, core::sync::atomic::Ordering::Relaxed);
        RX_QUEUE_FRAMES[queue].fetch_add(drained as u64, core::sync::atomic::Ordering::Relaxed);
    }
    // Held ACKs leave now, one per connection, inside the TX batch so they share its doorbell.
    if tcp::TCP_DELACK_PASS_FLUSH {
        tcp::flush_held_acks(false);
    }
    net_tx_batch_end(batch);
    budget_hit
}

/// Open a TX batch. Frames sent before [`net_tx_batch_end`] may share one doorbell, at most `NET_TX_BATCH_MAX`.
/// Do not hold one across a block or a yield, or other tasks' frames wait with it. Nests.
#[inline]
pub fn net_tx_batch_begin() -> TxBatch {
    net_queue::batch_begin_all()
}

/// Close the batch [`net_tx_batch_begin`] opened and announce its frames.
#[inline]
pub fn net_tx_batch_end(batch: TxBatch) {
    net_queue::batch_end_all(batch);
}

/// ICMP echo to `dst_ip`, from the interface the route leaves by. 0 on success, -1 on no route or an ARP miss.
pub fn net_ping(dst_ip: [u8; 4]) -> i32 {
    let Some(eg) = ip::route(&dst_ip) else { return -1 };
    let (mac, ip) = (eg.iface.mac, eg.iface.ip);

    // Echo request: type 8, code 0, id 1, seq 1.
    let mut icmp = [0u8; 16];
    icmp[0] = 8;
    icmp[4] = 0;
    icmp[5] = 1;
    icmp[6] = 0;
    icmp[7] = 1;
    icmp[8..16].copy_from_slice(b"RobotOS!");
    let cs = ip::checksum(&icmp);
    let cb = cs.to_be_bytes();
    icmp[2] = cb[0];
    icmp[3] = cb[1];

    ip::send(&mac, &ip, &dst_ip, ip::IP_PROTO_ICMP, &icmp)
}

/// Print every interface, then the static routes.
pub fn net_info() {
    // `iface_get` and `routes` return copies. Printing under their lock would be non-preemptible: `kprintln!` polls the UART. Reachable from ring 3 (`SYS_NET_INFO`).
    let mut any = false;
    for ifindex in 1..=MAX_IFS as IfIndex {
        let Some(cfg) = ip::iface_get(ifindex) else { continue };
        any = true;
        let name = ip::iface_name(ifindex);
        let name = core::str::from_utf8(&name).unwrap_or("eth?");
        let mac = &cfg.mac;
        azos_records::kconsoleln!(
            "[NET] {}: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}  mtu {}",
            name, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], cfg.mtu
        );
        azos_records::kconsoleln!(
            "[NET]       inet {}.{}.{}.{}  mask {}.{}.{}.{}",
            cfg.ip[0], cfg.ip[1], cfg.ip[2], cfg.ip[3],
            cfg.mask[0], cfg.mask[1], cfg.mask[2], cfg.mask[3],
        );
        azos_records::kconsoleln!(
            "[NET]       gw   {}.{}.{}.{}",
            cfg.gateway[0], cfg.gateway[1], cfg.gateway[2], cfg.gateway[3],
        );
        if cfg.attached() {
            let l = &cfg.ip6_link_local;
            azos_records::kconsoleln!(
                "[NET]       inet6 {:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:\
                 {:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
                l[0], l[1], l[2], l[3], l[4], l[5], l[6], l[7],
                l[8], l[9], l[10], l[11], l[12], l[13], l[14], l[15]);
        } else {
            azos_records::kconsoleln!("[NET]       (not ready — no NIC)");
        }
    }
    if !any {
        azos_records::kconsoleln!("[NET] eth0: (not ready — no NIC)");
    }
    for r in ip::routes().iter().flatten() {
        let name = ip::iface_name(r.ifindex);
        azos_records::kconsoleln!(
            "[NET] route {}.{}.{}.{}/{} via {}.{}.{}.{} dev {} metric {}",
            r.dest[0], r.dest[1], r.dest[2], r.dest[3], r.plen,
            r.via[0], r.via[1], r.via[2], r.via[3],
            core::str::from_utf8(&name).unwrap_or("eth?"), r.metric,
        );
    }
    let martian = ip::martian_drops();
    if martian != 0 {
        azos_records::kconsoleln!("[NET]       martian source: {} frames dropped", martian);
    }
    let (pd, pdrop) = socket::packet_stats();
    if pd != 0 || pdrop != 0 {
        azos_records::kconsoleln!("[NET]       packet sockets: {} frames delivered, {} dropped", pd, pdrop);
    }
    if let Some(q) = net_queue::virtio_queue_stats() {
        azos_records::kconsoleln!(
            "[NET]       queues: tx {} frames {} doorbells {} skipped {} dropped, \
             rx {} frames {} doorbells {} skipped, {} irqs",
            q.tx_frames, q.tx_doorbells, q.tx_skipped, q.tx_dropped,
            q.rx_frames, q.rx_doorbells, q.rx_skipped, q.irqs);
    }
    let (cy, fr) = (RX_PASS_CYCLES.load(core::sync::atomic::Ordering::Relaxed),
                    RX_PASS_FRAMES.load(core::sync::atomic::Ordering::Relaxed));
    azos_records::kconsoleln!("[NET]       rx passes: {} contended, {} frames in {} cycles ({} per frame)",
        rx_pass_contended(), fr, cy, if fr != 0 { cy / fr } else { 0 });
    let (fired, late) = tcp::timer_lateness();
    let tpus = (azos_time::TIMER_FREQ / 1_000_000).max(1);
    azos_records::kconsoleln!("[NET]       tcp timers: {} fired, latest {} us past its deadline",
        fired, late / tpus);
    azos_records::kconsoleln!("[NET]       tcp: {} segments resent; loopback: {} packets lost",
        tcp::retransmits(), ip::loopback_drops());
}

/// Set the primary address, mask, and gateway. `false`, and nothing changes: the mask has a hole in it, or a live machine keeps the address it has ([`Iface::keeps`]).
pub fn net_set_ip(ip: [u8; 4], mask: [u8; 4], gw: [u8; 4]) -> bool {
    if !ip::iface_configure(PRIMARY_IF, ip, mask, gw) { return false; }
    // TCP checksums the pseudo-header from its own copy. A later change (DHCP) has to update it, or every segment is dropped.
    tcp::set_our_ip(ip);

    // Ask for the gateway on the path `ip::send` uses, before any application traffic.
    // An unsolicited "who has <gateway>" would be learned, because nobody had asked. This reply can still race a forged one.
    if gw != [0, 0, 0, 0] {
        if let Some(link) = ip::iface_get(PRIMARY_IF).filter(|i| i.attached()) {
            arp::send_request(&link.mac, &ip, &gw);
        }
    }
    true
}

/// Whether the primary address may not change now ([`Iface::held`]).
pub fn net_address_held() -> bool {
    ip::iface_get(PRIMARY_IF).is_some_and(|i| i.held())
}

/// One static route: `dest/plen` on `dev` (an interface name such as `"eth0"`), through `via`, or on-link when `via` is `0.0.0.0`.
pub fn net_route_add(
    dest: [u8; 4], plen: u8, via: [u8; 4], dev: &[u8], metric: u32,
) -> Result<(), RouteError> {
    let ifindex = ip::iface_by_name(dev).ok_or(RouteError::NoSuchInterface)?;
    ip::route_add(dest, plen, via, ifindex, metric)
}

/// The primary interface, or a zeroed stand-in before one exists.
fn primary() -> Iface {
    ip::iface_get(PRIMARY_IF).unwrap_or(Iface::detached([0; 4], [0; 4], [0; 4]))
}

pub fn net_get_ip() -> [u8; 4] {
    primary().ip
}

pub fn net_get_gateway() -> [u8; 4] {
    primary().gateway
}

pub fn net_get_mask() -> [u8; 4] {
    primary().mask
}

pub fn net_get_mac() -> [u8; 6] {
    primary().mac
}

pub fn net_get_config() -> ([u8; 4], [u8; 4], [u8; 4]) {
    let p = primary();
    (p.ip, p.mask, p.gateway)
}
