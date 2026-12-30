// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Network poller, and the MSI and timer-kick paths that wake it.

use crate::*;

/// The network receive path and its timers, in one task that sleeps until the nearest TCP deadline (`tcp::next_deadline`).
/// While a NIC is here whose frames nobody announces (`net_queue::polled`), it sleeps at most `NET_POLL_PERIOD_US`. Otherwise a
/// NIC's interrupt ([`net_msi_wake`]), the USB task ([`net_rx_kick`]) or a closer deadline ([`net_timer_kick`]) wakes it.
#[cfg(feature = "net")]
pub(crate) fn net_poll_task(_: usize) {
    kprintln!("[NET-POLL] Phase U1: dedicated network polling task started");
    #[cfg(feature = "nicq-cost-probe")]
    crate::smokes::nicq_cost_probe();

    let hz = azos_time::freq();
    // A floor, not a rate: the deadline is met by the first tick after it, unless the timer is tickless.
    let poll_period = hz * azos_limits::NET_POLL_PERIOD_US / 1_000_000;
    // A self-heal bound for a lost wake.
    let idle_ceiling = hz * azos_limits::NET_IRQ_IDLE_CEILING_MS / 1000;

    NET_POLL_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    // The hooks were installed at boot (`install_net_hooks`). This marks that the receive path has a consumer.
    azos_net::wait::note_poller_started();
    if !azos_drv_net::net_queue::is_ready() {
        kprintln!("[NET-POLL] no NIC ready: no poll timer, tcp_tick only while a connection needs it");
    }

    // First RX MSI after the scheduler is up. The DHCP smoke before the
    // scheduler never takes this path. `dispatched` counts ISR wakes that
    // pulled this task out of its timer sleep. `early` means it ran before
    // that timer. It can still lose the CPU for longer than that.
    let mut rx_seen = azos_drv_net::net_queue::rx_irq_count();
    let mut announced = false;
    let mut moderation = if azos_drv_net::net_queue::polled() { None } else { rx_moderation() };

    loop {
        // Deadlines armed while this pass runs are seen below. They need no kick.
        azos_net::tcp::poll_running();
        // Queues whose ring-3 holder lost its capability: the revoke woke this task.
        azos_syscall::nicq::reap();
        let more = azos_net::net_poll();
        // Retransmit, TIME-WAIT, keep-alive. One TX batch, so those
        // retransmissions share doorbells.
        let batch = azos_net::net_tx_batch_begin();
        azos_net::tcp::tcp_tick();
        // IPv6 autoconfiguration. A finished Duplicate Address Detection wait
        // shows up in `tcp::next_deadline`.
        azos_net::ipv6::ipv6_tick();
        azos_net::net_tx_batch_end(batch);
        // The transmit rings ring-3 programs left to this task, until they are empty or their NIC is full.
        let more = more | azos_syscall::nicq::tx_pass();
        if more {
            // Stopped at `NET_RX_DRAIN_PER_POLL` with frames possibly still queued.
            // In IRQ mode, RX interrupts stay off during a drain, so nothing else
            // would wake us. Yield, let peers at this priority run, then drain again.
            NET_POLL_ITERS.fetch_add(1, Ordering::Relaxed);
            azos_sched::task_yield();
            continue;
        }
        let now = azos_time::now();
        let wait = match moderation.as_mut().map(|m| m.pass(now)) {
            // Frames may be waiting with no interrupt to come: look again.
            Some(Moderated::Look) => continue,
            Some(Moderated::Wait(us)) => Some(hz * u64::from(us) / 1_000_000),
            Some(Moderated::Interrupt) | None => None,
        };
        // Gate canary `netpoll-idle-timer-canary` keeps the period anyway.
        let polled = azos_drv_net::net_queue::polled() || cfg!(feature = "netpoll-idle-timer-canary");
        // While the NIC waits for several frames before it interrupts, the first of them waits no longer than the moderation's bound.
        let ceiling = now + wait.unwrap_or(if polled { poll_period } else { idle_ceiling });
        let dl = match azos_net::tcp::next_deadline() {
            Some(d) => d.max(now + 1).min(ceiling),
            None => ceiling,
        };
        if !azos_net::tcp::poll_sleep_until(dl) || !azos_syscall::nicq::tx_sleep() {
            // Someone armed a nearer deadline, or pushed on a ring this task drains. Run again.
            continue;
        }
        NET_POLL_ITERS.fetch_add(1, Ordering::Relaxed);
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
        if !announced {
            let rx = azos_drv_net::net_queue::rx_irq_count();
            if rx != rx_seen {
                announced = true;
                let early = azos_time::now() < dl;
                let dispatched = NET_MSI_WAKES[1].load(Ordering::Relaxed);
                let other = NET_MSI_WAKES[0].load(Ordering::Relaxed);
                // "RX MSI" on virtio-pci. A gate row matches that text. "RX
                // interrupt" on the virtio-mmio line (`NET_RX_IRQ`).
                let what = if azos_drv_net::net_queue::msi_armed() { "RX MSI" } else { "RX interrupt" };
                if dispatched != 0 {
                    kprintln!("[NET-POLL] {} woke this task: rx {} -> {}, dispatched={} other={} early={}",
                        what, rx_seen, rx, dispatched, other, if early { "y" } else { "n" });
                } else {
                    kprintln!("[NET-POLL] {} taken but no ISR wake dispatched: rx {} -> {}, other={}",
                        what, rx_seen, rx, other);
                }
            }
            rx_seen = rx;
        }
    }
}

/// The virtio NIC's receive moderation (`azos_irq::moderation`), fed once per pass.
#[cfg(feature = "net")]
struct RxModeration {
    control: azos_irq::moderation::Moderator,
    seen: u32,
}

/// What the poller does before its next pass.
#[cfg(feature = "net")]
enum Moderated {
    Interrupt,
    /// At most this many microseconds.
    Wait(u32),
    Look,
}

/// `None` where nothing is moderated: the option off, a NIC that counts no frames, or a signed topology with real-time rows.
#[cfg(feature = "net")]
fn rx_moderation() -> Option<RxModeration> {
    let realtime = azos_topology::get().is_some_and(|t| azos_topology::boot_admission::rt_rows(t) != 0);
    if !azos_limits::IRQ_MODERATION || realtime || !azos_drv_net::net_queue::moderate_rx(1) {
        return None;
    }
    let seen = azos_drv_net::net_queue::virtio_queue_stats()?.rx_frames as u32;
    kprintln!("[NET-POLL] receive interrupts moderated: a frame waits {} us at most", azos_irq::moderation::BOUND_US);
    Some(RxModeration { control: azos_irq::moderation::Moderator::new(true), seen })
}

#[cfg(feature = "net")]
impl RxModeration {
    fn pass(&mut self, now: u64) -> Moderated {
        let frames = azos_drv_net::net_queue::virtio_queue_stats().map_or(self.seen, |s| s.rx_frames as u32);
        let taken = frames.wrapping_sub(self.seen);
        self.seen = frames;
        let now_us = azos_abi::time::ticks_to_ns(now, azos_time::freq()) / 1000;
        if let Some(p) = self.control.record(taken, now_us) {
            azos_drv_net::net_queue::moderate_rx(p.events);
            if p.events == 1 {
                return Moderated::Look;
            }
        }
        match self.control.profile().usecs {
            0 => Moderated::Interrupt,
            us => Moderated::Wait(us),
        }
    }
}

/// Create the net-poll task at boot, with or without a NIC: a connection to the node's own address needs its timers too
/// (retransmission, delayed ACK), or one lost segment stops the stream for good. The pollers of further receive queues
/// start once a NIC is bound: after `net_init` finds one, or later from the USB network function (`boot::usb`). CPU comes
/// from `TASK_NET_POLL_PLACE`. `false`: no room for the task.
#[cfg(feature = "net")]
pub(crate) fn start_net_poll() -> bool {
    static STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    static QUEUES: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let nic = azos_drv_net::net_queue::is_ready();
    if !nic && canary!("netpoll-needs-nic") {
        return true;
    }
    if !STARTED.load(Ordering::Acquire) {
        let cpu = azos_sched::place::pin(azos_sched::place::NET_POLL);
        if !crate::boot::start_once(&STARTED, "net-poll", net_poll_task, azos_sched::NET_POLL_PRIORITY, cpu) {
            return false;
        }
        // Print the bound the tick grants. The line is not a measured rate.
        kprintln!("[SCHED] Created net-poll task (IO-wait, <= sched_hz={} Hz) [hart {}]",
                  azos_time::sched_hz_get(), cpu);
    }
    if nic && !QUEUES.swap(true, Ordering::AcqRel) {
        start_queue_polls();
    }
    true
}

/// Secret of the receive hash, one for every NIC. Written before the tasks that read it are created.
#[cfg(feature = "net")]
static RSS_KEY: azos_sync::SpinLock<[u8; 40]> = azos_sync::SpinLock::new([0; 40]);

/// A poller for each receive queue past the first that some NIC has, on the CPU its interrupt goes to. A real-time CPU gets none, and
/// no NIC then sends frames to that queue.
#[cfg(feature = "net")]
fn start_queue_polls() {
    use azos_drv_net::net_queue::{queues, MAX_NICS};
    let most = (0..MAX_NICS).map(queues).max().unwrap_or(0);
    if most < 2 {
        return;
    }
    azos_net::net_random_fill(&mut *RSS_KEY.lock());
    for queue in 1..most {
        if azos_sync::qsbr::rt_cpus() >> queue & 1 != 0 {
            kprintln!("[NET-POLL] CPU {} is real-time: receive queue {} stays idle", queue, queue);
            continue;
        }
        if azos_sched::task_create_if_room("net-poll-q", queue_poll_task, queue, azos_sched::NET_POLL_PRIORITY, queue as i8).is_none() {
            azos_records::kwarn!("[NET-POLL] no room for the task of receive queue {}: it stays idle", queue);
        }
    }
}

/// The receive passes of one queue past the first. Flows go to it from the moment it runs, not before.
#[cfg(feature = "net")]
fn queue_poll_task(queue: usize) {
    let ceiling = azos_time::freq() * azos_limits::NET_IRQ_IDLE_CEILING_MS / 1000;
    QUEUE_TID[queue].store(azos_sched::current_task_tid(), Ordering::Release);
    let key = *RSS_KEY.lock();
    azos_drv_net::net_queue::join(queue, &key);
    let mut announced = false;
    loop {
        if azos_net::net_poll_queue(queue) {
            azos_sched::task_yield();
            continue;
        }
        if !announced && azos_net::rx_queue_frames(queue) != 0 {
            announced = true;
            kprintln!("[NET-POLL] receive queue {} takes frames on CPU {}", queue, azos_sched::smp::current_cpu_id());
        }
        azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + ceiling));
    }
}

/// Tids of [`queue_poll_task`], by queue. 0: not running.
static QUEUE_TID: [core::sync::atomic::AtomicU32; azos_drv_net::net_queue::RX_QUEUES] =
    [const { core::sync::atomic::AtomicU32::new(0) }; azos_drv_net::net_queue::RX_QUEUES];

/// The vector of receive queue `queue` came (`net_queue::pci_msi_irq`): wake its poller. Whether a task was dispatched.
#[cfg(feature = "pci")]
pub(crate) fn net_queue_wake(queue: usize) -> bool {
    if queue == 0 {
        return net_msi_wake();
    }
    let tid = QUEUE_TID.get(queue).map_or(0, |t| t.load(Ordering::Acquire));
    tid != 0 && azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)))
}

/// Tid of `net_poll_task`, stored by the task. 0 means it is not running.
static NET_POLL_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// PCI MSI taken by `virtio::net::msi_irq` or `net_queue::pci_msi_irq`
/// (e1000e, igc), on every ISA. Wakes `net_poll_task` from its timer sleep.
/// If the task is not asleep yet, the wake is stamped and the next block
/// returns at once, so an MSI during a drain is not lost.
/// Returns whether a task was dispatched.
pub(crate) fn net_msi_wake() -> bool {
    let tid = NET_POLL_TID.load(Ordering::Acquire);
    let woke = tid != 0 && azos_sched::scheduler::wake_task_by_tid(
        tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    NET_MSI_WAKES[woke as usize].fetch_add(1, Ordering::Relaxed);
    woke
}

/// Network scheduler hooks. Set once (`.data.ro_after_init`), when the net-poll
/// task is created, before the seal.
///
/// A task waiting on a handshake, a window, an ARP reply, a DNS answer, or
/// accept blocks until the receive path wakes it. Polling every 1 ms cannot
/// see those events before this task exists. A TCP deadline armed outside the
/// poller (`connect`, the first byte of `send`, a window update held in
/// `recv`, a FIN from `close`, loopback) and earlier than its wake kicks it
/// through `tcp::poll_sleep_until`. Both apply on every NIC mode.
#[cfg(feature = "net")]
pub(crate) fn install_net_hooks() {
    azos_net::wait::enable();
    azos_net::tcp::set_timer_kick(net_timer_kick);
    // A send that finds a transmit ring past its budget leaves the reset to this task's `reap_tx`.
    azos_drv_net::net_queue::set_tx_kick(net_timer_kick);
    // A ring-3 NIC queue (`QUEUE_NICQ_ATTACH`) delivers into the program's ring.
    // The queue the link peer's route leaves by stays with the kernel.
    azos_net::nic_queue::set_hooks(azos_syscall::nicq::rx_sink, azos_syscall::nicq::rx_end, link_peer);
    azos_ipc::cap_seed::set_nic_by_place(nic_by_place);
    if azos_limits::SECURITY_WEAKER_NET_NICQ_ETH_NAMES {
        azos_records::kwarn!("[NET] grants may name a NIC queue by eth<N>, which follows the order the NICs came up in: weaker than this security level");
        crate::boot::isa::record_hardening(azos_decision::Guard::NicByOrder, 0, false);
    }
    // `ESTOP_INGRESS_ETH` / `_UDP`: e-stop frames, under ARP and IP or ahead of
    // the socket table, and STATUS back out.
    #[cfg(any(feature = "estop-ingress-eth", feature = "estop-ingress-udp"))]
    azos_net::estop_tap::set_receivers(azos_safety_core::estop_in::eth_rx, azos_safety_core::estop_in::udp_rx);
    #[cfg(feature = "estop-ingress-eth")]
    azos_safety_core::estop_in::set_eth_tx(estop_eth_tx);
    #[cfg(feature = "estop-ingress-udp")]
    azos_safety_core::estop_in::set_udp_tx(estop_udp_tx);
}

/// E-stop STATUS on Ethernet. Last verified sender, or the primary interface's broadcast.
#[cfg(feature = "estop-ingress-eth")]
fn estop_eth_tx(to: Option<(u8, [u8; 6])>, frame: &[u8]) -> bool {
    let (ifindex, mac) = to.unwrap_or((azos_net::ip::PRIMARY_IF, azos_net::ethernet::MAC_BROADCAST));
    azos_net::estop_tap::send_eth(ifindex, &mac, frame)
}

/// E-stop STATUS over UDP. Last verified sender, or broadcast on the ingress port.
#[cfg(feature = "estop-ingress-udp")]
fn estop_udp_tx(to: Option<([u8; 4], u16)>, frame: &[u8]) -> bool {
    let port = azos_net::udp::ESTOP_INGRESS_PORT;
    let (ip, dst_port) = to.unwrap_or(([255; 4], port));
    azos_net::estop_tap::send_udp(port, &ip, dst_port, frame)
}

/// The interface of the NIC a grant names by its place (`pci@02.0`).
#[cfg(feature = "net")]
fn nic_by_place(name: &str) -> Option<u8> {
    azos_net::ip::iface_by_nic(azos_drv_net::net_queue::by_place(azos_drv_net::place::Place::parse(name)?)?)
}

/// Link peer for `azos_net::nic_queue`: the companion the behaviour engine
/// dials (`behavior_server_ip` / `_port`). E-stop arrives on that connection,
/// so the interface its route leaves by is not handed to a ring-3 driver.
fn link_peer() -> Option<[u8; 4]> {
    #[cfg(feature = "use-robot")]
    {
        (azos_config::BEHAVIOR_SERVER_PORT.load(core::sync::atomic::Ordering::Relaxed) != 0)
            .then(azos_config::behavior_server_ip_bytes)
    }
    #[cfg(not(feature = "use-robot"))]
    {
        None
    }
}

/// `tcp::set_timer_kick`: a TCP deadline earlier than this wake was armed
/// somewhere else; `net_queue::set_tx_kick`: a NIC reset is due. Same wake as [`net_msi_wake`]. Stamped when the task is
/// not asleep, so a kick between `poll_sleep_until` and `task_block` is not
/// lost. Counted on its own.
#[cfg(feature = "net")]
fn net_timer_kick() {
    let tid = NET_POLL_TID.load(Ordering::Acquire);
    let woke = tid != 0 && azos_sched::scheduler::wake_task_by_tid(
        tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    NET_TIMER_KICKS.fetch_add(woke as u32, Ordering::Relaxed);
}

/// Frames wait on the USB NIC: the `usb` task reaps the bus and wakes the poller, which has no period for that NIC.
/// Same wake as [`net_msi_wake`], stamped if the task is not asleep yet.
#[cfg(feature = "usb-net")]
pub(crate) fn net_rx_kick() {
    let tid = NET_POLL_TID.load(Ordering::Acquire);
    if tid != 0 {
        let _ = azos_sched::scheduler::wake_task_by_tid(
            tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    }
}

/// [`net_timer_kick`] wakes that actually dispatched the poller.
#[cfg(feature = "net")]
static NET_TIMER_KICKS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Times `net_poll_task` went around its loop, one per wake. Read from the GDB stub.
#[cfg(feature = "net")]
static NET_POLL_ITERS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// [`net_msi_wake`] counts: `[not dispatched (stamped, not blocked yet, or no task), dispatched]`.
static NET_MSI_WAKES: [core::sync::atomic::AtomicU32; 2] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 2];
