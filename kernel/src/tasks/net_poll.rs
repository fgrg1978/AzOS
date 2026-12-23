// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Network poller, and the MSI and timer-kick paths that wake it.

use crate::*;

/// Polls TCP, UDP, ARP, and DHCP off the behaviour loop.
///
/// Blocks on a timer. `task_yield` returns at once when nothing outranks the
/// caller, so a yield loop at priority 12 spun and held the hart.
///
/// Same body on every ISA. Periods use `timebase::freq()` (`CNTFRQ_EL0` on
/// aarch64), not the board's Kconfig word for that counter.
///
/// The mode is chosen once, from `net_queue::irq_driven()` and `is_ready()`.
/// `net_init()` has already picked the backend. Every mode sleeps until the
/// nearest TCP deadline (`tcp::next_deadline`: delayed ACK, RTO, SYN/FIN
/// retry, persist, TIME-WAIT, keep-alive). A closer deadline armed elsewhere
/// arrives through [`net_timer_kick`].
/// - Polled NIC: sleep at most `net_poll_interval`.
/// - IRQ NIC (virtio MSI/MSI-X, virtio-mmio, `NET_RX_IRQ`, or e1000e MSI):
///   [`net_msi_wake`] on RX. With no TCP deadline, sleep up to the self-heal ceiling.
/// - No NIC: same as IRQ. Loopback to our own address still has deadlines.
///   [`start_net_poll`] does not create the task when nothing is bound. The
///   mode stays for a NIC that later disappears.
#[cfg(feature = "net")]
pub(crate) fn net_poll_task(_: usize) {
    kprintln!("[NET-POLL] Phase U1: dedicated network polling task started");
    #[cfg(feature = "nicq-cost-probe")]
    crate::smokes::nicq_cost_probe();

    // Poll mode only. `NET_POLL_PERIOD_US` (default 1 ms) is a floor, not a rate.
    // `wake_expired_timers` runs from the scheduler tick (`sched_hz`, default
    // 100). A 1 ms deadline means the first tick after that. Compare with
    // `sched_hz`. The tickless timer arms the real deadline when it can.
    let hz = azos_time::freq();
    let net_poll_interval: u64 = hz * azos_limits::NET_POLL_PERIOD_US / 1_000_000;
    // IRQ mode or no NIC, and no TCP deadline: only an RX MSI or
    // [`net_timer_kick`] brings work. A self-heal bound, not a poll period.
    // Same ceiling as an idle non-boot hart (`IDLE_HART_CEILING_US`).
    // `NET_IRQ_IDLE_CEILING_MS`, default 60 s.
    let net_idle_ceiling_irq_mode: u64 = hz * azos_limits::NET_IRQ_IDLE_CEILING_MS / 1000;

    NET_POLL_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    // The hooks were installed at boot (`install_net_hooks`). This marks that the receive path has a consumer.
    azos_net::wait::note_poller_started();
    let irq_mode = azos_drv_net::net_queue::irq_driven();
    let no_nic = !azos_drv_net::net_queue::is_ready();
    // Arm the timer only while `tcp_tick` has a deadline. In IRQ mode an RX
    // MSI brings the frames. With no NIC, nothing arrives.
    // gate canary `netpoll-idle-timer-canary` keeps the poll period anyway.
    let tick_on_demand = (irq_mode || no_nic) && !cfg!(feature = "netpoll-idle-timer-canary");
    if no_nic {
        kprintln!("[NET-POLL] no NIC ready: no poll timer, tcp_tick only while a connection needs it");
    }

    // First RX MSI after the scheduler is up. The DHCP smoke before the
    // scheduler never takes this path. `dispatched` counts ISR wakes that
    // pulled this task out of its timer sleep. `early` means it ran before
    // that timer. It can still lose the CPU for longer than that.
    let mut rx_seen = azos_drv_net::net_queue::rx_irq_count();
    let mut announced = !azos_drv_net::net_queue::irq_driven();
    let mut moderation = if irq_mode { rx_moderation() } else { None };

    loop {
        // Deadlines armed while this pass runs are seen below. They need no kick.
        azos_net::tcp::poll_running();
        let more = azos_net::net_poll();
        // Retransmit, TIME-WAIT, keep-alive. One TX batch, so those
        // retransmissions share doorbells.
        let batch = azos_net::net_tx_batch_begin();
        azos_net::tcp::tcp_tick();
        // IPv6 autoconfiguration. A finished Duplicate Address Detection wait
        // shows up in `tcp::next_deadline`.
        azos_net::ipv6::ipv6_tick();
        azos_net::net_tx_batch_end(batch);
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
        // Nearest TCP deadline, on the kernel timer. Capped by the poll period
        // on a polled NIC, or by the self-heal ceiling with RX interrupts or
        // no NIC. A 40 ms delayed ACK leaves at 40 ms, not on the next 100 ms tick.
        // While the NIC waits for several frames before it interrupts, the first of them waits no longer than the moderation's bound.
        let ceiling = now + wait.unwrap_or(if !tick_on_demand { net_poll_interval } else { net_idle_ceiling_irq_mode });
        let dl = match azos_net::tcp::next_deadline() {
            Some(d) => d.max(now + 1).min(ceiling),
            None => ceiling,
        };
        if !azos_net::tcp::poll_sleep_until(dl) {
            // Someone armed a nearer deadline. Run again.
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

/// Create the net-poll task once a NIC is bound. Boot does it after `net_init`
/// finds one. The USB network function does it later (`boot::usb`). No NIC
/// means no task: nothing arrives, and a waiter is woken by whoever delivers
/// the event (`install_net_hooks`). CPU comes from `TASK_NET_POLL_PLACE`.
/// `false`: there is a NIC, and no room for the task.
#[cfg(feature = "net")]
pub(crate) fn start_net_poll() -> bool {
    static STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if !azos_drv_net::net_queue::is_ready() || STARTED.load(Ordering::Acquire) {
        return true;
    }
    let cpu = azos_sched::place::pin(azos_sched::place::NET_POLL);
    if !crate::boot::start_once(&STARTED, "net-poll", net_poll_task, azos_sched::NET_POLL_PRIORITY, cpu) {
        return false;
    }
    // Print the bound the tick grants. The line is not a measured rate.
    kprintln!("[SCHED] Created net-poll task (IO-wait, <= sched_hz={} Hz) [hart {}]",
              azos_time::sched_hz_get(), cpu);
    true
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

/// Frames showed up on a NIC with no interrupt. USB net is the case: the
/// `usb` task reaps them. Wake the poller. After a boot with interrupt-driven
/// NICs, or with none, it sleeps until a TCP deadline or the self-heal ceiling.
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
