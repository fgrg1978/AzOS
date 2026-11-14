// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The network polling task and its wake paths (MSI and timer kick).

use crate::*;

/// Network polling daemon (Phase U1: a dedicated task).
///
/// Decouples network I/O from the behavior loop so incoming packets (TCP, UDP,
/// ARP, DHCP) are processed promptly regardless of behavior loop timing.
///
/// polls on a 1 kHz nominal timer block, not on `task_yield()`. The
/// old header claimed "~100 Hz (1 yield = 10 ms at 100 Hz scheduler)" —
/// false: a yield returns immediately when nothing outranks the caller, so
/// this loop spun flat out at priority 12 and monopolised hart 3 against
/// all best-effort work. 1 kHz nominal (tick-grid-quantised, see
/// `RT_MOTOR_TICK_INTERVAL`) keeps TCP RTT and the RX ring drain cadence
/// in the low-millisecond range; the ring is sized to the link and counts
/// what it must drop, so a poll-interval burst degrades measurably rather
/// than silently.
///
/// Shared between both ISAs (aarch64 parity, this task): the body has no
/// RISC-V content — `azos_net::net_poll`/`tcp_tick` and
/// `azos_sched::task_block` are already ISA-neutral (`crates/net/stack` has
/// no `target_arch` cfg anywhere in it). The periods below are converted at
/// the counter's own rate (`timebase::freq()`: `CNTFRQ_EL0` on aarch64, not
/// the board's Kconfig word for it).
///
/// Three modes, chosen once at task start from `net_queue::irq_driven()`
/// and `net_queue::is_ready()` (the NIC backend is selected once, by
/// `net_init()`, before this task is created):
/// In every mode the task sleeps until the nearest TCP deadline
/// (`tcp::next_deadline`: delayed ACK, RTO, SYN/FIN retry, persist,
/// TIME-WAIT, keep-alive) on the kernel's timer, and a deadline armed
/// elsewhere that falls earlier wakes it through [`net_timer_kick`]
/// (`tcp::poll_sleep_until`). On top of that:
/// - Poll mode (a NIC with no interrupt reaching this task): never longer
///   than `net_poll_interval`.
/// - IRQ mode (virtio-pci with MSI/MSI-X, the virtio-mmio line, Kconfig
///   `NET_RX_IRQ`, or the Intel e1000e with MSI): an RX interrupt wakes this task through [`net_msi_wake`];
///   with no TCP deadline it sleeps up to the self-heal ceiling.
/// - No NIC: as IRQ mode (a loopback connection to our own address still
///   has TCP deadlines). Measured, riscv64 `--features qemu`, -smp 1, no NIC,
///   30 s idle: 17 900 iterations (596/s) with the 1 ms timer, 0 without.
///   Timer interrupts did not move measurably (603/s -> 616/s): `rt-motor`
///   and `flight-ctrl` also sleep 1 ms, and the tick coalesces the three.
///   Today no boot creates the task without a NIC ([`start_net_poll`]); the
///   mode stays for a NIC that went away.
#[cfg(feature = "net")]
pub(crate) fn net_poll_task(_: usize) {
    kprintln!("[NET-POLL] Phase U1: dedicated network polling task started");
    #[cfg(feature = "nicq-cost-probe")]
    crate::smokes::nicq_cost_probe();

    // Requested poll period: 1 ms — **a floor, not a rate.**
    //
    // This used to say "Nominal poll period: 1 kHz", and the boot line above
    // says `100Hz`. Both cannot be true, and neither was: `wake_expired_timers`
    // runs ONLY from the scheduler timer ISR, which fires at `sched_hz`
    // (default 100, i.e. every 10 ms). A 1 ms deadline can therefore never be
    // honoured as such — it means "wake me at the first tick after 1 ms".
    //
    // **Measured**, `-smp 4` with a NIC, 12 000 iterations:
    // the work (`net_poll` + `tcp_tick`) costs **8 µs on average, 526 µs
    // worst, never above 5 ms**; the wait averages **3.2 ms** (~310 Hz — better
    // than the tick alone, because IRQ-driven wakes also fire) with a worst
    // case of **13 ms** (one tick period plus dispatch).
    //
    // Poll mode only (see above). The tickless timer now arms the nearest
    // sleep deadline, so the 1 ms floor is honoured more closely than the
    // paragraph above says: measured, riscv64 default features,
    // -smp 1, no NIC, 30 s: 20 040 iterations (~670/s). That boot had no
    // NIC, which no longer runs this timer at all (see the modes above).
    //
    // So the poller is NOT starved and this is NOT a missed deadline: the
    // number to compare against is `sched_hz`, not this constant. Raising the
    // real rate means raising `sched_hz` (config, 10..10_000) or waking this
    // task from the NIC IRQ instead of a timer — both design changes, neither
    // made here.
    // Kconfig `NET_POLL_PERIOD_US` (default 1000: the 1 ms above).
    let hz = azos_drv_sys::timebase::freq();
    let net_poll_interval: u64 = hz * azos_limits::NET_POLL_PERIOD_US / 1_000_000;
    // IRQ mode or no NIC, with no TCP deadline pending: nothing but an RX
    // MSI or a [`net_timer_kick`] can give this task work, so it sleeps
    // this long.
    // A self-heal bound, not a poll: 60 s, the same ceiling an idle
    // non-boot hart gets (`timebase::IDLE_HART_CEILING_US`).
    // Kconfig `NET_IRQ_IDLE_CEILING_MS` (default 60 000).
    let net_idle_ceiling_irq_mode: u64 = hz * azos_limits::NET_IRQ_IDLE_CEILING_MS / 1000;

    NET_POLL_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    // The wait hooks and the TCP timer kick are installed at boot
    // (`install_net_hooks`); this says the receive path has its consumer.
    azos_net::wait::note_poller_started();
    let irq_mode = azos_drv_net::net_queue::irq_driven();
    let no_nic = !azos_drv_net::net_queue::is_ready();
    // Arm the timer only while `tcp_tick` has a deadline: in IRQ mode an RX
    // MSI brings frames, and with no NIC no frame can arrive at all. The
    // gate canary `netpoll-idle-timer-canary` keeps the poll period anyway.
    let tick_on_demand = (irq_mode || no_nic) && !cfg!(feature = "netpoll-idle-timer-canary");
    if no_nic {
        kprintln!("[NET-POLL] no NIC ready: no poll timer, tcp_tick only while a connection needs it");
    }

    // One line the first time an RX MSI arrives after the scheduler
    // started — the runtime half of the IRQ path, which the pre-scheduler
    // DHCP smoke does not exercise. `dispatched` counts the MSIs whose ISR
    // wake took this task out of its timer sleep (`net_msi_wake`); `early`
    // says whether it then ran before that timer would have fired (it can
    // lose the CPU to other tasks for longer than that — informational).
    let mut rx_seen = azos_drv_net::net_queue::rx_irq_count();
    let mut announced = !azos_drv_net::net_queue::irq_driven();

    loop {
        // Running: TCP deadlines armed from here on are picked up by the
        // computation below, so they need no kick.
        azos_net::tcp::poll_running();
        let more = azos_net::net_poll();
        // AR: TCP tick — drive retransmissions, TIME-WAIT, keep-alive timers.
        // One TX batch: the retransmissions it sends share doorbells.
        let batch = azos_net::net_tx_batch_begin();
        azos_net::tcp::tcp_tick();
        // IPv6 address autoconfiguration: a Duplicate Address Detection wait
        // that ended (its deadline is in `tcp::next_deadline`).
        azos_net::ipv6::ipv6_tick();
        azos_net::net_tx_batch_end(batch);
        if more {
            // The pass stopped at NET_RX_DRAIN_PER_POLL with frames possibly still
            // queued. In IRQ mode RX interrupts are off while a drain is in
            // progress, so no interrupt would wake this task for them: run
            // another pass now, after letting this priority's peers run.
            NET_POLL_ITERS.fetch_add(1, Ordering::Relaxed);
            azos_sched::task_yield();
            continue;
        }
        // The next wake: the nearest TCP deadline (delayed ACK, RTO, SYN/FIN
        // retry, persist, TIME-WAIT, keep-alive — `tcp::next_deadline`), on
        // the kernel's timer, bounded by the poll period (polled NIC) or by
        // the self-heal ceiling (RX interrupt, or no NIC). TCP timing no
        // longer depends on this task's cadence: a 40 ms delayed ACK leaves
        // at 40 ms, not at the next 100 ms tick.
        let now = azos_drv_sys::timebase::now();
        let ceiling = now + if !tick_on_demand { net_poll_interval } else { net_idle_ceiling_irq_mode };
        let dl = match azos_net::tcp::next_deadline() {
            Some(d) => d.max(now + 1).min(ceiling),
            None => ceiling,
        };
        if !azos_net::tcp::poll_sleep_until(dl) {
            // A nearer deadline was armed meanwhile: run again.
            continue;
        }
        NET_POLL_ITERS.fetch_add(1, Ordering::Relaxed);
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
        if !announced {
            let rx = azos_drv_net::net_queue::rx_irq_count();
            if rx != rx_seen {
                announced = true;
                let early = azos_drv_sys::timebase::now() < dl;
                let dispatched = NET_MSI_WAKES[1].load(Ordering::Relaxed);
                let other = NET_MSI_WAKES[0].load(Ordering::Relaxed);
                // "RX MSI" on virtio-pci (a gate row reads that line), "RX
                // interrupt" on the virtio-mmio line (Kconfig NET_RX_IRQ).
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

/// Create the net-poll task (Kconfig NET), once, when a NIC is bound: by the
/// boot after `net_init` when it found one, and by the USB network function
/// when it comes up later (`boot::usb`). A boot with no NIC has none: no frame
/// can arrive, and a waiter on the stack is woken by the path that delivers
/// to it (`install_net_hooks`). The CPU is Kconfig TASK_NET_POLL_PLACE.
#[cfg(feature = "net")]
pub(crate) fn start_net_poll() {
    static STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if !azos_drv_net::net_queue::is_ready() || STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let cpu = crate::tasks::place::pin(crate::tasks::place::NET_POLL);
    azos_sched::task_create_affinity("net-poll", net_poll_task, 0,
        azos_sched::NET_POLL_PRIORITY, cpu);
    // Prints the BOUND, not an invented rate: this task's cadence is whatever
    // the scheduler tick grants it (see `NET_POLL_INTERVAL`).
    kprintln!("[SCHED] Created net-poll task (IO-wait, <= sched_hz={} Hz) [hart {}]",
              azos_drv_sys::timebase::sched_hz_get(), cpu);
}

/// TID of `net_poll_task`, published by the task itself (0 = not running).
static NET_POLL_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Interrupt path, every ISA: a PCI NIC took an MSI that
/// `virtio::net::msi_irq` or `net_queue::pci_msi_irq` (e1000e, igc) accepted. Wake `net_poll_task` out of its timer
/// sleep; if it is not asleep yet, the wake is stamped and its next
/// block returns at once, so an RX MSI landing while it drains is not lost.
/// Returns whether a task was dispatched.
pub(crate) fn net_msi_wake() -> bool {
    let tid = NET_POLL_TID.load(Ordering::Acquire);
    let woke = tid != 0 && azos_sched::scheduler::wake_task_by_tid(
        tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    NET_MSI_WAKES[woke as usize].fetch_add(1, Ordering::Relaxed);
    woke
}

/// Install the network's scheduler hooks (set-once, `.data.ro_after_init`):
/// boot, at the net-poll task's creation, before the seal.
///
/// tasks waiting on a network event (handshake, window, ARP reply, DNS
/// answer, accept) block until the receive path wakes them instead of
/// sleeping 1 ms and looking again, on every NIC mode: before the poller runs
/// nothing can deliver those events anyway. A TCP deadline armed outside the
/// poller (a `connect`, the first byte of a `send`, a held window update from
/// `recv`, a FIN from `close`, a segment delivered by loopback) earlier than
/// its wake kicks it (`tcp::poll_sleep_until`), on every NIC mode.
#[cfg(feature = "net")]
pub(crate) fn install_net_hooks() {
    azos_net::wait::set_hooks(<azos_sched::Current as azos_percpu::CurrentTask>::tid, net_wait_block, net_wait_wake);
    azos_net::tcp::set_timer_kick(net_timer_kick);
    // A NIC queue a ring-3 program took (`QUEUE_NICQ_ATTACH`): its frames go
    // to the program's ring, and the queue the link peer's route leaves by is
    // never handed over.
    azos_net::nic_queue::set_hooks(azos_syscall::nicq::rx_sink, azos_syscall::nicq::rx_end, link_peer);
    // Kconfig ESTOP_INGRESS_ETH / _UDP: the e-stop ingress's frames, below
    // ARP and IP or before the socket table, and its STATUS back out.
    #[cfg(any(feature = "estop-ingress-eth", feature = "estop-ingress-udp"))]
    azos_net::estop_tap::set_receivers(azos_safety_core::estop_in::eth_rx, azos_safety_core::estop_in::udp_rx);
    #[cfg(feature = "estop-ingress-eth")]
    azos_safety_core::estop_in::set_eth_tx(estop_eth_tx);
    #[cfg(feature = "estop-ingress-udp")]
    azos_safety_core::estop_in::set_udp_tx(estop_udp_tx);
}

/// The e-stop ingress's STATUS on Ethernet: to the last verified sender, else
/// the primary interface's broadcast.
#[cfg(feature = "estop-ingress-eth")]
fn estop_eth_tx(to: Option<(u8, [u8; 6])>, frame: &[u8]) -> bool {
    let (ifindex, mac) = to.unwrap_or((azos_net::ip::PRIMARY_IF, azos_net::ethernet::MAC_BROADCAST));
    azos_net::estop_tap::send_eth(ifindex, &mac, frame)
}

/// The e-stop ingress's STATUS by UDP: to the last verified sender, else the
/// broadcast address at the ingress port.
#[cfg(feature = "estop-ingress-udp")]
fn estop_udp_tx(to: Option<([u8; 4], u16)>, frame: &[u8]) -> bool {
    let port = azos_net::udp::ESTOP_INGRESS_PORT;
    let (ip, dst_port) = to.unwrap_or(([255; 4], port));
    azos_net::estop_tap::send_udp(port, &ip, dst_port, frame)
}

/// The node's link peer, for `azos_net::nic_queue`: the companion the behaviour
/// engine dials (CONFIG.INI `behavior_server_ip`/`_port`). The e-stop arrives
/// on that connection, so the interface its route leaves by is not given to
/// a ring-3 driver.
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

/// Registered with `tcp::set_timer_kick`: a TCP deadline earlier than this
/// task's wake was armed elsewhere. Same wake as [`net_msi_wake`] (stamped
/// if the task is not asleep yet, so a kick that lands between
/// `poll_sleep_until` and `task_block` is not lost), counted apart.
#[cfg(feature = "net")]
fn net_timer_kick() {
    let tid = NET_POLL_TID.load(Ordering::Acquire);
    let woke = tid != 0 && azos_sched::scheduler::wake_task_by_tid(
        tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    NET_TIMER_KICKS.fetch_add(woke as u32, Ordering::Relaxed);
}

/// A NIC with no interrupt (the USB network function, whose frames the `usb`
/// task reaps) has frames for the receive path: wake the poller, which sleeps
/// until a TCP deadline or its self-heal ceiling when the machine booted with
/// interrupt-driven NICs or with none. Same wake as [`net_msi_wake`], stamped if
/// the task is not asleep yet.
#[cfg(feature = "usb-net")]
pub(crate) fn net_rx_kick() {
    let tid = NET_POLL_TID.load(Ordering::Acquire);
    if tid != 0 {
        let _ = azos_sched::scheduler::wake_task_by_tid(
            tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    }
}

/// `azos_net::wait` block hook: sleep until `deadline` or a wake from the
/// receive path. `false` when the scheduler refused to block (K-C29: a
/// critical section is open), so the caller falls back to its own wait.
#[cfg(feature = "net")]
fn net_wait_block(deadline: u64) -> bool {
    azos_sched::task_block_killable(azos_sched::WaitReason::Timer(deadline))
        != azos_sched::BlockOutcome::Refused
}

/// `azos_net::wait` wake hook: the event a waiter registered for landed.
/// Same wake as [`net_msi_wake`]: stamped if the waiter has not blocked yet.
#[cfg(feature = "net")]
fn net_wait_wake(tid: u32) {
    let _ = azos_sched::scheduler::wake_task_by_tid(
        tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
}

/// [`net_timer_kick`] calls that dispatched the poller.
#[cfg(feature = "net")]
static NET_TIMER_KICKS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Iterations of `net_poll_task`'s loop (one per wake). Read over the GDB
/// stub to count the poller's wakes per second.
#[cfg(feature = "net")]
static NET_POLL_ITERS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// [`net_msi_wake`] outcomes: `[not dispatched (stamped, not blocked yet,
/// or no task), dispatched]`.
static NET_MSI_WAKES: [core::sync::atomic::AtomicU32; 2] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 2];
