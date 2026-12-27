// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each call selects a direct or endpoint [`azos_devif::BuzzerPlaced`] stub.
//! For an elastic kernel host, [`host_died`] flags a fault and [`run_work`]
//! attempts to route calls to the ring-3 host managed by the component manager.
//! [`Elastic`] uses the row's call budget and measured host costs to admit
//! promotion. While the kernel owns the PWM channel, ring-3 PWM writes are refused.
//! The placement lock is released before a call. The endpoint transport checks
//! whether the caller may block.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

use azos_devif::buzzer::ENDPOINT_NAME;
use azos_records::kprintln;
use azos_time::{freq, now};
use azos_sync::SpinLock;
use azos_topology::placement::{Decision, Elastic, Host, Policy, Receipt, BUZZER};

/// The kernel host task's name, and its supervisor entry's.
pub(crate) const HOST_NAME: &str = "buzzer";

/// Where the driver is, for the callers (lock-free).
const NOWHERE: u8 = 0;
const IN_KERNEL: u8 = 1;
const IN_RING3: u8 = 2;
/// A move is under way: callers wait, bounded, then use the host it moved to.
const MOVING: u8 = 3;

static HOST: AtomicU8 = AtomicU8::new(NOWHERE);
/// Calls between [`enter`] and [`leave`].
static INFLIGHT: AtomicU32 = AtomicU32::new(0);
/// The row's controller. `None` until [`init`], and when the topology has no `BUZZDRV.ELF` row.
static PLACEMENT: SpinLock<Option<Elastic>> = SpinLock::new(None);
/// A promotion the controller admitted, for the supervisor task to do.
static PROMOTE: SpinLock<Option<Receipt>> = SpinLock::new(None);
/// The kernel host died: the supervisor task asks the controller what to do.
static FAULTED: AtomicBool = AtomicBool::new(false);

/// How long a move waits for the calls in flight to finish.
const QUIESCE_MS: u64 = 2_000;
/// How long a move waits for the host it starts to be serving.
const START_WAIT_MS: u64 = 3_000;

fn ticks_per_ms() -> u64 {
    (freq() / 1000).max(1)
}

fn now_ns() -> u64 {
    azos_abi::time::ticks_to_ns(now(), freq())
}

fn sleep_ms(ms: u64) {
    let due = now() + ms * ticks_per_ms();
    azos_sched::task_block(azos_sched::WaitReason::Timer(due));
}

const fn code(h: Host) -> u8 {
    match h {
        Host::Kernel => IN_KERNEL,
        Host::Ring3 => IN_RING3,
    }
}

/// The placement the kernel host binds for. With no controller this is the default, and no host is started.
pub(crate) fn place() -> azos_topology::placement::PlaceSpec {
    PLACEMENT.lock().as_ref().map_or(azos_topology::placement::PlaceSpec::DEFAULT, |e| e.spec())
}

/// Called once from `kernel_main` after the topology and PWM controller are up,
/// before any caller and before ring-3 rows start. `None`: no `BUZZDRV.ELF` row, so no buzzer.
pub(crate) fn init() -> Option<Host> {
    let topo = azos_topology::get()?;
    let row = topo.tasks().iter().position(|t| t.name.as_bytes() == BUZZER.row)?;
    let spec = topo.tasks()[row].place;
    let mut e = Elastic::new(BUZZER.driver, row as u32, spec, Policy::from_limits());
    let kernel_ns = azos_devhost::buzzer_host::calibrate(8);
    e.set_kernel_cost(kernel_ns);
    *PLACEMENT.lock() = Some(e);
    HOST.store(code(spec.host), Ordering::Release);
    azos_drv_actuator::buzzer_channel::set_ring3_holds_channel(spec.host == Host::Ring3);
    kprintln!("[BUZZER] row {}: place = {}, stateless = {}, call budget {} us, kernel host measured {} ns",
              row, spec.host.as_str(), spec.stateless, spec.call_budget_us, kernel_ns);
    Some(spec.host)
}

/// Where the driver is running, for the smokes. `None` during a move or when there is no buzzer.
#[cfg(any(feature = "ring3-drv-smoke", feature = "drv-contain-smoke", feature = "supall-smoke", feature = "hung-smoke", feature = "restart-smoke"))]
pub(crate) fn host() -> Option<Host> {
    match HOST.load(Ordering::Acquire) {
        IN_KERNEL => Some(Host::Kernel),
        IN_RING3 => Some(Host::Ring3),
        _ => None,
    }
}

/// The task serving the buzzer: the kernel host task, or the owner of `endpoint.buzzer`.
#[cfg(any(feature = "ring3-drv-smoke", feature = "drv-contain-smoke", feature = "supall-smoke", feature = "hung-smoke", feature = "restart-smoke"))]
pub(crate) fn driver_tid() -> Option<u32> {
    match host()? {
        Host::Kernel => azos_devhost::buzzer_host::host_tid(),
        Host::Ring3 => ring3_host_tid(),
    }
}

// An image without the robot or driver smokes still places, restarts and moves the driver; the kernel never calls it.

#[cfg(any(feature = "use-robot", feature = "ring3-drv-smoke", feature = "drv-contain-smoke",
          feature = "supall-smoke", feature = "hung-smoke", feature = "restart-smoke",
          all(feature = "canary-runtime", feature = "driver-swap", feature = "board-io")))]
pub(crate) use callers::*;

#[cfg(any(feature = "use-robot", feature = "ring3-drv-smoke", feature = "drv-contain-smoke",
          feature = "supall-smoke", feature = "hung-smoke", feature = "restart-smoke",
          all(feature = "canary-runtime", feature = "driver-swap", feature = "board-io")))]
mod callers {
    use core::sync::atomic::Ordering;

    use azos_devif::buzzer::ENDPOINT_NAME;
    use azos_devif::{BuzzerCall, BuzzerClient, BuzzerDirect, BuzzerPlaced, IdlResult, Out};
    use azos_devhost::buzzer_host::KernelBuzzer;
    use azos_time::{freq, now};
    use azos_syscall::kcall::{self, KernelEndpoint};
    use azos_topology::placement::{Decision, Host};

    use super::{now_ns, sleep_ms, ticks_per_ms, HOST, INFLIGHT, IN_KERNEL, IN_RING3, MOVING, PLACEMENT, PROMOTE};

    /// How long a caller waits for a move before it gives up on the call.
    const MOVE_WAIT_MS: u64 = 500;

    type Stub = BuzzerPlaced<KernelBuzzer, KernelEndpoint>;

    /// The inflight increment and host load here, with a move's host store and
    /// inflight load, are a Dekker handshake: all four are `SeqCst`. Otherwise
    /// store buffering on x86, or a release/acquire reorder on riscv64, lets each side miss the other.
    fn enter() -> Option<Host> {
        let give_up = now() + MOVE_WAIT_MS * ticks_per_ms();
        loop {
            INFLIGHT.fetch_add(1, Ordering::SeqCst);
            match HOST.load(Ordering::SeqCst) {
                IN_KERNEL => return Some(Host::Kernel),
                IN_RING3 => return Some(Host::Ring3),
                MOVING if azos_sync::preempt::may_block() && now() < give_up => {
                    INFLIGHT.fetch_sub(1, Ordering::AcqRel);
                    sleep_ms(1);
                }
                _ => {
                    INFLIGHT.fetch_sub(1, Ordering::AcqRel);
                    return None;
                }
            }
        }
    }

    fn leave() {
        INFLIGHT.fetch_sub(1, Ordering::AcqRel);
    }

    /// `true` when the driver answered and served the op. A call that reached it is timed for the controller.
    fn call(f: impl FnOnce(&mut Stub) -> IdlResult<Out<()>>) -> bool {
        let Some(host) = enter() else { return false };
        let mut stub: Stub = match host {
            Host::Kernel => BuzzerPlaced::Direct(BuzzerDirect(KernelBuzzer)),
            Host::Ring3 => match kcall::endpoint_handle(ENDPOINT_NAME.as_bytes()) {
                Some(h) => BuzzerPlaced::Endpoint(BuzzerClient::new(KernelEndpoint(h))),
                None => {
                    leave();
                    return false;
                }
            },
        };
        let t0 = now();
        let r = f(&mut stub);
        let cost_ns = azos_abi::time::ticks_to_ns(now().saturating_sub(t0), freq());
        leave();
        if r.is_ok() {
            observe(host, cost_ns);
        }
        matches!(r, Ok(o) if o.is_ok())
    }

    /// Report one call's cost. The controller may ask for a move; the supervisor task does it.
    fn observe(host: Host, cost_ns: u64) {
        let d = {
            let mut g = PLACEMENT.lock();
            match g.as_mut() {
                // A call that began before a move and ended after it says nothing about the host after the move.
                Some(e) if e.host() == host => e.observe(cost_ns, now_ns()),
                _ => Decision::Stay,
            }
        };
        if let Decision::Move(r) = d {
            *PROMOTE.lock() = Some(r);
            crate::drv_supervisor::wake();
        }
    }

    /// Play `freq_hz` for `duration_ms`. Returns once the tone has started.
    #[cfg(any(feature = "ring3-drv-smoke", feature = "drv-contain-smoke"))]
    pub(crate) fn buzzer_tone(freq_hz: u16, duration_ms: u32) -> bool {
        call(|b| b.tone(freq_hz as u32, duration_ms))
    }

    /// Start a continuous tone; `0` stops.
    #[cfg(feature = "ring3-drv-smoke")]
    pub(crate) fn buzzer_on(freq_hz: u16) -> bool {
        call(|b| b.on(freq_hz as u32))
    }

    /// Stop whatever is playing.
    pub(crate) fn buzzer_off() -> bool {
        call(|b| b.off())
    }

    /// A 100 ms beep at `TONE_OK`.
    #[cfg(any(feature = "use-robot", feature = "drv-contain-smoke"))]
    pub(crate) fn buzzer_beep() -> bool {
        call(|b| b.beep())
    }

    /// Three 80 ms beeps at `TONE_ALERT`, 60 ms apart.
    #[cfg(feature = "use-robot")]
    pub(crate) fn buzzer_alert() -> bool {
        call(|b| b.alert())
    }
}

/// The kernel host's task ended. `true` when the row may move: leave it stopped and
/// wake the supervisor to apply the controller's decision. `false`: restart it where it is.
pub(crate) fn host_died() -> bool {
    let elastic = PLACEMENT.lock().as_ref().is_some_and(|e| e.is_elastic() && e.host() == Host::Kernel);
    if elastic {
        FAULTED.store(true, Ordering::Release);
    }
    elastic
}

/// Is there a move for the supervisor task to do?
pub(crate) fn work_pending() -> bool {
    FAULTED.load(Ordering::Acquire) || PROMOTE.lock().is_some()
}

/// Do the moves asked for (the supervisor task's duty).
pub(crate) fn run_work() {
    if FAULTED.swap(false, Ordering::AcqRel) {
        demote();
    }
    let asked = PROMOTE.lock().take();
    if let Some(r) = asked {
        promote(r);
    }
}

/// Wait for the calls in flight to end, at most `ms`. `true` when none is.
fn quiesce(ms: u64) -> bool {
    let end = now() + ms * ticks_per_ms();
    while INFLIGHT.load(Ordering::SeqCst) != 0 {
        if now() >= end {
            return false;
        }
        sleep_ms(1);
    }
    true
}

/// `true` once the kernel host has registered, or the ring-3 host owns its endpoint, within `ms`.
fn serving(host: Host, ms: u64) -> bool {
    let end = now() + ms * ticks_per_ms();
    loop {
        let up = match host {
            Host::Kernel => azos_devhost::buzzer_host::host_tid().is_some(),
            Host::Ring3 => ring3_host_tid().is_some(),
        };
        if up {
            return true;
        }
        if now() >= end {
            return false;
        }
        sleep_ms(5);
    }
}

fn demote() {
    let d = {
        let mut g = PLACEMENT.lock();
        g.as_mut().map(|e| e.fault(now_ns())).unwrap_or(Decision::Stay)
    };
    let Decision::Move(r) = d else { return };
    HOST.store(MOVING, Ordering::SeqCst);
    let _ = quiesce(QUIESCE_MS);
    // The host is gone: nothing it was playing is kept, and the kernel serves no call until a host registers again.
    azos_devhost::buzzer_host::host_gone();
    // The ring-3 host is the component manager's, up since boot. If it is not
    // serving (still starting, or the manager gave up), wait and do not start one.
    let up = serving(Host::Ring3, START_WAIT_MS);
    let mut g = PLACEMENT.lock();
    let Some(e) = g.as_mut() else { return };
    if !up {
        e.failed(r, now_ns());
        // No host runs: the calls answer "no driver".
        HOST.store(IN_KERNEL, Ordering::Release);
        azos_records::kerr!("[BUZZER] the kernel host faulted and BUZZDRV.ELF is not serving: \
                             the buzzer is down");
        return;
    }
    e.commit(r);
    azos_drv_actuator::buzzer_channel::set_ring3_holds_channel(true);
    HOST.store(IN_RING3, Ordering::Release);
    kprintln!("[BUZZER] placement: kernel -> ring 3 (fault), BUZZDRV.ELF tid={}", ring3_host_tid().unwrap_or(0));
}

/// The owner of `endpoint.buzzer`, the ring-3 host that is serving.
fn ring3_host_tid() -> Option<u32> {
    let r = azos_ipc::endpoint::endpoint_ref_by_name(ENDPOINT_NAME.as_bytes())?;
    azos_ipc::endpoint::endpoint_owner_ref(r).ok().filter(|&t| t != azos_ipc::endpoint::UNCLAIMED)
}

fn promote(r: Receipt) {
    let still = PLACEMENT.lock().as_ref().is_some_and(|e| e.host() == r.mv.from);
    if !still {
        return;
    }
    // Start the kernel host while ring 3 still serves; if it does not start, leave everything as it was.
    let Some(host_tid) = crate::drv_supervisor::start_kernel_host(HOST_NAME, crate::tasks::buzzer_host_task, azos_sched::DEFAULT_PRIORITY)
    else {
        fail_promotion(r, "the kernel host task could not be created");
        return;
    };
    if !serving(Host::Kernel, START_WAIT_MS) {
        let _ = azos_sched::supervisor::sup_retire(host_tid);
        azos_sched::scheduler::task_stop(host_tid, true, azos_abi::ushell::StopReason::SUPERVISOR);
        azos_devhost::buzzer_host::host_gone();
        fail_promotion(r, "the kernel host did not start");
        return;
    }
    HOST.store(MOVING, Ordering::SeqCst);
    // The channel is the kernel host's from here, so ring-3 writes are refused and
    // a tone it was stepping, or its standby start, cannot cut it. Do not call
    // that host: a late reply could block this task, which every supervised image shares.
    azos_drv_actuator::buzzer_channel::set_ring3_holds_channel(false);
    let _ = quiesce(QUIESCE_MS);
    // The ring-3 host stays up, idle: the component manager owns it, and a later
    // demotion routes there. Wait, bounded, until calls in service from any client finish.
    if let Some(old) = ring3_host_tid() {
        let end = now() + QUIESCE_MS * ticks_per_ms();
        while azos_ipc::endpoint::endpoint_handover_in_service(old) != 0 && now() < end {
            sleep_ms(1);
        }
    }
    let mut g = PLACEMENT.lock();
    let Some(e) = g.as_mut() else { return };
    e.commit(r);
    HOST.store(IN_KERNEL, Ordering::Release);
    kprintln!("[BUZZER] placement: ring 3 -> kernel (call cost {} ns over the {} ns budget)", r.measured_ns, r.limit_ns);
}

fn fail_promotion(r: Receipt, why: &str) {
    if let Some(e) = PLACEMENT.lock().as_mut() {
        e.failed(r, now_ns());
    }
    azos_records::kwarn!("[BUZZER] promotion to the kernel failed: {}; the driver stays in ring 3", why);
}
