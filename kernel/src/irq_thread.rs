// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel lines on one thread, `irq-thread`, pinned to the boot CPU, when Kconfig `IRQ_THREADED` is on.
//! Top half: mask the line, complete it, `irq_dispatch`. Nothing touches the device. Bottom half: the thread runs `kernel_line_bottom_half` and ACKs.
//! Out of budget, lines stay masked until replenishment (`irq_bind::irq_sc_throttle`), so a storm cannot take more than the thread's share (`IRQ_THREAD_BUDGET_PCT` of `IRQ_THREAD_PERIOD_US`).
//! The timer keeps its top half (re-arm, count, watchdog, timer wakes, vDSO): it has no line to thread.
//! Level and edge lines of riscv64's PLIC/APLIC and aarch64's GIC latch an edge that arrives while masked. x86_64's IOAPIC does not (a masked edge is lost), so none of its kernel lines is threaded. MSI cannot be masked and only wakes a task.
//! Until the thread runs, or if its reservation is refused, `deferred()` is false and every line stays inline.
//! Beside real-time rows, Kconfig `IRQ_INLINE_REFUSES_RT` stops the machine on a refusal: admitted reservations would share the CPU with unbudgeted interrupt time.
//! Boot admission books the thread's share on the boot CPU before it places those rows, so the reservation does not lose to their order.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_irq::Share;
use azos_irq::IrqHost as _;
use azos_topology::boot_admission::{self, InlineCause};

use crate::boot::irq_host::Host;

/// The ISA's chip latches an edge that arrives while a line is masked (`ArchEntry::THREADS_KERNEL_LINES`). Boot admission books the thread's share only where a line will actually be threaded.
pub(crate) const THREADS_LINES: bool = Host::THREADS_KERNEL_LINES;

pub(crate) const ENABLED: bool = azos_limits::IRQ_THREADED && THREADS_LINES;

/// One bit per line, up to the interrupt controllers' ceiling.
const WORDS: usize = 256 / 32;

/// Lines a driver registered ([`register`]), and the subset bound to the thread's port ([`deferred`]).
static REGISTERED: [AtomicU32; WORDS] = [const { AtomicU32::new(0) }; WORDS];
static BOUND: [AtomicU32; WORDS] = [const { AtomicU32::new(0) }; WORDS];

/// TID and packed port reference. `0` before the thread runs.
static THREAD_TID: AtomicU32 = AtomicU32::new(0);
static PORT: AtomicU32 = AtomicU32::new(0);
static CPU: AtomicU32 = AtomicU32::new(0);

fn bit(map: &[AtomicU32; WORDS], line: u32) -> Option<(&AtomicU32, u32)> {
    map.get(line as usize / 32).map(|w| (w, 1u32 << (line % 32)))
}

/// Bound to the thread's port. The top half asks on every external interrupt: one load of one bitmap word.
#[inline]
pub(crate) fn deferred(line: u32) -> bool {
    ENABLED && bit(&BOUND, line).is_some_and(|(w, m)| w.load(Ordering::Acquire) & m != 0)
}

/// The kernel's lines stay in the interrupt handler for `cause`: the `irq-inline` record, and the machine stopped when it refused the boot.
fn inline(cpu: u32, lines: u64, cause: InlineCause) {
    let rt_rows = azos_topology::get().map_or(0, boot_admission::rt_rows);
    if boot_admission::irq_inline(cpu, lines, cause, rt_rows, azos_limits::IRQ_INLINE_REFUSES_RT) {
        crate::panic::halt_begin();
        azos_records::kerr!(
            "[IRQ] the kernel's lines would run unbudgeted beside {} real-time row(s) (irq-inline cause {:#x}): boot refused — halting",
            rt_rows, cause.code()
        );
        crate::panic::halt_report();
        loop {
            Host::wait_for_interrupt();
        }
    }
    // A fact of the ISA, not a fault: its record is enough.
    if cause != InlineCause::NoThread {
        azos_records::kwarn!("[IRQ] the kernel's lines stay in the interrupt handler (irq-inline cause {:#x})", cause.code());
    }
}

/// The console UART or a virtio device. Called where the line is enabled. Without `IRQ_THREADED`, a no-op.
pub(crate) fn register(line: u32) {
    if !ENABLED {
        return;
    }
    if let Some((w, m)) = bit(&REGISTERED, line) {
        w.fetch_or(m, Ordering::AcqRel);
    }
    // The thread is already running: bind the late line now, unless an earlier registration already did.
    if PORT.load(Ordering::Acquire) != 0 && !deferred(line) {
        bind(line, true);
    }
}

/// The line leaves the thread's maps and its port, so the top half no longer defers it and a queued event finds no binding to ACK (nothing is unmasked for it).
/// Called where the line is given back, before the controller masks it.
pub(crate) fn unregister(line: u32) {
    if !ENABLED {
        return;
    }
    for map in [&BOUND, &REGISTERED] {
        if let Some((w, m)) = bit(map, line) {
            w.fetch_and(!m, Ordering::AcqRel);
        }
    }
    let tid = THREAD_TID.load(Ordering::Acquire);
    if tid != 0 {
        Host::unbind(line, tid);
    }
}

/// At the thread's start, or `late`. The thread's SC is the line's budget.
fn bind(line: u32, late: bool) {
    let (tid, port, cpu) = (
        THREAD_TID.load(Ordering::Acquire),
        PORT.load(Ordering::Acquire),
        CPU.load(Ordering::Relaxed),
    );
    match Host::bind(line, tid, port, cpu) {
        Ok(()) => {
            if let Some((w, m)) = bit(&BOUND, line) {
                w.fetch_or(m, Ordering::AcqRel);
            }
        }
        Err(e) => {
            azos_records::kwarn!("[IRQ] kernel line {} refused its bind: {:?}", line, e);
            inline(cpu, 1, if late { InlineCause::LateBind(line) } else { InlineCause::Bind(line) });
        }
    }
}

/// Once, from `kernel_main`, before the scheduler starts. The thread admits its own reservation on first run.
/// A refusal leaves every line inline. [`inline`] decides whether the boot goes on, and the thread exits.
pub(crate) fn start(cpu: usize) {
    if azos_limits::IRQ_THREADED && !THREADS_LINES {
        inline(cpu as u32, 0, InlineCause::NoThread);
    }
    if !ENABLED {
        return;
    }
    if canary!("irq-thread-skip") {
        return;
    }
    if !Host::spawn_pinned("irq-thread", thread_main, cpu, azos_limits::IRQ_THREAD_PRIORITY as u32) {
        azos_records::kwarn!("[IRQ] no task slot for the irq-thread");
        inline(cpu as u32, registered(), InlineCause::NoSpawn);
    }
}

fn registered() -> u64 {
    REGISTERED.iter().map(|w| u64::from(w.load(Ordering::Acquire).count_ones())).sum()
}

/// Nanoseconds, the clock the port wait reads.
fn now_ns() -> u64 {
    azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::freq())
}

fn thread_main(cpu: usize) {
    let prio = azos_limits::IRQ_THREAD_PRIORITY as u32;
    let period = azos_limits::IRQ_THREAD_PERIOD_US as u64;
    let share = Share {
        runtime_us: (period * azos_limits::IRQ_THREAD_BUDGET_PCT as u64 / 100).max(1),
        period_us: period,
        cpu,
        level: prio,
    };
    let tid = Host::current_tid();
    if let Err(e) = Host::reserve(share) {
        azos_records::kwarn!("[IRQ] irq-thread reservation refused ({})", e.name);
        inline(cpu as u32, registered(), InlineCause::Reservation(e.code));
        Host::exit_task();
    }
    let Some(port) = Host::create_port(tid) else {
        inline(cpu as u32, registered(), InlineCause::NoPort);
        Host::exit_task();
    };
    CPU.store(cpu as u32, Ordering::Relaxed);
    THREAD_TID.store(tid, Ordering::Release);
    PORT.store(port, Ordering::Release);
    for (i, w) in REGISTERED.iter().enumerate() {
        let bits = w.load(Ordering::Acquire);
        for b in 0..32 {
            if bits & (1 << b) != 0 {
                bind((i * 32 + b) as u32, false);
            }
        }
    }
    azos_records::kprintln!(
        "[IRQ] irq-thread up on CPU {}: budget {} % of {} us, priority {}",
        cpu, azos_limits::IRQ_THREAD_BUDGET_PCT, azos_limits::IRQ_THREAD_PERIOD_US, azos_limits::IRQ_THREAD_PRIORITY
    );

    loop {
        let Some(line) = Host::wait_line(port, tid, now_ns) else { continue };
        Host::kernel_line_bottom_half(line);
        // Unmasks the line unless the thread's budget is spent, in which case the replenishment does.
        Host::ack_unmask(line, tid);
    }
}

/// The thread's task and CPU once it is up, and whether every registered kernel line is bound to its port.
#[cfg(feature = "ktest")]
pub(crate) fn status() -> Option<(u32, u32, bool)> {
    let tid = THREAD_TID.load(Ordering::Acquire);
    let bound = REGISTERED.iter().zip(&BOUND).all(|(r, b)| r.load(Ordering::Acquire) & !b.load(Ordering::Acquire) == 0);
    (tid != 0).then(|| (tid, CPU.load(Ordering::Relaxed), bound))
}
