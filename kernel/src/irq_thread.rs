// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel lines on kernel threads when Kconfig `IRQ_THREADED` is on: `irq-thread`, pinned to the boot CPU, for every line, and one more for
//! each class of device (disk, network, ...) an `[irq_thread.CLASS]` row of the signed topology names, on that row's CPU, priority and share.
//! Top half: mask the line, complete it, `irq_dispatch`. Nothing touches the device. Bottom half: the thread runs `kernel_line_bottom_half` and ACKs.
//! Out of budget, lines stay masked until replenishment (`irq_bind::irq_sc_throttle`), so a storm cannot take more than its thread's share.
//! The timer keeps its top half (re-arm, count, watchdog, timer wakes, vDSO): it has no line to thread.
//! A line whose edge the controller loses under a mask (x86_64's ISA lines) stays open while it is served (`lines::stays_open`). MSI cannot be masked and only wakes a task.
//! Until a thread runs, or if its reservation is refused, `deferred()` is false for its lines and they stay inline.
//! Beside real-time rows, Kconfig `IRQ_INLINE_REFUSES_RT` stops the machine on a refusal: admitted reservations would share the CPU with unbudgeted interrupt time.
//! Boot admission books each thread's share on its CPU before it places those rows, so the reservation does not lose to their order.

use core::sync::atomic::{fence, AtomicU32, AtomicU8, Ordering};

use azos_irq::{IrqChip as _, Share, CHIP};
use azos_irq::IrqHost as _;
use azos_topology::boot_admission::{self, InlineCause};
pub(crate) use azos_topology::IrqLineClass;

use crate::boot::irq_host::Host;

/// The ISA's entry defers lines to a thread (`ArchEntry::THREADS_KERNEL_LINES`). Boot admission books the shared thread's share only where a line will actually be threaded.
pub(crate) const THREADS_LINES: bool = Host::THREADS_KERNEL_LINES;

pub(crate) const ENABLED: bool = azos_limits::IRQ_THREADED && THREADS_LINES;

/// Lines of the build's interrupt controllers (Kconfig `IRQ_LINES_MAX`), one bit each in the maps.
const LINES: usize = azos_limits::IRQ_LINES_MAX;
const WORDS: usize = LINES.div_ceil(32);

/// The class of each line a driver registered ([`register`]), plus one; 0 for none.
static REGISTERED: [AtomicU8; LINES] = [const { AtomicU8::new(0) }; LINES];
/// The registered lines bound to their thread's port ([`deferred`]).
static BOUND: [AtomicU32; WORDS] = [const { AtomicU32::new(0) }; WORDS];

/// The registered lines a bind was begun for. A late [`register`] and the scan of a thread that starts can both find a line unbound, and a
/// second bind would forget the edge the first one had pending.
static CLAIMED: [AtomicU32; WORDS] = [const { AtomicU32::new(0) }; WORDS];

/// A thread: its TID and packed port reference, 0 before it runs, and its CPU.
struct Thread {
    tid: AtomicU32,
    port: AtomicU32,
    cpu: AtomicU32,
}

/// The shared thread, then one per `[irq_thread.CLASS]` row in the topology's order.
static THREADS: [Thread; azos_limits::IRQ_THREADS_MAX] =
    [const { Thread { tid: AtomicU32::new(0), port: AtomicU32::new(0), cpu: AtomicU32::new(0) } }; azos_limits::IRQ_THREADS_MAX];

/// The thread of each class, set by [`start`]: a topology applied later moves no line.
static THREAD_OF: [AtomicU8; IrqLineClass::ALL.len()] = [const { AtomicU8::new(0) }; IrqLineClass::ALL.len()];

/// The CPU the kernel's lines are enabled on before a thread takes them.
static BOOT_CPU: AtomicU32 = AtomicU32::new(0);

fn bit(map: &[AtomicU32; WORDS], line: u32) -> Option<(&AtomicU32, u32)> {
    map.get(line as usize / 32).map(|w| (w, 1u32 << (line % 32)))
}

/// Bound to its thread's port. The top half asks on every external interrupt: one load of one bitmap word.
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

/// The thread that serves `line`, if a driver registered it.
fn thread_of(line: u32) -> Option<&'static Thread> {
    let class = REGISTERED.get(line as usize)?.load(Ordering::Acquire).checked_sub(1)?;
    THREADS.get(THREAD_OF.get(class as usize)?.load(Ordering::Acquire) as usize)
}

/// A driver's line, by what its device is. Called where the line is enabled. Without `IRQ_THREADED`, a no-op.
pub(crate) fn register(line: u32, class: IrqLineClass) {
    if !ENABLED || crate::boot::line_handlers::never_defer(line) {
        return;
    }
    let Some(slot) = REGISTERED.get(line as usize) else { return };
    slot.store(class as u8 + 1, Ordering::Release);
    // Against the scan of a thread that starts now on another CPU: one of the two sees the other's store.
    fence(Ordering::SeqCst);
    // The thread is already running: bind the late line now, unless an earlier registration already did.
    if let Some(t) = thread_of(line).filter(|t| t.port.load(Ordering::Acquire) != 0) {
        bind(line, t, true);
    }
}

/// The line leaves its thread's maps and port, so the top half no longer defers it and a queued event finds no binding to ACK (nothing is unmasked for it).
/// Called where the line is given back, before the controller masks it on the CPU it was enabled on.
pub(crate) fn unregister(line: u32) {
    if !ENABLED {
        return;
    }
    let thread = thread_of(line);
    if let Some((w, m)) = bit(&BOUND, line) {
        w.fetch_and(!m, Ordering::AcqRel);
    }
    if let Some(slot) = REGISTERED.get(line as usize) {
        slot.store(0, Ordering::Release);
    }
    if let Some((t, tid)) = thread.map(|t| (t, t.tid.load(Ordering::Acquire))).filter(|&(_, tid)| tid != 0) {
        Host::unbind(line, tid);
        let (cpu, boot) = (t.cpu.load(Ordering::Relaxed), BOOT_CPU.load(Ordering::Relaxed));
        if cpu != boot {
            CHIP.move_kernel(line, cpu, boot);
        }
    }
    unclaim(line);
}

/// Whether the caller is the one that binds `line`.
fn claim(line: u32) -> bool {
    bit(&CLAIMED, line).is_some_and(|(w, m)| w.fetch_or(m, Ordering::AcqRel) & m == 0)
}

fn unclaim(line: u32) {
    if let Some((w, m)) = bit(&CLAIMED, line) {
        w.fetch_and(!m, Ordering::AcqRel);
    }
}

/// At the thread's start, or `late`. Once for a line, whoever comes first. The thread's SC is the line's budget, and its CPU the line's.
fn bind(line: u32, thread: &Thread, late: bool) {
    if !claim(line) {
        return;
    }
    let (tid, port, cpu, boot) = (
        thread.tid.load(Ordering::Acquire),
        thread.port.load(Ordering::Acquire),
        thread.cpu.load(Ordering::Relaxed),
        BOOT_CPU.load(Ordering::Relaxed),
    );
    match Host::bind(line, tid, port, cpu) {
        Ok(()) => {
            if let Some((w, m)) = bit(&BOUND, line) {
                w.fetch_or(m, Ordering::AcqRel);
            }
            if cpu != boot && !CHIP.move_kernel(line, boot, cpu) {
                azos_records::kwarn!("[IRQ] kernel line {} stays on CPU {}: its thread on CPU {} is woken from there", line, boot, cpu);
            }
        }
        Err(e) => {
            unclaim(line);
            azos_records::kwarn!("[IRQ] kernel line {} refused its bind: {:?}", line, e);
            inline(cpu, 1, if late { InlineCause::LateBind(line) } else { InlineCause::Bind(line) });
        }
    }
}

/// The CPU, priority and share of thread `n`: Kconfig's for the shared one, its row's for the others.
fn share_of(n: usize) -> Option<Share> {
    let Some(row) = n.checked_sub(1) else {
        let period = azos_limits::IRQ_THREAD_PERIOD_US as u64;
        return Some(Share {
            runtime_us: (period * azos_limits::IRQ_THREAD_BUDGET_PCT as u64 / 100).max(1),
            period_us: period,
            cpu: BOOT_CPU.load(Ordering::Relaxed) as usize,
            level: azos_limits::IRQ_THREAD_PRIORITY as u32,
        });
    };
    let r = azos_topology::get()?.irq_threads().get(row)?;
    Some(Share { runtime_us: u64::from(r.runtime_us), period_us: u64::from(r.period_us), cpu: usize::from(r.cpu), level: u32::from(r.priority) })
}

/// Once, from `kernel_main`, before the scheduler starts. Each thread admits its own reservation on first run.
/// A refusal leaves its lines inline. [`inline`] decides whether the boot goes on, and the thread exits.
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
    BOOT_CPU.store(cpu as u32, Ordering::Relaxed);
    if let Some(topo) = azos_topology::get() {
        for class in IrqLineClass::ALL {
            THREAD_OF[class as usize].store(topo.irq_thread_of(class) as u8, Ordering::Release);
        }
    }
    for n in 0..THREADS.len() {
        let Some(share) = share_of(n) else { break };
        if !Host::spawn_pinned("irq-thread", thread_main, n, share.cpu, share.level) {
            azos_records::kwarn!("[IRQ] no task slot for the irq-thread");
            inline(share.cpu as u32, registered(n), InlineCause::NoSpawn);
        }
    }
}

/// How many registered lines thread `n` is to serve.
fn registered(n: usize) -> u64 {
    lines_of(n).count() as u64
}

fn lines_of(n: usize) -> impl Iterator<Item = u32> {
    (0..LINES as u32).filter(move |&l| thread_of(l).is_some_and(|t| core::ptr::eq(t, &THREADS[n])))
}

/// Nanoseconds, the clock the port wait reads.
fn now_ns() -> u64 {
    azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::freq())
}

fn thread_main(n: usize) {
    let (thread, Some(share)) = (&THREADS[n], share_of(n)) else { Host::exit_task() };
    let cpu = share.cpu as u32;
    let tid = Host::current_tid();
    if let Err(e) = Host::reserve(share) {
        azos_records::kwarn!("[IRQ] irq-thread reservation refused ({})", e.name);
        inline(cpu, registered(n), InlineCause::Reservation(e.code));
        Host::exit_task();
    }
    let Some(port) = Host::create_port(tid) else {
        inline(cpu, registered(n), InlineCause::NoPort);
        Host::exit_task();
    };
    thread.cpu.store(cpu, Ordering::Relaxed);
    thread.tid.store(tid, Ordering::Release);
    thread.port.store(port, Ordering::Release);
    fence(Ordering::SeqCst);
    for line in lines_of(n) {
        bind(line, thread, false);
    }
    azos_records::kprintln!(
        "[IRQ] irq-thread up on CPU {}: budget {} % of {} us, priority {}",
        cpu, share.runtime_us * 100 / share.period_us, share.period_us, share.level
    );

    loop {
        let Some(line) = Host::wait_line(port, tid, now_ns) else { continue };
        Host::kernel_line_bottom_half(line);
        // Unmasks the line unless the thread's budget is spent, in which case the replenishment does.
        Host::ack_unmask(line, tid);
    }
}

/// Thread `n`'s task and CPU once it is up, and whether every kernel line registered with it is bound to its port. `None` past the threads this boot has.
#[cfg(feature = "ktest")]
pub(crate) fn status(n: usize) -> Option<(u32, u32, bool)> {
    let t = THREADS.get(n)?;
    let tid = t.tid.load(Ordering::Acquire);
    (tid != 0).then(|| (tid, t.cpu.load(Ordering::Relaxed), lines_of(n).all(deferred)))
}

/// The threads this boot is to have.
#[cfg(feature = "ktest")]
pub(crate) fn wanted() -> usize {
    (0..THREADS.len()).take_while(|&n| share_of(n).is_some()).count()
}
