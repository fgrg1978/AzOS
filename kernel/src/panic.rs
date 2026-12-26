// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Panic handler for the kernel.
///
/// SAFETY FIRST: stop actuators (motors + ESCs) before printing and halting. A robot must never continue moving.
///
/// `uart::puts` takes no software lock, only a busy-wait on the transmitter-ready bit. The actuator stops bypass the `MOTORS`/`GPIO`/`PWM` spinlocks and the UART lock, so nothing before the first `uart::puts` can spin on a lock held by another hart. Torn actuator state is the trade-off.
///
/// Containment inputs are captured with interrupts still as the panic found them, then `panic_policy::decide`. Under `PANIC_POLICY_CONTAIN` a passing non-safety kernel task is parked by [`contain`] and nothing global happens. Every other panic resets, and the verdict is printed first.
use core::panic::PanicInfo;
use azos_arch::Cpu as _;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use azos_common::panic_policy::{self, Culprit, PanicContext, Policy, Verdict};

/// Maximum crash log entry size, in bytes.
const CRASH_ENTRY_MAX: usize = 512;
const TRACE_DUMP_EVENTS: usize = 16;

/// Kconfig `PANIC_POLICY`. The branch this build did not choose is compiled out.
const POLICY: Policy = if azos_limits::PANIC_POLICY_CONTAIN {
    Policy::Contain
} else {
    Policy::Reset
};

/// Per hart: TID plus one while that task is handled, [`ENTERING`] before the task is read (and in [`halt_begin`]), 0 outside. Cleared only by [`contain`]. The reset path never returns.
/// The TID, not a flag, catches a contained task that migrated and panicked again.
static IN_PANIC: [AtomicU32; azos_sched::MAX_CPUS] =
    [const { AtomicU32::new(0) }; azos_sched::MAX_CPUS];

/// [`IN_PANIC`] of a hart in the handler that has not read the running task.
const ENTERING: u32 = u32::MAX;

/// Per-hart: inside [`nested`]. A panic there parks the hart at once.
static NESTED: [AtomicBool; azos_sched::MAX_CPUS] =
    [const { AtomicBool::new(false) }; azos_sched::MAX_CPUS];

/// Mark pool slot `idx` (as `task_create*` returns it) a safety task: a panic in it is never contained. Printed either way. A refusal leaves that task containable.
/// The lines must not contain the word "panic" in any case: gate rows fail a boot whose log matches `panic` case-insensitively, and these print on every robot boot.
pub fn register_safety_task(idx: usize, name: &str) {
    use azos_records::kprintln;
    match azos_sched::tid_for_idx(idx) {
        Some(tid) if panic_policy::register_safety_task(tid) => {
            kprintln!("[SAFETY] {} (tid {}) is a safety task: a fault in it is never contained",
                name, tid);
        }
        _ => azos_records::kwarn!("[SAFETY] {} NOT registered as a safety task (slot {})", name, idx),
    }
}

/// Mark this hart inside the handler and return the mark it held. One atomic swap, so nothing before it can panic again.
/// [`ENTERING`] is a panic before the task was read, a `[FATAL]` halt's report, or a hart past the table. TID plus one is a panic inside this task's own handler. Another task's mark is a task in [`contain`] that moved harts.
#[inline(always)]
fn enter(hart: usize) -> u32 {
    IN_PANIC.get(hart).map_or(ENTERING, |f| f.swap(ENTERING, Ordering::AcqRel))
}

/// Store the running task's TID in this hart's mark. True when another hart is handling a panic of the same task: it migrated inside [`contain`] and panicked again.
fn mark(hart: usize, tid: u32) -> bool {
    let mark = tid.wrapping_add(1);
    if let Some(f) = IN_PANIC.get(hart) {
        f.store(mark, Ordering::Release);
    }
    tid != 0
        && IN_PANIC.iter().enumerate()
            .any(|(h, o)| h != hart && o.load(Ordering::Acquire) == mark)
}

/// What the containment predicate reads, captured before anything masks interrupts or takes a lock.
fn capture(hart: usize, tid: u32) -> PanicContext {
    let culprit = if tid == 0 {
        Culprit::NoTask
    } else if azos_sched::current_task_name() == "idle" {
        Culprit::Idle
    } else if azos_sched::current_user_pt() != 0 {
        Culprit::User
    } else if panic_policy::is_safety_task(tid) {
        Culprit::Safety
    } else {
        Culprit::Kernel
    };
    PanicContext {
        in_isr: azos_sync::isr_depth::in_isr(hart),
        preempt_depth: azos_sync::preempt::depth(),
        irqs_were_enabled: azos_sync::preempt::irqs_enabled(),
        // Locks nobody else would release: held `Mutex`es, FAT-sector claims (not a mutex, same rule), and claims held across device waits (flight-recorder flush, exec bounce buffer, file-descriptor I/O).
        mutex_held: azos_sync::held::held_by(tid)
            .saturating_add(azos_fs::fs_claims_held_by(tid))
            .saturating_add(azos_sync::claim::held_by(tid)),
        already_panicked: azos_common::is_panicked(),
        culprit,
    }
}

/// UART by the lock-free path, and the framebuffer panic screen when `FB_PANIC_SCREEN` is on.
#[inline]
fn out(s: &str) {
    azos_console::uart::puts(s);
    #[cfg(feature = "fb-panic-screen")]
    azos_fb::panic::puts(s);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // Before anything else, the task lookup included. Whatever below panicked would panic again on a second pass.
    let hart = azos_arch::ARCH.hart_id();
    let held = enter(hart);
    if held == ENTERING && !canary!("panic-nested-report") {
        nested(info, hart);
    }
    let tid = azos_sched::current_task_tid();
    if (held == tid.wrapping_add(1) || mark(hart, tid)) && !canary!("panic-nested-report") {
        nested(info, hart);
    }

    let verdict = panic_policy::decide(POLICY, &capture(hart, tid));
    let reason = match verdict {
        Verdict::Contain => contain(info, hart, tid),
        Verdict::Reset(reason) => reason,
    };

    freeze();
    claim_console();

    // Before the first byte of the report: another CPU printing meanwhile spliced it byte by byte (`[AHR!S] Reference!! K pressure: 100586
    // PaERNEL PANIC`, gate row `rt: RT block I/O panics, canary (arm)`).
    let stop = quiesce(hart);

    // Stop deferring kernel output to a ring-3 console owner (one lock-free store), so the trace dump still reaches the wire if that owner never runs.
    // The TX ring goes out first, a parked CPU's partial line included. The leading newline ends that line.
    azos_console::uart::console_enter_bypass();
    out("\n!!! KERNEL PANIC !!!\n");
    out(match POLICY {
        Policy::Contain => "[PANIC] policy=contain verdict=reset reason=",
        Policy::Reset => "[PANIC] policy=reset verdict=reset reason=",
    });
    out(reason.as_str());
    out("\n");

    if let Some(location) = info.location() {
        out("  at ");
        out(location.file());
        out(":");
        let mut buf = [0u8; 10];
        out(fmt_u32(location.line(), &mut buf));
        out("\n");
    }

    out("  ");
    out(azos_recovery::panicmsg::reset_line(&info.message()));
    out("\n");
    let mut detail = [0u8; 128];
    let n = azos_recovery::panicmsg::OVERFLOW.line(hart, &mut detail);
    if let Ok(line) = core::str::from_utf8(&detail[..n]) {
        if !line.is_empty() {
            out("  ");
            out(line);
            out("\n");
        }
    }

    // A panic inside a `ktest!` test is that test's `not ok`. The run ends here. The kernel does not unwind.
    #[cfg(feature = "ktest")]
    crate::ktest::on_panic(info);

    let task_name = azos_sched::current_task_name();
    out("  hart=");
    let mut buf = [0u8; 20];
    out(fmt_usize(hart, &mut buf));
    out(" task=");
    out(task_name);
    out("\n");
    // After the hart/task line: rows read a fixed window below the banner.
    if let Some(stop) = stop {
        stop.report();
    }
    let mut taint = [0u8; 64];
    let n = azos_recovery::taint::pmm_bad_free(&mut taint, refused_frees());
    if let Ok(field) = core::str::from_utf8(&taint[..n]) {
        if !field.is_empty() {
            out(" ");
            out(field);
            out("\n");
        }
    }
    // `canary=panic-nested`: a panic here, inside the report.
    #[cfg(feature = "panic-splice-smoke")]
    crate::smokes::panic_splice_smoke::panic_in_report();

    // Lock-free RAM record before anything below that takes a lock. A panic inside the filesystem still reaches the next boot, which copies it into /fat/CRASH.LOG.
    {
        // SAFETY: Only the console owner reaches this block. Recursion takes nested().
        let buf = unsafe { &mut *(&raw mut CRASH_BUF) };
        let n = build_entry(buf, info, hart, task_name, false);
        ENTRY_LEN.store(n, Ordering::Relaxed);
    }
    let in_pstore = crate::pstore::panic_record(entry());

    count_crash();

    // Call chain when `PROFILER` is on, on the raw console like the lines above.
    crate::prof::backtrace();

    // Release the console before the crash log. That write blocks on FAT32/VFS locks a CPU that did not park may hold while it waits for the console. What follows is best-effort.
    azos_console::uart::console_release_panic_owner();

    #[cfg(feature = "panic-splice-smoke")]
    crate::smokes::panic_splice_smoke::line_after_claim();

    write_crash_log(in_pstore);

    // Skip the trace dump when the UART lock is busy, so a hart holding it cannot wedge the handler.
    let uart_free_for_trace = azos_console::uart::flush_deferred_if_free();
    if uart_free_for_trace {
        azos_ipc::trace::trace_dump(TRACE_DUMP_EVENTS);
    } else {
        azos_console::uart::puts("[PANIC] UART lock busy — skipping trace dump\n");
    }

    let delay_ms = azos_config::CFG_PANIC_REBOOT_DELAY_MS.load(Ordering::Relaxed);
    if delay_ms > 0 {
        azos_console::uart::puts("[PANIC] Rebooting in ");
        let mut dbuf = [0u8; 10];
        azos_console::uart::puts(fmt_u32(delay_ms, &mut dbuf));
        azos_console::uart::puts(" ms...\n");
    }
    finish(delay_ms)
}

/// Reboot after `delay_ms` (`CFG_PANIC_REBOOT_DELAY_MS`, runtime config `panic_reboot_ms`), or halt this hart when it is 0.
fn finish(delay_ms: u32) -> ! {
    if delay_ms > 0 {
        // Busy-wait delay (no scheduler available during panic)
        let start = azos_time::now();
        let ticks_per_ms = azos_time::freq() / 1000;
        let wait_ticks = delay_ms as u64 * ticks_per_ms;
        while azos_time::now().wrapping_sub(start) < wait_ticks {
            core::hint::spin_loop();
        }

        // `ARCH.reboot()` is the call that exists on every ISA. `azos_arch::firmware::reboot()` is the raw riscv64 SBI call and is absent elsewhere. aarch64 uses PSCI `SYSTEM_RESET`.
        use azos_arch::Boot;
        azos_arch::ARCH.reboot();
    }

    loop {
        azos_arch::ARCH.wait_for_interrupt();
    }
}

/// This boot is in the crash counter: a halt after a panic is the same crash.
static COUNTED: AtomicBool = AtomicBool::new(false);

/// Raise the crash counter once per boot and print it.
fn count_crash() {
    if COUNTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let crashes = azos_wdt::crash_counter_increment();
    azos_console::uart::puts("[PANIC] Crash counter = ");
    let mut cbuf = [0u8; 10];
    azos_console::uart::puts(fmt_u32(crashes, &mut cbuf));
    if azos_wdt::crash_counter_is_boot_loop() {
        azos_console::uart::puts(" [BOOT LOOP DETECTED — safe mode on next boot]\n");
    } else {
        azos_console::uart::puts("\n");
    }
}

/// Right after [`freeze`], on every path that prints a report and not behind `PANIC_QUIESCE`: from here any other CPU's UART write waits until the report is out, which also covers a CPU that masked interrupts and never parks. A CPU that finds the console claimed is a second report racing the first and parks.
fn claim_console() {
    if !canary!("panic-quiesce-skip") && !azos_console::uart::console_claim_for_panic() {
        azos_actuation::watchdog::halt_if_panicked();
    }
}

/// Mask interrupts so a tick cannot re-enter the scheduler, publish the panic flag so other harts halt on their next tick and nothing re-commands the actuators, then stop them. The interrupt token is dropped. Nothing here returns to restore it.
/// Stops go through the lock-free hooks registered at boot (robot: motors 0 and 1, then the ESC), not `motor_stop`/`esc_disarm`. Those take the `MOTORS`/`GPIO`/`PWM` and UART spinlocks and would wedge this call before any UART output.
fn freeze() {
    let _ = {
        use azos_arch::Interrupts;
        azos_arch::ARCH.disable_all()
    };
    azos_common::set_panicked();
    azos_actuation::gate::run_panic_stops();
}

/// A panic in this handler or in a `[FATAL]` report. [`freeze`] again (idempotent), one lock-free line with no allocation, lock, or formatting, then [`finish`]. Running the report again stacked a handler on the same fault, with nothing to stop it short of the stack's end.
/// No quiesce, crash record, crash counter, crash log, or trace dump. A panic in here parks the hart, so a panic costs at most two handler entries past the first.
#[cold]
#[inline(never)]
fn nested(info: &PanicInfo, hart: usize) -> ! {
    // A hart past the table shares the last slot. That slot only parks a third panic, on whichever hart.
    if NESTED[hart.min(NESTED.len() - 1)].swap(true, Ordering::AcqRel) {
        let _ = {
            use azos_arch::Interrupts;
            azos_arch::ARCH.disable_all()
        };
        loop {
            azos_arch::ARCH.wait_for_interrupt();
        }
    }
    freeze();
    let delay_ms = azos_config::CFG_PANIC_REBOOT_DELAY_MS.load(Ordering::Relaxed);
    let mut buf = [0u8; 10];
    azos_console::uart::puts("\n[PANIC] panic inside the panic handler");
    if let Some(loc) = info.location() {
        azos_console::uart::puts(" at ");
        azos_console::uart::puts(loc.file());
        azos_console::uart::puts(":");
        azos_console::uart::puts(fmt_u32(loc.line(), &mut buf));
    }
    if delay_ms > 0 {
        azos_console::uart::puts(": no second report; rebooting in ");
        azos_console::uart::puts(fmt_u32(delay_ms, &mut buf));
        azos_console::uart::puts(" ms\n");
    } else {
        azos_console::uart::puts(": no second report; halted\n");
    }
    finish(delay_ms)
}

/// Reset-path steps before a `[FATAL]` or unhandled-trap halt prints, in order: mask interrupts, raise the panic flag (what parks a CPU on the stop IPI or its next tick), stop actuators, [`claim_console`], [`quiesce`] (`PANIC_QUIESCE`), bypass a ring-3 owner. Without that, these paths only took the bypass and another CPU's lines spliced the report. The caller prints, then [`halt_report`], then halts.
/// Out of line, not `#[cold]`, no return value: some callers are inlined into a trap entry every syscall takes, and a cold callee reshapes that hot path. What it stopped waits in [`HALT_STOP`]. Marks [`IN_PANIC`], so a panic in the report takes [`nested`].
#[inline(never)]
pub(crate) fn halt_begin() {
    let hart = azos_arch::ARCH.hart_id();
    if let Some(f) = IN_PANIC.get(hart) {
        f.store(ENTERING, Ordering::Release);
    }
    freeze();
    claim_console();
    if let Some(stop) = quiesce(hart) {
        HALT_STOP[0].store(stop.want, Ordering::Relaxed);
        HALT_STOP[1].store(stop.parked, Ordering::Relaxed);
        HALT_STOP[2].store(1, Ordering::Release);
    }
    azos_console::uart::console_bypass_for_halt();
    // A fresh line: a parked CPU may have left a partial one on the wire.
    azos_console::uart::puts("\n");
    halt_record(hart);
}

/// A halt's line in the RAM record, for the next boot's `/fat/CRASH.LOG`. Before the report, so a fault inside the report still leaves it.
/// Its own buffer: after a panic released the console, [`CRASH_BUF`] may still be on its way to the file.
#[inline(never)]
fn halt_record(hart: usize) {
    if canary!("halt-record-skip") {
        return;
    }
    let mut buf = [0u8; CRASH_ENTRY_MAX];
    let n = azos_recovery::panicmsg::halt_entry(&mut buf, azos_time::now(), hart, azos_sched::current_task_name(), refused_frees());
    crate::pstore::panic_record(&buf[..n]);
}

/// [`halt_begin`]'s [`Stopped`]: `want`, `parked`, and 1 once set. Only the CPU that owns the console writes it. Every other halting CPU parks.
static HALT_STOP: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// `[PANIC] other CPUs parked: <n>/<m>` after a halt's report, the same line as a panic report, so one reader serves both, and none when quiesce was off. Then the crash counter.
#[inline(never)]
pub(crate) fn halt_report() {
    // The call chain of the fatal trap (Kconfig `PROFILER`; nothing otherwise).
    crate::prof::backtrace();
    if HALT_STOP[2].load(Ordering::Acquire) == 1 {
        Stopped {
            want: HALT_STOP[0].load(Ordering::Relaxed),
            parked: HALT_STOP[1].load(Ordering::Relaxed),
        }
        .report();
    }
    // Last: a reader of the log takes this line for the end of a report.
    count_crash();
}

/// Other online CPUs [`quiesce`] asked to stop, and which parked within `PANIC_STOP_WAIT_US`. Bit = CPU id.
struct Stopped {
    want: u64,
    parked: u64,
}

impl Stopped {
    fn report(&self) {
        let mut nbuf = [0u8; 10];
        let mut buf = [0u8; 20];
        azos_console::uart::puts("[PANIC] other CPUs parked: ");
        azos_console::uart::puts(fmt_u32((self.parked & self.want).count_ones(), &mut nbuf));
        azos_console::uart::puts("/");
        azos_console::uart::puts(fmt_u32(self.want.count_ones(), &mut nbuf));
        let late = self.want & !self.parked;
        if late != 0 {
            azos_console::uart::puts(" (not parked: cpu");
            for cpu in 0..64 {
                if late & (1 << cpu) != 0 {
                    azos_console::uart::puts(" ");
                    azos_console::uart::puts(fmt_usize(cpu, &mut buf));
                }
            }
            azos_console::uart::puts("; their console writes wait for this report)");
        }
        azos_console::uart::puts("\n");
    }
}

/// `PANIC_QUIESCE`, before the reset path prints. The console claim comes first and does not depend on it: any other CPU's UART write waits until the report is out, and a CPU that finds the console claimed is a second panic racing the first, so it parks.
/// Doorbell-IPI every other online CPU. Its handler parks once the panic flag is set, as the next tick would, only up to a tick (or a tickless sleep) later, still printing until then. Wait at most `PANIC_STOP_WAIT_US`. A CPU masked the whole wait is reported by id. Its writes still wait behind the claim.
/// Returns `None` when the build or a canary turned it off. Prints nothing: the report comes after the banner ([`Stopped::report`]).
fn quiesce(hart: usize) -> Option<Stopped> {
    if !azos_limits::PANIC_QUIESCE || canary!("panic-quiesce-skip") {
        return None;
    }
    let online = azos_sched::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire)
        .clamp(1, azos_sched::MAX_CPUS).min(64);
    let mut want = 0u64;
    for cpu in 0..online {
        if cpu != hart {
            want |= 1 << cpu;
        }
    }
    if canary!("panic-stop-skip") {
        return Some(Stopped { want, parked: azos_common::parked_mask() });
    }
    for cpu in 0..online {
        if want & (1 << cpu) != 0 {
            use azos_arch::Interrupts;
            azos_arch::ARCH.send_ipi(cpu);
        }
    }
    let per_us = (azos_time::freq() / 1_000_000).max(1);
    let budget = azos_limits::PANIC_STOP_WAIT_US as u64 * per_us;
    let t0 = azos_time::now();
    loop {
        let parked = azos_common::parked_mask();
        if parked & want == want || azos_time::now().wrapping_sub(t0) >= budget {
            return Some(Stopped { want, parked });
        }
        core::hint::spin_loop();
    }
}

/// Park the culprit and keep the machine running, in its own task context. The predicate proved it holds no `SpinLock` or `Mutex`, with interrupts on and outside any interrupt handler, so this may print through the ordinary console and block on the filesystem.
/// Not done here, on purpose: the global panic flag, the actuator stop, `console_enter_bypass` (global and permanent), the crash counter (boot-loop detection counts what ends a boot), and the trace dump.
fn contain(info: &PanicInfo, hart: usize, tid: u32) -> ! {
    let task_name = azos_sched::current_task_name();
    azos_records::kconsoleln!("[PANIC] policy=contain verdict=contain task={} tid={} hart={}",
        task_name, tid, hart);
    if let Some(loc) = info.location() {
        azos_records::kconsoleln!("[PANIC]   at {}:{}", loc.file(), loc.line());
    }
    azos_records::kconsoleln!("[PANIC]   {}", info.message());

    // Built on this task's own stack. The reset path's static buffer belongs to that path. RAM first, then the file.
    let mut buf = [0u8; CRASH_ENTRY_MAX];
    let n = build_entry(&mut buf, info, hart, task_name, true);
    let in_pstore = crate::pstore::contained_record(&buf[..n]);

    // Published before the culprit is parked, so the flight controller starts its Land on the next tick.
    let isolations = panic_policy::note_contained(tid);

    let mut fds = azos_fs::ScratchFds::new();
    let outcome = azos_fs::record_entry(&mut fds, &buf[..n]);
    if outcome.write == azos_fs::WriteResult::Written {
        azos_records::kconsoleln!("[PANIC] contained: crash log written to /fat/CRASH.LOG");
        if in_pstore {
            crate::pstore::contained_record_persisted();
        }
    } else {
        azos_records::kconsoleln!("[PANIC] contained: /fat/CRASH.LOG not written ({:?}){}",
            outcome.write,
            if in_pstore { "; the RAM record stays for the next boot" } else { "" });
    }

    azos_records::kconsoleln!("[PANIC] contained: task {} (tid {}) parked, exit status {:#x}; isolation #{}; \
               control loop untouched", task_name, tid,
        azos_abi::exit_note::code::FAULT_KERNEL, isolations);

    // Clear the mark last, so a panic above is still a second one and a later panic on this hart is a first one again.
    // Only if it is still this task's mark. The task may have moved, and another task's panic on that hart may have replaced it.
    if let Some(f) = IN_PANIC.get(hart) {
        let _ = f.compare_exchange(tid.wrapping_add(1), 0, Ordering::AcqRel, Ordering::Relaxed);
    }
    azos_sched::task_exit_with_code(azos_abi::exit_note::code::FAULT_KERNEL)
}

/// Append `build_entry`'s line to `/fat/CRASH.LOG`. When `in_pstore` is set, this hart's RAM record is cleared once the write is confirmed.
/// No heap, and it must not block. If the VFS `FS` lock or the FAT32 locks are held, skip and say so on the UART. Another hart can still take a lock before `vfs_open`, `vfs_write`, and `vfs_close`, which acquire each lock more than once.
fn write_crash_log(in_pstore: bool) {
    if !azos_fs::vfs_fs_lock_available(&[azos_fs::CRASH_LOG_PATH, azos_fs::CRASH_LOG_OLD_PATH]) {
        azos_console::uart::puts(
            "[PANIC] FS lock busy — skipping crash log dump to /fat/CRASH.LOG\n");
        return;
    }
    if !azos_fs::fat32_locks_available() {
        azos_console::uart::puts(
            "[PANIC] FAT32 lock busy — skipping crash log dump to /fat/CRASH.LOG\n");
        return;
    }

    let buf = entry();
    let pos = buf.len();
    if pos == 0 {
        return;
    }

    // `record_entry` rotates to /fat/CRASH.OLD when this entry would push /fat/CRASH.LOG past `azos_fs::CRASH_LOG_CAP` (64 KiB / 128 entries).
    let mut fd_table = azos_fs::ScratchFds::new();
    let outcome = azos_fs::record_entry(&mut fd_table, &buf[..pos]);
    // Each outcome names itself, rotation and a failed /fat/CRASH.OLD copy included. These are the last words the board prints.
    use azos_fs::WriteResult;
    // The file has the entry, so drop the RAM copy or the next boot appends it twice.
    if in_pstore && outcome.write == WriteResult::Written {
        crate::pstore::panic_record_persisted();
    }
    match (outcome.write, outcome.rotated, outcome.old_copy_ok) {
        (WriteResult::Written, false, _) => {
            azos_console::uart::puts("[PANIC] Crash log written to /fat/CRASH.LOG\n");
        }
        (WriteResult::Written, true, true) => {
            azos_console::uart::puts(
                "[PANIC] Crash log ROTATED: /fat/CRASH.OLD holds the previous \
                 entries, new entry written to /fat/CRASH.LOG\n");
        }
        (WriteResult::Written, true, false) => {
            azos_console::uart::puts(
                "[PANIC] Crash log ROTATED but /fat/CRASH.OLD copy FAILED — \
                 new entry still written to /fat/CRASH.LOG\n");
        }
        (WriteResult::FlushFailed, _, _) => {
            azos_console::uart::puts(
                "[PANIC] Crash log FLUSH FAILED: /fat/CRASH.LOG not updated\n");
        }
        (WriteResult::NotWritten, _, _) => {
            azos_console::uart::puts(
                "[PANIC] Crash log NOT written: /fat/CRASH.LOG could not be opened\n");
        }
    }
}

/// Crash-log entry [`build_entry`] filled, shared by the RAM record and `/fat/CRASH.LOG`.
static mut CRASH_BUF: [u8; CRASH_ENTRY_MAX] = [0u8; CRASH_ENTRY_MAX];
static ENTRY_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn entry() -> &'static [u8] {
    let n = ENTRY_LEN.load(Ordering::Relaxed).min(CRASH_ENTRY_MAX);
    unsafe { &(&*(&raw const CRASH_BUF))[..n] }
}

/// `[t=..] hart=.. task=.. [CONTAINED][ taint=..] at file:line message\n` into `buf`. Returns the length. No lock, no allocation.
/// Only a contained panic formats a message with arguments: on the reset path other CPUs are parked.
fn build_entry(buf: &mut [u8; CRASH_ENTRY_MAX], info: &PanicInfo, hart: usize,
               task_name: &str, contained: bool) -> usize {
    let pos = entry_head(buf, hart, task_name, contained);
    pos + azos_recovery::panicmsg::tail(buf, pos, info.location(), &info.message(), contained)
}

/// The entry up to the location: time, hart, task, and the faults this boot already refused (`PMM_BAD_FREE_HALT` off).
pub(crate) fn entry_head(buf: &mut [u8], hart: usize, task_name: &str, contained: bool) -> usize {
    azos_recovery::panicmsg::head(buf, azos_time::now(), hart, task_name, contained, refused_frees())
}

/// Frame frees refused this boot, as the crash entry and the console report name them: the count, and the managed-RAM offset of the
/// last one only where `PMM_BAD_FREE_RECORD_OFFSET` allows it, never the raw address.
fn refused_frees() -> (usize, Option<u64>) {
    if cfg!(feature = "crash-report-omits-bad-frees-canary") {
        return (0, None);
    }
    (azos_mm::pmm::bad_frees().0, azos_mm::pmm::last_bad_free_offset())
}

fn fmt_u32(mut val: u32, buf: &mut [u8; 10]) -> &str {
    if val == 0 {
        buf[0] = b'0';
        return unsafe { core::str::from_utf8_unchecked(&buf[..1]) };
    }
    let mut i = 10;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    unsafe { core::str::from_utf8_unchecked(&buf[i..]) }
}

fn fmt_usize(mut val: usize, buf: &mut [u8; 20]) -> &str {
    if val == 0 {
        buf[0] = b'0';
        return unsafe { core::str::from_utf8_unchecked(&buf[..1]) };
    }
    let mut i = 20;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    unsafe { core::str::from_utf8_unchecked(&buf[i..]) }
}
