// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The in-kernel test runner (Kconfig `KTEST`, cargo feature `ktest`).
//!
//! `kernel_main` calls [`run`] after boot init, before the secondary harts
//! wake and before the scheduler starts, so no task has run yet. Every test
//! registered with `azos_ktest::ktest!` (the early phase) runs in name order
//! on the boot hart. Tests registered with `azos_ktest::ktest_late!` (the
//! late phase, KUnit's late-init counterpart) run afterwards in the
//! `ktest-late` kernel task, once the scheduler runs on every hart; a late
//! test usually starts a probe task with [`probe`] and reads its verdict.
//! The console gets one TAP plan for both phases:
//!
//! ```text
//! 1..N
//! # ktest phase early: E tests, ...
//! # ktest 1 <name>          (printed before the test runs)
//! ok 1 - <name>
//! not ok 2 - <name> # <reason>
//! # ktest phase late: N-E tests, ...
//! ok E+1 - <name>
//! # ktest: N tests, P passed, F failed (<isa>)
//! ```
//!
//! then the machine powers off, QEMU's exit status carrying the verdict on
//! every ISA (see [`power_off`]). A test that panics cannot be resumed (the
//! kernel does not unwind): the panic handler calls [`on_panic`], which
//! prints that test's `not ok ... # panic at <file>:<line>` and a `Bail out!`
//! line, so the run reads as failed and the tests after it as not run.
//!
//! The tests themselves live next to the code they check; the few that need
//! boot-time values (the image layout, which only the ISA boot hook knows)
//! read them from [`note_image`].
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

// Kconfig KTEST depends on BUILD_TYPE_DEV; the cargo feature alone must not
// put the tests (and their power-off) into a release or certifiable image
// either.
const _: () = assert!(
    azos_limits::BUILD_TYPE_DEV,
    "Kconfig KTEST must not reach a release or certifiable build (BUILD_TYPE): drop the `ktest` feature"
);

use azos_records::kprintln;

fn isa() -> &'static str {
    if cfg!(target_arch = "riscv64") { "riscv64" } else if cfg!(target_arch = "aarch64") { "aarch64" } else { "x86_64" }
}

/// Power off, with the verdict in QEMU's exit status on every ISA: a failed
/// run must never end the machine with the status of a clean one.
///
/// - riscv64: the `sifive_test` finisher, `FAIL` with code 1 (QEMU exits 1).
///   QEMU only *requests* the exit on that write, and a later finisher write
///   overwrites the code: OpenSBI's SRST shutdown writes `PASS` (code 0).
///   Falling through to `shutdown` after the `FAIL` write therefore ended a
///   failed run with status 0 whenever the vCPU reached OpenSBI's write
///   before QEMU's main loop took the first request (1 run in about 7 of
///   `ktest IMU frozen-stamp canary (rv)` on a loaded host). So a failed run
///   writes the finisher once and halts with interrupts off; a clean one
///   goes through SRST (status 0).
/// - aarch64: PSCI `SYSTEM_OFF` has no status, so with Kconfig
///   KTEST_SEMIHOSTING_EXIT the runner leaves through semihosting `SYS_EXIT`
///   (QEMU `-semihosting-config enable=on,target=native` exits 1 or 0).
/// - x86_64: isa-debug-exit, 3 on a failed run, 1 on a clean one.
///
/// Runtime canary `ktest-exit-pass`: the verdict is dropped here, so a failed
/// run powers off as a clean one would; the gate's ktest rows must then read
/// the status against the TAP summary and fail.
fn power_off(failed: bool) -> ! {
    let failed = failed && !canary!("ktest-exit-pass");
    // Once the scheduler runs, kernel output may sit in the console's TX
    // ring or deferred buffer: put it on the wire first, or the summary
    // line is cut by the power-off (seen on a late run).
    azos_console::uart::console_flush_for_reboot();
    // arch-only: QEMU riscv64 virt's sifive_test finisher; aarch64 and x86_64
    // carry the status below.
    #[cfg(all(target_arch = "riscv64", feature = "qemu"))]
    if failed {
        const FINISHER_FAIL: u32 = 0x3333;
        let base = azos_drv_base::platform::hw::TEST_FINISHER_BASE;
        // `map_mmio_region` maps into the kernel table this task runs on.
        let _ = azos_mm::vmm::map_mmio_region(base, 4);
        use azos_arch::{Cpu, Interrupts};
        let _ = azos_arch::ARCH.disable_all();
        // SAFETY: QEMU virt's test device, identity-mapped just above; the
        // write requests the exit with status 1.
        unsafe { azos_arch_api::mmio::write32(base, FINISHER_FAIL | (1 << 16)) };
        // Never on to `shutdown`: its finisher write would replace the 1.
        azos_arch::ARCH.halt()
    }
    // arch-only: QEMU aarch64 virt's only exit that carries a status.
    #[cfg(all(target_arch = "aarch64", target_os = "none", feature = "qemu"))]
    if azos_limits::KTEST_SEMIHOSTING_EXIT {
        azos_arch::firmware::semihosting_exit(failed as u32)
    }
    // x86_64 QEMU: the isa-debug-exit port carries a status (QEMU exits with
    // 2 * value + 1): a failed run exits 3, a clean one 1. Written ONCE, then
    // halt: the write only requests the exit, and a second one (`shutdown`'s
    // own 0) could land first and turn a failed run's 3 into 1.
    // arch-only: no other ISA's QEMU machine has this port.
    #[cfg(all(target_arch = "x86_64", target_os = "none", feature = "qemu"))]
    {
        azos_arch::cpu::outl(azos_arch::cpu::DEBUG_EXIT_PORT, failed as u32);
        azos_arch::cpu::halt_forever()
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", feature = "qemu")))]
    {
        let _ = failed;
        use azos_arch::Boot;
        azos_arch::ARCH.shutdown()
    }
}

/// Early tests that failed, carried to the late runner's summary.
static EARLY_FAILED: AtomicUsize = AtomicUsize::new(0);

/// Lockdep violations counted while a test ran (each failed that test). The
/// rest, at the summary, happened outside any test and fail the run.
static LOCKDEP_IN_TESTS: AtomicUsize = AtomicUsize::new(0);
/// Tests that reported a skip (`azos_ktest::skip!`).
static SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Lockdep violations counted before the first test ([`run`]): boot's. The
/// early test `lockdep_boot_phase_clean` fails on them and claims them, so
/// a boot-phase violation is a named `not ok`, not the summary's bail-out.
static LOCKDEP_BOOT: AtomicUsize = AtomicUsize::new(0);

/// Print the lockdep reports queued since the last call, one line each.
fn lockdep_print() {
    crate::lockdep_log::reports("# ");
}

/// Run every early test (boot hart, no task has run) and print TAP. With no
/// late test, print the summary and power off. Otherwise create the late
/// runner task ([`late_run`]) and return: boot goes on, the scheduler starts,
/// and that task runs the late tests, prints the summary and powers off.
///
/// One TAP plan covers both phases: `1..N` with N = early + late; the early
/// tests are 1..E, the late ones E+1..N, each phase in name order, and a
/// `# ktest phase late` comment separates them. A test dropped from either
/// phase changes N.
pub(crate) fn run() {
    let tests = azos_ktest::all();
    let early = azos_ktest::count(tests, azos_ktest::EARLY);
    let late = azos_ktest::count(tests, azos_ktest::LATE);
    if let Some(name) = azos_ktest::duplicate(tests) {
        kprintln!("Bail out! ktest: the name {} is registered twice", name);
        power_off(true);
    }
    kprintln!("1..{}", early + late);
    // Kconfig LOCKDEP (N1): what boot did before the first test.
    LOCKDEP_BOOT.store(azos_sync::lockdep::violations() as usize, Ordering::Relaxed);
    lockdep_print();
    kprintln!("# ktest phase early: {} tests, boot hart, before the scheduler ({})", early, isa());
    let failed = run_phase(azos_ktest::EARLY, 0);
    if late == 0 {
        summary(early, failed);
    }
    EARLY_FAILED.store(failed, Ordering::Relaxed);
    let _ = azos_sched::task_create_affinity("ktest-late", late_run, 0, azos_limits::KTEST_LATE_PRIORITY as u32, 0);
}

/// Run every test of `phase`; TAP numbers start after `first`. Returns how
/// many failed. In the late phase every TAP line starts on a fresh line: a
/// ring-3 program (the shell's prompt) may have left a partial line on the
/// console, and a TAP line must start at column 0.
fn run_phase(phase: usize, first: usize) -> usize {
    let nl = if phase == azos_ktest::LATE { "\n" } else { "" };
    let tests = azos_ktest::all();
    let mut failed = 0usize;
    for r in 0..azos_ktest::count(tests, phase) {
        let Some(t) = azos_ktest::nth(tests, phase, r) else { break };
        let i = first + r + 1;
        kprintln!("{}# ktest {} {}", nl, i, t.name);
        azos_ktest::set_current(Some((i, t)));
        let before = azos_sync::lockdep::violations();
        let leak_mark = azos_mm::kheap_leaks::mark();
        let mut verdict = (t.run)();
        // The heap guard checks what the test freed while the test is still
        // the one running: a write after free is then its own `not ok`.
        azos_mm::kheap::guard_drain();
        if azos_mm::kheap_guard::LEAKS && phase == azos_ktest::EARLY {
            leak_note(t.name, leak_mark);
        }
        azos_ktest::set_current(None);
        // Any lockdep violation during the test fails it (Kconfig LOCKDEP).
        let found = azos_sync::lockdep::violations().wrapping_sub(before) as usize;
        if found != 0 {
            LOCKDEP_IN_TESTS.fetch_add(found, Ordering::Relaxed);
            lockdep_print();
            if verdict.is_ok() {
                verdict = Err("lockdep violation (the `# lockdep:` line above)");
            }
        }
        match verdict {
            Ok(()) => kprintln!("{}ok {} - {}", nl, i, t.name),
            Err(why) if azos_ktest::skip_reason(why).is_some() => {
                SKIPPED.fetch_add(1, Ordering::Relaxed);
                kprintln!("{}ok {} - {} # SKIP {}", nl, i, t.name, azos_ktest::skip_reason(why).unwrap_or(""));
            }
            Err(why) => {
                failed += 1;
                kprintln!("{}not ok {} - {} # {}", nl, i, t.name, why);
            }
        }
    }
    failed
}

/// What the early test `name` left allocated (Kconfig `KHEAP_LEAKS`): a note,
/// not a failure, since a cache or a registry may keep a block on purpose. The
/// early phase runs on the boot hart before any task, so what is live since
/// the mark is the test's. The chains are return addresses into the kernel's
/// text, `tools/dev/symbolize_bt.py` turns them into names.
fn leak_note(name: &str, mark: u64) {
    let mut out = [azos_mm::kheap_leaks::Leak::default(); 8];
    let (n, bytes) = azos_mm::kheap_leaks::since(mark, None, &mut out);
    if n == 0 {
        return;
    }
    kprintln!("# leak: {}: {} blocks, {} bytes still allocated", name, n, bytes);
    for l in out.iter().take(n) {
        kprintln!("#   block {:#x} size {} allocation {} chain {:x?}", l.addr, l.size, l.seq, &l.frames[..l.depth as usize]);
    }
}

fn summary(n: usize, failed: usize) -> ! {
    // Kconfig CHAOS: what the injection points did over the whole boot (a
    // command-line soak row reads that its points fired).
    #[cfg(feature = "chaos")]
    for p in azos_chaos::POINTS {
        let (rate, checked, fired) = azos_chaos::stats(p);
        if checked != 0 {
            kprintln!("\n# chaos: {} rate={} checked={} fired={}", p.name(), rate, checked, fired);
        }
    }
    let outside = lockdep_summary();
    kprintln!("\n# ktest: {} tests, {} passed, {} failed ({})", n, n - failed, failed, isa());
    let skipped = SKIPPED.load(Ordering::Relaxed);
    if skipped != 0 {
        kprintln!("# ktest: {} of them skipped: the configuration does not run them ({})", skipped, isa());
    }
    if outside != 0 {
        kprintln!("Bail out! lockdep: {} violation(s) outside any test ({})", outside, isa());
    }
    power_off(failed != 0 || outside != 0)
}

/// The late runner: a kernel task (Kconfig `KTEST_LATE_PRIORITY`, pinned to
/// CPU 0) created by [`run`] before the scheduler starts. Every hart is
/// online when it runs, and so is every boot task (the same system the
/// smokes these tests replace booted next to).
/// Kconfig LOCKDEP: print what is still queued and the counters; the number
/// of violations no test was running for.
fn lockdep_summary() -> usize {
    if !azos_sync::lockdep::ON {
        return 0;
    }
    lockdep_print();
    let st = azos_sync::lockdep::stats();
    kprintln!("\n# lockdep: violations={} notes={} edges={} chains={} unmatched-releases={} unprinted={} checked: switches={} sleeps={} user-returns={} scopes={} irqsave={} contended={} rt-cross-cpu={} classes={} classes-full={} hold-bound={}us{}",
        st.violations, st.notes, st.edges, st.chains, st.unmatched, azos_sync::lockdep::dropped(),
        st.switches, st.sleep_checks, st.user_returns, st.scope_checks, st.irqsave_checks, st.contended, st.rt_cross_cpu, st.classes,
        st.classes_full, azos_sync::lockdep::MAX_HOLD_US,
        if azos_sync::lockdep::HOLD_ENFORCE { "" } else { " (not enforced)" });
    crate::lockdep_log::holds("# ");
    (st.violations as usize).saturating_sub(LOCKDEP_IN_TESTS.load(Ordering::Relaxed))
}

fn late_run(_: usize) {
    let tests = azos_ktest::all();
    let early = azos_ktest::count(tests, azos_ktest::EARLY);
    let late = azos_ktest::count(tests, azos_ktest::LATE);
    kprintln!("\n# ktest phase late: {} tests, kernel task, {} CPUs online ({})", late, azos_percpu::nr_cpu_ids(), isa());
    let failed = run_phase(azos_ktest::LATE, early);
    summary(early + late, EARLY_FAILED.load(Ordering::Relaxed) + failed)
}

/// Set by a probe task when it is done ([`probe_done`]); read by [`probe`].
static PROBE_DONE: AtomicBool = AtomicBool::new(false);
static PROBE_ENTRY: AtomicUsize = AtomicUsize::new(0);

/// Called by a late test's probe task when its scenario is over (its
/// verdict statics are final).
pub(crate) fn probe_done() {
    PROBE_DONE.store(true, Ordering::Release);
}

fn probe_trampoline(arg: usize) {
    // SAFETY: `probe` stored a `fn(usize)` just before creating this task.
    let entry: fn(usize) = unsafe { core::mem::transmute(PROBE_ENTRY.load(Ordering::Acquire)) };
    entry(arg);
    probe_done();
}

/// [`until_for`] the longest a late test waits, Kconfig `KTEST_LATE_TIMEOUT_MS`.
pub(crate) fn until(ready: impl FnMut() -> bool) -> bool {
    until_for(azos_limits::KTEST_LATE_TIMEOUT_MS as u64, ready)
}

/// Sleep 10 ms at a time until `ready()` holds; false after `bound_ms` of such
/// sleeps. The bound is a hang detector counted in sleeps, not a deadline on
/// the clock: the clock runs on while the host keeps the vCPUs off, a sleep
/// this CPU never finished does not count, and each one lasts at least its
/// 10 ms. A bound shorter than [`until`]'s is for a wait a canary means never
/// to end, so that its row is not held up.
pub(crate) fn until_for(bound_ms: u64, mut ready: impl FnMut() -> bool) -> bool {
    const STEP_MS: u64 = 10;
    for _ in 0..bound_ms / STEP_MS {
        if ready() {
            return true;
        }
        azos_syscall::sleep::sleep_ms(STEP_MS);
    }
    ready()
}

/// [`until`], with `Err(why)` when it gives up: a late test's wait on the tasks
/// it started.
pub(crate) fn wait(why: &'static str, ready: impl FnMut() -> bool) -> Result<(), &'static str> {
    if until(ready) {
        Ok(())
    } else {
        Err(why)
    }
}

/// Create `entry(arg)` as a kernel task (`prio`, pinned to `cpu`) and wait
/// ([`wait`]) until it returns or calls [`probe_done`]. The scenario's
/// verdict is then the caller's to read from the probe's statics.
pub(crate) fn probe(name: &str, entry: fn(usize), arg: usize, prio: u32, cpu: i8) -> Result<(), &'static str> {
    PROBE_DONE.store(false, Ordering::Release);
    PROBE_ENTRY.store(entry as usize, Ordering::Release);
    azos_sched::task_create_affinity(name, probe_trampoline, arg, prio, cpu);
    wait("the probe task did not finish within KTEST_LATE_TIMEOUT_MS", || PROBE_DONE.load(Ordering::Acquire))
}

/// The panic handler's hook: a panic during a test is that test's failure.
/// Returns when no test is running.
pub(crate) fn on_panic(info: &core::panic::PanicInfo) {
    let Some((i, t)) = azos_ktest::current() else { return };
    azos_ktest::set_current(None);
    match info.location() {
        Some(l) => kprintln!("\nnot ok {} - {} # panic at {}:{}", i, t.name, l.file(), l.line()),
        None => kprintln!("\nnot ok {} - {} # panic", i, t.name),
    }
    kprintln!("Bail out! ktest: {} panicked; tests {}.. did not run ({})", t.name, i + 1, isa());
    power_off(true)
}

/// The kernel image's layout and the RAM range, as the ISA boot hook
/// enforced and verified them (`[MM] W^X ok` / `[MM] NX outside the image`).
pub(crate) struct Image {
    pub text: (usize, usize),
    pub ro: (usize, usize),
    pub data: (usize, usize),
    pub mem: (usize, usize),
}

static IMAGE: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];

pub(crate) fn note_image(i: Image) {
    let v = [i.text.0, i.text.1, i.ro.0, i.ro.1, i.data.0, i.data.1, i.mem.0, i.mem.1];
    for (slot, x) in IMAGE.iter().zip(v) {
        slot.store(x, Ordering::Relaxed);
    }
}

fn image() -> Result<[usize; 8], &'static str> {
    let v: [usize; 8] = core::array::from_fn(|k| IMAGE[k].load(Ordering::Relaxed));
    if v[1] == 0 { Err("the boot hook did not record the image layout") } else { Ok(v) }
}

/// The device tree blob's physical `[start, end)`, as `early_main` reserved
/// it; `(0, 0)` when the firmware handed none.
static FDT: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];

pub(crate) fn note_fdt(range: Option<(usize, usize)>) {
    let (start, end) = range.unwrap_or((0, 0));
    FDT[0].store(start, Ordering::Relaxed);
    FDT[1].store(end, Ordering::Relaxed);
}

// The device tree blob is out of the page allocator: every page of it is
// reserved, or outside the managed range where nothing can hand it out.
// `kernel_main` parses it again long after `pmm::init` (the SoC frameworks,
// hwbus, entropy, energy, thermal, the CPU topology), so a free page of it
// is one the allocator may give away under those readers. Runtime canary
// `fdt-reserve-skip` (the boot reserves nothing).
azos_ktest::ktest! {
    // arch-only: x86_64 boots with PVH start_info and an E820 map, which its
    // own `reserve_firmware_table` keeps out of the allocator.
    #[cfg(not(target_arch = "x86_64"))]
    fn mm_fdt_reserved() {
        use azos_mm::frame::F_RESERVED;
        let (start, end) = (FDT[0].load(Ordering::Relaxed), FDT[1].load(Ordering::Relaxed));
        if end == 0 {
            return Err("the boot recorded no device tree");
        }
        let mut page = start & !(azos_arch::PAGE_SIZE - 1);
        while page < end {
            match azos_mm::pmm::frame_state(page) {
                None => {}
                Some(F_RESERVED) => {}
                Some(_) => return Err("a page of the device tree is free or allocated in the page allocator"),
            }
            page += azos_arch::PAGE_SIZE;
        }
        Ok(())
    }
}

// Every kernel-image page carries the permissions planned for its section:
// .text RX, .rodata RO, data/bss RW, none W+X, all 4 KiB leaves, the only
// unmapped ones the task-stack guards. The page table is read back, not the enforcement call's own claim. Canary
// `canary=wx-skip` (the boot skips `enforce_wx`).
azos_ktest::ktest! {
    // REQ-013
    fn mm_wx_image() {
        let v = image()?;
        let rep = azos_mm::vmm::verify_wx(v[0], v[1], v[2], v[3], v[4], v[5]);
        // Task stacks and their guards live in their own window, not in the
        // image: no image page may read back unmapped.
        if !rep.is_clean() {
            kprintln!("# mm_wx_image: {} checked, {} W+X, {} wrong-flags, {} unmapped, {} unsplit-mega, first bad {:#x}",
                rep.checked, rep.write_exec, rep.wrong_flags, rep.unmapped, rep.unsplit_megapage, rep.first_bad);
        }
        if rep.checked == 0 {
            Err("no image page checked")
        } else if rep.write_exec != 0 {
            Err("an image page is writable and executable")
        } else if rep.wrong_flags != 0 {
            Err("an image page has the wrong permissions for its section")
        } else if rep.unsplit_megapage != 0 {
            Err("an image page is still in a megapage")
        } else if rep.unmapped != 0 {
            Err("an image page is unmapped")
        } else {
            Ok(())
        }
    }
}

// The set-once hooks and the x86_64 IDT (`.data.ro_after_init`) are sealed
// before the ktests run: the flag is set, a hook refuses a late installer, and
// every mapping of the section reads back read-only (the page table is read,
// not the seal's own claim). Canary `canary=ro-seal-skip` (the boot never
// seals): the first check fails.
azos_ktest::ktest! {
    fn mm_ro_after_init_sealed() {
        use azos_common::hook::{is_sealed, Hook, SetError};
        fn late() {}
        if !is_sealed() {
            return Err("the boot never sealed the hooks");
        }
        let probe: Hook<fn()> = Hook::new("ktest probe");
        if probe.try_set(late) != Err(SetError::Sealed) {
            return Err("a hook accepted an installer after the seal");
        }
        let rep = azos_mm::vmm::verify_ro_after_init();
        if rep.checked == 0 {
            Err("no .data.ro_after_init page checked")
        } else if !rep.is_clean() {
            Err(".data.ro_after_init has a page that is not read-only")
        } else {
            Ok(())
        }
    }
}

// The flight recorder's RT-caller probe is installed by the scheduler's
// bring-up on every build: without it an RT caller of `logger_flush` does the
// block I/O itself. Canary `canary=rt-probe-skip` (the boot skips the install).
azos_ktest::ktest! {
    fn logger_rt_probe_installed() {
        if azos_actuation::logger::logger_rt_probe_installed() {
            Ok(())
        } else {
            Err("the boot never installed the logger's RT-caller probe")
        }
    }
}

// PT_PROTECTION with the ISA's key (X86_PKS, A64_POE): on a CPU with the key the
// boot has tagged every page of the pool, this CPU denies writes to it, and a
// write window lifts the denial and restores it. A CPU without the key holds
// nothing to protect, and the boot said so (the gate row requires the lock on a
// CPU model that has the key). Runtime canary `canary=pt-lock-skip` (the boot
// never locks): the first check fails. A store outside the window is not
// driven here: only the register state is read back.
azos_ktest::ktest! {
    #[cfg(feature = "pt-protection")]
    fn mm_pt_pool_is_write_protected() {
        use azos_arch::ArchPlatform;
        if !azos_arch::ARCH.pt_key_present() {
            return Ok(());
        }
        if !azos_mm::ptprot::keyed() {
            return Err("the CPU has the key, but the boot did not lock the pool");
        }
        let (pages, untagged) = azos_mm::vmm::verify_pt_pool();
        if pages == 0 || untagged != 0 {
            return Err("a pool page does not carry the key in the direct map");
        }
        if !azos_arch::ARCH.pt_locked_this_cpu() {
            return Err("this CPU does not deny writes to the pool");
        }
        let saved = azos_arch::ARCH.pt_window_open();
        let open = azos_arch::ARCH.pt_locked_this_cpu();
        azos_arch::ARCH.pt_window_close(saved);
        if open {
            return Err("the write window did not lift the denial");
        }
        if !azos_arch::ARCH.pt_locked_this_cpu() {
            return Err("the write window did not restore the denial");
        }
        Ok(())
    }
}

// A store at `p` that is expected to fault: the fault resumes after the store
// (`trap::fault::expected`) and its cause is returned; `None` when the store
// went through. The resume label is stored from inside the asm, so it is armed
// before the store can fault.
#[cfg(any(feature = "pt-protection", target_arch = "aarch64"))]
fn store_expecting_fault(p: *mut u64, v: u64) -> Option<u32> {
    use crate::trap::fault::expected;
    let slot = expected::resume_slot();
    expected::arm(0);
    // SAFETY: the asm stores the address of its own label, then `v` at `p`; a
    // fault resumes at the label, which is right after the store.
    unsafe {
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("adr {t}, 2f", "str {t}, [{s}]", "str {v}, [{p}]", "2:",
            t = out(reg) _, s = in(reg) slot, v = in(reg) v, p = in(reg) p, options(nostack));
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("lea {t}, [rip + 2f]", "mov [{s}], {t}", "mov [{p}], {v}", "2:",
            t = out(reg) _, s = in(reg) slot, v = in(reg) v, p = in(reg) p, options(nostack));
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("la {t}, 2f", "sd {t}, 0({s})", "sd {v}, 0({p})", "2:",
            t = out(reg) _, s = in(reg) slot, v = in(reg) v, p = in(reg) p, options(nostack));
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "riscv64")))]
        compile_error!("a store that is expected to fault has no asm for this ISA");
    }
    expected::disarm()
}

// A64_BTI_ENFORCE: where the CPU has FEAT_BTI, the kernel text is mapped as
// guarded pages (read back from the page table, not from the boot's count).
// Runtime canary `canary=bti-guard-skip` (the text stays unguarded): the first
// check fails.
azos_ktest::ktest! {
    // arch-only: FEAT_BTI guarded kernel text exists on aarch64 alone.
    #[cfg(target_arch = "aarch64")]
    fn cfi_kernel_text_is_branch_target_guarded() {
        if !azos_limits::A64_BTI_ENFORCE || !azos_arch_api::isa::aarch64::BTI.gate(azos_arch::cpu::features::detect().bti) {
            return Ok(());
        }
        // SAFETY: linker symbols, addresses only.
        let (start, end) = unsafe { (&crate::_text_start as *const u8 as usize, &crate::_text_end as *const u8 as usize) };
        let (checked, open) = azos_mm::vmm::verify_guarded(start, end);
        if checked == 0 || open != 0 {
            return Err("a page of the kernel text is not a guarded 4 KiB page");
        }
        Ok(())
    }
}

// A64_BTI_ENFORCE, the enforcement itself: an indirect branch to an instruction
// that is not a landing pad, inside guarded kernel text, raises a Branch Target
// Exception (EC 0x0D); the expected-fault fixup resumes after it. Without the GP
// bit the `nop` just runs: no exception, and the test fails (canary
// `canary=bti-guard-skip`).
azos_ktest::ktest! {
    // arch-only: a Branch Target Exception exists on aarch64 alone.
    #[cfg(target_arch = "aarch64")]
    fn cfi_branch_to_a_non_pad_raises_a_branch_target_exception() {
        use crate::trap::fault::expected;
        if !azos_limits::A64_BTI_ENFORCE || !azos_arch_api::isa::aarch64::BTI.gate(azos_arch::cpu::features::detect().bti) {
            return Ok(());
        }
        let slot = expected::resume_slot();
        expected::arm(0);
        // SAFETY: the asm stores its own label as the resume address, then
        // branches to a `nop` that carries no pad; the exception resumes at `2:`.
        unsafe {
            core::arch::asm!("adr {t}, 2f", "str {t}, [{s}]", "adr {b}, 3f", "br {b}", "3:", "nop", "2:",
                t = out(reg) _, b = out(reg) _, s = in(reg) slot, options(nostack));
        }
        match expected::disarm() {
            Some(0x0D) => Ok(()),
            Some(_) => Err("the branch to a non-pad raised an exception, but not a Branch Target Exception"),
            None => Err("a branch to a non-pad in the guarded kernel text did not fault"),
        }
    }
}

// A load at `p` that may fault, as `store_expecting_fault`: the value read, or
// the fault's cause.
// arch-only: a load that may fault, read back through the aarch64 exception table the S1PIE and GCS ktests use
#[cfg(target_arch = "aarch64")]
fn load_expecting_fault(p: *const u64) -> Result<u64, u32> {
    use crate::trap::fault::expected;
    let slot = expected::resume_slot();
    expected::arm(0);
    let mut v: u64 = 0;
    // SAFETY: the asm stores the address of its own label, then loads from `p`;
    // a fault resumes at the label, right after the load, with `v` still 0.
    unsafe {
        core::arch::asm!("adr {t}, 2f", "str {t}, [{s}]", "ldr {v}, [{p}]", "2:",
            t = out(reg) _, s = in(reg) slot, v = inout(reg) v, p = in(reg) p, options(nostack));
    }
    match expected::disarm() {
        Some(cause) => Err(cause),
        None => Ok(v),
    }
}

// A kernel VA nothing maps, above the RAM map past `text_poke`'s alias slots,
// for a ktest's own page.
// arch-only: the aarch64 ktests' scratch VA (the S1PIE and GCS page tests)
#[cfg(target_arch = "aarch64")]
fn ktest_scratch_va() -> Option<usize> {
    const SLOT: usize = 2 << 20;
    let kpt = azos_mm::vmm::kernel_pagetable();
    let base = (azos_mm::addr::phys_to_virt(azos_mm::vmm::ram_end()) + SLOT - 1) & !(SLOT - 1);
    (16..32).map(|i| base + i * SLOT)
        .find(|&va| azos_mm::vmm::translate(kpt, va).is_none() && !azos_mm::vmm::va_is_kernel_mapped(va))
}

// `body(va, frame)` on a zeroed frame mapped at a scratch kernel VA by `map`;
// the page is unmapped and freed afterwards whatever `body` said.
// arch-only: maps the aarch64 ktests' scratch page (the S1PIE and GCS page tests)
#[cfg(target_arch = "aarch64")]
fn with_scratch_page(
    map: impl FnOnce(usize, usize) -> bool,
    body: impl FnOnce(usize, usize) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    use azos_arch::Mmu;
    let va = ktest_scratch_va().ok_or("no unmapped kernel VA for the scratch page")?;
    let frame = azos_mm::pmm::alloc_page().map_err(|_| "no free page")?;
    let pa = frame.as_usize();
    // SAFETY: a frame of ours, through the direct map.
    unsafe { core::ptr::write_bytes(azos_mm::addr::phys_to_virt(pa) as *mut u8, 0, azos_arch::PAGE_SIZE) };
    let r = if map(va, pa) { body(va, pa) } else { Err("the scratch page could not be mapped") };
    azos_mm::vmm::unmap_kernel(azos_mm::vmm::kernel_pagetable(), va);
    azos_arch::ARCH.flush_tlb_page(va);
    let _ = azos_mm::pmm::free_page(frame);
    r
}

// PAN: with PSTATE.PAN set, an EL1 read of a page EL0 may read faults (EC 0x25),
// under the direct permissions and under A64_S1PIE's indirect ones (the
// premise `mmu::pie` states, checked here on the S1PIE row). Where the CPU has
// no PAN, or PSTATE.PAN reads 0 here, there is nothing to check. Runtime
// canary `canary=pan-read-kernel-page` (the page is a kernel one): the read
// goes through and the test fails.
azos_ktest::ktest! {
    // arch-only: PAN under S1PIE is an aarch64 permission; riscv64 SUM and x86_64 SMAP have their own rows
    #[cfg(target_arch = "aarch64")]
    fn mm_pan_refuses_an_el1_read_of_a_user_page() {
        if !azos_arch_api::isa::aarch64::PAN.gate(azos_arch::cpu::features::read_id_regs().pan()) {
            return Ok(());
        }
        let pstate: u64;
        // SAFETY: a read of PSTATE.PAN (FEAT_PAN, probed above).
        unsafe { core::arch::asm!("mrs {0}, S3_0_C4_C2_3", out(reg) pstate, options(nomem, nostack, preserves_flags)) };
        if pstate & (1 << 22) == 0 {
            return Ok(());
        }
        let perms = if canary!("pan-read-kernel-page") { azos_arch::PagePerms::KERNEL_RW } else { azos_arch::PagePerms::USER_RW };
        with_scratch_page(
            |va, pa| azos_mm::vmm::map(azos_mm::vmm::kernel_pagetable(), va, pa, perms).is_ok(),
            |va, _| match load_expecting_fault(va as *const u64) {
                Err(0x25) => Ok(()),
                Err(_) => Err("an EL1 read of a user page faulted, but not with a data abort"),
                Ok(_) => Err("with PSTATE.PAN set, an EL1 read of a user page went through"),
            },
        )
    }
}

// Kconfig A64_S1PIE: a kernel GCS page (`vmm::map_gcs`) carries the GCS index,
// PIR_EL1 holds the GCS permission there, a plain load reads it, and a plain
// store faults (EC 0x25) and lands nothing. Run on QEMU `-cpu max` (FEAT_S1PIE)
// in the arm phase; a core without it skips, so the gate row requires the boot
// line too. The GCS nibble means something only with FEAT_GCS (reserved
// otherwise), so a core with S1PIE and no GCS fails here rather than skip: the
// row needs a QEMU whose `-cpu max` has both. Runtime canaries:
// `canary=s1pie-skip` (PIE stays off: the first check fails) and
// `canary=s1pie-gcs-rw` (the GCS index grants a plain store: the PIR check and
// the store check fail).
azos_ktest::ktest! {
    // arch-only: GCS is an aarch64 shadow-stack page kind; Zicfiss and CET shadow stacks have their own rows
    #[cfg(target_arch = "aarch64")]
    fn cfi_gcs_page_refuses_a_plain_store() {
        use azos_arch::mmu::pie;
        if azos_limits::A64_S1PIE_NEVER || !pie::wanted() {
            return Ok(());
        }
        if !pie::on() || !pie::active_this_cpu() {
            return Err("the CPU has FEAT_S1PIE, but the boot did not turn indirect permissions on");
        }
        if !azos_arch::cpu::features::read_id_regs().gcs() {
            return Err("S1PIE without FEAT_GCS: the GCS index's encoding is reserved, there is no GCS page to test");
        }
        with_scratch_page(
            |va, pa| azos_mm::vmm::map_gcs(va, pa).is_ok(),
            |va, pa| {
                let Some((0, word)) = azos_mm::vmm::leaf(azos_mm::vmm::kernel_pagetable(), va) else {
                    return Err("the GCS page is not a 4 KiB leaf");
                };
                if pie::pi_index(word) != pie::GCS_INDEX {
                    return Err("the GCS page's leaf does not carry the GCS index");
                }
                if pie::nibble(pie::read_this_cpu().1, pie::GCS_INDEX) != pie::PIE_GCS {
                    return Err("PIR_EL1 does not hold the GCS permission at the GCS index");
                }
                if load_expecting_fault(va as *const u64) != Ok(0) {
                    return Err("a plain load of a GCS page did not read it");
                }
                let cause = store_expecting_fault(va as *mut u64, 0xA5A5);
                // SAFETY: the frame of ours, through the direct map.
                let landed = unsafe { core::ptr::read_volatile(azos_mm::addr::phys_to_virt(pa) as *const u64) };
                if cause != Some(0x25) || landed != 0 {
                    return Err("a plain store to a GCS page was not refused");
                }
                Ok(())
            },
        )
    }
}

// A64_BTI_ENFORCE: SCTLR_EL1.BT1 (paciasp strict) on every CPU: a task pinned to
// each reads its own. Not the enforcement (that is the GP bit, above).
// arch-only: SCTLR_EL1.BT1 exists on aarch64 alone.
#[cfg(target_arch = "aarch64")]
static BTI_CPUS: AtomicUsize = AtomicUsize::new(0);
// arch-only: SCTLR_EL1.BT1 exists on aarch64 alone.
#[cfg(target_arch = "aarch64")]
static BTI_READBACKS: AtomicUsize = AtomicUsize::new(0);

// arch-only: SCTLR_EL1.BT1 exists on aarch64 alone.
#[cfg(target_arch = "aarch64")]
fn bti_readback(_: usize) {
    if azos_arch::cpu::cfi::pac_bt_strict_this_cpu() {
        BTI_CPUS.fetch_add(1, Ordering::AcqRel);
    }
    BTI_READBACKS.fetch_add(1, Ordering::AcqRel);
}

azos_ktest::ktest_late! {
    // arch-only: SCTLR_EL1.BT1 exists on aarch64 alone.
    #[cfg(target_arch = "aarch64")]
    fn cfi_paciasp_is_strict_on_every_cpu() {
        if !azos_limits::A64_BTI_ENFORCE || !azos_arch_api::isa::aarch64::BTI.gate(azos_arch::cpu::features::detect().bti) {
            return Ok(());
        }
        let cpus = azos_percpu::nr_cpu_ids();
        for cpu in 0..cpus {
            azos_sched::task_create_affinity("bti-readback", bti_readback, 0, azos_sched::DEFAULT_PRIORITY, cpu as i8);
        }
        wait("a CPU did not report SCTLR_EL1.BT1", || BTI_READBACKS.load(Ordering::Acquire) == cpus)?;
        if BTI_CPUS.load(Ordering::Acquire) != cpus {
            return Err("a CPU has SCTLR_EL1.BT1 clear");
        }
        Ok(())
    }
}

// PT_PROTECTION: a store to a pool page outside a window is refused, whichever
// window the build has (the key, the overlay or the read-only mapping): the
// fault is taken (expected-fault fixup) and the word stays zero. The page is
// written through the funnel first, so a window has been opened and closed on
// it. Runtime canaries `canary=pt-lock-skip` (the key path never locks) and
// `canary=pt-soft-leak` (a closed soft window leaves its page writable): the
// store goes through and the test fails.
azos_ktest::ktest! {
    #[cfg(feature = "pt-protection")]
    fn mm_pt_pool_refuses_a_store_outside_a_window() {
        use azos_arch::ArchPlatform;
        // Is this build on this CPU meant to protect the pool at all?
        if !azos_arch::ARCH.pt_key_present() && !cfg!(feature = "pt-protection-soft") {
            return Ok(());
        }
        if !azos_mm::ptprot::engaged() {
            return Err("the pool should be protected on this CPU, but the boot did not lock it");
        }
        let page = azos_mm::ptpool::take(0).map_err(|_| "the pool has no spare page")?;
        let p = azos_mm::addr::phys_to_virt(page.as_usize()) as *mut u64;
        // SAFETY: word 1 of the same zeroed pool page, ours until given back.
        let w1 = unsafe { &*(p.add(1) as *const core::sync::atomic::AtomicU64) };
        if azos_mm::pt::pt_cas(w1, 0, 0x5A) != Ok(0) || azos_mm::pt::pt_cas(w1, 0x5A, 0) != Ok(0x5A) {
            azos_mm::ptpool::give_back(page);
            return Err("a word of a pool page did not take through the funnel");
        }
        let cause = store_expecting_fault(p, 0xA5A5);
        // SAFETY: a pool page of ours; the read and the cleanup are the test's own.
        let landed = unsafe { core::ptr::read_volatile(p) };
        if landed != 0 {
            // SAFETY: it was writable, so this store went through too.
            unsafe { core::ptr::write_volatile(p, 0) };
        }
        azos_mm::ptpool::give_back(page);
        if cause.is_none() || landed != 0 {
            return Err("a store to a page-table pool page outside a window was not refused");
        }
        Ok(())
    }
}

// PT_PROTECTION_SOFT: with the software window the pool's pages are read-only in
// the direct map; a word written through the funnel (a spare pool page, taken
// and given back) lands, and the page is read-only again afterwards. Runtime
// canary `canary=pt-soft-leak` (a closed window leaves its page writable): the
// readback fails. On a CPU with the key the key path is the one under test
// (`mm_pt_pool_is_write_protected`) and this passes for it too.
azos_ktest::ktest! {
    #[cfg(feature = "pt-protection")]
    fn mm_pt_pool_stays_read_only_between_writes() {
        use core::sync::atomic::{AtomicU64, Ordering};
        if !azos_mm::ptprot::engaged() {
            return Ok(());
        }
        let page = azos_mm::ptpool::take(0).map_err(|_| "the pool has no spare page")?;
        // SAFETY: a zeroed pool page, ours until given back; the direct map covers it.
        let slot = unsafe { &*(azos_mm::addr::phys_to_virt(page.as_usize()) as *const AtomicU64) };
        let a = azos_mm::pt::pt_cas(slot, 0, 0x55);
        let b = azos_mm::pt::pt_cas(slot, 0x55, 0);
        let after = slot.load(Ordering::Acquire);
        azos_mm::ptpool::give_back(page);
        if a != Ok(0) || b != Ok(0x55) || after != 0 {
            return Err("a word of a pool page did not take through the funnel");
        }
        let (pages, bad) = azos_mm::vmm::verify_pt_pool();
        if pages == 0 || bad != 0 {
            return Err("a pool page is writable between windows");
        }
        Ok(())
    }
}

// PT_PROTECTION on every CPU: the secondaries lock themselves as they come up,
// after the early phase has run. A task pinned to each CPU reads its own lock
// state back. Without the key there is nothing to read. Runtime canary
// `canary=pt-lock-skip` fails the early test above; a secondary that does not
// lock halts and never reports.
#[cfg(feature = "pt-protection")]
static PT_LOCKED_CPUS: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "pt-protection")]
static PT_READBACKS: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "pt-protection")]
fn pt_lock_readback(_: usize) {
    use azos_arch::ArchPlatform;
    if azos_arch::ARCH.pt_locked_this_cpu() {
        PT_LOCKED_CPUS.fetch_add(1, Ordering::AcqRel);
    }
    PT_READBACKS.fetch_add(1, Ordering::AcqRel);
}

azos_ktest::ktest_late! {
    #[cfg(feature = "pt-protection")]
    fn mm_pt_pool_is_write_protected_on_every_cpu() {
        use azos_arch::ArchPlatform;
        if !azos_arch::ARCH.pt_key_present() {
            return Ok(());
        }
        let cpus = azos_percpu::nr_cpu_ids();
        for cpu in 0..cpus {
            azos_sched::task_create_affinity("pt-readback", pt_lock_readback, 0, azos_sched::DEFAULT_PRIORITY, cpu as i8);
        }
        wait("a CPU did not report its lock state", || PT_READBACKS.load(Ordering::Acquire) == cpus)?;
        if PT_LOCKED_CPUS.load(Ordering::Acquire) != cpus {
            return Err("a CPU does not deny writes to the pool");
        }
        Ok(())
    }
}

// Virtual KASLR: a pointer the linker stored in data (one `R_*_RELATIVE` entry,
// zero until the boot's walk) and the same function's address as the code
// computes it (PC-relative, right wherever the image runs) must be one number.
// A walk that applied the wrong delta, skipped an entry or ran after the
// pointer was used makes them differ. With the policy `n` it is trivially true.
// The slid image's own address is also in the ISA's window, and a boot that
// reports sliding agrees with `is_image_va`.
azos_ktest::ktest! {
    fn kaslr_stored_pointers_follow_the_image() {
        #[inline(never)]
        fn probe() -> usize {
            0x4B41_534C_5232
        }
        static TABLE: [fn() -> usize; 1] = [probe];
        // SAFETY: a volatile read of a live static, so the load is not folded
        // into the constant the code would compute.
        let stored = unsafe { core::ptr::read_volatile(&TABLE[0]) };
        let direct = core::hint::black_box(probe as fn() -> usize);
        if stored as usize != direct as usize {
            return Err("a function pointer stored in data differs from its PC-relative address");
        }
        if stored() != 0x4B41_534C_5232 {
            return Err("the relocated function pointer does not reach the function");
        }
        // SAFETY: a linker symbol's address, not dereferenced.
        let text = unsafe { &crate::_text_start as *const u8 as usize };
        if azos_arch::mmu::kaslr::image_slid() && !azos_mm::addr::is_image_va(text) {
            return Err("the boot reports a slid image, but its text is not in the image window");
        }
        Ok(())
    }
}

// Virtual KASLR (Kconfig `KASLR`, every ISA): a separate image is one set of frames
// at two addresses. A read-only static read through its image address and through
// the linear-map alias of its frame (`phys_to_virt(virt_to_phys(..))`) is the same
// word, and the image address is in the image window. The probe is read-only data
// because the alias of the writable sections is unmapped (ktest
// `mm_image_data_alias_unmapped`, boot/early.rs). Elsewhere the two addresses are equal.
azos_ktest::ktest! {
    fn mm_kaslr_image_alias() {
        const WORD: usize = 0x4B41_534C_5231;
        static PROBE: usize = WORD;
        let va = &PROBE as *const usize as usize;
        let pa = azos_mm::addr::virt_to_phys(va);
        let alias = azos_mm::addr::phys_to_virt(pa);
        if azos_mm::addr::image_is_separate() {
            if va == alias {
                return Err("a slid image address equals its linear-map alias");
            }
            if !azos_mm::addr::is_image_va(va) {
                return Err("a separate image is outside the image region");
            }
        }
        let direct = *core::hint::black_box(&PROBE);
        // SAFETY: the alias maps the .rodata frame of a live static, read-only.
        let seen = unsafe { core::ptr::read_volatile(alias as *const usize) };
        if direct != WORD {
            return Err("a read-only static does not read its value through its image address");
        }
        if seen != WORD {
            return Err("the linear-map alias of a read-only static does not read the static");
        }
        Ok(())
    }
}

// Nothing executable is mapped outside the kernel image in the kernel's own
// table (heap, frames, task stacks). Canary `canary=nx-skip` (the boot strips
// nothing).
azos_ktest::ktest! {
    fn mm_nx_outside_image() {
        let v = image()?;
        let left = azos_mm::vmm::verify_no_exec_outside_image(v[6], v[7], v[0], v[5]);
        // Kconfig AZ_MODULES_KERNEL: the texts of the ring-0 modules, and nothing else.
        #[cfg(feature = "az-kernel")]
        let sealed = azos_mm::vmm::kmod_exec_pages();
        #[cfg(not(feature = "az-kernel"))]
        let sealed = 0;
        if left.megapages == 0 && left.pages == sealed { Ok(()) } else { Err("RAM outside the image is still executable") }
    }
}

// The heap's size-class cache in the kernel's own environment: every class
// through its magazines, the depot and a new slab, tags at both ends, half
// freed and reclaimed, reallocated, re-read, a final reclaim leaving no
// magazine holding an object (`azos_mm::kheap::slab_selftest`). Canary
// `slab-freelist-canary` (a slab hands out a freed object without unlinking
// it): the poison check panics, or the self-test returns an error.
azos_ktest::ktest! {
    fn kheap_slab_selftest() {
        if !azos_limits::KHEAP_SLAB_DEBUG {
            return Err("KHEAP_SLAB_DEBUG is not on in this configuration");
        }
        match azos_mm::kheap::slab_selftest() {
            Ok((objects, _)) if objects > 0 => Ok(()),
            Ok(_) => Err("the self-test allocated no object"),
            Err(e) => Err(e),
        }
    }
}

// The heap guard (Kconfig `KHEAP_GUARD_*`, `crates/core/mm/src/kheap_guard.rs`)
// reports a bug committed on purpose: one byte past a block and one before it,
// a clean block that must report nothing. With the guard off (the canary row's
// configuration) the test is red.
azos_ktest::ktest! {
    fn kheap_guard_reports_a_buffer_overflow() {
        use alloc::boxed::Box;
        use azos_mm::kheap_guard::expect;
        if !azos_mm::kheap_guard::ENABLED {
            return Err("the heap guard (Kconfig KHEAP_GUARD_*) is off in this kernel");
        }
        azos_mm::kheap::guard_drain();
        let (_, clean) = expect(|| drop(core::hint::black_box(Box::new([7u8; 40]))));
        let (_, over) = expect(|| {
            let p = core::hint::black_box(Box::into_raw(Box::new([0u8; 40]))) as *mut u8;
            // SAFETY: one byte past the 40 the block holds, inside its red zone.
            unsafe {
                p.add(40).write_volatile(1);
                drop(Box::from_raw(p as *mut [u8; 40]));
            }
        });
        let (_, under) = expect(|| {
            let p = core::hint::black_box(Box::into_raw(Box::new([0u8; 40]))) as *mut u8;
            // SAFETY: one byte before the block, inside its red zone.
            unsafe {
                p.sub(1).write_volatile(1);
                drop(Box::from_raw(p as *mut [u8; 40]));
            }
        });
        azos_mm::kheap::guard_drain();
        if clean != [0; 4] { return Err("the guard reported a block nobody abused"); }
        if over != [1, 0, 0, 0] { return Err("the guard did not report one overflow"); }
        if under != [0, 1, 0, 0] { return Err("the guard did not report one underflow"); }
        Ok(())
    }
}

// A write after free and a second free, both while the block is held.
azos_ktest::ktest! {
    fn kheap_guard_reports_a_use_after_free() {
        use alloc::boxed::Box;
        use azos_mm::kheap_guard::expect;
        if !azos_mm::kheap_guard::ENABLED {
            return Err("the heap guard (Kconfig KHEAP_GUARD_*) is off in this kernel");
        }
        azos_mm::kheap::guard_drain();
        let (_, uaf) = expect(|| {
            let p = core::hint::black_box(Box::into_raw(Box::new([0u8; 48]))) as *mut u8;
            // SAFETY: the box is freed first; the write is the bug under test.
            unsafe {
                drop(Box::from_raw(p as *mut [u8; 48]));
                p.add(8).write_volatile(0x41);
            }
            azos_mm::kheap::guard_drain();
        });
        let (_, twice) = expect(|| {
            let layout = core::alloc::Layout::new::<[u8; 48]>();
            // SAFETY: the second free is the bug under test; the block is held, not reused.
            unsafe {
                let p = core::hint::black_box(alloc::alloc::alloc(layout));
                alloc::alloc::dealloc(p, layout);
                alloc::alloc::dealloc(p, layout);
            }
            azos_mm::kheap::guard_drain();
        });
        if uaf != [0, 0, 1, 0] { return Err("the guard did not report one use after free"); }
        if twice != [0, 0, 0, 1] { return Err("the guard did not report one double free"); }
        Ok(())
    }
}

// Every CPU freeing at once: the quarantine checks for room and pushes in one
// critical section, so it never holds more blocks than its slots. Two CPUs
// that had both found the ring one short of full pushed into the same slot
// and left it longer than its ring, after which the count test never fired
// again and the oldest blocks were released twice. A push that finds the ring
// full is counted (`overfull_pushes`) and gives up its oldest block. Canary
// `kheap-guard-hold-canary`: the room check and the push are separate again.
static HAMMER_DONE: AtomicUsize = AtomicUsize::new(0);
static HAMMER_OVER: AtomicUsize = AtomicUsize::new(0);
const HAMMER_ROUNDS: usize = 3 * azos_mm::kheap_guard::MAX_BLOCKS;

fn quarantine_hammer(_: usize) {
    for _ in 0..HAMMER_ROUNDS {
        drop(core::hint::black_box(alloc::boxed::Box::new([0u8; 8])));
        if azos_mm::kheap_guard::blocks_held() > azos_mm::kheap_guard::MAX_BLOCKS {
            HAMMER_OVER.fetch_add(1, Ordering::Relaxed);
        }
    }
    HAMMER_DONE.fetch_add(1, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn kheap_guard_quarantine_never_holds_more_than_its_slots() {
        if !azos_mm::kheap_guard::ENABLED {
            return Err("the heap guard (Kconfig KHEAP_GUARD_*) is off in this kernel");
        }
        let cpus = azos_percpu::nr_cpu_ids();
        if cpus < 2 {
            return Err("needs 2 CPUs freeing at once");
        }
        HAMMER_DONE.store(0, Ordering::Release);
        HAMMER_OVER.store(0, Ordering::Relaxed);
        for cpu in 0..cpus {
            azos_sched::task_create_affinity("kg-hammer", quarantine_hammer, 0, azos_sched::DEFAULT_PRIORITY, cpu as i8);
        }
        wait("the quarantine hammers did not finish", || HAMMER_DONE.load(Ordering::Acquire) == cpus)?;
        let (held, over) = (azos_mm::kheap_guard::blocks_held(), HAMMER_OVER.load(Ordering::Relaxed));
        azos_mm::kheap::guard_drain();
        if over != 0 || held > azos_mm::kheap_guard::MAX_BLOCKS || azos_mm::kheap_guard::overfull_pushes() != 0 {
            return Err("the quarantine held more blocks than its slots");
        }
        Ok(())
    }
}

// The kernel address sanitizer (Kconfig `KASAN`, `crates/core/mm/src/kasan.rs`)
// reports what the heap guard cannot: a READ past a block and a READ through a
// freed pointer, each at the access, with the address and the size. Skipped in
// a kernel built without it; `canary=kasan-expected` (the canary row) turns
// that skip into a failure, after running the same bad reads, which the heap
// guard does not see.
azos_ktest::ktest! {
    fn kasan_reports_a_read_past_the_end_of_a_block() {
        use alloc::boxed::Box;
        if !cfg!(feature = "kasan") && !canary!("kasan-expected") {
            return azos_ktest::skip!("the kernel address sanitizer (Kconfig KASAN) is off in this kernel");
        }
        azos_mm::kheap::guard_drain();
        let p = core::hint::black_box(Box::into_raw(Box::new([5u8; 13]))) as *mut u8;
        // SAFETY (every read here): the reads past or before the 13-byte block are the bug under test; they
        // land in its red zones. The one at +12 is inside the block.
        let read = |off: isize, wide: bool| unsafe {
            if wide { core::ptr::read_volatile(p.offset(off) as *const u32) as u8 } else { core::ptr::read_volatile(p.offset(off)) }
        };
        #[cfg(feature = "kasan")]
        {
            use azos_mm::kasan::expect;
            let (_, clean) = expect(|| read(12, false));
            let (_, one) = expect(|| read(13, false));
            let (_, four) = expect(|| read(16, true));
            let (_, under) = expect(|| read(-1, false));
            unsafe { drop(Box::from_raw(p as *mut [u8; 13])) };
            azos_mm::kheap::guard_drain();
            if clean.count != 0 { return Err("a read inside the block was reported"); }
            if (one.count, one.addr, one.size, one.write, one.shadow) != (1, p as usize + 13, 1, false, 13 & 7) {
                return Err("the read of the byte after the block was not reported at its address");
            }
            if (four.count, four.addr, four.size) != (1, p as usize + 16, 4) {
                return Err("the 4-byte read in the red zone was not reported with its size");
            }
            if (under.count, under.addr) != (1, p as usize - 1) { return Err("the read before the block was not reported"); }
            Ok(())
        }
        #[cfg(not(feature = "kasan"))]
        {
            let (_, seen) = azos_mm::kheap_guard::expect(|| (read(13, false), read(16, true), read(-1, false)));
            unsafe { drop(Box::from_raw(p as *mut [u8; 13])) };
            azos_mm::kheap::guard_drain();
            if seen != [0; 4] { return Err("the heap guard saw a read"); }
            Err("the reads past the block went unnoticed: no sanitizer in this kernel")
        }
    }
}

azos_ktest::ktest! {
    fn kasan_reports_a_read_through_a_freed_pointer() {
        use alloc::boxed::Box;
        if !cfg!(feature = "kasan") && !canary!("kasan-expected") {
            return azos_ktest::skip!("the kernel address sanitizer (Kconfig KASAN) is off in this kernel");
        }
        azos_mm::kheap::guard_drain();
        let p = core::hint::black_box(Box::into_raw(Box::new([9u64; 6]))) as *mut u64;
        // SAFETY: freed here; the reads after it are the bug under test, in a block the guard holds.
        unsafe { drop(Box::from_raw(p as *mut [u64; 6])) };
        #[cfg(feature = "kasan")]
        {
            use azos_mm::kasan::{expect, FREED};
            let (_, r) = expect(|| unsafe { core::ptr::read_volatile(p.add(1)) });
            let (_, r1) = expect(|| unsafe { core::ptr::read_volatile(p as *const u8) });
            azos_mm::kheap::guard_drain();
            if (r.count, r.addr, r.size, r.write, r.shadow) != (1, p as usize + 8, 8, false, FREED) {
                return Err("the 8-byte read through the freed pointer was not reported at its address");
            }
            if (r1.count, r1.addr, r1.size) != (1, p as usize, 1) { return Err("the 1-byte read through the freed pointer was not reported"); }
            return Ok(());
        }
        #[cfg(not(feature = "kasan"))]
        {
            let (v, seen) = azos_mm::kheap_guard::expect(|| unsafe { core::ptr::read_volatile(p.add(1)) });
            azos_mm::kheap::guard_drain();
            let _ = core::hint::black_box(v);
            if seen != [0; 4] { return Err("the heap guard saw a read"); }
            Err("the read through the freed pointer went unnoticed: no sanitizer in this kernel")
        }
    }
}

// The leak tracker (Kconfig `KHEAP_LEAKS`) names a block nobody freed and not
// one that was. With it off (the canary row's configuration) the test is red.
azos_ktest::ktest! {
    fn kheap_leaks_reports_a_block_nobody_freed() {
        use alloc::boxed::Box;
        use azos_mm::kheap_leaks::{since, mark, Leak};
        if !azos_mm::kheap_guard::LEAKS {
            return Err("the heap leak tracker (Kconfig KHEAP_LEAKS) is off in this kernel");
        }
        let m = mark();
        let mut out = [Leak::default(); 4];
        drop(core::hint::black_box(Box::new([1u8; 24])));
        if since(m, None, &mut out).0 != 0 {
            return Err("a block that was freed is reported as a leak");
        }
        let p = core::hint::black_box(Box::into_raw(Box::new([2u8; 24])));
        let (n, bytes) = since(m, None, &mut out);
        // SAFETY: `p` came from `Box::into_raw` above and is freed once.
        unsafe { drop(Box::from_raw(p)) };
        if (n, bytes) != (1, 24) || out[0].addr != p as usize || out[0].size != 24 {
            return Err("the leaked block was not reported with its address and size");
        }
        if since(m, None, &mut out).0 != 0 {
            return Err("the block is still reported after it was freed");
        }
        if canary!("kheap-leak-kept") {
            core::mem::forget(core::hint::black_box(Box::new([3u8; 24])));
        }
        Ok(())
    }
}

// The core file of a killed ring-3 task (Kconfig `CRASHDUMP_CORE_*`,
// `crates/core/recovery/src/coredump.rs`): built by the kernel's own writer from
// a run of kernel memory standing in for the task's, it is an ELF core of this
// machine whose stack segment starts at the stack pointer's page and holds the
// bytes of the run. With the core off (the canary row) the test is red.
azos_ktest::ktest! {
    fn crash_core_file_is_an_elf_core() {
        #[cfg(feature = "crashdump")]
        {
            use azos_recovery::coredump::{Run, Task};
            use crate::trap::crash::{make_core, CORE};
            if !CORE {
                return Err("the core file (Kconfig CRASHDUMP_CORE_*) is off in this kernel");
            }
            let data: alloc::vec::Vec<u8> = (0..3 * 4096usize).map(|i| (i * 7) as u8).collect();
            let (start, end) = (data.as_ptr() as u64, data.as_ptr() as u64 + data.len() as u64);
            let sp = start + 4096 + 16;
            let regs: [u64; 27] = core::array::from_fn(|i| 0xC0DE_0000 + i as u64);
            let machine = if cfg!(target_arch = "riscv64") {
                azos_recovery::coredump::EM_RISCV
            } else if cfg!(target_arch = "aarch64") {
                azos_recovery::coredump::EM_AARCH64
            } else {
                azos_recovery::coredump::EM_X86_64
            };
            let task = Task { machine, tid: 5, status: 11, name: b"KTEST", image: [9; 32], sp, regs: &regs };
            let read = |a: u64, buf: &mut [u8]| {
                // SAFETY: `a` is inside `data`, a live allocation.
                unsafe { core::ptr::copy_nonoverlapping(a as *const u8, buf.as_mut_ptr(), buf.len()) };
                buf.len()
            };
            let run = [Run { start, end, write: true }, Run { start: 0x1_0000, end: 0x2_0000, write: false }];
            let core = make_core(5, &task, &run, 64 * 1024, read).ok_or("no core was made")?;
            let u16at = |at: usize| u16::from_le_bytes([core[at], core[at + 1]]);
            let u64at = |at: usize| u64::from_le_bytes(core[at..at + 8].try_into().unwrap());
            if &core[..4] != b"\x7fELF" || u16at(16) != 4 || u16at(18) != machine {
                return Err("the file is not an ELF core of this machine");
            }
            let phnum = u16at(56) as usize;
            if phnum != 2 {
                return Err("expected the notes and one writable run, and nothing for the read-only one");
            }
            let load = 64 + 56;
            let (off, va, sz) = (u64at(load + 8) as usize, u64at(load + 16), u64at(load + 32) as usize);
            let want = (sp & !4095).max(start);
            if va != want || sz as u64 != end - want || core[off..off + sz] != data[(want - start) as usize..] {
                return Err("the stack segment is not the run from the stack pointer's page up");
            }
            let note = u64at(64 + 8) as usize;
            if !core[note..].windows(8).any(|w| w == regs[0].to_le_bytes()) {
                return Err("the registers are not in the notes");
            }
            return Ok(());
        }
        #[cfg(not(feature = "crashdump"))]
        Err("the crash dump (Kconfig CRASHDUMP) is off in this kernel")
    }
}

// A core the budget cannot hold is refused with a decision record, not
// dropped without a word: one the budget cuts is recorded with what it left out.
azos_ktest::ktest! {
    fn crash_core_refusal_is_a_decision_record() {
        #[cfg(feature = "crashdump")]
        {
            use azos_recovery::coredump::{Run, Task};
            use crate::trap::crash::{make_core, CORE};
            if !CORE {
                return Err("the core file (Kconfig CRASHDUMP_CORE_*) is off in this kernel");
            }
            let data = alloc::vec![1u8; 2 * 4096];
            let (start, end) = (data.as_ptr() as u64, data.as_ptr() as u64 + data.len() as u64);
            let regs = [0u64; 27];
            let task = Task { machine: 0, tid: 6, status: 11, name: b"KTEST", image: [0; 32], sp: start, regs: &regs };
            let run = [Run { start, end, write: true }];
            let read = |a: u64, buf: &mut [u8]| {
                // SAFETY: `a` is inside `data`, a live allocation.
                unsafe { core::ptr::copy_nonoverlapping(a as *const u8, buf.as_mut_ptr(), buf.len()) };
                buf.len()
            };
            let last = || azos_decision::get(azos_decision::total()).filter(|r| r.rule == azos_decision::Rule::CoreDump as u8);
            let before = azos_decision::total();
            if make_core(6, &task, &run, 200, read).is_some() {
                return Err("a budget below the headers made a core");
            }
            let r = last().ok_or("a refused core left no decision record")?;
            if azos_decision::total() != before + 1 || r.verdict != azos_decision::Verdict::Refuse as u8 || r.n[0] != 0 || r.n[2] != 1 {
                return Err("the refusal record does not say that the budget held no headers");
            }
            let cut = make_core(6, &task, &run, 1500 + 4096, read).ok_or("a cut core was not made")?;
            let r = last().ok_or("a cut core left no decision record")?;
            if r.verdict != azos_decision::Verdict::Refuse as u8 || r.n[0] != cut.len() as u64 || r.n[2] == 0 {
                return Err("the record of a cut core does not name what was left out");
            }
            let whole = make_core(6, &task, &run, 64 * 1024, read).ok_or("a whole core was not made")?;
            let r = last().ok_or("a whole core left no decision record")?;
            if r.verdict != azos_decision::Verdict::Admit as u8 || r.n[0] != whole.len() as u64 || r.n[2] != 0 {
                return Err("the record of a whole core is not an admission");
            }
            return Ok(());
        }
        #[cfg(not(feature = "crashdump"))]
        Err("the crash dump (Kconfig CRASHDUMP) is off in this kernel")
    }
}

// Type zones of physical frames (Kconfig `PMM_TYPE_ZONES`, `crates/core/mm/src/zone.rs`):
// a page-table frame, once freed, is held by its zone: tagged, and none of a
// run of general allocations is handed it. The tag is read back from the
// frame descriptor, which does not depend on which hart the free landed on;
// the run of general pages is the behaviour. Canary `zone-share-canary`
// (`pmm::free` drops the tag and gives the frame to the cache and the buddy
// lists): the descriptor check fails, and the frame is usually the first
// general page handed out.
azos_ktest::ktest! {
    fn mm_zone_no_cross_type_reuse() {
        use azos_mm::{pmm, zone::Zone};
        if !pmm::zones_on() {
            return Err("the frame zones are off in this configuration");
        }
        let pt = pmm::alloc_page_zone(Zone::PageTable).map_err(|_| "a zoned allocation was refused")?;
        let phys = pt.as_usize();
        pmm::free_page(pt).map_err(|_| "a zoned frame was refused by free")?;
        let mut verdict = Ok(());
        if pmm::frame_zone(phys) != Some(Zone::PageTable) {
            verdict = Err("a freed page-table frame lost its zone");
        }
        // More than a hart's cache and a refill hold, so the frame would be
        // among them were it on the general lists.
        const RUN: usize = 192;
        let mut got = [0usize; RUN];
        let mut n = 0;
        while n < RUN {
            let Ok(p) = pmm::alloc_page() else { break };
            got[n] = p.as_usize();
            if got[n] == phys && verdict.is_ok() {
                verdict = Err("a freed page-table frame was handed out as a general page");
            }
            n += 1;
        }
        for &p in &got[..n] {
            let _ = pmm::free_page(azos_mm::addr::PhysAddr::new(p));
        }
        if verdict.is_ok() && pmm::zone_pages(Zone::PageTable).0 == 0 {
            verdict = Err("the zone holds no free frame after a free");
        }
        verdict
    }
}

// Every task stack's bottom page is unmapped in the kernel's table, read
// back through a fresh walk (`[MM] Stack guard readback`), so an overflow
// faults instead of running into the next stack.
azos_ktest::ktest! {
    fn sched_stack_guards_unmapped() {
        let (unmapped, total) = azos_sched::scheduler::stack_guard_readback();
        if total == 0 {
            Err("no task stack slot")
        } else if !azos_sched::scheduler::stack_guard_pages_active() {
            Err("the stack guard pages were never set up")
        } else if unmapped != total {
            Err("a task stack's guard page is mapped")
        } else {
            Ok(())
        }
    }
}

// riscv64: the boot's Zicboz choice and its zero-fill content. QEMU's
// `virt` CPU declares Zicboz and the probe confirms it, so the fast path
// must be on (`[MM] Zicboz cbo.zero fast path: enabled`) with a validated
// block size; then a page poisoned with 0xAA, freed and reallocated (the
// per-hart cache hands back the newest frame, the same one) must read back all zero:
// the zero-fill `alloc_page` runs is `cbo.zero` here, not the host tests'
// scalar stand-in. Canary `canary=zicboz-skip` (the boot ignores the DTB's
// Zicboz): the scalar fallback is chosen and this test is `not ok`. With
// Kconfig RV_ZICBOZ = n it asserts the opposite: the fast path stays off.
azos_ktest::ktest! {
    // arch-only: Zicboz is a RISC-V extension; aarch64's counterpart,
    // DC ZVA, is not wired (its pages are zeroed with plain stores).
    #[cfg(target_arch = "riscv64")]
    fn mm_zicboz_zero_fill() {
        use azos_arch::mmu::PAGE_SIZE;
        // Kconfig RV_ZICBOZ = n: the fast path must stay off although this
        // CPU declares Zicboz (the `[ISA]` line reads `zicboz=n`).
        if !azos_arch_api::isa::riscv64::ZICBOZ.allowed() {
            return if azos_arch::cache::zicboz_available() {
                Err("RV_ZICBOZ is n but the Zicboz fast path was selected")
            } else {
                Ok(())
            };
        }
        if !azos_arch::cache::zicboz_available() {
            return Err("the Zicboz fast path is off (scalar fallback) on a CPU that has Zicboz");
        }
        if azos_arch::cache::zicboz_block_size() == 0 {
            return Err("the Zicboz fast path has no block size");
        }
        let p = azos_mm::pmm::alloc_page().map_err(|_| "alloc_page failed")?;
        let addr = p.as_usize();
        // SAFETY: a frame this test owns until it frees it.
        unsafe { core::ptr::write_bytes(addr as *mut u8, 0xAA, PAGE_SIZE) };
        azos_mm::pmm::free_page(p).map_err(|_| "free_page failed")?;
        let again = azos_mm::pmm::alloc_page().map_err(|_| "alloc_page failed")?;
        let same = again.as_usize() == addr;
        // SAFETY: the reallocated frame, owned until freed below.
        let zero = unsafe { core::slice::from_raw_parts(again.as_usize() as *const u8, PAGE_SIZE) }
            .iter()
            .all(|&b| b == 0);
        let _ = azos_mm::pmm::free_page(again);
        if !same {
            Err("the freed frame was not handed back (the poison check reads nothing)")
        } else if !zero {
            Err("a reallocated page is not all zero")
        } else {
            Ok(())
        }
    }
}

// ── Lockdep (Kconfig LOCKDEP, N1) ───────────────────────────────────────────
//
// Two runtime canaries plant what lockdep exists to catch; the runner turns
// the violation into `not ok`. Unarmed, each test does the legal half.

static LD_A: azos_sync::SpinLock<u32> = azos_sync::SpinLock::new(0);
static LD_B: azos_sync::SpinLock<u32> = azos_sync::SpinLock::new(0);
static LD_IO: azos_sync::SpinLock<u32> = azos_sync::SpinLock::new(0);

azos_ktest::ktest! {
    fn lockdep_lock_order_consistent() {
        if !azos_sync::lockdep::ON {
            return Err("LOCKDEP is not on in this ktest kernel (Kconfig LOCKDEP_KTEST or LOCKDEP_Y)");
        }
        let edges = azos_sync::lockdep::stats().edges;
        {
            let mut a = LD_A.lock();
            let mut b = LD_B.lock();
            *a += 1;
            *b += 1;
        }
        // `canary=lockdep-abba`: the other order, in the same task (an
        // inversion needs no second CPU to be one).
        if canary!("lockdep-abba") {
            let mut b = LD_B.lock();
            let mut a = LD_A.lock();
            *a += 1;
            *b += 1;
        }
        if azos_sync::lockdep::stats().edges == edges {
            return Err("taking A then B recorded no lockdep edge");
        }
        Ok(())
    }
}

static LD_IRQ_A: azos_sync::SpinLock<u32> = azos_sync::SpinLock::new(0);
static LD_IRQ_B: azos_sync::SpinLock<u32> = azos_sync::SpinLock::new(0);

azos_ktest::ktest! {
    fn lockdep_irqsave_guards_release_in_reverse_order() {
        if !azos_sync::lockdep::ON {
            return Err("LOCKDEP is not on in this ktest kernel (Kconfig LOCKDEP_KTEST or LOCKDEP_Y)");
        }
        use azos_arch::Interrupts as _;
        if !azos_sync::preempt::irqs_enabled() {
            return Err("the test needs interrupts on to start");
        }
        let checked = azos_sync::lockdep::stats().irqsave_checks;
        let outer = LD_IRQ_A.lock_irqsave();
        let inner = LD_IRQ_B.lock_irqsave();
        // `canary=irqsave-out-of-order`: the outer guard first, which puts
        // interrupts back on under the inner one; the inner guard's release
        // is then the one lockdep reports, and its own restore leaves them
        // off.
        if canary!("irqsave-out-of-order") {
            drop(outer);
            drop(inner);
        } else {
            drop(inner);
            drop(outer);
        }
        let on = azos_sync::preempt::irqs_enabled();
        if !on {
            // Masked, the runner would fail every later test for sleeping
            // with interrupts off: put back before the verdict.
            azos_arch::ARCH.enable_all();
        }
        if azos_sync::lockdep::stats().irqsave_checks != checked + 2 {
            return Err("the two guard releases did not reach lockdep's irqsave check");
        }
        // Armed, the interrupt state is the symptom and lockdep's report the
        // verdict: the runner fails the test with it.
        if !on && !canary!("irqsave-out-of-order") {
            return Err("the guards were released in order and interrupts stayed off");
        }
        Ok(())
    }
}

// `canary=lockdep-early-abba` (from `early_main`, before the scheduler and
// before this runner): the ABBA `lockdep_lock_order_consistent` plants, on
// two other classes, from boot. Lockdep checks order from the first lock;
// this is the proof, and `lockdep_boot_phase_clean` the verdict.
static LD_EARLY_A: azos_sync::SpinLock<u32> = azos_sync::SpinLock::new(0);
static LD_EARLY_B: azos_sync::SpinLock<u32> = azos_sync::SpinLock::new(0);

/// Called once by `early_main` (boot hart, interrupts off, one CPU): with
/// the canary armed, A then B, then B then A. Single-threaded, so the
/// second order cannot deadlock; lockdep reports it before the spin.
pub(crate) fn lockdep_early_abba() {
    if azos_sync::lockdep::ON && canary!("lockdep-early-abba") {
        for first in [true, false] {
            let (x, y) = if first { (&LD_EARLY_A, &LD_EARLY_B) } else { (&LD_EARLY_B, &LD_EARLY_A) };
            let mut gx = x.lock();
            let mut gy = y.lock();
            *gx += 1;
            *gy += 1;
        }
    }
}

azos_ktest::ktest! {
    fn lockdep_boot_phase_clean() {
        if !azos_sync::lockdep::ON {
            return Err("LOCKDEP is not on in this ktest kernel (Kconfig LOCKDEP_KTEST or LOCKDEP_Y)");
        }
        // Claimed once (the runner counts a violation outside any test).
        let n = LOCKDEP_BOOT.swap(0, Ordering::Relaxed);
        if n != 0 {
            LOCKDEP_IN_TESTS.fetch_add(n, Ordering::Relaxed);
            kprintln!("# lockdep: {} violation(s) before the first test (the `# lockdep:` lines above)", n);
            return Err("lockdep violation during boot, before the scheduler");
        }
        Ok(())
    }
}

// A fault, or a forced stop at a return to user mode, ends a task with the
// trap's interrupt mask still on, and the exit hook takes sleeping locks. A
// kernel task stands in for the trap: it masks interrupts and exits. Under
// lockdep the hook's sleeping lock with interrupts off is a violation, which
// fails the test; `task_exit_with_code` opens interrupts first. Canary
// `exit-irq-masked-canary`: it does not.
static MASKED_EXIT_STARTED: AtomicBool = AtomicBool::new(false);

fn masked_exit(_: usize) {
    use azos_arch::Interrupts;
    MASKED_EXIT_STARTED.store(true, Ordering::Release);
    let _ = azos_arch::ARCH.disable_all();
    azos_sched::task_exit_with_code(0)
}

azos_ktest::ktest_late! {
    fn a_task_that_exits_with_interrupts_masked_runs_the_exit_hook_unmasked() {
        if !azos_sync::lockdep::ON {
            return Err("LOCKDEP is not on in this ktest kernel (Kconfig LOCKDEP_KTEST or LOCKDEP_Y)");
        }
        MASKED_EXIT_STARTED.store(false, Ordering::Release);
        azos_sched::task_create_affinity("masked-exit", masked_exit, 0, azos_sched::DEFAULT_PRIORITY, -1);
        wait("the masked-exit task did not start", || MASKED_EXIT_STARTED.load(Ordering::Acquire))?;
        // Its exit, hook included, runs within these sleeps.
        azos_syscall::sleep::sleep_ms(200);
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn lockdep_no_spinlock_across_block_io() {
        if !azos_sync::lockdep::ON {
            return Err("LOCKDEP is not on in this ktest kernel (Kconfig LOCKDEP_KTEST or LOCKDEP_Y)");
        }
        // A one-sector read through the block layer (an error without a
        // disk: the check is at the layer's entry). `canary=lockdep-spin-blk`
        // holds a SpinLock across it, the rt7 shape.
        let mut sector = [0u8; 512];
        let held = if canary!("lockdep-spin-blk") { Some(LD_IO.lock()) } else { None };
        let _ = azos_drv_block::blkdev::read(0, 1, &mut sector);
        drop(held);
        Ok(())
    }
}

// The ring-3 link-key read (the `linkkey` endpoint) runs its reader, a
// block-layer read of the reserved sector, with no SpinLock held: the hook
// is copied out of its lock first. The boot's reader returns before the
// block layer on a kernel without a disk, and no ktest reached the syscall,
// so lockdep never saw the guard that used to live through the call. This
// probe reader enters the block layer unconditionally (an error without a
// disk; the lockdep check is at the layer's entry). A late test: lockdep's
// sleep and device-wait checks start at a CPU's first context switch.
fn link_key_probe_reader(out: &mut [u8; azos_syscall::link_key::LINK_KEY_BYTES]) -> bool {
    let mut sector = [0u8; 512];
    let _ = azos_drv_block::blkdev::read(0, 1, &mut sector);
    out[0] = 1;
    true
}

azos_ktest::ktest_late! {
    fn link_key_hook_runs_unlocked() {
        use azos_syscall::link_key::{read_key_via_hook, replace_link_key_read_hook, LINK_KEY_BYTES};
        if !azos_sync::lockdep::ON {
            return Err("LOCKDEP is not on in this ktest kernel (Kconfig LOCKDEP_KTEST or LOCKDEP_Y)");
        }
        let prev = replace_link_key_read_hook(Some(link_key_probe_reader));
        let mut key = [0u8; LINK_KEY_BYTES];
        let got = read_key_via_hook(&mut key);
        replace_link_key_read_hook(prev);
        if !got || key[0] != 1 {
            return Err("the installed link-key reader did not run");
        }
        Ok(())
    }
}

// ── Lockdep, part b (N1b): scopes, IRQ safety, hold times, rule F7 ──────────
//
// Each test does the legal half; its runtime canary plants the violation the
// check exists for, and the runner turns the report into `not ok`. Interrupt
// context is simulated with `isr_depth::enter`/`exit` under `IrqOff`: what
// lockdep reads, without a canary on the tick path.

fn ld_on(what: &'static str, on: bool) -> Result<(), &'static str> {
    if azos_sync::lockdep::ON && on { Ok(()) } else { Err(what) }
}

/// `f` as if in an interrupt handler on this CPU (interrupts off, the ISR
/// depth this CPU's trap arm keeps raised).
fn ld_as_irq<R>(f: impl FnOnce(usize) -> R) -> R {
    use azos_arch::Cpu as _;
    let _irq = azos_sync::scope::IrqOff::new();
    let me = azos_arch::ARCH.hart_id();
    azos_sync::isr_depth::enter(me);
    let r = f(me);
    azos_sync::isr_depth::exit(me);
    r
}

pub(crate) static LD_OWNED: azos_sync::scope::CpuOwned<u32> = azos_sync::scope::CpuOwned::with_init(ld_owned_init);
unsafe fn ld_owned_init(p: *mut azos_sync::SpinLock<u32>) {
    // SAFETY: `PerCpuVar::attach`'s contract: zeroed, aligned, ours.
    unsafe { p.write(azos_sync::SpinLock::new(0)) };
}
// SAFETY: all-zero is a valid u32.
pub(crate) static LD_PERCPU: azos_sync::scope::PerCpu<u32> = unsafe { azos_sync::scope::PerCpu::zeroed() };

/// The per-CPU variables the tests below keep in the areas.
pub(crate) fn for_each_percpu_var(f: &mut dyn FnMut(&'static dyn azos_percpu::PerCpuVar)) {
    f(&LD_OWNED);
    f(&LD_PERCPU);
}

static LD_OBJ_AS: azos_sync::scope::Object<u32, 1> = azos_sync::scope::Object::new(0);
static LD_OBJ_F1: azos_sync::scope::Object<u32, 2> = azos_sync::scope::Object::new(0);
static LD_OBJ_F2: azos_sync::scope::Object<u32, 2> = azos_sync::scope::Object::new(0);

azos_ktest::ktest_late! {
    fn lockdep_scope_rules() {
        ld_on("LOCKDEP or LOCKDEP_SCOPE_CHECKS is off in this ktest kernel", azos_sync::lockdep::SCOPE_CHECKS)?;
        use azos_arch::Cpu as _;
        let n = azos_percpu::nr_cpu_ids();
        let checks = azos_sync::lockdep::stats().scope_checks;
        // CpuOwned: another CPU's from task context, this CPU's from an
        // interrupt; PerCpu with earned tokens; Objects in level order.
        let me = { let _irq = azos_sync::scope::IrqOff::new(); azos_arch::ARCH.hart_id() };
        let other = (me + 1) % n;
        *LD_OWNED.lock_on(other) += 1;
        ld_as_irq(|me| *LD_OWNED.lock_on(me) += 1);
        {
            let irq = azos_sync::scope::IrqOff::new();
            LD_PERCPU.with_mut(&irq, |v| *v += 1);
            let p = azos_sync::critical_section();
            LD_PERCPU.with(&p, |v| { let _ = *v; });
        }
        {
            let a = LD_OBJ_AS.lock();
            let _f = LD_OBJ_F1.lock_under(&a);
        }
        {
            let (mut x, mut y) = azos_sync::scope::Object::lock_pair(&LD_OBJ_F1, &LD_OBJ_F2);
            *x += 1;
            *y += 1;
        }
        // `canary=lockdep-scope-irq`: another CPU's CpuOwned from interrupt
        // context. `canary=lockdep-scope-preempt`: a PerCpu reached with a
        // token assumed while interrupts and preemption are on.
        if canary!("lockdep-scope-irq") && n > 1 {
            ld_as_irq(|_| *LD_OWNED.lock_on(other) += 1);
        }
        if canary!("lockdep-scope-preempt") {
            // SAFETY: deliberately false (the canary): interrupts are on.
            let tok = unsafe { azos_sync::scope::IrqOff::assume() };
            LD_PERCPU.with_mut(&tok, |v| *v += 1);
        }
        if azos_sync::lockdep::stats().scope_checks == checks {
            return Err("no scoped access reached lockdep's scope check");
        }
        Ok(())
    }
}

static LD_IRQ: azos_sync::SpinLock<u32> = azos_sync::SpinLock::new(0);

azos_ktest::ktest_late! {
    fn lockdep_irq_safe_class_taken_irqsave() {
        ld_on("LOCKDEP or LOCKDEP_IRQ_INFERENCE is off in this ktest kernel", azos_sync::lockdep::IRQ_INFERENCE)?;
        if !azos_sync::preempt::irqs_enabled() {
            return Err("the late runner runs with interrupts off: the task-side half tests nothing");
        }
        // Taken in interrupt context: the class is IRQ-safe from here.
        ld_as_irq(|_| *LD_IRQ.lock() += 1);
        // The legal task-side use: interrupts off while held.
        *LD_IRQ.lock_irqsave() += 1;
        // `canary=lockdep-irq-inversion`: with interrupts on, where the
        // interrupt that takes it would spin on this CPU forever.
        if canary!("lockdep-irq-inversion") {
            *LD_IRQ.lock() += 1;
        }
        Ok(())
    }
}

static LD_HOLD: azos_sync::SpinLock<u32> = azos_sync::SpinLock::new(0);

azos_ktest::ktest_late! {
    fn lockdep_spinlock_hold_bounded() {
        ld_on("LOCKDEP is off in this ktest kernel", true)?;
        use azos_arch::Cpu as _;
        let limit = azos_sync::lockdep::hold_limit_ticks();
        if limit == 0 {
            return Err("lockdep has no timebase (set_timebase_hz): holds are not timed");
        }
        let key = LD_HOLD.lockdep_key();
        let holds = azos_sync::lockdep::class_info(key).map_or(0, |c| c.holds);
        *LD_HOLD.lock() += 1;
        if azos_sync::lockdep::class_info(key).map_or(0, |c| c.holds) != holds + 1 {
            return Err("a SpinLock hold was not added to its class's histogram");
        }
        // `canary=lockdep-hold`: hold it twice LOCK_MAX_HOLD_US (an
        // iteration cap backs the timer up).
        if canary!("lockdep-hold") {
            let mut g = LD_HOLD.lock();
            let t0 = azos_arch::ARCH.now_ticks();
            let mut spins = 0u64;
            while azos_arch::ARCH.now_ticks().wrapping_sub(t0) <= 2 * limit && spins < 1 << 32 {
                core::hint::spin_loop();
                spins += 1;
            }
            *g += 1;
            drop(g);
            // With LOCKDEP_HOLD_ENFORCE the runner fails this test on
            // lockdep's report alone (the `ktest hold bound, -icount` rows:
            // this check stays out of it, so the row's canary proves the
            // enforcement, not this test); without it (the QEMU board's
            // default: emulated wall time is host load) the report is a note,
            // and this check fails it. Not asserted unarmed: one increment
            // under an emulator is not guaranteed to stay under the bound.
            if !azos_sync::lockdep::HOLD_ENFORCE
                && azos_sync::lockdep::class_info(key).map_or(0, |c| c.max_ticks) > limit {
                return Err("LD_HOLD was held past LOCK_MAX_HOLD_US (lockdep's hold histogram)");
            }
        }
        Ok(())
    }
}

// Rule F7: a holder on CPU 1 and a contender on CPU 2, both kernel tasks;
// the holder is real-time, and so is the contender only under the canary.
// The holder keeps the lock until lockdep counts the contender's contended
// path on THIS lock (`watch_contended`): the global `Stats::contended` moves
// with every lock in the kernel, and releasing on it let the contender take
// LD_PI on its fast path, no F7 check, a canary boot that stayed `ok`.
static LD_PI: azos_sync::kmutex::Mutex<u32> = azos_sync::kmutex::Mutex::new(0);
static LD_PI_HELD: AtomicBool = AtomicBool::new(false);
/// Set by the contender just before its `lock()`: diagnostics only.
static LD_PI_WAITING: AtomicBool = AtomicBool::new(false);
static LD_PI_DONE: AtomicUsize = AtomicUsize::new(0);

/// The holder's deadline: a quarter of the runner's wait, so a contender
/// that never arrives ends in the runner's checks, not its timeout.
const LD_PI_HOLD_MS: u64 = azos_limits::KTEST_LATE_TIMEOUT_MS as u64 / 4;

fn ld_pi_holder(_: usize) {
    let mut g = LD_PI.lock();
    LD_PI_HELD.store(true, Ordering::Release);
    let deadline = azos_time::now()
        .saturating_add(azos_syscall::sleep::ms_to_ticks(LD_PI_HOLD_MS));
    while azos_sync::lockdep::watched_contended_hits() == 0 {
        if azos_time::now() >= deadline {
            break;
        }
        core::hint::spin_loop();
    }
    *g += 1;
    drop(g);
    LD_PI_DONE.fetch_add(1, Ordering::Release);
}

fn ld_pi_contender(_: usize) {
    while !LD_PI_HELD.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    LD_PI_WAITING.store(true, Ordering::Release);
    *LD_PI.lock() += 1;
    LD_PI_DONE.fetch_add(1, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn lockdep_rt_tasks_share_only_spinlocks() {
        ld_on("LOCKDEP or LOCKDEP_RT_CROSS_CPU is off in this ktest kernel", azos_sync::lockdep::RT_CROSS_CPU)?;
        if azos_percpu::nr_cpu_ids() < 3 {
            return Err("needs 3 CPUs (the runner on 0, a holder on 1, a contender on 2)");
        }
        let rt = azos_sched::RT_PRIORITY_THRESHOLD - 2;
        let contender = if canary!("lockdep-rt-pi") { rt } else { azos_sched::DEFAULT_PRIORITY };
        LD_PI_HELD.store(false, Ordering::Release);
        LD_PI_WAITING.store(false, Ordering::Release);
        LD_PI_DONE.store(0, Ordering::Release);
        azos_sync::lockdep::watch_contended(&LD_PI as *const _ as usize);
        azos_sched::task_create_affinity("ld-pi-holder", ld_pi_holder, 0, rt, 1);
        azos_sched::task_create_affinity("ld-pi-contender", ld_pi_contender, 0, contender, 2);
        let done = wait("the Mutex holder and contender did not both finish", || LD_PI_DONE.load(Ordering::Acquire) == 2);
        let hits = azos_sync::lockdep::watched_contended_hits();
        let f7 = azos_sync::lockdep::watched_rt_cross_hits();
        azos_sync::lockdep::watch_contended(0);
        done?;
        if hits == 0 {
            return Err(if LD_PI_WAITING.load(Ordering::Acquire) {
                "the Mutex was never contended (holder timed out): rule F7 was not exercised"
            } else {
                "the contender never reached the Mutex: rule F7 was not exercised"
            });
        }
        // F7 is report-only: lockdep notes it and the
        // runner fails nothing, so the test reads the rule's own counter.
        // Its pass side has a fair contender (no hit); `lockdep-rt-pi` makes
        // it RT, and a lockdep that misses the hit leaves this `ok`. Only a
        // hit on this test's lock counts (an RT task elsewhere may hit F7
        // meanwhile, a note of its own: one on seams.rs's lock, right after
        // this one, left `rt_cross_cpu_last` naming that lock).
        if f7 != 0 {
            return Err("lockdep noted RT tasks on CPUs 1 and 2 contending one Mutex (rule F7)");
        }
        Ok(())
    }
}


// ── Spin-wait and CAS ─────────────────────────────────────────
//
// `SpinWait` (arch/api spin.rs) on the path this boot selected:
// the extension (Zacas/Zawrs, LSE, WAITPKG) or the fallback, whichever the
// `[SPIN]` boot line names. The same tests pass on both.

static SPIN_L: azos_sync::SpinLock<u64> = azos_sync::SpinLock::new(0);

azos_ktest::ktest! {
    fn spin_wait_cas_semantics() {
        use azos_arch::{CasOrder, SpinWait as _, ARCH};
        use core::sync::atomic::{AtomicU32, AtomicU64};
        let r = Ordering::Relaxed;
        let w = AtomicU32::new(5);
        if ARCH.cas32(&w, 5, 9, CasOrder::Acquire) != Ok(5) || w.load(r) != 9 {
            return Err("cas32 on a matching word did not swap");
        }
        if ARCH.cas32(&w, 5, 7, CasOrder::AcqRel) != Err(9) || w.load(r) != 9 {
            return Err("cas32 on a different word swapped or misreported");
        }
        // Bit 31 set: `amocas.w`/`lr.w` sign-extend; the compare must not.
        let s = AtomicU32::new(0xFFFF_FFFF);
        if ARCH.cas32(&s, 0xFFFF_FFFF, 0x8000_0000, CasOrder::Release) != Ok(0xFFFF_FFFF)
            || s.load(r) != 0x8000_0000
            || ARCH.cas32(&s, 0x8000_0000, 1, CasOrder::Relaxed) != Ok(0x8000_0000)
        {
            return Err("cas32 mishandled a word with bit 31 set");
        }
        let d = AtomicU64::new(0xFFFF_FFFF_0000_0001);
        if ARCH.cas64(&d, 0x0000_0000_0000_0001, 2, CasOrder::Acquire).is_ok()
            || ARCH.cas64(&d, 0xFFFF_FFFF_0000_0001, 3, CasOrder::AcqRel) != Ok(0xFFFF_FFFF_0000_0001)
            || d.load(r) != 3
        {
            return Err("cas64 compared or swapped only the low half");
        }
        // Exchange: the old value back, the new one stored, all 64 bits.
        let x = AtomicU32::new(0x8000_0001);
        if ARCH.swap32(&x, 7, CasOrder::Acquire) != 0x8000_0001 || ARCH.swap32(&x, 0, CasOrder::Release) != 7
            || x.load(r) != 0
        {
            return Err("swap32 did not exchange");
        }
        let y = AtomicU64::new(0xFFFF_FFFF_0000_0005);
        if ARCH.swap64(&y, 9, CasOrder::AcqRel) != 0xFFFF_FFFF_0000_0005 || y.load(r) != 9 {
            return Err("swap64 did not exchange all 64 bits");
        }
        // A word that already differs: no wait at all, the value back.
        if ARCH.wait_while32(&s, 0x8000_0001) != 1 || ARCH.wait_while64(&d, 0) != 3 {
            return Err("wait_while did not return the differing value");
        }
        // One hint step on a word that differs must return (no stall).
        ARCH.wait_hint32(&s, 0xFFFF_FFFF);
        ARCH.wait_hint64(&d, 4);
        ARCH.cpu_relax();
        // The lock's own word: acquire, release, then it is free.
        azos_sync::spinlock::azos_spin_acquire_release(&SPIN_L);
        if SPIN_L.try_lock().is_none() {
            return Err("SpinLock still held after acquire and release");
        }
        Ok(())
    }
}

static SPIN_DONE: AtomicUsize = AtomicUsize::new(0);

/// Rounds per contender: a test parameter (enough to interleave under TCG).
const SPIN_ROUNDS: u64 = 20_000;

fn spin_contender(_: usize) {
    for _ in 0..SPIN_ROUNDS {
        let mut g = SPIN_L.lock();
        // A read-modify-write the lock alone protects, with a window.
        let v = *g;
        core::hint::black_box(());
        *g = v + 1;
    }
    SPIN_DONE.fetch_add(1, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn spin_lock_contended_cross_cpu() {
        if azos_percpu::nr_cpu_ids() < 3 {
            return Err("needs 3 CPUs (the runner on 0, contenders on 1 and 2)");
        }
        *SPIN_L.lock() = 0;
        SPIN_DONE.store(0, Ordering::Release);
        let p = azos_sched::DEFAULT_PRIORITY;
        azos_sched::task_create_affinity("spin-c1", spin_contender, 0, p, 1);
        azos_sched::task_create_affinity("spin-c2", spin_contender, 0, p, 2);
        wait("the two SpinLock contenders did not finish", || SPIN_DONE.load(Ordering::Acquire) == 2)?;
        if *SPIN_L.lock() != 2 * SPIN_ROUNDS {
            return Err("two CPUs lost an increment under the SpinLock");
        }
        Ok(())
    }
}

// ── free_pages() against a hart that refills and flushes its cache ─────────
//
// A task on another CPU allocates `PCP_CHURN` frames and frees them all, over and over: each
// round crosses the cache's refill (empty) and flush (`PMM_PCP_HIGH`) edges.
// CPU 0 reads `free_pages()` as fast as it can. The churner counts the
// allocations it has started and the frees it has finished, so the frames out
// of the allocator at any instant of a read are at most `started(after) -
// freed(before)`; a read below `floor - that` lost frames that were in flight
// between the lists and the cache. `floor` is the lowest count seen with the
// churner idle.

const PCP_CHURN: usize = 3 * azos_limits::PMM_PCP_HIGH as usize;
const PCP_CYCLES: usize = 3000;
const PCP_BOUND_MS: u64 = 60_000;

static PCP_HELD: [AtomicUsize; PCP_CHURN] = [const { AtomicUsize::new(0) }; PCP_CHURN];
static PCP_STARTED: AtomicUsize = AtomicUsize::new(0);
static PCP_FREED: AtomicUsize = AtomicUsize::new(0);
static PCP_CYCLE: AtomicUsize = AtomicUsize::new(0);
static PCP_GO: AtomicBool = AtomicBool::new(false);

fn pcp_churner(_: usize) {
    while !PCP_GO.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    for _ in 0..PCP_CYCLES {
        let mut got = 0;
        while got < PCP_CHURN {
            PCP_STARTED.fetch_add(1, Ordering::SeqCst);
            match azos_mm::pmm::alloc(0, 0, 0) {
                Some(p) => {
                    PCP_HELD[got].store(p.0, Ordering::Relaxed);
                    got += 1;
                }
                None => {
                    PCP_FREED.fetch_add(1, Ordering::SeqCst);
                    break;
                }
            }
        }
        for h in &PCP_HELD[..got] {
            let _ = azos_mm::pmm::free(azos_mm::pmm::Pfn(h.load(Ordering::Relaxed)), 0);
            PCP_FREED.fetch_add(1, Ordering::SeqCst);
        }
        PCP_CYCLE.fetch_add(1, Ordering::Release);
    }
}

azos_ktest::ktest_late! {
    fn pmm_free_pages_counts_frames_in_flight() {
        if azos_percpu::nr_cpu_ids() < 2 {
            return Err("needs 2 CPUs (the reader on 0, the churner elsewhere)");
        }
        PCP_STARTED.store(0, Ordering::SeqCst);
        PCP_FREED.store(0, Ordering::SeqCst);
        PCP_CYCLE.store(0, Ordering::Release);
        PCP_GO.store(false, Ordering::Release);
        azos_sched::task_create_affinity("pcp-churn", pcp_churner, 0, azos_sched::DEFAULT_PRIORITY, -1);
        let (mut floor, mut ceil) = (usize::MAX, 0usize);
        for _ in 0..2000 {
            let f = azos_mm::pmm::free_pages();
            floor = floor.min(f);
            ceil = ceil.max(f);
        }
        let deadline = claim_pi_now_ms() + PCP_BOUND_MS;
        PCP_GO.store(true, Ordering::Release);
        let (mut under, mut over, mut reads) = (0usize, 0usize, 0u64);
        while PCP_CYCLE.load(Ordering::Acquire) < PCP_CYCLES && claim_pi_now_ms() < deadline {
            let freed0 = PCP_FREED.load(Ordering::SeqCst);
            let f = azos_mm::pmm::free_pages();
            let out = PCP_STARTED.load(Ordering::SeqCst).saturating_sub(freed0);
            under = under.max((floor.saturating_sub(out)).saturating_sub(f));
            over = over.max(f.saturating_sub(ceil));
            reads += 1;
        }
        let done = PCP_CYCLE.load(Ordering::Acquire) == PCP_CYCLES;
        kprintln!("# pmm_free_pages: {} reads, idle spread {}, worst undercount {}, worst overcount {}",
                  reads, ceil - floor, under, over);
        if !done {
            return Err("the churner did not finish its rounds");
        }
        if under != 0 {
            return Err("free_pages() read below the frames the churner left free: frames in flight between the lists and a cache are counted nowhere");
        }
        Ok(())
    }
}

// ── Frame allocation from interrupts and the buddy lock's hold bound ───────
//
// The free lists are taken with interrupts masked, so the timer interrupt
// can allocate a frame on a hart that was inside the lock a moment before:
// the hart allocates in a loop while each tick there allocates too. With the
// lock taken unmasked, a tick inside the hold spins on itself and the hart
// never comes back.

const IRQ_ALLOC_TICKS: u32 = 5;
const IRQ_ALLOC_BOUND_MS: u64 = 10_000;

azos_ktest::ktest_late! {
    fn pmm_alloc_from_the_timer_interrupt() {
        use azos_arch_api::Cpu;
        // No migration while armed: the ticks counted are this hart's.
        let _pin = azos_sync::critical_section();
        let hart = azos_arch::ARCH.hart_id();
        azos_mm::pmm::ktest_irq_alloc::arm(hart);
        let deadline = claim_pi_now_ms() + IRQ_ALLOC_BOUND_MS;
        let mut rounds = 0u64;
        while azos_mm::pmm::ktest_irq_alloc::ticks() < IRQ_ALLOC_TICKS && claim_pi_now_ms() < deadline {
            if let Some(p) = azos_mm::pmm::alloc(1, azos_mm::pmm::ANY_COLOUR, azos_mm::pmm::ANY_NODE) {
                let _ = azos_mm::pmm::free(p, 1);
            }
            rounds += 1;
        }
        let (ok, dry) = azos_mm::pmm::ktest_irq_alloc::disarm();
        kprintln!("# pmm irq alloc: {} rounds, {} ticks allocated, {} found no block", rounds, ok, dry);
        if ok + dry < IRQ_ALLOC_TICKS {
            return Err("too few timer ticks reached the hart while it allocated");
        }
        if ok == 0 {
            return Err("no tick could allocate a frame");
        }
        Ok(())
    }
}

// Canary `buddy-rotate-hot-canary`: the one-time list rotation is back on
// the allocation path, so an allocation that meets a new seed walks the lists.
azos_ktest::ktest_late! {
    fn pmm_new_seed_walks_no_list_on_alloc() {
        let walked = azos_mm::pmm::ktest_unseen_seed_walk();
        if !azos_limits::ALLOC_RANDOM {
            return Ok(());
        }
        if walked != 0 {
            kprintln!("# pmm: an allocation's seed check walked {} blocks", walked);
            return Err("an allocation rotated the free lists under the lock");
        }
        Ok(())
    }
}

// ── The kernel heap's ceiling ───────────────────────────────────────────────
//
// The heap takes pages on demand, at most KERNEL_HEAP_SIZE of them: large
// requests are made until one is refused, and the pages held must never pass
// the ceiling. Canary `kheap-ceiling-canary` (the ceiling not checked): the
// requests go past it.

const CEIL_CHUNKS: usize = 264;
static CEIL_HELD: [AtomicUsize; CEIL_CHUNKS] = [const { AtomicUsize::new(0) }; CEIL_CHUNKS];

azos_ktest::ktest_late! {
    fn kheap_never_holds_more_than_its_ceiling() {
        use core::alloc::Layout;
        let ceiling = azos_mm::kheap::size();
        let chunk = (ceiling / 256).next_multiple_of(azos_arch::PAGE_SIZE).max(azos_arch::PAGE_SIZE);
        let lay = Layout::from_size_align(chunk, azos_arch::PAGE_SIZE).map_err(|_| "layout")?;
        let (mut got, mut peak) = (0usize, 0usize);
        while got < CEIL_CHUNKS {
            let p = unsafe { alloc::alloc::alloc(lay) };
            if p.is_null() { break; }
            CEIL_HELD[got].store(p as usize, Ordering::Relaxed);
            got += 1;
            peak = peak.max(azos_mm::kheap::held());
        }
        for h in &CEIL_HELD[..got] {
            unsafe { alloc::alloc::dealloc(h.load(Ordering::Relaxed) as *mut u8, lay) };
        }
        kprintln!("# kheap: ceiling {} KiB, {} chunks of {} KiB, peak held {} KiB",
                  ceiling >> 10, got, chunk >> 10, peak >> 10);
        if got == CEIL_CHUNKS {
            return Err("no request was refused before the chunk budget ran out");
        }
        if peak > ceiling {
            return Err("the heap held more pages than KERNEL_HEAP_SIZE");
        }
        Ok(())
    }
}

// ── A reused kernel stack slot is seen fresh on every CPU ──────────────────
//
// A reader on another CPU caches the translation of a stack's first word;
// the stack is given back past the CPU cache (unmapped here, its slot
// pending), the pending slots are invalidated and freed, and the same slot
// is mapped again over new frames with a new word. The reader must see the
// new word. Canary `kstack-reuse-no-shootdown-canary` (no invalidation): its
// stale translation still reaches the old frame.

const KSR_OLD: u64 = 0x5afe_0001_0bad_0001;
const KSR_NEW: u64 = 0x5afe_0002_900d_0002;
static KSR_VA: AtomicUsize = AtomicUsize::new(0);
static KSR_STEP: AtomicUsize = AtomicUsize::new(0);
static KSR_SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn ksr_reader(_: usize) {
    let va = KSR_VA.load(Ordering::Acquire);
    // Step 1: cache the translation here.
    let first = unsafe { core::ptr::read_volatile(va as *const u64) };
    KSR_SEEN.store(first, Ordering::Release);
    KSR_STEP.store(1, Ordering::Release);
    while KSR_STEP.load(Ordering::Acquire) != 2 { core::hint::spin_loop(); }
    // Step 3: read again through whatever this CPU still holds.
    KSR_SEEN.store(unsafe { core::ptr::read_volatile(va as *const u64) }, Ordering::Release);
    KSR_STEP.store(3, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn kstack_reused_slot_is_seen_fresh_on_every_cpu() {
        if azos_percpu::nr_cpu_ids() < 2 {
            return Err("needs 2 CPUs (the reader elsewhere)");
        }
        let here = azos_arch_api::Cpu::hart_id(&azos_arch::ARCH);
        let other = if here == 0 { 1 } else { 0 };
        let b = azos_mm::kstack::ktest_alloc_uncached().ok_or("no stack slot")?;
        unsafe { core::ptr::write_volatile(b as *mut u64, KSR_OLD) };
        KSR_VA.store(b, Ordering::Release);
        KSR_STEP.store(0, Ordering::Release);
        azos_sched::task_create_affinity("ksr-read", ksr_reader, 0, azos_sched::DEFAULT_PRIORITY, other as i8);
        let deadline = claim_pi_now_ms() + 10_000;
        while KSR_STEP.load(Ordering::Acquire) != 1 && claim_pi_now_ms() < deadline { core::hint::spin_loop(); }
        if KSR_STEP.load(Ordering::Acquire) != 1 { return Err("the reader never ran"); }
        if KSR_SEEN.load(Ordering::Acquire) != KSR_OLD { return Err("the reader did not see the first word"); }
        azos_mm::kstack::ktest_free_uncached(b);
        azos_mm::kstack::flush_pending();
        let b2 = azos_mm::kstack::ktest_alloc_uncached().ok_or("no stack slot the second time")?;
        if b2 != b { azos_mm::kstack::free(b2); return Err("the freed slot did not come back first"); }
        unsafe { core::ptr::write_volatile(b2 as *mut u64, KSR_NEW) };
        KSR_STEP.store(2, Ordering::Release);
        while KSR_STEP.load(Ordering::Acquire) != 3 && claim_pi_now_ms() < deadline { core::hint::spin_loop(); }
        let seen = KSR_SEEN.load(Ordering::Acquire);
        azos_mm::kstack::free(b2);
        if KSR_STEP.load(Ordering::Acquire) != 3 { return Err("the reader never read the second time"); }
        if seen != KSR_NEW {
            kprintln!("# kstack reuse: the reader saw {:#x}, not {:#x}", seen, KSR_NEW);
            return Err("a CPU still reached the old frame through the reused slot");
        }
        Ok(())
    }
}

// ── SpinLock fairness: FIFO and a bounded wait ────────────────
//
// Four contenders, one per CPU, take one SpinLock back to back with
// interrupts off. Each counts, per acquisition, the acquisitions by others
// between its arrival (a read of the shared count just before the spin,
// `lock_marked`) and
// its own: the queued lock (Kconfig SPINLOCK_IMPL = mcs) serves waiters in
// arrival order, so at most the other three go first; a test-and-set lock
// lets the CPU that just released retake it, and a waiter is passed over
// for as long as that CPU keeps winning. The bound is in acquisitions, not
// time: under TCG a vCPU's host slice decides how long a hold lasts, not
// how many others precede a waiter. The wait (ticks, printed in ns: under
// `-icount shift=0` one ns is one guest instruction) is printed, not judged.
// A waiter descheduled (by the host, or at a vCPU slice end under
// -icount) between its arrival read and its enqueue is passed by
// acquisitions it was not yet queued for. Under the queued lock the count
// is therefore re-read where the lock fixes the waiter's turn
// (`qspinlock::order_mark`: its pending bit or its tail CAS), and an
// acquisition that took the fast path (a word of 0: nobody held or waited)
// passed nobody; the arrival read stays for the test-and-set lock, which
// has no such point. Gate 8cd61b5a (`ktest futex canary (rv)`): mcs, one
// waiter passed by 2780 in a 4.2 ms host pause before its enqueue (late=3).
// `marked` counts the acquisitions the hook saw: 0 under mcs means the
// hook is dead and the verdict would be vacuous, so the test fails.
// The test sums every bypass past the bound (`excess`) and fails above an
// eighth of the acquisitions.
// Measured on rv64, 8000 acquisitions, gate MTTCG: mcs excess 0-49 (late
// 0-6; 21 late at host load 22), ttas 8140-11820 (passed-by max
// 2176-4125). Under -icount -smp 4: mcs passed-by max 3, ttas 1486.

const FIFO_CONTENDERS: usize = 4;
const FIFO_ROUNDS: u64 = 2_000;
/// A host that never runs two contenders at once queues nobody in
/// `FIFO_ROUNDS`: they go on until the hook has fired, up to this many.
const FIFO_ROUNDS_MAX: u64 = 16 * FIFO_ROUNDS;

static FIFO_L: azos_sync::SpinLock<u64> = azos_sync::SpinLock::new(0);
static FIFO_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static FIFO_READY: AtomicUsize = AtomicUsize::new(0);
static FIFO_DONE: AtomicUsize = AtomicUsize::new(0);
static FIFO_ABORT: AtomicBool = AtomicBool::new(false);
/// The arrivals the contender that gave up saw (the start barrier's count).
static FIFO_ABORT_SEEN: AtomicUsize = AtomicUsize::new(0);
static FIFO_MAX_OVER: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_LATE: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_EXCESS: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_MAX_WAIT: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_SUM_WAIT: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_MARKED: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_ROUNDS_RUN: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_ANY_MARK: AtomicBool = AtomicBool::new(false);
/// The count each CPU read where the queued lock fixed its turn (by
/// `ARCH.hart_id()`, the index `qspinlock` keys its nodes by).
const FIFO_NO_MARK: u64 = u64::MAX;
static FIFO_MARK: [core::sync::atomic::AtomicU64; azos_limits::NR_CPUS as usize] =
    [const { core::sync::atomic::AtomicU64::new(FIFO_NO_MARK) }; azos_limits::NR_CPUS as usize];

/// `qspinlock::order_mark`'s hook for `FIFO_L`.
fn fifo_order_mark() {
    use azos_arch::{Cpu as _, ARCH};
    if let Some(m) = FIFO_MARK.get(ARCH.hart_id()) {
        m.store(FIFO_COUNT.load(Ordering::Relaxed), Ordering::Relaxed);
    }
}

fn fifo_contender(c: usize) {
    use azos_arch::{Cpu as _, Interrupts as _, ARCH};
    let r = Ordering::Relaxed;
    // Start together: a contender that ran alone would measure nothing.
    // Bounded, and yielding: a contender whose sibling never starts gives
    // up (the test fails) instead of holding its CPU.
    FIFO_READY.fetch_add(1, Ordering::AcqRel);
    let start = ARCH.now_ticks();
    while FIFO_READY.load(Ordering::Acquire) < FIFO_CONTENDERS {
        let waited_us = azos_sync::lockdep::ticks_to_us(ARCH.now_ticks().wrapping_sub(start));
        if waited_us > azos_limits::KTEST_LATE_TIMEOUT_MS as u64 * 1000 / 2 {
            FIFO_ABORT_SEEN.store(FIFO_READY.load(Ordering::Acquire), Ordering::Relaxed);
            FIFO_ABORT.store(true, Ordering::Release);
            FIFO_DONE.fetch_add(1, Ordering::Release);
            return;
        }
        azos_sched::task_yield();
    }
    let (mut max_over, mut late, mut excess, mut max_wait, mut sum_wait, mut marked) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut rounds = 0u64;
    while rounds < FIFO_ROUNDS
        || (azos_sync::qspinlock::ON && rounds < FIFO_ROUNDS_MAX && !FIFO_ANY_MARK.load(r))
    {
        rounds += 1;
        let s = ARCH.disable_all();
        let mark = FIFO_MARK.get(ARCH.hart_id());
        if let Some(m) = mark {
            m.store(FIFO_NO_MARK, r);
        }
        let (mut c0, mut t0) = (0, 0);
        // The counter read last: under MTTCG an aarch64 timer read can wait
        // on QEMU's global lock, which would widen the arrival window.
        let mut g = FIFO_L.lock_marked(|| {
            t0 = ARCH.now_ticks();
            c0 = FIFO_COUNT.load(r);
        });
        let t1 = ARCH.now_ticks();
        let c1 = FIFO_COUNT.load(r);
        if azos_sync::qspinlock::ON {
            match mark.map_or(FIFO_NO_MARK, |m| m.load(r)) {
                FIFO_NO_MARK => c0 = c1,
                m => {
                    c0 = m;
                    marked += 1;
                    FIFO_ANY_MARK.store(true, r);
                }
            }
        }
        FIFO_COUNT.store(c1 + 1, r);
        *g += 1;
        core::hint::black_box(&mut *g);
        drop(g);
        ARCH.restore(s);
        let over = c1 - c0;
        max_over = max_over.max(over);
        if over > (FIFO_CONTENDERS - 1) as u64 {
            late += 1;
            excess += over - (FIFO_CONTENDERS - 1) as u64;
        }
        let w = t1.wrapping_sub(t0);
        max_wait = max_wait.max(w);
        sum_wait += w;
    }
    FIFO_MAX_OVER[c].store(max_over, r);
    FIFO_LATE[c].store(late, r);
    FIFO_EXCESS[c].store(excess, r);
    FIFO_MAX_WAIT[c].store(max_wait, r);
    FIFO_SUM_WAIT[c].store(sum_wait, r);
    FIFO_MARKED[c].store(marked, r);
    FIFO_ROUNDS_RUN[c].store(rounds, r);
    FIFO_DONE.fetch_add(1, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn spin_lock_fifo_bounded() {
        if azos_percpu::nr_cpu_ids() < FIFO_CONTENDERS {
            return Err("needs 4 CPUs (one contender per CPU)");
        }
        let r = Ordering::Relaxed;
        *FIFO_L.lock() = 0;
        FIFO_COUNT.store(0, r);
        FIFO_READY.store(0, r);
        FIFO_DONE.store(0, Ordering::Release);
        FIFO_ABORT.store(false, Ordering::Release);
        azos_sync::qspinlock::order_mark::set(FIFO_L.word_addr(), Some(fifo_order_mark));
        // DEFAULT_PRIORITY, above the runner's: the contenders must not be
        // preempted by ordinary kernel tasks, or they stop contending. The
        // one on CPU 0 holds the runner off until it finishes or its bounded
        // start barrier gives up, so it is created LAST: the runner is
        // pinned to CPU 0 (`late_run`), and `task_yield` never cedes to a
        // lower priority. Created first, a tick between two creations (a
        // host pause stretches the loop past one) ran it, and it yielded
        // to itself for the whole barrier while the runner, holding the
        // other creations, never ran: "a contender did not start" (gate
        // 8cd61b5a, `ktest exit status canary (rv)`).
        let p = azos_sched::DEFAULT_PRIORITY;
        for c in (0..FIFO_CONTENDERS).rev() {
            azos_sched::task_create_affinity("spin-fifo", fifo_contender, c, p, c as i8);
        }
        let done = wait("the four SpinLock contenders did not finish", || FIFO_DONE.load(Ordering::Acquire) == FIFO_CONTENDERS);
        azos_sync::qspinlock::order_mark::set(0, None);
        done?;
        if FIFO_ABORT.load(Ordering::Acquire) {
            kprintln!("# spin_lock_fifo_bounded: start barrier gave up with {} of {} contenders arrived",
                FIFO_ABORT_SEEN.load(Ordering::Relaxed), FIFO_CONTENDERS);
            return Err("a contender did not start (the four never ran together)");
        }
        let n: u64 = FIFO_ROUNDS_RUN.iter().map(|a| a.load(r)).sum();
        if *FIFO_L.lock() != n {
            return Err("four CPUs lost an increment under the SpinLock");
        }
        let (mut over, mut late, mut excess, mut wmax, mut wsum, mut marked) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
        for c in 0..FIFO_CONTENDERS {
            over = over.max(FIFO_MAX_OVER[c].load(r));
            late += FIFO_LATE[c].load(r);
            excess += FIFO_EXCESS[c].load(r);
            wmax = wmax.max(FIFO_MAX_WAIT[c].load(r));
            wsum += FIFO_SUM_WAIT[c].load(r);
            marked += FIFO_MARKED[c].load(r);
        }
        let ns = |t: u64| azos_sync::lockdep::ticks_to_us(t.saturating_mul(1000));
        kprintln!("# spin_lock_fifo_bounded: impl={} contenders={} acquisitions={} marked={} passed-by max={} late={} excess={} wait ns max={} avg={}",
            if azos_sync::qspinlock::ON { "mcs" } else { "ttas" }, FIFO_CONTENDERS, n, marked, over, late, excess, ns(wmax), ns(wsum) / n);
        if azos_sync::qspinlock::ON && marked == 0 {
            return Err("the queued lock never fixed a waiter's turn (order_mark dead: the FIFO verdict would be vacuous)");
        }
        // An eighth of the acquisitions; a test parameter.
        if excess > n / 8 {
            return Err("waiters were passed over by more acquisitions than the CPUs ahead of them (not FIFO)");
        }
        Ok(())
    }
}

// ── A shootdown reaches a lock waiter with interrupts masked ───────────────
//
// The runner (CPU 0) holds a SpinLock with interrupts masked and shoots a
// kernel page down on every CPU while a task on CPU 1 waits for the same lock
// in `lock_irqsave`: the shape of any shootdown issued under an irqsave lock
// (text_poke's, a page-table lock's; a MemObj revoke's while MEMOBJS was one,
// before it became a preempt-off lock) against a waiter on another CPU. On x86_64
// without INVLPGB the shootdown is an IPI the runner waits for, the waiter
// cannot take it, and only the lock's wait loop answering it
// (`SpinWait::wait_service`) lets the flush return. riscv64's SBI fences and
// aarch64's broadcast TLBI never wait for the waiter: there the test passes by
// construction and keeps the property on every ISA. The waiter is known to be
// in the lock's wait before the flush under the queued lock (its pending bit
// or queue tail is in the word); under the test-and-set lock it is given
// SD_WAIT_SPINS polls to get there. The waiter's CPU is a target whatever it
// ran before: every online CPU publishes its root when it comes online
// (x86_64 `tlb::join`; ktest `tlb_kernel_shootdown_names_every_online_cpu`).
// Canary `spin-service-canary` (by hand, x86_64 -smp 4): the flush never
// returns and the run hangs at this test, CPU 0 masked.

/// Polls the runner gives a test-and-set waiter to reach its wait steps.
const SD_WAIT_SPINS: u32 = 100_000;

static SD_L: azos_sync::SpinLock<u64> = azos_sync::SpinLock::new(0);
/// 0 idle, 1 the runner holds the lock, 2 the waiter is at the lock, 3 it took it.
static SD_STAGE: AtomicUsize = AtomicUsize::new(0);

fn sd_waiter(_: usize) {
    while SD_STAGE.load(Ordering::Acquire) == 0 {
        azos_sched::task_yield();
    }
    SD_STAGE.store(2, Ordering::Release);
    let mut g = SD_L.lock_irqsave();
    *g += 1;
    drop(g);
    SD_STAGE.store(3, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn shootdown_reaches_a_masked_lock_waiter() {
        use azos_arch::{ArchPlatform as _, Cpu as _, ARCH};
        if azos_percpu::nr_cpu_ids() < 2 {
            return Err("needs 2 CPUs (the holder and the waiter)");
        }
        *SD_L.lock() = 0;
        SD_STAGE.store(0, Ordering::Release);
        azos_sched::task_create_affinity("sd-waiter", sd_waiter, 0, azos_sched::DEFAULT_PRIORITY, 1);
        let g = SD_L.lock_irqsave();
        SD_STAGE.store(1, Ordering::Release);
        // SAFETY: the lock word is an aligned `u32` of a static lock.
        let word = unsafe { &*(SD_L.word_addr() as *const core::sync::atomic::AtomicU32) };
        let start = ARCH.now_ticks();
        let limit_us = azos_limits::KTEST_LATE_TIMEOUT_MS as u64 * 1000 / 2;
        let mut spins = 0u32;
        let waiting = loop {
            let at_lock = SD_STAGE.load(Ordering::Acquire) == 2;
            if at_lock && azos_sync::qspinlock::ON && word.load(Ordering::Relaxed) & !0xff != 0 {
                break true;
            }
            if at_lock && !azos_sync::qspinlock::ON {
                spins += 1;
                if spins >= SD_WAIT_SPINS {
                    break true;
                }
            }
            if azos_sync::lockdep::ticks_to_us(ARCH.now_ticks().wrapping_sub(start)) > limit_us {
                break false;
            }
            core::hint::spin_loop();
        };
        if waiting {
            ARCH.flush_tlb_page_all(&SD_L as *const _ as usize & !(azos_arch::PAGE_SIZE - 1));
        }
        drop(g);
        wait("the masked waiter never took the lock", || SD_STAGE.load(Ordering::Acquire) == 3)?;
        if !waiting {
            return Err("the waiter never reached the lock's wait (the flush would test nothing)");
        }
        if *SD_L.lock() != 1 {
            return Err("the waiter's increment is missing");
        }
        Ok(())
    }
}

// ── FAT32 claim priority donation (FX12) ────────────────────────────────────
//
// A claim owner at fs-wb's priority and a waiter at log-flush's priority,
// both on CPU 1. The waiter lends its priority to the owner, which watches
// its own live priority while it holds the claim and must see the waiter's.
// The fair class is EEVDF: a fair priority is a weight, not a rank, so a
// busy task between the two no longer starves an unboosted owner and the
// wait time could not tell a donation from none; the lent priority (the
// owner's weight while it holds) is read directly instead. A waiter lends
// before it sleeps, so the owner holds until the waiter is asleep on the claim
// and reads its priority once more. Without the donation
// (`canary=claim-no-donate`) that read is still its own priority.

static CLAIM_PI_HELD: AtomicBool = AtomicBool::new(false);
static CLAIM_PI_ASLEEP: AtomicBool = AtomicBool::new(false);
static CLAIM_PI_DONE: AtomicUsize = AtomicUsize::new(0);
/// The most urgent priority the owner saw itself at while holding.
static CLAIM_PI_SEEN: AtomicUsize = AtomicUsize::new(0);

fn claim_pi_now_ms() -> u64 {
    azos_time::now() / (azos_time::TIMER_FREQ / 1000).max(1)
}

fn claim_pi_owner(_: usize) {
    let me = azos_sync::waitqueue::caller_tid();
    let base = azos_limits::FS_WRITEBACK_PRIORITY as u32;
    azos_fs::fat32_ktest_with_wb_claim(|| {
        CLAIM_PI_HELD.store(true, Ordering::Release);
        let mut seen = base;
        while seen >= base && !CLAIM_PI_ASLEEP.load(Ordering::Acquire) {
            seen = seen.min(azos_sched::task_priority(me).unwrap_or(base));
            core::hint::spin_loop();
        }
        seen = seen.min(azos_sched::task_priority(me).unwrap_or(base));
        CLAIM_PI_SEEN.store(seen as usize, Ordering::Release);
    });
    CLAIM_PI_DONE.fetch_add(1, Ordering::Release);
}

fn claim_pi_waiter(_: usize) {
    azos_fs::fat32_ktest_with_wb_claim(|| {});
    CLAIM_PI_DONE.fetch_add(1, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn fat_claim_waiter_donates_to_owner() {
        if azos_percpu::nr_cpu_ids() < 2 {
            return Err("needs 2 CPUs (the runner on 0, owner and waiter on 1)");
        }
        let owner = azos_limits::FS_WRITEBACK_PRIORITY as u32;
        let waiter = azos_limits::LOG_FLUSHER_PRIORITY as u32;
        if waiter >= owner {
            return Err("LOG_FLUSHER_PRIORITY is not more urgent than FS_WRITEBACK_PRIORITY: nothing to lend");
        }
        CLAIM_PI_HELD.store(false, Ordering::Release);
        CLAIM_PI_ASLEEP.store(false, Ordering::Release);
        CLAIM_PI_DONE.store(0, Ordering::Release);
        CLAIM_PI_SEEN.store(usize::MAX, Ordering::Release);
        azos_sched::task_create_affinity("claim-pi-owner", claim_pi_owner, 0, owner, 1);
        wait("the claim owner never took the write-back claim", || CLAIM_PI_HELD.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("claim-pi-waiter", claim_pi_waiter, 0, waiter, 1);
        // A lent priority ends the owner's hold before the waiter's sleep is seen.
        crate::ktest::until(|| azos_fs::fat32_ktest_wb_waiters() != 0 || CLAIM_PI_DONE.load(Ordering::Acquire) == 2);
        CLAIM_PI_ASLEEP.store(true, Ordering::Release);
        wait("owner and waiter did not both finish", || CLAIM_PI_DONE.load(Ordering::Acquire) == 2)?;
        let seen = CLAIM_PI_SEEN.load(Ordering::Acquire);
        kprintln!("# fat_claim_waiter_donates_to_owner: owner prio {} waiter {}: owner ran at {} while holding",
            owner, waiter, seen);
        if seen != waiter as usize {
            return Err("the claim owner did not run at its waiter's priority (no donation)");
        }
        Ok(())
    }
}

/// How long `preempt_count_survives_irq_nesting` waits for its ticks and the
/// debt, in ms. The clock runs while a loaded host keeps the timer from firing,
/// and those end the wait, so only a hart whose ticks are gone or never defer
/// ever reaches this.
const PREEMPT_NEST_MS: u64 = 30_000;

static PREEMPT_RIVAL_RAN: AtomicBool = AtomicBool::new(false);
static PREEMPT_RIVAL_STOP: AtomicBool = AtomicBool::new(false);
static PREEMPT_RIVAL_DONE: AtomicBool = AtomicBool::new(false);

/// Ready on the test's hart for as long as the section lasts. A tick defers
/// only a switch it wants, and a fair task alone on its hart keeps the CPU.
fn preempt_rival(_: usize) {
    while !PREEMPT_RIVAL_STOP.load(Ordering::Acquire) {
        PREEMPT_RIVAL_RAN.store(true, Ordering::Release);
        azos_sched::task_yield();
    }
    PREEMPT_RIVAL_DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn preempt_count_survives_irq_nesting() {
        use azos_sync::preempt;
        // Chain E commit 7: the per-hart depth moves by a load and a store,
        // not an RMW. Sound only if every interrupt that lands between the
        // two leaves the slot as it found it. Here a real timer interrupt
        // takes a guard (`preempt::ktest_probe`, from `wake_expired_timers`)
        // on top of an outer guard this task holds, while this task takes
        // and drops an inner one in a tight loop, so some ticks land inside
        // a load-to-store window. `canary=preempt-isr-leak`: the interrupt
        // keeps its guard (a handler that is not depth-balanced); the count
        // must then come out wrong and this test fail.
        if !preempt::irqs_enabled() {
            return Err("the late runner runs with interrupts off: no tick can nest");
        }
        // The runner is pinned, so the rival is queued behind it whenever it runs.
        azos_sched::task_create_affinity("preempt-rival", preempt_rival, 0,
            azos_limits::KTEST_LATE_PRIORITY as u32, azos_sched::smp::current_cpu_id() as i8);
        wait("the rival never ran", || PREEMPT_RIVAL_RAN.load(Ordering::Acquire))?;
        let d0 = preempt::depth();
        let (u0, _) = preempt::audit_counters();
        let outer = azos_sync::critical_section();
        // What is owed from here on is this section's.
        preempt::clear_need_resched();
        // Taken after the guard: this task cannot move harts from here on.
        let me = azos_arch::Cpu::hart_id(&azos_arch::ARCH);
        preempt::ktest_probe::arm(me, canary!("preempt-isr-leak"));
        let t0 = claim_pi_now_ms();
        let mut wrong = None;
        loop {
            let g = azos_sync::critical_section();
            let inside = preempt::depth();
            drop(g);
            let after = preempt::depth();
            if inside != d0 + 2 || after != d0 + 1 {
                wrong = Some((inside, after));
                break;
            }
            if (preempt::ktest_probe::hits() >= 3 && preempt::need_resched())
                || claim_pi_now_ms().wrapping_sub(t0) >= PREEMPT_NEST_MS {
                break;
            }
        }
        let (hits, deepest) = preempt::ktest_probe::disarm();
        let owed = preempt::need_resched();
        drop(outer);
        // Paid by this drop, or by a tick that landed right after its
        // decrement, which clears the debt as it switches.
        let unpaid = preempt::need_resched();
        let end = preempt::depth();
        if end != d0 && d0 == 0 {
            // Only the canary gets here: put the leaked count back, or the
            // hart never preempts again.
            preempt::force_zero_depth();
        }
        PREEMPT_RIVAL_STOP.store(true, Ordering::Release);
        wait("the rival never ended", || PREEMPT_RIVAL_DONE.load(Ordering::Acquire))?;
        kprintln!("# preempt_count_survives_irq_nesting: {} ticks took a guard, deepest {}, wrong {:?}, end {}",
            hits, deepest, wrong, end);
        if wrong.is_some() || end != d0 {
            return Err("the preempt count moved across a timer interrupt: a handler was not depth-balanced");
        }
        if hits == 0 {
            return Err("no timer interrupt took a guard on this hart while the outer one was held");
        }
        if deepest < d0 + 2 {
            return Err("the interrupt's guard did not nest on the outer one");
        }
        if !owed || unpaid {
            return Err("the ticks inside the section were not deferred and paid at its end");
        }
        if preempt::audit_counters().0 != u0 {
            return Err("an unbalanced release was counted");
        }
        Ok(())
    }
}

/// The probe of `sched_wake_preempts_a_worse_class_on_the_same_cpu`: the RT
/// task that sleeps until the fair task wakes it, and the facts the fair task
/// records right after.
static WP_HI_TID: AtomicUsize = AtomicUsize::new(0);
static WP_HI_ARMED: AtomicBool = AtomicBool::new(false);
static WP_GO: AtomicBool = AtomicBool::new(false);
static WP_HI_RAN: AtomicBool = AtomicBool::new(false);
/// Seen by the fair task: `need_resched` right after the wake, and whether
/// the RT task had run by the first preemption point after it.
static WP_OWED: AtomicBool = AtomicBool::new(false);
static WP_RAN_AT_POINT: AtomicBool = AtomicBool::new(false);

fn wp_hi(_: usize) {
    WP_HI_TID.store(azos_sync::waitqueue::caller_tid() as usize, Ordering::Release);
    while !WP_GO.load(Ordering::Acquire) {
        WP_HI_ARMED.store(true, Ordering::Release);
        azos_sched::wq_block_current();
    }
    WP_HI_RAN.store(true, Ordering::Release);
}

fn wp_lo(cpu: usize) {
    use azos_arch::Interrupts;
    use azos_sync::preempt;
    // Same hart as the fair task, a band level (never the exempt loops').
    azos_sched::task_create_affinity("wp-hi", wp_hi, 0, 5, cpu as i8);
    if wait("the RT task never reached its sleep", || WP_HI_ARMED.load(Ordering::Acquire)).is_err() {
        return;
    }
    // Armed is set just before the block: let it commit before waking it, or
    // the wake is only stamped and nothing is enqueued to preempt for.
    let _ = azos_syscall::sleep::wait_until_ms(20, 5, || false);
    WP_GO.store(true, Ordering::Release);
    // No tick from here to the read: one would serve the wake's debt itself,
    // and it fires as soon as a host pause ends. No debt of an earlier tick
    // either: what is owed after the wake is the wake's.
    let irqs = azos_arch::ARCH.disable_all();
    preempt::clear_need_resched();
    azos_sched::wq_wake_by_tid(WP_HI_TID.load(Ordering::Acquire) as u32);
    WP_OWED.store(preempt::need_resched(), Ordering::Release);
    azos_arch::ARCH.restore(irqs);
    // The first preemption point after the wake: an empty critical section
    // pays a debt `need_resched` recorded, with interrupts on.
    drop(azos_sync::critical_section());
    WP_RAN_AT_POINT.store(WP_HI_RAN.load(Ordering::Acquire), Ordering::Release);
}

azos_ktest::ktest_late! {
    fn sched_wake_preempts_a_worse_class_on_the_same_cpu() {
        // A fair task wakes an RT task pinned to its own hart. Before the
        // wake-up check the RT task waited for that hart's next tick; now the
        // wake records the debt (`need_resched`) and the first preemption
        // point pays it. Revert `wake_enqueue_preempting` in
        // crates/core/sched/src/scheduler/wake.rs to `wake_enqueue_locked`
        // and this test must fail (Kconfig SCHED_WAKE_PREEMPT_CANARY). This
        // covers the same-CPU half only: a wake onto another CPU adds no code
        // here, it relies on the doorbell the enqueue already rings
        // (`ring_doorbell`), and has no test or canary of its own.
        if !azos_sync::preempt::irqs_enabled() {
            return Err("the late runner runs with interrupts off: no preemption point can fire");
        }
        WP_HI_TID.store(0, Ordering::Release);
        WP_HI_ARMED.store(false, Ordering::Release);
        WP_GO.store(false, Ordering::Release);
        WP_HI_RAN.store(false, Ordering::Release);
        WP_OWED.store(false, Ordering::Release);
        WP_RAN_AT_POINT.store(false, Ordering::Release);
        let cpu = {
            let _g = azos_sync::critical_section();
            azos_arch::Cpu::hart_id(&azos_arch::ARCH) as usize
        };
        probe("wp-lo", wp_lo, cpu, azos_sched::DEFAULT_PRIORITY, cpu as i8)?;
        wait("the RT task never ran after its wake", || WP_HI_RAN.load(Ordering::Acquire))?;
        let (owed, ran) = (WP_OWED.load(Ordering::Acquire), WP_RAN_AT_POINT.load(Ordering::Acquire));
        kprintln!("# sched_wake_preempts_a_worse_class_on_the_same_cpu: hart {}: owed after wake {}, RT task ran by the first preemption point {}",
            cpu, owed, ran);
        if !owed {
            return Err("the wake of an RT task by a fair task on its hart left no reschedule owed");
        }
        if !ran {
            return Err("the RT task woken by a fair task on its hart did not run at the first preemption point");
        }
        Ok(())
    }
}

// The heap's interrupt token (`azos_mm::kheap::irq_off`) says whether interrupts
// were on when it was taken: a token taken with them masked says no, on every
// ISA. The slab reads it to leave an interrupt-context allocation masked around
// the backing heap. Canary `kheap-token-canary` (x86_64): always yes.
azos_ktest::ktest_late! {
    fn kheap_irq_token_follows_the_interrupt_state() {
        use azos_arch::Interrupts;
        use azos_mm::kheap::{irq_off, irq_restore, irq_was_on};
        let enabled = azos_arch::ARCH.interrupts_enabled();
        let outer = irq_off();
        let outer_says = irq_was_on(outer);
        let inner = irq_off();
        let inner_says = irq_was_on(inner);
        irq_restore(inner);
        irq_restore(outer);
        if outer_says != enabled {
            Err("the token does not say whether interrupts were enabled when it was taken")
        } else if inner_says {
            Err("a token taken with interrupts masked says they were enabled")
        } else {
            Ok(())
        }
    }
}

// ── Typed kernel object caches ──────────────────────────────────────────────
//
// An object freed as one type is never reissued as another. Canary
// `kmem-cache-cross-type-canary` (the block's tag not compared): another
// cache's object is accepted and handed out again.

#[repr(C)]
struct CacheT([u64; 6]);
#[repr(C)]
struct CacheU([u64; 6]);
static CACHE_T: azos_mm::cache::Cache<CacheT> = azos_mm::cache::Cache::retained();
static CACHE_U: azos_mm::cache::Cache<CacheU> = azos_mm::cache::Cache::retained();
static CACHE_R: azos_mm::cache::Cache<CacheU> = azos_mm::cache::Cache::new();

azos_ktest::ktest_late! {
    fn kmem_cache_never_reissues_a_freed_object_as_another_type() {
        let a = CACHE_T.alloc();
        if a.is_null() { return Err("no T"); }
        // SAFETY: `a` is T's and unused.
        if !unsafe { CACHE_T.try_free(a) } { return Err("T refused its own object"); }
        let b = CACHE_U.alloc();
        if b.is_null() { return Err("no U"); }
        if b as usize == a as usize { return Err("a freed T was reissued as a U"); }
        let p = CACHE_T.alloc();
        if p.is_null() { return Err("no T"); }
        // SAFETY: `p` is T's; U must refuse it, leaving it unchanged.
        let refused = unsafe { !CACHE_U.try_free(p.cast::<CacheU>()) };
        let q = CACHE_U.alloc();
        if !refused { return Err("U accepted a T"); }
        if q as usize == p as usize { return Err("a T's address was reissued as a U"); }
        // SAFETY: each is its own cache's.
        unsafe {
            CACHE_U.free(q);
            CACHE_U.free(b);
            CACHE_T.free(p);
        }
        Ok(())
    }
}

// An address space that ends takes its records with it: the kernel's retained
// cache hands the object out again (the host rows run a stand-in), and the
// page-table allocator the root, so the next space is usually the same object
// over the same root. It starts with no records, and a reference kept past the
// end reaches none of the next space's. Runtime canary `as-stale-root`: the end
// leaves the records.
azos_ktest::ktest_late! {
    fn aspace_made_again_starts_with_no_records() {
        use azos_mm::{aspace, pager, vmm};
        const BASE: usize = 0x40_0000;
        let pa = vmm::create_pagetable().map_err(|_| "no root for the first space")?;
        let Some(a) = aspace::create(pa) else {
            vmm::destroy_user_pagetable(pa);
            return Err("no object for the first space");
        };
        let held = pager::reserve(a, BASE, BASE + 8 * azos_arch::PAGE_SIZE, true).is_ok() && pager::space_pages(a) == (8, 0);
        if aspace::destroy(a) != 0 {
            return Err("a hart is on a root no task ran on");
        }
        if !held {
            return Err("the first space did not record its region");
        }
        let pb = vmm::create_pagetable().map_err(|_| "no root for the second space")?;
        let Some(b) = aspace::create(pb) else {
            vmm::destroy_user_pagetable(pb);
            return Err("no object for the second space");
        };
        let clean = pager::space_pages(b) == (0, 0);
        let mine = pager::reserve(b, BASE, BASE + 2 * azos_arch::PAGE_SIZE, true).is_ok() && pager::space_pages(b) == (2, 0);
        let stale = a != b && pager::space_pages(a) == (0, 0) && !pager::contains(a, BASE);
        let _ = aspace::destroy(b);
        if !clean {
            return Err("the next space started with the dead one's records");
        }
        if !mine {
            return Err("the next space did not record its region");
        }
        if !stale {
            return Err("a reference kept past its space reached the next one");
        }
        Ok(())
    }
}

// A fault on a page a block leaf maps (a promoted block) leaves the block's
// level-1 word alone: the page is resident, and that word is no 4 KiB leaf to
// install into. Host rows with reservations on (syscall-tests thp_vmm.rs) run
// the promotion race; this one maps the block directly.
azos_ktest::ktest_late! {
    fn anon_fault_leaves_a_block_leaf_alone() {
        use azos_mm::{aspace, pager, pmm, vmm};
        let mega = vmm::MEGA_SIZE;
        let base = 2 * mega;
        let page = azos_arch::PAGE_SIZE;
        let pages = mega / page;
        let pt = vmm::create_pagetable().map_err(|_| "no root")?;
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            return Err("no address space");
        };
        let Ok(run) = pmm::alloc_contiguous_aligned(pages, mega) else {
            let _ = aspace::destroy(a);
            return Err("no run");
        };
        let mapped = pager::reserve(a, base, base + mega, true).is_ok()
            && vmm::map_mega(pt, base, run.as_usize(), azos_arch_api::PagePerms::USER_RW).is_ok();
        let before = (vmm::leaf_level(pt, base + page), vmm::translate(pt, base + page));
        // The block maps the page: nothing for the pager to install.
        let resolved = mapped
            && matches!(pager::resolve_fault(a, base + page), Ok(()) | Err(azos_common::error::KernelError::AlreadyMapped));
        let after = (vmm::leaf_level(pt, base + page), vmm::translate(pt, base + page));
        // Back to 4 KiB leaves, then cleared: the run is the test's to free.
        for i in 0..pages {
            vmm::unmap(pt, base + i * page);
        }
        let _ = aspace::destroy(a);
        let _ = pmm::free_run(run, pages);
        if !mapped {
            return Err("the block was not mapped");
        }
        if !resolved {
            return Err("the fault on the block's page was not resolved");
        }
        if before.0 != Some(1) || after != before {
            return Err("the fault rewrote the block's level-1 leaf");
        }
        Ok(())
    }
}

// A page of a mapping has an empty leaf until its first touch and again after
// its release, on every ISA (no page-table word carries a reservation), and a
// fault on a released page is a hole: nothing is installed, and the pages the
// mapping still holds keep their bytes. Its host twin is syscall-tests
// pte_truth.rs `a_released_page_of_a_mapping_is_a_hole`. Canaries by hand:
// `pager::release_range` keeping the mapping record (the fault installs a zero
// page), and `pager::reserve` committing the range whole (`untouched` fails).
azos_ktest::ktest_late! {
    fn anon_released_page_is_a_hole_on_every_isa() {
        use azos_mm::{addr, aspace, pager, vmm};
        const BASE: usize = 0x40_0000;
        let page = azos_arch::PAGE_SIZE;
        let pt = vmm::create_pagetable().map_err(|_| "no root")?;
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            return Err("no address space");
        };
        // `Missing`: no table, or an empty word (an invalid word with anything
        // in it is `Other`).
        let empty = |va: usize| vmm::user_page(pt, va) == vmm::UserPage::Missing;
        let made = pager::reserve(a, BASE, BASE + 4 * page, true).is_ok()
            && pager::resolve_fault(a, BASE + page).is_ok()
            && pager::resolve_fault(a, BASE).is_ok();
        // Two touches, two pages: nothing else of the mapping was committed,
        // and the untouched page's word is empty (a range committed whole, or
        // a word written at the reservation, fails here).
        let untouched = empty(BASE + 2 * page) && pager::space_pages(a) == (4, 2);
        let kept = vmm::translate(pt, BASE + page);
        if let Some(f) = kept {
            // SAFETY: the page's frame, through the direct map, while it is mapped.
            unsafe { core::ptr::write_bytes(addr::phys_to_virt(f) as *mut u8, 0x6E, page) };
        }
        let released = pager::release_range(a, BASE, BASE + page).is_ok();
        let _ = vmm::unmap_user_range_and_free(pt, BASE, BASE + page);
        let hole = matches!(pager::resolve_fault(a, BASE), Err(azos_common::error::KernelError::NotMapped));
        let cleared = empty(BASE);
        // SAFETY: as above.
        let bytes = kept.is_some_and(|f| unsafe {
            core::slice::from_raw_parts(addr::phys_to_virt(f) as *const u8, page).iter().all(|&b| b == 0x6E)
        }) && vmm::translate(pt, BASE + page) == kept;
        let _ = aspace::destroy(a);
        if !made || kept.is_none() {
            return Err("the first touches were not resolved");
        }
        if !untouched {
            return Err("an untouched page of a mapping was committed or has a word in its leaf");
        }
        if !released || !hole || !cleared {
            return Err("a fault on a released page was resolved");
        }
        if !bytes {
            return Err("the page the mapping still holds lost its bytes");
        }
        Ok(())
    }
}

// A mapping of a shared object's frames ends with its space, on every ISA, and
// the sweep that frees a space's own frames leaves the object's: the leaves of
// shared mappings are cleared first (`pager::unmap_shared`). Its host twin is
// syscall-tests typed_ipc.rs `a_space_that_ends_leaves_a_shared_object_to_its_other_mapper`.
// Canary by hand: `unmap_shared` returning at once (the host feature
// `mm-rmap-missing-canary`): the frame is free after the space's end.
azos_ktest::ktest_late! {
    fn shared_mapping_ends_with_its_space_on_every_isa() {
        use azos_arch_api::PagePerms;
        use azos_mm::{aspace, pager, pmm, vmm};
        const BASE: usize = 0x40_0000;
        let page = azos_arch::PAGE_SIZE;
        let frame = pmm::alloc_page().map_err(|_| "no frame")?;
        let pt = match vmm::create_pagetable() {
            Ok(pt) => pt,
            Err(_) => {
                let _ = pmm::free_page(frame);
                return Err("no root");
            }
        };
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            let _ = pmm::free_page(frame);
            return Err("no address space");
        };
        let made = pager::reserve_obj(a, BASE, BASE + page, 0).is_ok()
            && vmm::map(pt, BASE, frame.as_usize(), PagePerms::USER_RW).is_ok();
        let _ = aspace::destroy(a);
        let kept = !pmm::range_is_free(frame.as_usize(), page);
        // Freed already when it was not kept: the end of the space did it.
        if kept {
            let _ = pmm::free_page(frame);
        }
        if !made {
            return Err("the shared mapping was not made");
        }
        if !kept {
            return Err("the end of a space freed the frame of a shared mapping");
        }
        Ok(())
    }
}

// A physical range lent to a task (a device's registers, a ring page, the vDSO
// page) is a record of its space that ends with it on every ISA, and the sweep
// leaves the owner's frame alone. Host twin: syscall-tests phys_ranges.rs
// `a_space_that_ends_leaves_a_physical_range_to_its_owner`. Canary by hand: the
// host feature `mm-rmap-missing-canary` (`unmap_shared` returning at once): the
// frame is free after the space's end.
azos_ktest::ktest_late! {
    fn physical_range_ends_with_its_space_on_every_isa() {
        use azos_arch_api::MemType;
        use azos_mm::{aspace, pager, pmm, vmm};
        const BASE: usize = 0x40_0000;
        let page = azos_arch::PAGE_SIZE;
        let frame = pmm::alloc_page().map_err(|_| "no frame")?;
        let pt = match vmm::create_pagetable() {
            Ok(pt) => pt,
            Err(_) => {
                let _ = pmm::free_page(frame);
                return Err("no root");
            }
        };
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            let _ = pmm::free_page(frame);
            return Err("no address space");
        };
        let pa = frame.as_usize();
        let made = pager::reserve_phys(a, BASE, BASE + page, true, pa, MemType::WB, false).is_ok()
            && vmm::map_phys(pt, BASE, pa, 1, true, MemType::WB).is_ok();
        let mapped = vmm::translate(pt, BASE) == Some(pa);
        let _ = aspace::destroy(a);
        let kept = !pmm::range_is_free(pa, page);
        if kept {
            let _ = pmm::free_page(frame);
        }
        if !made || !mapped {
            return Err("the physical range was not made");
        }
        if !kept {
            return Err("the end of a space freed the frame of a physical range");
        }
        Ok(())
    }
}

// The memory type of a physical range is in its leaf on every ISA: a Device
// range is device memory to the kernel's user walk, which refuses to copy
// through it (PAT on x86_64, MAIR on aarch64, Svpbmt on riscv64 where the CPU
// has it), and a write-back range is not. Host twin: syscall-tests mmio_map.rs
// `a_device_window_is_mapped_as_device_memory`. Canary by hand: the host
// feature `phys-memtype-canary` (every range write-back).
azos_ktest::ktest_late! {
    fn physical_range_memory_type_is_in_its_leaf_on_every_isa() {
        use azos_arch_api::MemType;
        use azos_mm::{aspace, pager, pmm, vmm};
        const DEVICE: usize = 0x40_0000;
        const CACHED: usize = 0x40_1000;
        let page = azos_arch::PAGE_SIZE;
        let frame = pmm::alloc_page().map_err(|_| "no frame")?;
        let pa = frame.as_usize();
        let pt = match vmm::create_pagetable() {
            Ok(pt) => pt,
            Err(_) => {
                let _ = pmm::free_page(frame);
                return Err("no root");
            }
        };
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            let _ = pmm::free_page(frame);
            return Err("no address space");
        };
        let made = pager::reserve_phys(a, DEVICE, DEVICE + page, true, pa, MemType::Device, false).is_ok()
            && pager::reserve_phys(a, CACHED, CACHED + page, true, pa, MemType::WB, false).is_ok()
            && vmm::map_phys(pt, DEVICE, pa, 1, true, MemType::Device).is_ok()
            && vmm::map_phys(pt, CACHED, pa, 1, true, MemType::WB).is_ok();
        // Svpbmt is optional on riscv64: without it the leaf cannot say.
        #[cfg(target_arch = "riscv64")]
        let encoded = azos_arch::mmu::svpbmt_on();
        #[cfg(not(target_arch = "riscv64"))]
        let encoded = true;
        let device_refused = vmm::translate_user_readable_nofault(pt, DEVICE).is_none();
        let cached_read = vmm::translate_user_readable_nofault(pt, CACHED) == Some(pa);
        let _ = aspace::destroy(a);
        let _ = pmm::free_page(frame);
        if !made {
            return Err("the ranges were not made");
        }
        if !cached_read {
            return Err("a write-back range was not read as memory");
        }
        if encoded && !device_refused {
            return Err("a device range was read as memory: its leaf is cached");
        }
        Ok(())
    }
}

// A fork gives the child a physical range that says so, as a record and the
// same frame with no count, and not one that does not (the vDSO page is the
// first kind, a device window or a ring page the second). Host twin:
// syscall-tests phys_ranges.rs `a_fork_gives_the_child_only_the_ranges_that_say_so`.
// Canary by hand: the host feature `phys-inherit-ignored-canary`.
azos_ktest::ktest_late! {
    fn fork_gives_the_child_only_the_ranges_that_say_so_on_every_isa() {
        use azos_arch_api::MemType;
        use azos_mm::{aspace, cow, pager, pmm, vmm};
        const SHARED: usize = 0x40_0000;
        const OWN: usize = 0x40_1000;
        let page = azos_arch::PAGE_SIZE;
        let (shared, own) = (pmm::alloc_page().map_err(|_| "no frame")?, pmm::alloc_page().map_err(|_| "no frame")?);
        let (sp, op) = (shared.as_usize(), own.as_usize());
        let free_frames = || {
            let _ = pmm::free_page(shared);
            let _ = pmm::free_page(own);
        };
        let pt = match vmm::create_pagetable() {
            Ok(pt) => pt,
            Err(_) => {
                free_frames();
                return Err("no root");
            }
        };
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            free_frames();
            return Err("no address space");
        };
        let made = pager::reserve_phys(a, SHARED, SHARED + page, false, sp, MemType::WB, true).is_ok()
            && vmm::map_phys(pt, SHARED, sp, 1, false, MemType::WB).is_ok()
            && pager::reserve_phys(a, OWN, OWN + page, true, op, MemType::WB, false).is_ok()
            && vmm::map_phys(pt, OWN, op, 1, true, MemType::WB).is_ok();
        let Ok((cpt, hold)) = cow::fork_cow_shared_held(a, false) else {
            let _ = aspace::destroy(a);
            free_frames();
            return Err("the fork's walk was refused");
        };
        let Some(c) = aspace::create(cpt) else {
            drop(hold);
            vmm::destroy_user_pagetable(cpt);
            let _ = aspace::destroy(a);
            free_frames();
            return Err("no address space for the child");
        };
        let cloned = pager::fork_clone(a, c).is_ok();
        drop(hold);
        let gave = vmm::translate(cpt, SHARED) == Some(sp);
        let withheld = vmm::translate(cpt, OWN).is_none();
        let uncounted = cow::page_getref(sp) == 0 && cow::page_getref(op) == 0;
        let _ = aspace::destroy(c);
        let parent_keeps = vmm::translate(pt, SHARED) == Some(sp);
        let _ = aspace::destroy(a);
        free_frames();
        if !made || !cloned {
            return Err("the ranges were not made or the clone was refused");
        }
        if !gave {
            return Err("the child lacks the range that says so");
        }
        if !withheld {
            return Err("the child holds a range that does not");
        }
        if !uncounted {
            return Err("a range's frame was counted as a shared page");
        }
        if !parent_keeps {
            return Err("the child's end took the parent's leaf");
        }
        Ok(())
    }
}

// A locked row's region is the row's for the whole boot and every instance maps
// the same frames: an exec's admission records the region in the new space and
// writes none of its bytes, so a refused exec (the row's instance is taken, a
// budget, a stack) leaves a live instance's data alone; the commit zeroes it.
// Needs Kconfig LOCKED_HUGE_LEAVES (riscv64's gate row builds it). Runtime
// canary `arena-zero-early`: the admission zeroes the region.
azos_ktest::ktest_late! {
    fn locked_region_is_not_zeroed_by_admission() {
        use azos_mm::{addr, aspace, vmm};
        if !azos_limits::LOCKED_HUGE_LEAVES {
            return Ok(());
        }
        // The last row slot: no topology row uses it.
        const ROW: u16 = azos_limits::MAX_TASKS as u16;
        const MARK: u64 = 0x1122_3344_5566_7788;
        let bytes = vmm::MEGA_SIZE;
        let pa = azos_sched::scheduler::row_arena_reserve(ROW, bytes).map_err(|_| "no region for the test row")?;
        let word = addr::phys_to_virt(pa) as *mut u64;
        // SAFETY: the test row's pinned region, in the kernel's map of RAM.
        unsafe { core::ptr::write_volatile(word, MARK) };
        let spec = azos_sched::MemSpec {
            limit: 0, locked: true, row: ROW, instances: 1, huge_mib: (bytes >> 20) as u16,
            kmem_kib: 0, ceiling: 0, partition: 0,
        };
        let Ok(pt) = vmm::create_pagetable() else {
            azos_sched::scheduler::row_arena_release(ROW);
            return Err("no root");
        };
        let Some(space) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            azos_sched::scheduler::row_arena_release(ROW);
            return Err("no address space");
        };
        let admitted = azos_sched::process::install_locked_arena(space, &spec).is_ok();
        // SAFETY: as above.
        let kept = unsafe { core::ptr::read_volatile(word) } == MARK;
        let _ = aspace::destroy(space);
        azos_sched::scheduler::row_arena_release(ROW);
        if !admitted {
            return Err("the region was not admitted");
        }
        if !kept {
            return Err("an admission wrote the region of a row: a refused exec would wipe a live instance");
        }
        Ok(())
    }
}

// A private anonymous page's state is its object's slot, and its leaf a cache
// of it: a fault on a page whose leaf was cleared while its slot still names
// its frame installs that frame again, with its bytes. Canary
// `mm-pte-truth-canary`: the fault believes the empty leaf and supplies a zero
// page.
azos_ktest::ktest_late! {
    fn anon_fault_decides_from_the_slot_not_the_leaf() {
        use azos_mm::{addr, aspace, pager, vmm};
        const BASE: usize = 0x40_0000;
        let page = azos_arch::PAGE_SIZE;
        let pt = vmm::create_pagetable().map_err(|_| "no root")?;
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            return Err("no address space");
        };
        let first = pager::reserve(a, BASE, BASE + 4 * page, true).is_ok() && pager::resolve_fault(a, BASE).is_ok();
        let frame = vmm::translate(pt, BASE);
        if let Some(f) = frame {
            // SAFETY: the page's frame, through the direct map, while it is mapped.
            unsafe { core::ptr::write_bytes(addr::phys_to_virt(f) as *mut u8, 0x3D, page) };
            // The leaf goes; the slot keeps naming the frame.
            vmm::unmap(pt, BASE);
        }
        let again = frame.is_some() && pager::resolve_fault(a, BASE).is_ok();
        let now = vmm::translate(pt, BASE);
        // SAFETY: as above.
        let kept = now.is_some_and(|f| unsafe {
            core::slice::from_raw_parts(addr::phys_to_virt(f) as *const u8, page).iter().all(|&b| b == 0x3D)
        });
        let _ = aspace::destroy(a);
        if !first || frame.is_none() {
            return Err("the first touch was not resolved");
        }
        if !again {
            return Err("the second fault was not resolved");
        }
        if now != frame || !kept {
            return Err("the slot's frame was not installed again: the leaf was believed");
        }
        Ok(())
    }
}

// A fork clones the parent's anonymous objects (`pager::fork_clone`): over a
// 4 MiB heap touched whole, the child maps each of the parent's frames with one
// more reference, both leaves read-only, and a store by either side breaks the
// share for it alone. Canary `cow-shared-write-canary`: the clone keeps the
// write permission, so the parent's store finds no copy-on-write leaf to break
// and lands in the frame the child maps.
azos_ktest::ktest_late! {
    fn fork_clone_shares_each_frame_read_only() {
        use azos_mm::{addr, aspace, cow, pager, vmm};
        const BASE: usize = 0x40_0000;
        const PAGES: usize = 1024;
        let page = azos_arch::PAGE_SIZE;
        let fill = |f: usize, b: u8| {
            // SAFETY: a frame the test's spaces map, through the direct map.
            unsafe { core::ptr::write_bytes(addr::phys_to_virt(f) as *mut u8, b, page) }
        };
        // SAFETY: as above.
        let first = |f: usize| unsafe { *(addr::phys_to_virt(f) as *const u8) };
        let pt = vmm::create_pagetable().map_err(|_| "no root")?;
        let Some(a) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            return Err("no address space");
        };
        let made = pager::reserve(a, BASE, BASE + PAGES * page, true).is_ok()
            && (0..PAGES).all(|i| pager::resolve_fault(a, BASE + i * page).is_ok());
        let f0 = vmm::translate(pt, BASE);
        if let Some(f) = f0 {
            fill(f, 0x5A);
        }
        let Ok((cpt, hold)) = cow::fork_cow_shared_held(a, false) else {
            let _ = aspace::destroy(a);
            return Err("the fork's walk was refused");
        };
        let Some(c) = aspace::create(cpt) else {
            drop(hold);
            vmm::destroy_user_pagetable(cpt);
            let _ = aspace::destroy(a);
            return Err("no address space for the child");
        };
        let cloned = pager::fork_clone(a, c).is_ok_and(|uncommitted| uncommitted == 0);
        drop(hold);
        let shared = (0..PAGES).all(|i| {
            let va = BASE + i * page;
            let f = vmm::translate(pt, va);
            f.is_some()
                && vmm::translate(cpt, va) == f
                && f.is_some_and(|f| cow::page_getref(f) == 2)
                && vmm::translate_user_writable_nofault(pt, va).is_none()
                && vmm::translate_user_writable_nofault(cpt, va).is_none()
        });
        // The parent's store: a copy of its own, the child keeps the frame.
        let broke = cow::handle_cow_fault(pt, BASE).is_ok();
        let mine = vmm::translate(pt, BASE);
        if let Some(f) = mine {
            fill(f, 0x6B);
        }
        let kept = vmm::translate(cpt, BASE) == f0 && f0.is_some_and(|f| first(f) == 0x5A);
        let _ = aspace::destroy(c);
        let alone = f0.is_some_and(|f| cow::page_getref(f) <= 1)
            && vmm::translate(pt, BASE + page).is_some_and(|f| cow::page_getref(f) <= 1);
        let _ = aspace::destroy(a);
        if !made || f0.is_none() {
            return Err("the heap was not committed");
        }
        if !cloned {
            return Err("the clone was refused or left pages uncommitted");
        }
        if !shared {
            return Err("a page is not shared read-only once on both sides");
        }
        if !broke || mine == f0 || !kept {
            return Err("the parent's store reached the frame the child maps");
        }
        if !alone {
            return Err("the child's exit left a reference on the parent's frames");
        }
        Ok(())
    }
}

// The capability tables are a security cache: a table comes from the retained
// cell cache, a freed cell is never reissued as another type and another
// type's object is refused. Canary `cap-table-cross-type-canary`: tables come
// from a cache of another type.
azos_ktest::ktest_late! {
    fn cap_table_cache_is_type_stable() {
        use azos_caps::cap_store::{table_addr, TableCell, CELL_CACHE};
        let Some(t) = table_addr(azos_sched::current_task_tid()) else { return Err("the running task has no capability table") };
        // SAFETY: `t` is a table, which lies in a cache block.
        if !unsafe { CELL_CACHE.owns(t) } { return Err("a capability table is not from the cell cache"); }
        let held = CELL_CACHE.held_pages();
        let a = CELL_CACHE.alloc();
        if a.is_null() { return Err("no spare cell"); }
        // SAFETY: `a` is the cell cache's and unused.
        if !unsafe { CELL_CACHE.try_free(a) } { return Err("the cell cache refused its own cell"); }
        if CELL_CACHE.held_pages() != held { return Err("the cell cache gave a block back"); }
        let u = CACHE_U.alloc();
        if u.is_null() { return Err("no U"); }
        if u as usize == a as usize { return Err("a freed capability table was reissued as another type"); }
        // SAFETY: `u` is CACHE_U's; the cell cache must refuse it, leaving it unchanged.
        let refused = unsafe { !CELL_CACHE.try_free(u.cast::<TableCell>()) };
        // SAFETY: `u` is CACHE_U's and unused.
        unsafe { CACHE_U.free(u) };
        if refused { Ok(()) } else { Err("the cell cache accepted another type's object") }
    }
}

// The tasks are a security cache too: a slot's task is made from the retained
// task cache on the slot's first use and kept for the boot, so a reader that
// still holds a reaped slot's index reads a task. Canary
// `task-cross-type-canary`: tasks come from a cache of another type.
azos_ktest::ktest_late! {
    fn task_slots_hold_tasks_from_the_task_cache() {
        use azos_sched::scheduler::{task_addr, task_from_task_cache};
        let Some((idx, _)) = azos_sched::current_task_slot() else { return Err("the running task has no slot") };
        let Some(a) = task_addr(idx) else { return Err("the running task's slot has no task") };
        if !task_from_task_cache(a) { return Err("a task is not from the task cache"); }
        if task_addr(idx) != Some(a) { return Err("a slot's task moved"); }
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn kmem_cache_gives_back_only_blocks_that_are_not_retained() {
        let t = CACHE_T.alloc();
        if t.is_null() { return Err("no T"); }
        let kept = CACHE_T.held_pages();
        // SAFETY: `t` is T's and unused.
        unsafe { CACHE_T.free(t) };
        if kept == 0 || CACHE_T.held_pages() != kept { return Err("a retained cache gave a block back"); }
        let r = CACHE_R.alloc();
        if r.is_null() { return Err("no R"); }
        if CACHE_R.held_pages() == 0 { return Err("an object without a block"); }
        // SAFETY: `r` is R's and unused.
        unsafe { CACHE_R.free(r) };
        if CACHE_R.held_pages() != 0 { return Err("an emptied block was kept"); }
        Ok(())
    }
}

// Canary `kmem-preload-canary` (preload off): the boot caches are not filled
// and sealed.
azos_ktest::ktest_late! {
    fn kmem_preload_fills_and_seals_the_boot_caches() {
        if !azos_mm::cache::PRELOAD { return Err("the boot caches are not preloaded"); }
        if crate::boot::caches::all_sealed() { Ok(()) } else { Err("a boot cache is not filled and sealed") }
    }
}

// An exec keeps what the Domain's objects hold in its budget. The Domain of
// this task holds a MemObj of 4 pages (charged to it at create); the budget
// reset an exec's `set_current_user_info` makes (`domain::reset_budget`, which
// asks the retained hook `azos_ipc::exec_retained_pages` registered at boot) must
// leave those 4 in the count, so that the release that comes later lands on
// them. The real hook over the real object table; the exec's admission and
// install around it are in the host rows (sched-wake-tests domain_tests).
// Canary `budget-exec-zeroes-canary`: the reset keeps nothing.
azos_ktest::ktest_late! {
    fn budget_exec_keeps_the_object_pages() {
        use azos_ipc::memobj::{memobj_create_spec, memobj_release_ref, MemPerms, MemSpec};
        let Some(key) = azos_sched::scheduler::current_domain() else { return Err("no Domain") };
        let tid = azos_sched::scheduler::current_task_tid();
        let before = azos_sched::domain::used_limit(key).0;
        let held = azos_ipc::memobj::memobj_charged_pages(key);
        let id = memobj_create_spec(tid, 4, &MemSpec::anon(MemPerms::ReadWrite)).map_err(|_| "no object")?;
        if azos_sched::domain::used_limit(key).0 != before + 4 {
            let _ = memobj_release_ref(tid, id);
            return Err("the object was not charged to the Domain");
        }
        azos_sched::domain::reset_budget(key);
        let kept = azos_sched::domain::used_limit(key).0;
        // `id` is the packed reference `memobj_create_spec` answers, not a table index.
        let released = memobj_release_ref(tid, id).is_ok();
        let after = azos_sched::domain::used_limit(key).0;
        // Put the count back where this test found it.
        azos_sched::domain::charge_unrefused(key, before.saturating_sub(after));
        if !released { return Err("the object was not released"); }
        if kept != held + 4 { return Err("the exec's reset did not keep the objects' pages in the count"); }
        if after != held { return Err("the release did not leave the count at the other objects' pages"); }
        Ok(())
    }
}

// A real-time thread pins its whole group's memory: reclaim leaves alone what
// a process maps when any thread of the process is real-time, not only the
// leader (`azos_sched::group::any_member`, `Host::pins_memory`). The member is
// real-time (priority 5), the test's own task, the leader, is not. Canary
// `group-pin-leader-only-canary`: only the leader is asked.
static PIN_MEMBER_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static PIN_GO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn pin_member(_: usize) {
    use core::sync::atomic::Ordering::{Acquire, Release};
    PIN_MEMBER_TID.store(azos_sched::scheduler::current_task_tid(), Release);
    for _ in 0..10_000 {
        if PIN_GO.load(Acquire) {
            break;
        }
        let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
        azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + per_ms));
    }
}

azos_ktest::ktest_late! {
    fn a_real_time_thread_pins_the_memory_of_its_group() {
        use core::sync::atomic::Ordering::{Acquire, Release};
        PIN_MEMBER_TID.store(0, Release);
        PIN_GO.store(false, Release);
        let lead = azos_sched::scheduler::current_task_tid();
        azos_sched::task_create_affinity("c1-pin-member", pin_member, 0, 5, -1);
        wait("the member task never started", || PIN_MEMBER_TID.load(Acquire) != 0)?;
        let t = PIN_MEMBER_TID.load(Acquire);
        let r = (|| {
            if azos_sched::thread_pins_memory(lead) {
                return Err("the test's own task pins memory: the case proves nothing");
            }
            if !azos_sched::thread_pins_memory(t) {
                return Err("a real-time thread does not pin memory");
            }
            if !azos_sched::group::ktest_group(lead, t) {
                return Err("the two tasks could not be made one process");
            }
            let pinned = azos_sched::group::any_member(lead, azos_sched::thread_pins_memory);
            azos_sched::group::ktest_ungroup(lead, t);
            if !pinned {
                return Err("a real-time thread of the group does not pin the group's memory");
            }
            if azos_sched::group::any_member(lead, azos_sched::thread_pins_memory) {
                return Err("the member still counts after it left the group");
            }
            Ok(())
        })();
        PIN_GO.store(true, Release);
        r
    }
}

// Whether a process pins memory asks its group's members, not every task slot:
// reclaim asks it for every holder of every page it takes, under the object
// table's lock (`azos_sched::group::any_member`). Canary
// `group-member-scan-canary`: every slot is looked at.
azos_ktest::ktest_late! {
    fn a_group_is_asked_about_its_members_only() {
        use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
        PIN_MEMBER_TID.store(0, Release);
        PIN_GO.store(false, Release);
        let lead = azos_sched::scheduler::current_task_tid();
        azos_sched::task_create_affinity("c1-pin-index", pin_member, 0, azos_sched::DEFAULT_PRIORITY, -1);
        wait("the member task never started", || PIN_MEMBER_TID.load(Acquire) != 0)?;
        let t = PIN_MEMBER_TID.load(Acquire);
        let r = (|| {
            if !azos_sched::group::ktest_group(lead, t) {
                return Err("the two tasks could not be made one process");
            }
            let before = azos_sched::group::KTEST_MEMBER_LOOKS.load(Relaxed);
            let found = azos_sched::group::any_member(lead, |tid| tid == t);
            let looks = azos_sched::group::KTEST_MEMBER_LOOKS.load(Relaxed).wrapping_sub(before);
            azos_sched::group::ktest_ungroup(lead, t);
            if !found {
                return Err("the member is not asked");
            }
            if looks > azos_sched::group::GROUP_THREADS_MAX + 1 {
                return Err("more entries are looked at than a group has members");
            }
            Ok(())
        })();
        PIN_GO.store(true, Release);
        r
    }
}

// The Domain-lock admission of an exec into a `mem = "locked"` row
// (`azos_sched::process::admit_domain_lock`, run by `exec_admit`) locks the
// caller's Domain before the exec commits; with nothing out it is not refused.
// It runs in a task of its own, with a Domain of its own, so the ktest task's
// Domain is never locked or restored. The order and the refusal are the host
// suite's rows (`pager::admit_domain_lock`). Canary
// `exec-domain-lock-skipped-canary`: the admission does not lock.
static ADMIT_DONE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Bits of [`ADMIT_DONE`]: the task ran, had a Domain of its own, found it
/// unlocked, was admitted, found it locked after.
const ADMIT_RAN: u32 = 1;
const ADMIT_OWN: u32 = 2;
const ADMIT_WAS_OPEN: u32 = 4;
const ADMIT_OK: u32 = 8;
const ADMIT_LOCKED: u32 = 16;

fn admit_in_own_domain(parent_domain: usize) {
    let mut bits = ADMIT_RAN;
    if let Some(d) = azos_sched::scheduler::current_domain() {
        if d as usize != parent_domain {
            bits |= ADMIT_OWN;
            if !azos_sched::domain::mem_locked(d) {
                bits |= ADMIT_WAS_OPEN;
                if azos_sched::process::admit_domain_lock() {
                    bits |= ADMIT_OK;
                }
                if azos_sched::domain::mem_locked(d) {
                    bits |= ADMIT_LOCKED;
                }
                azos_sched::domain::set_mem_locked(d, false);
            }
        }
    }
    ADMIT_DONE.store(bits, core::sync::atomic::Ordering::Release);
}

azos_ktest::ktest_late! {
    fn exec_admission_locks_the_callers_domain() {
        use core::sync::atomic::Ordering::Acquire;
        ADMIT_DONE.store(0, core::sync::atomic::Ordering::Release);
        let parent = azos_sched::scheduler::current_domain().map_or(usize::MAX, |d| d as usize);
        azos_sched::task_create_affinity("c1-admit-lock", admit_in_own_domain, parent, azos_sched::DEFAULT_PRIORITY, -1);
        wait("the admission task never ran", || ADMIT_DONE.load(Acquire) != 0)?;
        let bits = ADMIT_DONE.load(Acquire);
        if bits & ADMIT_OWN == 0 {
            return Err("the admission task shares the ktest task's Domain: the case would lock it");
        }
        if bits & ADMIT_WAS_OPEN == 0 {
            return Err("the task's Domain is already locked: the case proves nothing");
        }
        if bits & ADMIT_OK == 0 {
            return Err("the admission was refused with nothing out");
        }
        if bits & ADMIT_LOCKED == 0 {
            return Err("the admission did not lock the Domain");
        }
        Ok(())
    }
}

// A priority inheritance boost into the real-time band does not pin a thread's
// memory: only its own (base) priority does, which an admission sets and which
// brings its pages back (`azos_sched::thread_pins_memory`). Canary
// `pin-effective-priority-canary`: the boosted priority is read.
azos_ktest::ktest_late! {
    fn a_boosted_thread_does_not_pin_memory() {
        use core::sync::atomic::Ordering::{Acquire, Release};
        PIN_MEMBER_TID.store(0, Release);
        PIN_GO.store(false, Release);
        azos_sched::task_create_affinity("c1-pin-boosted", pin_member, 0, azos_sched::DEFAULT_PRIORITY, -1);
        wait("the boosted task never started", || PIN_MEMBER_TID.load(Acquire) != 0)?;
        let t = PIN_MEMBER_TID.load(Acquire);
        let r = (|| {
            if azos_sched::thread_pins_memory(t) {
                return Err("a thread of the default priority pins memory: the case proves nothing");
            }
            azos_sched::scheduler::boost_ready_task(t, 5);
            let boosted = azos_sched::scheduler::task_priority(t) == Some(5);
            let pinned = azos_sched::thread_pins_memory(t);
            azos_sched::scheduler::restore_ready_task(t);
            if !boosted {
                return Err("the boost did not land");
            }
            if pinned {
                return Err("a boosted thread pins memory with its pages out");
            }
            Ok(())
        })();
        PIN_GO.store(true, Release);
        r
    }
}
