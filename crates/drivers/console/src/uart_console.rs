// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("uart: no console UART for this ISA");

/// The [`Console`] this build's platform UART is.
///
/// A `static`, not a `const`: `kernel_main` passes `&CONSOLE` to
/// [`console_register`], which wants a `&'static dyn Console`, and a
/// `static` gives that without leaning on rvalue static promotion of a
/// const's temporary. It is a zero-sized type, so the `static` itself
/// occupies no bytes.
///
/// Naming it directly (`write_translated(&CONSOLE, ..)` in
/// [`write_str_translated`]) is a *static* dispatch — the generic
/// monomorphizes to this concrete type and inlines straight to `hw::
/// write_bytes`. Only [`console_write`] pays a vtable.
#[cfg(target_arch = "riscv64")]
pub static CONSOLE: ns16550a::Ns16550aConsole = ns16550a::Ns16550aConsole;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub static CONSOLE: arm_uart::ArmConsole = arm_uart::ArmConsole;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub static CONSOLE: com16550_pio::Com16550Console = com16550_pio::Com16550Console;

/// Gate-only: a [`Console`] that prefixes every write with `CANARY>`.
///
/// **Why this exists at all.** The console abstraction is otherwise
/// untestable. `console_write` falls back to the direct path when nothing is
/// registered, which is a correctness property — an early-boot ring-3 write
/// still reaches the wire — but it means a build with the registration
/// REMOVED produces byte-identical output. "It still works" would prove
/// nothing, so the gate needs a console whose effect is visible.
///
/// With this registered, two things must hold at once and the row checks
/// both: a ring-3 `write(1, ...)` comes out prefixed, and the kernel's own
/// `kprintln!` does NOT — that second half is what proves the panic path is
/// still on the direct route, which is the property that matters when a
/// panic handler has to print.
///
/// Never enabled in a shipping build; `kernel/Cargo.toml` gates it behind
/// `console-route-canary`, which also pulls `qemu`.
///
/// [`console_write_ring3`] has not always called `write_bytes` once
/// per line (it used to be once per 16-byte FIFO load), so prefixing
/// every CALL would splice `CANARY>` into the middle of a line whenever a
/// writer splits one. [`CANARY_AT_LINE_START`] makes the prefix a per-LINE
/// property: it is set after every `write_bytes` call to whether that call's
/// last byte was `\r` (true only for the `"\n\r"` piece [`write_translated`]
/// emits at a real newline), so a line split across several calls gets
/// exactly one prefix.
#[cfg(feature = "console-route-canary")]
pub struct CanaryConsole;

/// See [`CanaryConsole`]'s doc. Starts `true` so the very first byte this
/// console ever writes is prefixed with no write having happened yet.
///
/// **Process-wide, not per-task.** A task that writes a line with no
/// trailing `\n` leaves this `false`; the NEXT write through this console —
/// from any task — starts unprefixed until a real newline sets it back to
/// `true`. Harmless for what this console exists to prove (gate-only, one
/// probe program, `tools/gate/ci_check.sh`'s `console-route-canary` row), but not
/// a general per-line guarantee across multiple ring-3 writers.
#[cfg(feature = "console-route-canary")]
static CANARY_AT_LINE_START: AtomicBool = AtomicBool::new(true);

#[cfg(feature = "console-route-canary")]
impl Console for CanaryConsole {
    fn write_bytes(&self, bytes: &[u8]) {
        if CANARY_AT_LINE_START.load(Ordering::Relaxed) {
            tx_write_wait(b"CANARY>", false);
        }
        tx_write_wait(bytes, false);
        CANARY_AT_LINE_START.store(bytes.ends_with(b"\r"), Ordering::Relaxed);
    }
}

/// The canary console instance — see [`CanaryConsole`].
#[cfg(feature = "console-route-canary")]
pub static CANARY_CONSOLE: CanaryConsole = CanaryConsole;

// ---- Which device is the console: registered at boot ----
//
// Mechanism copied from `crates/core/sync/src/waitqueue.rs`'s
// `wq_set_callbacks` — a boot-time registration read through an atomic —
// rather than `arch/api`'s `ARCH` singleton, because `ARCH` is a
// compile-time constant the ISA picks and this has to be a *choice*: the
// point of the trait is that the console can be something other than the
// platform UART without the ring-3 write path knowing. It differs from
// `wq_set_callbacks` in storing a trait object instead of three `fn`
// pointers, because there is one implementation with one method, and a
// `&dyn Console` keeps the "this is a device" shape that a bare
// `fn(&[u8])` would throw away.
//
// A `dyn` reference is a fat pointer and there is no `AtomicFatPtr`, so the
// reference lives in a `static mut` and an `AtomicBool` carries the
// happens-before edge: `console_register` publishes with a `Release` store
// after the write, every reader `Acquire`-loads before the read. The write
// is a place write and the read a place copy — no `&`/`&mut` to the
// `static mut` is ever formed, which is what `static_mut_refs` forbids.
static mut CONSOLE_IMPL: Option<&'static dyn Console> = None;

/// Set once `CONSOLE_IMPL` is published. Before that, every console write
/// falls back to the direct path, which is what makes early boot (and the
/// panic path, which never consults this at all) work with no registration.
static CONSOLE_REGISTERED: AtomicBool = AtomicBool::new(false);

/// Register which device is the console.
///
/// # Contract
///
/// Called once, from `kernel_main` on the boot hart, before
/// [`enable_smp_lock`] brings a second hart into the console path. Calling
/// it later is not unsound — the `Release`/`Acquire` pair below orders it —
/// but a write racing another hart's read would let one line go to the old
/// device and the next to the new one.
pub fn console_register(console: &'static dyn Console) {
    unsafe { CONSOLE_IMPL = Some(console) };
    CONSOLE_REGISTERED.store(true, Ordering::Release);
}

/// The registered console, or `None` if boot has not registered one yet.
#[inline]
fn registered_console() -> Option<&'static dyn Console> {
    if !CONSOLE_REGISTERED.load(Ordering::Acquire) {
        return None;
    }
    // Copies the value out of the place. Never `&CONSOLE_IMPL`.
    unsafe { CONSOLE_IMPL }
}

// ============================================================
// Public API (dispatches to platform module)
// ============================================================

/// The console's interrupt line on riscv64: the node's (`select_console`),
/// else QEMU `virt`'s external interrupt 10 (`hw/riscv/virt.c`
/// `VIRT_UART0_IRQ`).
#[cfg(target_arch = "riscv64")]
pub(super) static CONSOLE_IRQ: AtomicU32 = AtomicU32::new(10);

/// The console UART's interrupt line.
#[cfg(target_arch = "riscv64")]
#[inline(always)]
pub fn console_irq() -> u32 {
    CONSOLE_IRQ.load(Ordering::Relaxed)
}
/// aarch64 / GICv3: QEMU `virt` wires the PL011 to SPI 1 — INTID =
/// (32 = first SPI) + 1 = 33, the standard, widely-documented `virt`
/// mapping.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline(always)]
pub const fn console_irq() -> u32 {
    33
}
/// x86_64: COM1 is ISA IRQ 4. The boot hook routes it through the IOAPIC
/// (to the GSI a MADT override names, recorded in `entry/x86_64/irq.rs`
/// `COM1_GSI`) for RX and the THR-empty TX interrupt alike.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[inline(always)]
pub const fn console_irq() -> u32 {
    4
}

/// Set by the first [`init`]; see its doc for why later calls must not reach
/// the hardware.
static HW_INIT_DONE: AtomicBool = AtomicBool::new(false);

/// Initialize the UART hardware. Only the first call programs the device;
/// every later call returns without touching it.
///
/// A second `hw::init()` is not harmless. Both back ends start by masking
/// every UART interrupt (16550: `IER = 0`; PL011: `IMSC = 0`), and neither
/// clears `IRQ_MODE`. Once [`enable_irq`] has run, that leaves [`can_read`]
/// polling a ring buffer the ISR can no longer fill: received bytes sit in
/// the hardware FIFO and the console stops answering.
///
/// A second caller of `init` after the boot hook enabled the RX interrupt
/// once silenced the riscv64 shell (observed: `IER = 0x1` on entry to the
/// second call, `IER = 0x0` afterwards, `LSR.DR = 1` with the ring empty):
/// the device is programmed once. The console is live from the first line
/// the kernel prints until reset, and nothing here powers it down.
pub fn init() {
    if HW_INIT_DONE.swap(true, Ordering::AcqRel) {
        return;
    }
    hw::init();
}

/// Returns true if the transmitter is ready.
#[inline]
pub fn can_write() -> bool {
    hw::can_write()
}

/// Returns true if there is data ready to read.
#[inline]
pub fn can_read() -> bool {
    if IRQ_MODE.load(Ordering::Relaxed) {
        !RX.is_empty()
    } else {
        hw::can_read_hw()
    }
}

/// Write a single byte to the UART (blocking).
pub fn putc(c: u8) {
    wait_panic_owner();
    hw::putc_raw(c);
    if c == b'\n' {
        putc(b'\r');
    }
}

/// Read a single byte from the UART (blocking).
pub fn getc() -> u8 {
    if IRQ_MODE.load(Ordering::Relaxed) {
        loop {
            if let Some(c) = try_getc() { return c; }
            core::hint::spin_loop();
        }
    } else {
        hw::getc_raw()
    }
}

/// Write a string to the UART **without taking the console lock**.
///
/// # This is the panic path's writer, and only that
///
/// `kernel/src/panic.rs` uses it deliberately: a panicking hart cannot afford
/// to spin on a lock another hart is holding, because the lock holder may be
/// the thing that just died. Its doc says so at `panic.rs:10`.
///
/// **Everything else wants [`puts_locked`].** An unlocked write splices into
/// whatever another hart is printing, and `crates/core/syscall`'s console arm
/// already records why that is not merely ugly: "the CI scenarios grep this
/// output, and a spliced line makes a passing run look like a failing one."
///
/// It happened: gate 114's `seccomp: replaced image is refused` went red with
/// the refusal having worked, because the recovery console's prompt — written
/// through here — landed between `REFUSED` and `: /fat/UHELLO.ELF`, and the
/// row's fixed-string marker spans exactly that point.
///
/// The panic report itself is not spliced: before it prints, the panic
/// handler parks the other CPUs and takes the console
/// ([`console_take_for_panic`]), so every other CPU's write is dropped at
/// the device until the report is out.
///
/// # Not through `Console`, deliberately
///
/// It writes through [`write_str_translated`], which names [`CONSOLE`]
/// statically: no lock, no vtable, no registration. A panicking hart must
/// reach the wire by the most direct route that exists — see
/// [`write_str_translated`]'s own doc.
pub fn puts(s: &str) {
    write_str_translated(s.as_bytes());
}

/// Write a string to the UART as one kernel line (see [`kernel_print`]).
///
/// The [`puts`] every non-panic caller should use: one writer at a time, so a
/// line cannot be spliced by another hart mid-marker, and it defers while
/// ring 3 owns the console like every other kernel writer.
pub fn puts_locked(s: &str) {
    write_locked(s.as_bytes());
}

/// [`puts_locked`] for bytes: the kernel shell's listings and echo.
/// Straight to the wire when nobody owns the console and nothing is
/// deferred, so a key echo is still immediate then.
pub fn write_locked(bytes: &[u8]) {
    mirror(bytes);
    kernel_emit(&mut |sink: &mut dyn FnMut(&[u8])| sink(bytes));
}

/// [`write_locked`] for one byte (the shell's single-character echo).
pub fn putc_locked(c: u8) {
    write_locked(&[c]);
}

/// Print formatted kernel output that is not a log line: what `kconsole!`
/// expands to (`newline` adds the `\n` inside the same line). A log line goes
/// through [`kernel_log`]. See [`kernel_emit`].
#[export_name = "azos_console_print"]
pub fn kernel_print(args: fmt::Arguments<'_>, newline: bool) {
    print_line(args, newline, None);
}

/// [`kernel_print`] for a log line (`kerr!` .. `kdebug!`, `kprintln!`): the
/// same bytes on the console, and one structured record
/// ([`klog`](crate::klog)) of `level` from `module`, the Rust module the macro
/// was written in. The record is the formatted line without its newline; a
/// line with no newline at all (`kprint!`) is a fragment, flagged so.
#[export_name = "azos_console_log"]
pub fn kernel_log(level: usize, module: &'static str, args: fmt::Arguments<'_>, newline: bool) {
    print_line(args, newline, Some((level, module)));
}

fn print_line(args: fmt::Arguments<'_>, newline: bool, log: Option<(usize, &'static str)>) {
    // Format BEFORE the console lock. The lock hold masks
    // interrupts, and formatting inside it was the longest masked window on
    // a hart: 9.7 us per WCET/report line under -icount (lat-trace, site
    // `uart.rs` try_acquire..drop), longer than the timer-ISR entry, and
    // what made a 1 ms RT waker's worst wake later than Linux's. Formatted
    // here, the hold is a copy of at most `PREFORMAT_BYTES`. A longer line
    // falls back to formatting inside the hold, as before (rare, and
    // still one line, unsplit). `console-format-in-lock` (gate canary)
    // keeps the old path for every line.
    let record = log.is_some() && crate::klog::ENABLED;
    let in_lock = cfg!(feature = "console-format-in-lock");
    if !in_lock || record {
        let mut line = PreFormatted { buf: [0u8; PREFORMAT_BYTES], len: 0, overflow: false };
        let _ = fmt::Write::write_fmt(&mut line, args);
        if let (true, Some((level, module))) = (record, log) {
            // The record is the line as formatted, before the newline
            // `kprintln!` adds (and without one the line itself ends in).
            let msg = &line.buf[..line.len];
            let (msg, ended) = match msg.strip_suffix(b"\n") {
                Some(m) => (m, true),
                None => (msg, false),
            };
            crate::klog::record(level, module, msg, !newline && !ended, line.overflow);
        }
        if newline {
            let _ = fmt::Write::write_str(&mut line, "\n");
        }
        if !in_lock {
            if !line.overflow {
                let bytes = &line.buf[..line.len];
                mirror(bytes);
                kernel_emit(&mut |sink: &mut dyn FnMut(&[u8])| sink(bytes));
                return;
            }
            PREFORMAT_OVERFLOWS.fetch_add(1, Ordering::Relaxed);
        }
    }
    // A line past PREFORMAT_BYTES (rare), or `console-format-in-lock`: the
    // pieces are mirrored as they come, inside the lock.
    kernel_emit(&mut |sink: &mut dyn FnMut(&[u8])| {
        let mut tee = |b: &[u8]| {
            mirror(b);
            sink(b)
        };
        let _ = fmt::Write::write_fmt(&mut Sink(&mut tee), args);
        if newline {
            tee(b"\n");
        }
    });
}

#[cfg(feature = "console-mirror")]
azos_common::ro_hook! {
    /// The console mirror (Kconfig `FB_CONSOLE`): a function the kernel registers
    /// to receive every byte the console is given, `(bytes, may_draw)`. It is
    /// called from the writer's own context, before the wire and outside the UART
    /// lock (a long line formatted inside the lock mirrors inside it), and never
    /// under a halt or panic ([`console_enter_bypass`]: the panic screen owns the
    /// display then). `may_draw` is false in an interrupt handler, with a lock
    /// held, or from the RT band: the mirror then only records the text and leaves
    /// the slow part (drawing) to the next writer that may.
    static MIRROR: fn(&[u8], bool);
}

/// Register the console mirror. Once, at boot, after the sink is ready.
#[cfg(feature = "console-mirror")]
pub fn set_console_mirror(f: fn(&[u8], bool)) {
    MIRROR.set(f);
}

#[cfg(feature = "console-mirror")]
azos_common::ro_hook! {
    /// The console tap: a second function that receives every byte the console
    /// is given, next to the mirror and under the same rules (called before the
    /// wire, never under a halt or panic), for a destination that draws nothing:
    /// the console over a USB serial line (Kconfig `USB_CDC_CONSOLE`). It may
    /// be called from an interrupt handler or with a lock held, so it must only
    /// copy the bytes somewhere and return.
    static TEE: fn(&[u8]);
}

/// Register the console tap. Once, at boot, before the hooks are sealed.
#[cfg(feature = "console-mirror")]
pub fn set_console_tee(f: fn(&[u8])) {
    TEE.set(f);
}

/// Hand `bytes` to the mirror and the tap, when they are registered and no halt
/// owns the console.
#[inline]
fn mirror(bytes: &[u8]) {
    #[cfg(feature = "console-mirror")]
    {
        if !BYPASS.load(Ordering::Relaxed) {
            if let Some(f) = MIRROR.get() {
                let draw = rt_console_caller() == RT_CALLER_NONE
                    && azos_arch::ARCH.interrupts_enabled()
                    && azos_sync::preempt::depth() == 0;
                f(bytes, draw);
            }
            if let Some(t) = TEE.get() {
                t(bytes);
            }
        }
    }
    #[cfg(not(feature = "console-mirror"))]
    let _ = bytes;
}

/// Longest kernel line [`kernel_print`] formats outside the console lock.
pub const PREFORMAT_BYTES: usize = 256;

/// Lines longer than [`PREFORMAT_BYTES`], formatted inside the lock instead.
pub static PREFORMAT_OVERFLOWS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// One kernel line formatted into a stack buffer (see [`kernel_print`]).
struct PreFormatted {
    buf: [u8; PREFORMAT_BYTES],
    len: usize,
    overflow: bool,
}

impl fmt::Write for PreFormatted {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let b = s.as_bytes();
        if self.len + b.len() > PREFORMAT_BYTES {
            self.overflow = true;
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
        Ok(())
    }
}

/// A `core::fmt::Write` over one line's sink.
struct Sink<'a>(&'a mut dyn FnMut(&[u8]));

impl fmt::Write for Sink<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        (self.0)(s.as_bytes());
        Ok(())
    }
}

/// One kernel line, `emit` producing its bytes: the protocol is
/// [`crate::console_defer::kernel_print`]. A caller with interrupts on
/// (task context: syscalls run with them on, interrupt handlers with them
/// off) and no spinlock held (preemption depth 0) that finds a residual
/// drains it as the console's owner, interrupts ON, holding
/// [`CONSOLE_LINE_LOCK`] like a ring-3 owner — tried, never waited for.
/// Every other caller helps with at most one chunk and defers.
/// Under bypass (a halt, a panic, a reboot) the line goes straight to the
/// wire under the UART lock, ignoring ownership.
fn kernel_emit(emit: &mut dyn FnMut(&mut dyn FnMut(&[u8]))) {
    // Sampled BEFORE any lock: `acquire` masks interrupts, and the line
    // lock's own state lock raises the preemption depth.
    let rt = rt_console_caller();
    let may_own = crate::console_defer::may_own(
        azos_arch::ARCH.interrupts_enabled(),
        azos_sync::preempt::depth(),
        rt != RT_CALLER_NONE,
    );
    if BYPASS.load(Ordering::Relaxed) {
        // Wait out another CPU's panic report BEFORE the UART lock: waiting
        // inside it (at the device) would make the reporting CPU's lock
        // tries fail — its TX-ring flush and its trace dump.
        wait_panic_owner();
        if panic_owner_is_me() {
            // A halt path that claimed the console (`[FATAL]`, an unhandled
            // trap: `panic::halt_begin`) prints its report with `kerr!`. A
            // CPU that did not park may hold the UART lock while it waits
            // at the device for this report ([`hw_write`]): never wait for
            // the lock here. Every other CPU's write is held at the device,
            // so the line goes out whole without it.
            match try_acquire() {
                Some(_guard) => {
                    // SAFETY: `_guard` holds the UART lock.
                    unsafe { tx_state() }.flush_sync();
                    emit(&mut |b: &[u8]| write_str_translated(b));
                }
                None => emit(&mut |b: &[u8]| write_str_translated(b)),
            }
            return;
        }
        let _guard = acquire();
        // SAFETY: `_guard` holds the UART lock.
        unsafe { tx_state() }.flush_sync();
        emit(&mut |b: &[u8]| write_str_translated(b));
        return;
    }
    if rt != RT_CALLER_NONE {
        // An RT caller only appends — into the TX ring the
        // UART interrupt drains, or into the defer buffer a non-RT context
        // drains — and never owns (`may_own` is false above).
        let mut wire = crate::console_defer::BandWire {
            inner: &mut KernelWire,
            queued: tx_async(),
            on_wait: rt_console_wire_wait,
        };
        RT_LINES.fetch_add(1, Ordering::Relaxed);
        if rt == RT_CALLER_CANARY {
            // Gate canary `rt-console-own`: the class this fixes, an RT
            // caller putting its line out in its own time and waiting for
            // room. The dev check must stop the kernel here.
            emit(&mut |b: &[u8]| crate::console_defer::Wire::put_all(&mut wire, b));
            return;
        }
        crate::console_defer::kernel_print(
            &KernelDeferLock::<false>,
            false,
            || CONSOLE_LINE_LOCK.try_lock(),
            None::<fn() -> Option<azos_sync::kmutex::MutexGuard<'static, ()>>>,
            &mut wire,
            emit,
        );
        return;
    }
    // A writer that may own and holds no sleeping lock waits for the
    // console instead of dropping its line into a full buffer (XC). The
    // sleeping-lock scan runs only on that slow path. Gate canary
    // `console-drop` takes the wait away: the old append-and-drop.
    crate::console_defer::kernel_print(
        &KernelDeferLock::<false>,
        may_own,
        || CONSOLE_LINE_LOCK.try_lock(),
        if may_own {
            Some(|| {
                if !crate::console_defer::may_wait(may_own, azos_sync::held::caller_holds_any())
                    || console_drop_canary()
                {
                    return None;
                }
                CONSOLE_WAITS.fetch_add(1, Ordering::Relaxed);
                let w = WATCHED.load(Ordering::Relaxed);
                if w != 0 && w == azos_sync::held::caller_tid() {
                    WATCHED_WAITED.store(true, Ordering::Release);
                }
                Some(CONSOLE_LINE_LOCK.lock())
            })
        } else {
            None
        },
        &mut KernelWire,
        emit,
    );
}

/// Times a kernel writer waited for the console's line lock instead of
/// dropping its line into a full deferred buffer (XC).
static CONSOLE_WAITS: AtomicU32 = AtomicU32::new(0);

/// A task the ktest watches (0: none), and whether it waited.
static WATCHED: AtomicU32 = AtomicU32::new(0);
static WATCHED_WAITED: AtomicBool = AtomicBool::new(false);

/// Kernel writers that waited for the console rather than drop a line.
pub fn console_waits() -> u32 {
    CONSOLE_WAITS.load(Ordering::Relaxed)
}

/// Watch task `tid` (0: stop): [`console_watched_waited`] says whether it
/// waited for the console since. For the ktest `console_task_line_waits_never_drops`.
pub fn console_watch(tid: u32) {
    WATCHED_WAITED.store(false, Ordering::Release);
    WATCHED.store(tid, Ordering::Release);
}

/// Did the task [`console_watch`] names wait for the console?
pub fn console_watched_waited() -> bool {
    WATCHED_WAITED.load(Ordering::Acquire)
}

azos_common::ro_hook! {
    /// The gate canary `console-drop`'s veto, registered by the kernel when the
    /// canary is armed: `true` takes the wait away from the caller, which then
    /// appends into a full buffer and drops, as before XC. Unset: none.
    static WAIT_VETO_FN: fn() -> bool;
}

/// Register the `console-drop` veto (see [`WAIT_VETO_FN`]).
pub fn set_console_wait_veto(veto: fn() -> bool) {
    WAIT_VETO_FN.set(veto);
}

#[inline]
fn console_drop_canary() -> bool {
    match WAIT_VETO_FN.get() {
        Some(f) => f(),
        None => false,
    }
}

/// [`rt_console_caller`]: the caller is not real-time (or nothing is
/// registered: early boot, host builds).
pub const RT_CALLER_NONE: u8 = 0;
/// The caller's own priority is in the RT band: append-only.
pub const RT_CALLER_RT: u8 = 1;
/// An RT caller on a boot with the gate canary `rt-console-own` armed.
pub const RT_CALLER_CANARY: u8 = 2;

azos_common::ro_hook! {
    /// The kernel's "is the caller real-time" question, registered at boot
    /// ([`set_rt_console_hooks`]); this crate cannot see the scheduler. Unset
    /// until then (no task exists yet). Not registered with Kconfig
    /// `CONSOLE_RT_APPEND_ONLY` off.
    static RT_CALLER_FN: fn() -> u8;
}
azos_common::ro_hook! {
    /// The dev check (Kconfig `RT_CONSOLE_WIRE_CHECK`) run when an RT caller is
    /// about to wait for the wire; unset when the option is off.
    static RT_WIRE_CHECK_FN: fn();
}

/// Register the RT-caller classifier (returns one of the `RT_CALLER_*`
/// values) and the dev wire check. Called once at boot, before the first
/// task runs.
pub fn set_rt_console_hooks(caller: fn() -> u8, check: fn()) {
    if azos_limits::CONSOLE_RT_APPEND_ONLY {
        RT_CALLER_FN.set(caller);
        if azos_limits::RT_CONSOLE_WIRE_CHECK {
            RT_WIRE_CHECK_FN.set(check);
        }
    }
}

#[inline]
pub(super) fn rt_console_caller() -> u8 {
    if !azos_limits::CONSOLE_RT_APPEND_ONLY {
        return RT_CALLER_NONE;
    }
    match RT_CALLER_FN.get() {
        Some(f) => f(),
        None => RT_CALLER_NONE,
    }
}

/// Kernel lines real-time callers put through the append-only path.
static RT_LINES: AtomicU32 = AtomicU32::new(0);
/// Ring-3 console writes real-time callers put through the append-only path.
static RT_RING3_WRITES: AtomicU32 = AtomicU32::new(0);
/// Times a real-time caller reached the one console call that waits for the
/// wire (none, unless the gate canary sends one there).
static RT_WIRE_WAITS: AtomicU32 = AtomicU32::new(0);

/// `(RT kernel lines appended, RT ring-3 writes appended, RT waits for the
/// wire)` since boot: the ktest `console_rt_lines_only_append` reads them.
pub fn rt_console_counts() -> (u32, u32, u32) {
    (RT_LINES.load(Ordering::Relaxed), RT_RING3_WRITES.load(Ordering::Relaxed),
     RT_WIRE_WAITS.load(Ordering::Relaxed))
}

/// [`crate::console_defer::BandWire`]'s `on_wait`: an RT caller is about to
/// wait for the wire. Counts it, then runs the registered dev check (it
/// panics naming the task).
fn rt_console_wire_wait() {
    RT_WIRE_WAITS.fetch_add(1, Ordering::Relaxed);
    if azos_limits::RT_CONSOLE_WIRE_CHECK {
        if let Some(f) = RT_WIRE_CHECK_FN.get() {
            f();
        }
    }
}

/// Write bytes to `console`, expanding `\n` to `\r\n`, using the FIFO-aware
/// batched path. Splits the input at newlines so the CRLF translation that
/// [`putc`] does per byte is preserved without paying a line-status poll per
/// byte.
///
/// Generic over `?Sized` so the two callers share one copy of this logic
/// and still get the dispatch each of them needs: [`write_str_translated`]
/// instantiates it at the concrete [`CONSOLE`] type (static, inlined,
/// identical code to the `hw::write_bytes` calls this used to make
/// directly), [`console_write`] instantiates it at `dyn Console` (one
/// indirect call per chunk). Writing the splitter twice — once direct, once
/// through the trait — is exactly how the two would drift apart.
#[inline]
fn write_translated<C: Console + ?Sized>(console: &C, bytes: &[u8]) {
    let mut start = 0;
    for i in 0..bytes.len() {
        if bytes[i] == b'\n' {
            console.write_bytes(&bytes[start..i]);
            console.write_bytes(b"\n\r");
            start = i + 1;
        }
    }
    if start < bytes.len() {
        console.write_bytes(&bytes[start..]);
    }
}

/// Write bytes to the platform UART, expanding `\n` to `\r\n`.
///
/// # This is the direct path, and the panic path depends on it
///
/// It names [`CONSOLE`] statically and **never consults
/// [`console_register`]**: no atomic load, no vtable, no registration to
/// have happened. `kernel/src/panic.rs` reaches here through [`puts`], and
/// a panic handler that printed through a registered implementation would
/// print nothing in the two cases that matter most — a panic before
/// registration runs, and a panic *inside* whatever was registered. The
/// same reasoning keeps `kprint!`/`kprintln!` here: they are the kernel's
/// own diagnostics, including the ones a fault handler emits.
///
/// Ring-3 writes go through [`console_write`] instead.
pub fn write_str_translated(bytes: &[u8]) {
    #[cfg(feature = "console-splice-smoke")]
    lock_probe::wire(bytes.len());
    write_translated(&DirectHw, bytes);
}

/// The platform UART with no TX ring in between: [`CONSOLE`]'s impl now
/// queues ring 3's bytes into the TX ring, and the direct path
/// must not — it is the panic/halt/reset writer and the pre-interrupt one.
struct DirectHw;

impl Console for DirectHw {
    #[inline]
    fn write_bytes(&self, bytes: &[u8]) {
        hw_write(bytes)
    }
}

/// Write bytes to whichever device boot registered as the console,
/// expanding `\n` to `\r\n`.
///
/// The [`Console`]-dispatched write with no ownership protocol. Nothing in
/// the kernel calls it today: a ring-3 console write goes through
/// [`console_write_ring3`]. It takes no line lock and does not own the
/// console, so a kernel line may land inside its bytes; and
/// the platform [`Console`] impls queue into the TX ring and take the UART
/// lock themselves, so it must NOT be called with that lock held.
///
/// Falls back to the direct [`write_str_translated`] path when nothing has
/// been registered, so a ring-3 write during early boot still reaches the
/// wire. That fallback is also why an unapplied registration produces
/// byte-identical output: it is a correctness property, not a test.
pub fn console_write(bytes: &[u8]) {
    match registered_console() {
        Some(console) => write_translated(console, bytes),
        None => write_str_translated(bytes),
    }
}

/// Write a ring-3 `write(1|2, ..)` to the console: the whole write is one
/// piece on the wire against every kernel print but the lock-free ones.
///
/// # Ownership, not a held lock
///
/// The caller becomes the console's OWNER (see [`crate::console_defer`] for
/// the protocol and why): it takes the UART spinlock only to flip ownership
/// and to copy deferred kernel bytes out, never across wire time, and writes
/// its own bytes with interrupts ON. A `kprint!`/`kprintln!` from any hart
/// or any interrupt handler that runs meanwhile finds the console owned and
/// appends its line to [`DEFER`] instead of touching the UART; this function
/// puts those lines on the wire after each ring-3 line and gives the console
/// back only when none are left (bounded by `DRAIN_BUDGET`; a residual is
/// drained by the next kernel print, ahead of its own line, with interrupts
/// on in task context — see [`kernel_emit`]).
///
/// Before this, the ring-3 bytes went out in 16-byte pieces under one
/// `acquire()` each, and gate 192b's `ipc: census counters zero` read
/// `[IPCTEST] ALL PA[SCHED-DBG]   ASKS-SCHED ...`: a timer-ISR `kprintln!`
/// in the gap after byte 16. An ISR print, so no task-context lock could
/// have excluded it — only ownership that interrupt handlers defer to does.
///
/// Interrupts are masked on this hart only for the lock holds: the flip, and
/// each drain step's copy of at most `DRAIN_CHUNK` bytes — shorter than the
/// old 16-byte FIFO load. The bytes themselves go into the TX
/// ring ([`tx_write_wait`]) and this returns once they are queued, not once
/// they are on the wire. `console-splice-smoke`'s `[SPLICE] DONE` line
/// reports the longest and the total per call.
///
/// # Ownership cannot leak
///
/// It ends only when this function returns, or at a halt
/// ([`console_bypass_for_halt`]). No path ends a task inside
/// a syscall from another hart: the native `SYS_KILL` family is retired and
/// the Linux signals live in `sched/signal_state.rs`; every kill is the task's own
/// user-mode trap. `sys_write` copies from ring 3 before calling this, so a
/// bad user pointer returns before ownership is taken. **Invariant for later
/// work:** anything that can end a task inside a syscall (signal delivery, a
/// supervisor kill) must release console ownership and `CONSOLE_LINE_LOCK`
/// on that exit path — a leaked ownership silences every kernel print.
///
/// # What can still splice
///
/// * A line a program builds from several `write` calls (`libsys`'s
///   `print` + `print` + `println`): between two syscalls the console is not
///   owned.
/// * The lock-free writer: [`puts`] (the panic path, by design). `sys_putchar`
///   and `vfs`'s `/dev/stdout` come through here, and the kernel shell
///   through [`write_locked`]/[`putc_locked`]
///   ([`putc`] has no caller left in the kernel).
pub fn console_write_ring3(bytes: &[u8]) {
    mirror(bytes);
    // A ring-3 task in the RT band only appends, exactly like
    // an RT kernel line (see `kernel_emit`): no line lock (another owner's
    // wire time), no ownership, no wait for room. Its bytes go into the TX
    // ring or the deferred buffer, translated on the way out; a full buffer
    // drops whole lines, counted. The write still returns its full length.
    let rt = rt_console_caller();
    if rt == RT_CALLER_RT && !BYPASS.load(Ordering::Relaxed) {
        RT_RING3_WRITES.fetch_add(1, Ordering::Relaxed);
        let mut wire = crate::console_defer::BandWire {
            inner: &mut KernelWire,
            queued: tx_async(),
            on_wait: rt_console_wire_wait,
        };
        crate::console_defer::kernel_print(
            &KernelDeferLock::<true>,
            false,
            || CONSOLE_LINE_LOCK.try_lock(),
            None::<fn() -> Option<azos_sync::kmutex::MutexGuard<'static, ()>>>,
            &mut wire,
            &mut |sink: &mut dyn FnMut(&[u8])| sink(bytes),
        );
        return;
    }
    if rt != RT_CALLER_NONE {
        // Only the gate canary `rt-console-own` gets here in the RT band:
        // the owner path below waits for the line lock and the wire.
        rt_console_wire_wait();
    }
    let _line = CONSOLE_LINE_LOCK.lock();
    #[cfg(feature = "console-splice-smoke")]
    let t_call = ring3_probe::start();
    let console: &dyn Console = match registered_console() {
        Some(console) => console,
        None => &CONSOLE,
    };
    crate::console_defer::owner_write(
        &KernelDeferLock::<true>,
        bytes,
        // `owner_write` cuts after the only `\n` a piece can hold, so no
        // second scan: the body, then the `"\n\r"` `CanaryConsole` keys its
        // per-line prefix on (the shape `write_translated` produces).
        &mut |line: &[u8]| match line.split_last() {
            Some((&b'\n', body)) => {
                if !body.is_empty() {
                    console.write_bytes(body);
                }
                console.write_bytes(b"\n\r");
            }
            _ => console.write_bytes(line),
        },
        &mut |deferred: &[u8]| tx_write_wait(deferred, true),
    );
    #[cfg(feature = "console-splice-smoke")]
    ring3_probe::end_call(t_call);
}

/// Hold the console the way a ring-3 writer does between two of its lines
/// (the line lock, then ownership) while `f` runs; then drain what was
/// deferred meanwhile and give it back, exactly as [`console_write_ring3`]
/// ends. The ktest `console_task_line_waits_never_drops` builds its full
/// buffer under it. Task context only: it waits for the line lock.
pub fn console_hold<R>(f: impl FnOnce() -> R) -> R {
    let _line = CONSOLE_LINE_LOCK.lock();
    if crate::console_defer::DeferLock::with(&KernelDeferLock::<true>, |st| st.take()) {
        crate::console_defer::owner_drain(&KernelDeferLock::<true>, &mut |d: &[u8]| tx_write_wait(d, true), false);
    }
    let r = f();
    crate::console_defer::owner_drain(&KernelDeferLock::<true>, &mut |d: &[u8]| tx_write_wait(d, true), true);
    r
}

/// Bytes the deferred buffer can still take before a line is dropped, and
/// whether the console is owned; read under the UART lock.
pub fn console_defer_room() -> (usize, bool) {
    crate::console_defer::DeferLock::with(&KernelDeferLock::<false>, |st| (st.free(), st.is_owned()))
}

/// Kernel lines deferred while ring 3 owns the console.
///
/// Sized against measurements, not by feel: the `ipc-census`
/// dump's `console defer hwm=` line peaked at 3072 B over fifteen `ipc:
/// census counters zero` boots (bursts of ISR census lines landing while a
/// ring-3 line is out); the aarch64 `-smp 2` splice smoke, a stress run,
/// overflowed 4 KiB once (4 lines dropped, owner preempted for 155 ms) and
/// peaked at 4257 B in three runs at 8 KiB. A drop fails every gate row
/// (`[CONSOLE] dropped` is in `QEMU_FAIL_RE`), so 8 KiB: 2.7x the census
/// peak, 1.9x the stress peak. The time an owner spends draining is bounded
/// separately (`console_defer::DRAIN_BUDGET`), not by this.
/// Kconfig `CONSOLE_DEFER_BYTES` (default 8192).
pub const DEFER_BYTES: usize = azos_limits::CONSOLE_DEFER_BYTES;

struct DeferCell(core::cell::UnsafeCell<crate::console_defer::ConsoleDefer<DEFER_BYTES>>);
// SAFETY: every access is under the UART spinlock (see `defer_state`).
unsafe impl Sync for DeferCell {}

static DEFER: DeferCell = DeferCell(core::cell::UnsafeCell::new(
    crate::console_defer::ConsoleDefer::new(),
));

/// [`crate::console_defer::ConsoleDefer::stranded`], published after every
/// change of the deferred state (always under the UART lock) so the idle
/// loop can test it with one relaxed load and no lock
/// ([`console_idle_drain`]). A stale read costs one idle pass of delay, or
/// one drain attempt that finds nothing.
#[inline]
pub(super) fn publish(st: &crate::console_defer::ConsoleDefer<DEFER_BYTES>) {
    azos_time::set_console_stranded(st.stranded());
}

/// Whether a console residual is stranded (one relaxed load): an idle hart
/// must then not sleep to its ceiling (`timebase::set_next_tick_tickless`).
#[inline]
pub fn console_stranded() -> bool {
    azos_time::console_stranded()
}

/// Idle loop, every pass (task context, no lock held): drain a residual that
/// a budget-limited release left with no later writer to carry it — on a
/// quiet system it would otherwise wait for the next print. One relaxed load
/// when nothing is stranded.
#[inline]
pub fn console_idle_drain() {
    let stranded = azos_time::console_stranded();
    if !stranded {
        return;
    }
    if BYPASS.load(Ordering::Relaxed) {
        return;
    }
    #[cfg(feature = "console-splice-smoke")]
    lock_probe::IDLE_DRAINS.fetch_add(1, Ordering::Relaxed);
    crate::console_defer::idle_drain(
        &KernelDeferLock::<false>,
        stranded,
        || CONSOLE_LINE_LOCK.try_lock(),
        &mut KernelWire,
    );
}

/// Set for good by a halt or a panic: from then on kernel output ignores
/// ownership and goes straight to the wire, so the last lines before a
/// halt are never parked behind an owner that will not run again.
pub(super) static BYPASS: AtomicBool = AtomicBool::new(false);

/// # Safety
/// The caller holds the UART lock (an [`acquire`] or [`try_acquire`] guard)
/// and does not keep the reference past it.
#[inline]
pub(super) unsafe fn defer_state() -> &'static mut crate::console_defer::ConsoleDefer<DEFER_BYTES> {
    unsafe { &mut *DEFER.0.get() }
}
