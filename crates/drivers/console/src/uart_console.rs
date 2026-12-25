// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("uart: no console UART for this ISA");

/// The [`Console`] for this build's platform UART.
///
/// A `static`, not a `const`. `kernel_main` passes `&CONSOLE` to
/// [`console_register`], which wants a `&'static dyn Console`. A `static`
/// gives that without rvalue static promotion of a const temporary. The
/// type is zero-sized, so the `static` occupies no bytes.
///
/// Naming it directly is static dispatch. The generic monomorphizes to this
/// type and inlines to `hw::write_bytes`. Only [`console_write`] pays for
/// a vtable.
#[cfg(target_arch = "riscv64")]
pub static CONSOLE: ns16550a::Ns16550aConsole = ns16550a::Ns16550aConsole;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub static CONSOLE: arm_uart::ArmConsole = arm_uart::ArmConsole;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub static CONSOLE: com16550_pio::Com16550Console = com16550_pio::Com16550Console;

/// Gate-only [`Console`]. Every line it writes starts with `CANARY>`.
///
/// `console_write` falls back to the direct path when nothing is registered,
/// so an early-boot ring-3 write still reaches the wire. A build with the
/// registration removed prints the same bytes. "It still works" would prove
/// nothing. The gate needs a console whose bytes change on the wire.
///
/// With this registered, a ring-3 `write(1, ...)` comes out prefixed and the
/// kernel's own `kprintln!` does not. That second half shows the panic path
/// is still on the direct route, which is what a panic handler needs.
///
/// Off in a shipping build. `kernel/Cargo.toml` gates it behind
/// `console-route-canary`, which also pulls `qemu`.
///
/// A line can cross several `write_bytes` calls, a 16-byte FIFO load among
/// them, so prefixing every call would plant `CANARY>` mid-line.
/// [`CANARY_AT_LINE_START`] records whether that call's last byte was `\r`,
/// true only for the `"\n\r"` piece [`write_translated`] emits at a real
/// newline. A split line gets one prefix.
#[cfg(feature = "console-route-canary")]
pub struct CanaryConsole;

/// Starts `true`, so the first write is prefixed before anything is written.
/// See [`CanaryConsole`].
///
/// Shared by every writer. A task that writes a line with no trailing
/// `\n` leaves this `false`. The next write through this console, from any
/// task, stays unprefixed until a real newline sets it back to `true`.
/// Enough for what this console exists to prove (gate-only, one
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

/// The canary console. See [`CanaryConsole`].
#[cfg(feature = "console-route-canary")]
pub static CANARY_CONSOLE: CanaryConsole = CanaryConsole;

// Which device is the console, registered at boot.
//
// `ARCH` is fixed at compile time. This has to be a runtime choice, so ring 3
// does not care when the console is something other than the platform UART.
// One method: a `&dyn Console`, not three function pointers.
//
// A `dyn` reference is a fat pointer and there is no `AtomicFatPtr`. The
// reference lives in a `static mut`. An `AtomicBool` carries the
// happens-before. `console_register` writes the pointer, then `Release`-stores
// the flag. Every reader `Acquire`-loads the flag before the read. The write
// is a place write and the read is a place copy. No `&` or `&mut` of the
// `static mut` is ever formed. That is what `static_mut_refs` forbids.
static mut CONSOLE_IMPL: Option<&'static dyn Console> = None;

/// Set once `CONSOLE_IMPL` is published. Before that, every console write
/// uses the direct path. Early boot depends on that. The panic path never
/// consults this.
static CONSOLE_REGISTERED: AtomicBool = AtomicBool::new(false);

/// Register the console device.
///
/// Once, from `kernel_main` on the boot hart, before [`enable_smp_lock`]
/// lets a second hart onto the console path. A later call is not unsound.
/// The `Release`/`Acquire` pair orders it. A write that races another hart's
/// read can send one line to the old device and the next to the new one.
pub fn console_register(console: &'static dyn Console) {
    unsafe { CONSOLE_IMPL = Some(console) };
    CONSOLE_REGISTERED.store(true, Ordering::Release);
}

/// The registered console, or `None` before boot has registered one.
#[inline]
fn registered_console() -> Option<&'static dyn Console> {
    if !CONSOLE_REGISTERED.load(Ordering::Acquire) {
        return None;
    }
    // Copy the place. Never form `&CONSOLE_IMPL`.
    unsafe { CONSOLE_IMPL }
}

#[cfg(any(target_arch = "riscv64", all(target_arch = "aarch64", target_os = "none")))]
static CONSOLE_IRQ: AtomicU32 = AtomicU32::new(0);

/// The console UART's interrupt line, the one its node gives. 0: polled.
#[cfg(any(target_arch = "riscv64", all(target_arch = "aarch64", target_os = "none")))]
#[inline(always)]
pub fn console_irq() -> u32 {
    CONSOLE_IRQ.load(Ordering::Relaxed)
}

/// Boot CPU only, before the line is enabled.
#[cfg(any(target_arch = "riscv64", all(target_arch = "aarch64", target_os = "none")))]
pub fn set_console_irq(irq: u32) {
    CONSOLE_IRQ.store(irq, Ordering::Relaxed);
}
/// x86_64. COM1 is ISA IRQ 4. The boot hook routes it through the IOAPIC to
/// the GSI a MADT override names, for RX and for the THR-empty TX interrupt.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[inline(always)]
pub const fn console_irq() -> u32 {
    4
}

/// Set by the first [`init`]. A later call must not touch the hardware.
static HW_INIT_DONE: AtomicBool = AtomicBool::new(false);

/// Program the UART. Only the first call touches the device.
///
/// A second `hw::init()` is not harmless. Both back ends start by masking
/// every UART interrupt (16550 `IER = 0`, PL011 `IMSC = 0`) and neither
/// clears `IRQ_MODE`. After [`enable_irq`], [`can_read`] keeps polling a
/// ring the ISR can no longer fill. Bytes sit in the hardware FIFO and the
/// console stops answering.
///
/// That silenced the riscv64 shell. `IER` was `0x1` on entry to the second
/// call and `0x0` after it, with `LSR.DR` set and the ring empty. The device
/// is programmed once and stays live until reset. Nothing here powers it down.
pub fn init() {
    if HW_INIT_DONE.swap(true, Ordering::AcqRel) {
        return;
    }
    hw::init();
}

/// The transmitter can take a byte.
#[inline]
pub fn can_write() -> bool {
    hw::can_write()
}

/// A byte is waiting. The ring after [`enable_irq`], the FIFO before that.
#[inline]
pub fn can_read() -> bool {
    if IRQ_MODE.load(Ordering::Relaxed) {
        !RX.is_empty()
    } else {
        hw::can_read_hw()
    }
}

/// Write one byte, blocking. A `\n` is followed by `\r`.
pub fn putc(c: u8) {
    wait_panic_owner();
    hw::putc_raw(c);
    if c == b'\n' {
        putc(b'\r');
    }
}

/// Read one byte, blocking.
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

/// Write `s` without taking the console lock.
///
/// The panic path's writer. A panicking hart cannot spin on a lock another
/// hart holds. The holder may be the hart that died.
///
/// Every other caller wants [`puts_locked`]. An unlocked write splices into
/// whatever another hart is printing. CI greps this output, and a spliced
/// line makes a passing run look failed. The recovery console's prompt once
/// landed inside `REFUSED: /fat/UHELLO.ELF`, and the row matches that string.
///
/// The panic report itself is not spliced. Before it prints, the handler
/// parks the other CPUs and takes the console ([`console_take_for_panic`]),
/// so every other CPU's write waits at the device until the report is out.
///
/// It writes through [`write_str_translated`], which does not consult
/// [`console_register`]. No lock, no vtable, no registration. A panicking
/// hart has to reach the wire on the direct path.
pub fn puts(s: &str) {
    write_str_translated(s.as_bytes());
}

/// Write a string as one kernel line (see [`kernel_print`]).
///
/// The [`puts`] every non-panic caller should use. One writer at a time, so
/// another hart cannot splice a line mid-marker. The line defers while ring 3
/// owns the console, like every other kernel writer.
pub fn puts_locked(s: &str) {
    write_locked(s.as_bytes());
}

/// [`puts_locked`] for bytes. The kernel shell's listings and echo. Straight
/// to the wire when nobody owns the console and nothing is deferred, so a
/// key echo is still immediate.
pub fn write_locked(bytes: &[u8]) {
    mirror(bytes);
    kernel_emit(&mut |sink: &mut dyn FnMut(&[u8])| sink(bytes));
}

/// [`write_locked`] for one byte. The shell's single-character echo.
pub fn putc_locked(c: u8) {
    write_locked(&[c]);
}

/// Formatted kernel output that is not a log line. What `kconsole!` expands
/// to. `newline` adds the `\n` inside the same line. A log line goes through
/// [`kernel_log`]. See [`kernel_emit`].
#[export_name = "azos_console_print"]
pub fn kernel_print(args: fmt::Arguments<'_>, newline: bool) {
    print_line(args, newline, None);
}

/// [`kernel_print`] for a log line (`kerr!` through `kdebug!`, `kprintln!`).
/// The same bytes on the console, plus one structured record
/// ([`klog`](crate::klog)) of `level` from `module`, the Rust module the macro
/// was written in. The record is the formatted line without its newline. A
/// line with no newline (`kprint!`) is a fragment, and flagged as one.
#[export_name = "azos_console_log"]
pub fn kernel_log(level: usize, module: &'static str, args: fmt::Arguments<'_>, newline: bool) {
    print_line(args, newline, Some((level, module)));
}

fn print_line(args: fmt::Arguments<'_>, newline: bool, log: Option<(usize, &'static str)>) {
    // Format before the console lock. The hold masks interrupts, and
    // formatting inside it was the longest masked window on a hart: 9.7 us
    // per WCET/report line under -icount (lat-trace, `uart.rs`
    // try_acquire..drop), longer than the timer-ISR entry, and what pushed a
    // 1 ms RT waker's worst wake past Linux's. Formatted here, the hold is a
    // copy of at most `PREFORMAT_BYTES`. A longer line falls back to
    // formatting inside the hold (rare, and still one line, unsplit).
    // `console-format-in-lock` (gate canary) formats every line inside the hold.
    let record = log.is_some() && crate::klog::ENABLED;
    let in_lock = cfg!(feature = "console-format-in-lock");
    if !in_lock || record {
        let mut line = PreFormatted { buf: [0u8; PREFORMAT_BYTES], len: 0, overflow: false };
        let _ = fmt::Write::write_fmt(&mut line, args);
        if let (true, Some((level, module))) = (record, log) {
            // The record is the line as formatted, before the newline
            // `kprintln!` adds, and without a newline the line itself ends in.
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
    // A line past `PREFORMAT_BYTES`, which is rare, or `console-format-in-lock`.
    // The pieces are mirrored as they come, inside the lock.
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
    /// to receive every byte the console is given, `(bytes, may_draw)`. Called
    /// from the writer's own context, before the wire and outside the UART lock
    /// (a long line formatted inside the lock mirrors inside it), and never
    /// under a halt or panic ([`console_enter_bypass`]: the panic screen owns
    /// the display then). `may_draw` is false in an interrupt handler, with a
    /// lock held, or from the RT band. The mirror then only records the text
    /// and leaves drawing to the next writer that may.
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
    /// is given, next to the mirror and under the same rules (before the wire,
    /// never under a halt or panic). For a destination that draws nothing: the
    /// console over USB serial (Kconfig `USB_CDC_CONSOLE`). It may run from an
    /// interrupt handler or with a lock held, so it only copies the bytes and
    /// returns.
    static TEE: fn(&[u8]);
}

/// Register the console tap. Once, at boot, before the hooks are sealed.
#[cfg(feature = "console-mirror")]
pub fn set_console_tee(f: fn(&[u8])) {
    TEE.set(f);
}

#[cfg(feature = "console-mirror")]
azos_common::ro_hook! {
    /// The tap under a halt, where [`TEE`] is not called: `bytes` go out before
    /// it returns, or not at all. On any CPU, in any context, with any lock held.
    static HALT_TEE: fn(&[u8]);
}

/// Register the tap under a halt. Once, at boot, before the hooks are sealed.
#[cfg(feature = "console-mirror")]
pub fn set_console_halt_tee(f: fn(&[u8])) {
    HALT_TEE.set(f);
}

/// Hand `bytes` to the mirror and the tap, or to the tap for a halt when one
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
        } else if let Some(t) = HALT_TEE.get() {
            t(bytes);
        }
    }
    #[cfg(not(feature = "console-mirror"))]
    let _ = bytes;
}

/// Longest kernel line [`kernel_print`] will format outside the console lock.
pub const PREFORMAT_BYTES: usize = 256;

/// Lines longer than [`PREFORMAT_BYTES`]. Those are formatted inside the lock.
pub static PREFORMAT_OVERFLOWS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// One kernel line in a stack buffer. See [`kernel_print`].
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

struct Sink<'a>(&'a mut dyn FnMut(&[u8]));

impl fmt::Write for Sink<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        (self.0)(s.as_bytes());
        Ok(())
    }
}

/// One kernel line. `emit` produces its bytes. The protocol is
/// [`crate::console_defer::kernel_print`]. A caller with interrupts on
/// (task context; interrupt handlers have them off) and no spinlock held
/// (preemption depth 0) that finds a residual drains it as the owner,
/// interrupts on, holding [`CONSOLE_LINE_LOCK`] the way a ring-3 owner does.
/// The line lock is tried, never waited for. Every other caller helps with
/// at most one chunk and defers. Under bypass (halt, panic, reboot) the line
/// goes straight to the wire under the UART lock, and ownership is ignored.
fn kernel_emit(emit: &mut dyn FnMut(&mut dyn FnMut(&[u8]))) {
    // Sampled before any lock. `acquire` masks interrupts, and the line
    // lock's state lock raises the preemption depth.
    let rt = rt_console_caller();
    let may_own = crate::console_defer::may_own(
        azos_arch::ARCH.interrupts_enabled(),
        azos_sync::preempt::depth(),
        rt != RT_CALLER_NONE,
    );
    if BYPASS.load(Ordering::Relaxed) {
        // Wait out another CPU's panic report before taking the UART lock.
        // Waiting inside the lock, at the device, makes the reporting CPU's
        // lock tries fail, including its TX-ring flush and its trace dump.
        wait_panic_owner();
        if panic_owner_is_me() {
            // A halt path that claimed the console (`[FATAL]`, an unhandled
            // trap via `panic::halt_begin`) prints its report with `kerr!`.
            // A CPU that did not park may hold the UART lock while it waits
            // at the device for this report ([`hw_write`]). Do not wait for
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
        // An RT caller only appends, into the TX ring the UART interrupt
        // drains or into the defer buffer a non-RT context drains. It never
        // owns (`may_own` is false above).
        let mut wire = crate::console_defer::BandWire {
            inner: &mut KernelWire,
            queued: tx_async(),
            on_wait: rt_console_wire_wait,
        };
        RT_LINES.fetch_add(1, Ordering::Relaxed);
        if rt == RT_CALLER_CANARY {
            // Gate canary `rt-console-own`: an RT caller putting its line out
            // in its own time and waiting for room. The dev check stops the
            // kernel here.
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
    // A writer that may own, and holds no sleeping lock, waits for the
    // console instead of dropping its line into a full buffer. The
    // sleeping-lock scan runs only on that slow path. Gate canary
    // `console-drop` takes the wait away, and the line appends and drops.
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
/// dropping its line into a full deferred buffer.
static CONSOLE_WAITS: AtomicU32 = AtomicU32::new(0);

/// Task the ktest is watching, or 0 when it is watching nobody. [`WATCHED_WAITED`]
/// says whether that task waited.
static WATCHED: AtomicU32 = AtomicU32::new(0);
static WATCHED_WAITED: AtomicBool = AtomicBool::new(false);

/// How many kernel writers waited for the console instead of dropping a line.
pub fn console_waits() -> u32 {
    CONSOLE_WAITS.load(Ordering::Relaxed)
}

/// Watch task `tid`, or pass 0 to stop. [`console_watched_waited`] says
/// whether it waited for the console after this call. The ktest
/// `console_task_line_waits_never_drops` uses it.
pub fn console_watch(tid: u32) {
    WATCHED_WAITED.store(false, Ordering::Release);
    WATCHED.store(tid, Ordering::Release);
}

/// Whether the task [`console_watch`] names has waited for the console.
pub fn console_watched_waited() -> bool {
    WATCHED_WAITED.load(Ordering::Acquire)
}

azos_common::ro_hook! {
    /// The gate canary `console-drop`'s veto, registered by the kernel when the
    /// canary is armed: `true` takes the wait away from the caller, which then
    /// appends into a full buffer and drops. Unset: none.
    static WAIT_VETO_FN: fn() -> bool;
}

/// Register the `console-drop` veto. See [`WAIT_VETO_FN`].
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

/// [`rt_console_caller`] for a caller that is not real-time. Also the value
/// when nothing is registered, which is early boot and host builds.
pub const RT_CALLER_NONE: u8 = 0;
/// The caller's priority is in the RT band. Append only.
pub const RT_CALLER_RT: u8 = 1;
/// An RT caller on a boot with the gate canary `rt-console-own` armed.
pub const RT_CALLER_CANARY: u8 = 2;

azos_common::ro_hook! {
    /// The kernel's answer to "is the caller real-time", registered at boot
    /// ([`set_rt_console_hooks`]). This crate cannot see the scheduler. Unset
    /// until then, because no task exists yet. Not registered when Kconfig
    /// `CONSOLE_RT_APPEND_ONLY` is off.
    static RT_CALLER_FN: fn() -> u8;
}
azos_common::ro_hook! {
    /// Dev check (Kconfig `RT_CONSOLE_WIRE_CHECK`) run when an RT caller is
    /// about to wait for the wire. Unset when the option is off.
    static RT_WIRE_CHECK_FN: fn();
}

/// Register the RT-caller classifier (one of the `RT_CALLER_*` values) and
/// the dev wire check. Once at boot, before the first task runs.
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

/// Kernel lines real-time callers appended instead of writing themselves.
static RT_LINES: AtomicU32 = AtomicU32::new(0);
/// Ring-3 console writes real-time callers appended instead of owning the console.
static RT_RING3_WRITES: AtomicU32 = AtomicU32::new(0);
/// Times a real-time caller reached the one console call that waits for the
/// wire (none, unless the gate canary sends one there).
static RT_WIRE_WAITS: AtomicU32 = AtomicU32::new(0);

/// `(RT kernel lines appended, RT ring-3 writes appended, RT waits for the
/// wire)` since boot. The ktest `console_rt_lines_only_append` reads them.
pub fn rt_console_counts() -> (u32, u32, u32) {
    (RT_LINES.load(Ordering::Relaxed), RT_RING3_WRITES.load(Ordering::Relaxed),
     RT_WIRE_WAITS.load(Ordering::Relaxed))
}

/// [`crate::console_defer::BandWire`]'s `on_wait`. An RT caller is about to
/// wait for the wire. Counts it, then runs the registered dev check, which
/// panics naming the task.
fn rt_console_wire_wait() {
    RT_WIRE_WAITS.fetch_add(1, Ordering::Relaxed);
    if azos_limits::RT_CONSOLE_WIRE_CHECK {
        if let Some(f) = RT_WIRE_CHECK_FN.get() {
            f();
        }
    }
}

/// Write `bytes` to `console`, expanding `\n` to `\r\n`, on the FIFO-aware
/// path. Splits at newlines so the CRLF translation [`putc`] does per byte
/// still happens, without a line-status poll per byte.
///
/// Generic over `?Sized` so the two callers share the splitter and still get
/// the dispatch each needs. [`write_str_translated`] instantiates it at
/// [`DirectHw`], a concrete type, so the call is static and inlines.
/// [`console_write`] instantiates it at `dyn Console`, one indirect call per
/// chunk. Two copies of the splitter would drift.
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
/// The direct path. The panic path depends on it. It goes through
/// [`DirectHw`] and never consults [`console_register`]. No atomic load, no
/// vtable, no registration. A handler that printed through a registered
/// implementation would print nothing if the panic happens before
/// registration, or inside whatever was registered. `kprint!` and
/// `kprintln!` stay here for the same reason. They are the kernel's own
/// diagnostics, including the ones a fault handler emits.
///
/// Ring-3 writes go through [`console_write`] instead.
pub fn write_str_translated(bytes: &[u8]) {
    #[cfg(feature = "console-splice-smoke")]
    lock_probe::wire(bytes.len());
    write_translated(&DirectHw, bytes);
}

/// The platform UART with no TX ring in between. [`CONSOLE`]'s impl queues
/// ring 3's bytes into the TX ring. This path must not. It is the panic,
/// halt, and reset writer, and the writer used before the TX interrupt is wired.
struct DirectHw;

impl Console for DirectHw {
    #[inline]
    fn write_bytes(&self, bytes: &[u8]) {
        hw_write(bytes)
    }
}

/// Write bytes to the device boot registered, expanding `\n` to `\r\n`.
///
/// No ownership protocol. Nothing in the kernel calls it. A ring-3 console
/// write goes through [`console_write_ring3`]. This takes no line lock and
/// does not own the console, so a kernel line may land inside its bytes.
/// The platform [`Console`] impls queue into the TX ring and take the UART
/// lock themselves, so do not call this with that lock held.
///
/// Falls back to [`write_str_translated`] when nothing is registered, so an
/// early-boot ring-3 write still reaches the wire. That fallback is also why
/// a build with the registration removed prints the same bytes.
pub fn console_write(bytes: &[u8]) {
    match registered_console() {
        Some(console) => write_translated(console, bytes),
        None => write_str_translated(bytes),
    }
}

/// A ring-3 `write(1|2, ..)`. The whole write is one piece on the wire
/// against every kernel print except the lock-free ones.
///
/// The caller becomes the console's owner (see [`crate::console_defer`]).
/// It takes the UART spinlock only to flip ownership and to copy deferred
/// kernel bytes out, never across wire time, and writes its own bytes with
/// interrupts on. A `kprint!` or `kprintln!` from any hart, or any interrupt
/// handler that runs meanwhile, finds the console owned and appends its line
/// to [`DEFER`] instead of touching the UART. Those lines go on the wire
/// after each ring-3 line. The console comes back only when none are left,
/// bounded by `DRAIN_BUDGET`. A residual is drained by the next kernel
/// print, ahead of its own line, with interrupts on in task context
/// ([`kernel_emit`]).
///
/// An ISR print cannot be kept out by a task-context lock. Only ownership
/// that interrupt handlers defer to does that. Interrupts are masked on this
/// hart only for the lock holds: the flip, and each drain step's copy of at
/// most `DRAIN_CHUNK` bytes. The bytes themselves go into the TX ring
/// ([`tx_write_wait`]). This returns once they are queued, not once they are
/// on the wire. `console-splice-smoke`'s `[SPLICE] DONE` line reports the
/// longest hold and the total per call.
///
/// Ownership ends when this returns, or at a halt
/// ([`console_bypass_for_halt`]). Nothing ends a task inside a syscall from
/// another hart. The native `SYS_KILL` family is retired. Linux signals live
/// in `sched/signal_state.rs`. Every kill is the task's own user-mode trap.
/// `sys_write` copies from ring 3 before calling this, so a bad user pointer
/// returns before ownership is taken. Anything that can end a task inside a
/// syscall (signal delivery, a supervisor kill) has to release console
/// ownership and `CONSOLE_LINE_LOCK` on that exit. A leaked ownership
/// silences every kernel print.
///
/// Two things can still splice. A line a program builds from several `write`
/// calls (`libsys`'s `print`, then `print`, then `println`): between two
/// syscalls the console is not owned. And the lock-free writer [`puts`], the
/// panic path. `sys_putchar` and `vfs`'s `/dev/stdout` come through here, and
/// the kernel shell through [`write_locked`] and [`putc_locked`]. [`putc`]
/// has no caller left in the kernel.
pub fn console_write_ring3(bytes: &[u8]) {
    mirror(bytes);
    // A ring-3 task in the RT band only appends, the same way an RT kernel
    // line does (see `kernel_emit`). No line lock, so it does not wait on
    // another owner's wire time. No ownership, no wait for room. The bytes
    // go into the TX ring or the deferred buffer, translated on the way out.
    // A full buffer drops whole lines, and the drop is counted. The write
    // still returns its full length.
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
        // Only the gate canary `rt-console-own` gets here in the RT band.
        // The owner path below waits for the line lock and the wire.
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
        // `owner_write` cuts after the only `\n` a piece can hold, so there
        // is no second scan. The body, then the `"\n\r"` `CanaryConsole`
        // keys its per-line prefix on. That is the shape `write_translated`
        // produces.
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

/// Put `bytes` on the board's UART and nowhere else: not on the screen mirror, the USB console tap, the kernel log or a
/// registered console. For what only a person at the board may read. One piece on the wire, kernel lines wait behind it.
/// `false`, with nothing written, before the UART is programmed or once a halt or panic owns it. Task context only.
pub fn trusted_write(bytes: &[u8]) -> bool {
    if !HW_INIT_DONE.load(Ordering::Acquire) || BYPASS.load(Ordering::Relaxed) {
        return false;
    }
    let _line = CONSOLE_LINE_LOCK.lock();
    crate::console_defer::owner_alone(&KernelDeferLock::<true>, &mut |b: &[u8]| tx_write_wait(b, true), |wire| wire(bytes));
    true
}

/// Hold the console the way a ring-3 writer does between two of its lines
/// (the line lock, then ownership) while `f` runs, then drain what was
/// deferred and give it back, the same way [`console_write_ring3`] ends.
/// The ktest `console_task_line_waits_never_drops` builds its full buffer
/// under this. Task context only. It waits for the line lock.
pub fn console_hold<R>(f: impl FnOnce() -> R) -> R {
    let _line = CONSOLE_LINE_LOCK.lock();
    crate::console_defer::owner_alone(&KernelDeferLock::<true>, &mut |d: &[u8]| tx_write_wait(d, true), |_| f())
}

/// Bytes the deferred buffer can still take before a line is dropped, and
/// whether the console is owned. Read under the UART lock.
pub fn console_defer_room() -> (usize, bool) {
    crate::console_defer::DeferLock::with(&KernelDeferLock::<false>, |st| (st.free(), st.is_owned()))
}

/// Kernel lines deferred while ring 3 owns the console.
///
/// Sized from measurements. The `ipc-census` dump's `console defer hwm=`
/// line peaked at 3072 B over fifteen `ipc: census counters zero` boots,
/// bursts of ISR census lines while a ring-3 line is out. The aarch64
/// `-smp 2` splice smoke overflowed 4 KiB once (4 lines dropped, owner
/// preempted for 155 ms) and peaked at 4257 B in three runs at 8 KiB.
/// A drop fails every gate row (`[CONSOLE] dropped` is in `QEMU_FAIL_RE`),
/// so 8 KiB is 2.7 times the census peak and 1.9 times the stress peak.
/// How long an owner spends draining is [`crate::console_defer::DRAIN_BUDGET`],
/// not this size. Kconfig `CONSOLE_DEFER_BYTES` (default 8192).
pub const DEFER_BYTES: usize = azos_limits::CONSOLE_DEFER_BYTES;

struct DeferCell(core::cell::UnsafeCell<crate::console_defer::ConsoleDefer<DEFER_BYTES>>);
// SAFETY: every access is under the UART spinlock (see `defer_state`).
unsafe impl Sync for DeferCell {}

static DEFER: DeferCell = DeferCell(core::cell::UnsafeCell::new(
    crate::console_defer::ConsoleDefer::new(),
));

/// [`crate::console_defer::ConsoleDefer::stranded`], published after every
/// change of the deferred state, always under the UART lock. The idle loop
/// tests it with one relaxed load and no lock ([`console_idle_drain`]). A
/// stale read costs one idle pass, or one drain that finds nothing.
#[inline]
pub(super) fn publish(st: &crate::console_defer::ConsoleDefer<DEFER_BYTES>) {
    azos_time::set_console_stranded(st.stranded());
}

/// A console residual is stranded. One relaxed load. An idle hart must not
/// sleep to its ceiling (`timebase::set_next_tick_tickless`) while this is set.
#[inline]
pub fn console_stranded() -> bool {
    azos_time::console_stranded()
}

/// Idle loop, every pass, task context, no lock held. Drain a residual that
/// a budget-limited release left with nobody to carry it. On a quiet system
/// it would otherwise wait for the next print. One relaxed load when nothing
/// is stranded.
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

/// Set for good by a halt or a panic. Kernel output then ignores ownership
/// and goes straight to the wire, so the last lines are not stuck behind an
/// owner that will not run again.
pub(super) static BYPASS: AtomicBool = AtomicBool::new(false);

/// # Safety
/// The caller holds the UART lock (an [`acquire`] or [`try_acquire`] guard)
/// and does not keep the reference past it.
#[inline]
pub(super) unsafe fn defer_state() -> &'static mut crate::console_defer::ConsoleDefer<DEFER_BYTES> {
    unsafe { &mut *DEFER.0.get() }
}
