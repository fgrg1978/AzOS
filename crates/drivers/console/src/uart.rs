// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// UART driver.
///
/// On riscv64 the register model is an NS16550A: QEMU virt's byte-addressed
/// 16550, the VisionFive 2 DesignWare APB UART (`snps,dw-apb-uart`,
/// `reg-shift = <2>`, `reg-io-width = <4>`) and the K1 xscale UART, which
/// uses the same stride. [`select_console`] supplies the window, the stride,
/// the access width and the DesignWare LCR quirk from `/chosen/stdout-path`
/// before the first byte.
///
/// The lock does not spin until [`enable_smp_lock`]. Early boot is one hart.
// An ISA with none of these three register models stops the build here.
// Losing the console silently would be worse.
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("uart: no console UART for this ISA");

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
// `azos_arch::ARCH`'s interrupt methods. Masking on the console path goes
// through this contract, so the ISAs share one implementation.
use azos_arch::Interrupts;
use azos_sync::kmutex::Mutex;

// arch-only: the MMIO back ends' base; x86_64's COM1 is port I/O.
#[cfg(any(target_arch = "riscv64", all(target_arch = "aarch64", target_os = "none")))]
use azos_drv_base::platform::hw::UART_BASE;

const RX_BUF_CAP: usize = 256;

/// RX ring. One producer, the RX interrupt, and one consumer, the console
/// reader. A full ring drops the newest byte.
static RX: azos_rings::Queue<u8, RX_BUF_CAP> = azos_rings::Queue::new(azos_rings::Full::DropNewest);

/// A queue handle kept in a static. Taken on first use. Each handle is used
/// from one context only. The producer runs under `RX_PRODUCER_LOCK`, with
/// interrupts off on its hart. The consumer is the owner of console input
/// ([`CONSOLE_RX`]). Neither cell is ever aliased.
struct RxHandle<H>(core::cell::UnsafeCell<Option<H>>);
// SAFETY: see above; the access rules are the ring's own (one producer, one
// consumer).
unsafe impl<H> Sync for RxHandle<H> {}
static RX_PRODUCER: RxHandle<azos_rings::Producer<'static, u8, RX_BUF_CAP>> = RxHandle(core::cell::UnsafeCell::new(None));
static RX_CONSUMER: RxHandle<azos_rings::Consumer<'static, u8, RX_BUF_CAP>> = RxHandle(core::cell::UnsafeCell::new(None));

/// Serializes the RX queue's single producer. The UART interrupt and a
/// virtio-input keyboard ([`rx_push`]) can run on different harts. Both
/// enter with interrupts already off and hold this for a few instructions.
static RX_PRODUCER_LOCK: AtomicBool = AtomicBool::new(false);

/// Set by [`enable_irq`]. [`can_read`] and [`getc`] then read the ring, not the FIFO.
static IRQ_MODE: AtomicBool = AtomicBool::new(false);

/// Push `c` onto the RX queue. A full queue drops the newest byte and counts
/// it. True when the byte was stored.
fn rx_ring_push(c: u8) -> bool {
    while RX_PRODUCER_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: `RX_PRODUCER_LOCK` makes this the one producer context; see
    // [`RxHandle`].
    let p = unsafe { &mut *RX_PRODUCER.0.get() }
        .get_or_insert_with(|| RX.producer().expect("UART RX: second producer"));
    let queued = matches!(p.push(c), azos_rings::Push::Pushed);
    RX_PRODUCER_LOCK.store(false, Ordering::Release);
    queued
}

/// A byte that did not come from the UART, such as the virtio-input keyboard,
/// into the console RX ring. Same ring, same single owner of input
/// ([`CONSOLE_RX`]), same `^C` interception as a UART byte. Interrupt context.
/// False when the ring is full, when the ring is not live yet (before
/// [`enable_irq`] a reader reads the device FIFO), or when the byte was a
/// `^C` consumed for a lent console.
pub fn rx_push(c: u8) -> bool {
    if !IRQ_MODE.load(Ordering::Relaxed) || rx_intercept(c) {
        return false;
    }
    rx_ring_push(c)
}

/// UART spinlock. Spins only after [`enable_smp_lock`].
static UART_LOCK: AtomicBool = AtomicBool::new(false);
/// More than one hart can take the UART. Set by [`enable_smp_lock`].
static SMP_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Drops the UART lock and restores the interrupt state from before the hold.
///
/// Interrupts stay masked while the guard is alive, the same shape as
/// `CpuLockGuard` in `crates/core/sched/src/scheduler.rs`. A timer tick on
/// the holding hart must not re-enter the UART (a `kprintln!`, a WCET probe,
/// a panic or fault path) and spin on a lock only this hart can release.
/// [`try_acquire`] masks on the success path too. A nested print from a trap
/// handler would otherwise take the lock under a live guard.
pub struct UartGuard {
    prev_sstatus: azos_arch::InterruptState,
    /// `console-splice-smoke` only: when the lock was taken (see
    /// [`lock_probe`]).
    #[cfg(feature = "console-splice-smoke")]
    t0: u64,
}

impl Drop for UartGuard {
    fn drop(&mut self) {
        #[cfg(feature = "console-splice-smoke")]
        lock_probe::end_hold(self.t0);
        if SMP_ACTIVE.load(Ordering::Relaxed) {
            UART_LOCK.store(false, Ordering::Release);
        }
        azos_arch::ARCH.restore(self.prev_sstatus);
    }
}

/// Take the UART lock and mask interrupts.
pub fn acquire() -> UartGuard {
    let prev_sstatus = azos_arch::ARCH.disable_all();
    if SMP_ACTIVE.load(Ordering::Relaxed) {
        while UART_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }
    #[cfg(feature = "console-splice-smoke")]
    lock_probe::begin_hold();
    UartGuard {
        prev_sstatus,
        #[cfg(feature = "console-splice-smoke")]
        t0: azos_time::now(),
    }
}

/// Take the UART lock if it is free. `None` when another hart holds it.
/// Interrupts are restored before that `None` return.
pub fn try_acquire() -> Option<UartGuard> {
    let prev_sstatus = azos_arch::ARCH.disable_all();
    if SMP_ACTIVE.load(Ordering::Relaxed) {
        if UART_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // No guard comes back to restore interrupts on this path.
            azos_arch::ARCH.restore(prev_sstatus);
            return None;
        }
    }
    #[cfg(feature = "console-splice-smoke")]
    lock_probe::begin_hold();
    Some(UartGuard {
        prev_sstatus,
        #[cfg(feature = "console-splice-smoke")]
        t0: azos_time::now(),
    })
}

/// From here the UART lock spins. Call once a second hart can enter the console.
pub fn enable_smp_lock() {
    SMP_ACTIVE.store(true, Ordering::SeqCst);
}

// `Console` (`azos_drv_api::console::Console`) is the output device the
// ring-3 write path talks to. [`console_register`] picks the impl at boot,
// the same move `VirtioNetQueue` makes in `crates/drivers/net/src/net_queue.rs`.
// The 16550's stride, access width, divisor and DW8250 LCR erratum come from
// the console node, chosen at boot.
//
// Only `write_bytes` is on the trait. With `lto = false`, an uncalled `dyn`
// method still keeps its body, a shim and a vtable slot. The other UART
// operations stay free functions, reached through `hw::` as direct calls.
// Put a method back on the trait the day something calls it.
//
// Panic output (`puts` to [`write_str_translated`], from `kernel/src/panic.rs`)
// and `kprint!` / `kprintln!` stay on that direct path. See
// [`write_str_translated`]. Input (`can_read`, `getc`) is not routed, so the
// trait does not declare it.
use azos_drv_api::console::Console;

#[path = "uart_hw.rs"]
mod uart_hw;
pub use uart_hw::*;

// `hw::` is one module per target, so the call sites below are direct calls.
#[cfg(target_arch = "riscv64")]
use ns16550a as hw;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use arm_uart as hw;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use com16550_pio as hw;

#[path = "uart_console.rs"]
mod uart_console;
pub use uart_console::*;

// Writers copy into this ring under the UART lock. The TX-empty interrupt
// moves bytes to the FIFO, so a writer does not wait on the wire with
// interrupts masked. A kernel line that spun on the FIFO inside the lock
// held interrupts off for up to one line, or one 128-byte
// [`crate::console_defer::DRAIN_CHUNK`], about 11 ms per 128 B at 115200 baud.
//
// [`KernelWire::put`] (lock held: kernel lines, a helper's chunk, `wcet`'s
// ISR report) takes what fits and never waits. The rest is deferred the same
// way as a line written while ring 3 owns the console, and drained by a
// later writer, the idle loop, or [`tx_irq`] when it refills a stranded
// residual. [`tx_write_wait`] (an owner, lock released) copies one piece per
// hold and waits for room with interrupts in the caller's state. While it
// waits it pushes one FIFO load itself, so a lost interrupt delays output
// and does not strand the task. [`tx_irq`] writes only what the FIFO takes,
// at most [`TX_IRQ_BUDGET`]. On hardware that is one FIFO. QEMU transmits
// instantly and THRE/TX comes back at once, so an unbounded refill would
// empty the ring inside one masked handler. The cost under QEMU is a run of
// back-to-back interrupts on the boot hart until the ring is empty.
//
// Panic ([`puts`], [`console_enter_bypass`]), halt
// ([`console_bypass_for_halt`]) and reset ([`console_flush_for_reboot`])
// empty the ring first (it is older output) and then write the wire directly.
//
// Until [`enable_tx_irq`], and for good once [`BYPASS`] is set, every path
// is that synchronous write. The UART spinlock guards the ring, as it does
// [`DEFER`].

/// TX ring size. A ring-3 writer that outruns the wire waits for room, with
/// interrupts on. A kernel line that does not fit is deferred, not dropped.
/// This bounds how long queued output can sit, not whether it is kept.
/// About 0.36 s of wire at 115200 baud. Kconfig `CONSOLE_TX_RING_BYTES`
/// (default 4096).
pub const TX_RING_BYTES: usize = azos_limits::CONSOLE_TX_RING_BYTES;

/// Bytes an owner copies into the ring per UART lock hold.
const TX_OWNER_PIECE: usize = 256;

/// Most bytes one lock hold moves to the FIFO, priming it or pushing one
/// load while a writer waits for ring room. One 16-byte FIFO.
const TX_KICK_BUDGET: usize = 16;

/// Cap on bytes one TX interrupt moves to the FIFO. A real UART fills its
/// 16-byte FIFO first, so the cap never binds there. QEMU transmits
/// instantly, and one FIFO per interrupt left the ring full and stalled the
/// ring-3 writer (aarch64 smoke, about a tenth of the throughput). 256 is
/// that writer's masked FIFO burst, moved into the interrupt, still with no
/// wait between writes. Kconfig `CONSOLE_TX_IRQ_BUDGET` (default 256).
const TX_IRQ_BUDGET: usize = azos_limits::CONSOLE_TX_IRQ_BUDGET;

pub(crate) struct TxRing {
    buf: [u8; TX_RING_BYTES],
    head: usize,
    len: usize,
    /// The TX interrupt is unmasked at the device. Invariant outside a hold:
    /// `len > 0` implies `active` while [`tx_async`] holds.
    active: bool,
    hwm: usize,
    irqs: u64,
}

struct TxCell(core::cell::UnsafeCell<TxRing>);
// SAFETY: every access is under the UART spinlock (see `tx_state`).
unsafe impl Sync for TxCell {}

static TX: TxCell = TxCell(core::cell::UnsafeCell::new(TxRing {
    buf: [0; TX_RING_BYTES],
    head: 0,
    len: 0,
    active: false,
    hwm: 0,
    irqs: 0,
}));

/// Set once by [`enable_tx_irq`]: the UART interrupt is wired to a hart and
/// its handler calls [`irq_handler`].
static TX_ASYNC: AtomicBool = AtomicBool::new(false);

/// # Safety
/// The caller holds the UART lock and does not keep the reference past it,
/// nor alongside another one from this function.
#[inline]
unsafe fn tx_state() -> &'static mut TxRing {
    unsafe { &mut *TX.0.get() }
}

#[inline]
fn tx_async() -> bool {
    TX_ASYNC.load(Ordering::Relaxed) && !BYPASS.load(Ordering::Relaxed)
}

/// Length on the wire of `bytes` once `\n` becomes `\n\r`.
fn translated_len(bytes: &[u8]) -> usize {
    bytes.len() + bytes.iter().filter(|&&b| b == b'\n').count()
}

impl TxRing {
    #[inline]
    fn free(&self) -> usize {
        TX_RING_BYTES - self.len
    }

    #[inline]
    /// Append `b` (which fits: the caller checked `free`), wrapping once.
    fn copy_in(&mut self, b: &[u8]) {
        let t = (self.head + self.len) % TX_RING_BYTES;
        let first = (TX_RING_BYTES - t).min(b.len());
        self.buf[t..t + first].copy_from_slice(&b[..first]);
        self.buf[..b.len() - first].copy_from_slice(&b[first..]);
        self.len += b.len();
    }

    fn push(&mut self, b: u8) {
        let t = (self.head + self.len) % TX_RING_BYTES;
        self.buf[t] = b;
        self.len += 1;
    }

    fn consume(&mut self, n: usize) {
        self.head = (self.head + n) % TX_RING_BYTES;
        self.len -= n;
        if self.len == 0 {
            self.head = 0;
        }
    }

    /// Longest prefix of `bytes` that fits. A `\n` goes in only with its `\r`.
    /// Returns how many input bytes were stored.
    ///
    /// A run with no `\n` is at most two copies. This runs under the UART
    /// lock with interrupts masked. A byte loop on a 230-byte report line
    /// was a 3.5 us window under -icount.
    fn put(&mut self, bytes: &[u8], translate: bool) -> usize {
        let mut i = 0;
        while i < bytes.len() {
            let run_end = if translate {
                bytes[i..].iter().position(|&b| b == b'\n').map_or(bytes.len(), |p| i + p)
            } else {
                bytes.len()
            };
            if run_end > i {
                let n = (run_end - i).min(self.free());
                if n == 0 {
                    break;
                }
                self.copy_in(&bytes[i..i + n]);
                i += n;
                if i < run_end {
                    break; // the ring is full
                }
                continue;
            }
            // `\n` and its `\r` are one unit. Leave both out when they do not fit.
            if self.free() < 2 {
                break;
            }
            self.push(b'\n');
            self.push(b'\r');
            i += 1;
        }
        if self.len > self.hwm {
            self.hwm = self.len;
        }
        i
    }

    /// Move what the FIFO will take right now, at most `budget` bytes, and
    /// never wait. `hw::tx_fill` writes only into free slots and stops at the
    /// first full one. On a real UART the line drains the FIFO at the baud
    /// rate, so this is one FIFO regardless of `budget`. QEMU transmits
    /// instantly, and there `budget` is the bound.
    fn fill(&mut self, budget: usize) -> usize {
        let mut moved = 0;
        while self.len > 0 && moved < budget {
            let end = (self.head + self.len).min(TX_RING_BYTES).min(self.head + (budget - moved));
            // A CPU that is not the panic owner leaves the ring to it.
            let n = if panic_foreign() { 0 } else { hw::tx_fill(&self.buf[self.head..end]) };
            if n == 0 {
                break;
            }
            self.consume(n);
            moved += n;
        }
        #[cfg(feature = "console-splice-smoke")]
        lock_probe::fill(moved);
        moved
    }

    /// Start transmission when it is idle. Prime the FIFO first. A PL011
    /// interrupt is owed only once data has gone in. Then unmask TX, even if
    /// the FIFO took everything. That costs one interrupt which finds the
    /// ring empty and masks TX again. It also keeps the hold to one FIFO
    /// load. Under QEMU the FIFO is empty again at once, and a kernel line
    /// arrives in several pieces. Each piece would otherwise prime the FIFO
    /// again, and the whole line would hit the wire inside one hold.
    fn kick(&mut self) {
        if self.active || self.len == 0 {
            return;
        }
        self.fill(TX_KICK_BUDGET);
        hw::tx_irq_set(true);
        self.active = true;
    }

    /// Everything queued straight to the wire, spinning on the FIFO: the
    /// halt, panic and reset paths only, lock held.
    fn flush_sync(&mut self) {
        while self.len > 0 {
            let end = (self.head + self.len).min(TX_RING_BYTES);
            let n = end - self.head;
            hw_write(&self.buf[self.head..end]);
            #[cfg(feature = "console-splice-smoke")]
            lock_probe::wire(n);
            self.consume(n);
        }
        if self.active {
            hw::tx_irq_set(false);
            self.active = false;
        }
    }
}

/// The kernel's [`crate::console_defer::Wire`]. With the UART lock held, a
/// prefix into the TX ring, or the synchronous write when [`enable_tx_irq`]
/// has not run or bypass is set. With the lock released, all of it, waiting
/// for room ([`tx_write_wait`]).
struct KernelWire;

impl crate::console_defer::Wire for KernelWire {
    fn put(&mut self, b: &[u8]) -> usize {
        // SAFETY: `Wire::put` is called with the UART lock held.
        let tx = unsafe { tx_state() };
        if !tx_async() {
            tx.flush_sync();
            write_str_translated(b);
            return b.len();
        }
        let n = tx.put(b, true);
        tx.kick();
        n
    }

    fn put_all(&mut self, b: &[u8]) {
        tx_write_wait(b, true);
    }

    fn fits(&self, b: &[u8]) -> bool {
        // SAFETY: `Wire::fits` is called with the UART lock held.
        !tx_async() || unsafe { tx_state() }.free() >= translated_len(b)
    }

    fn room(&self) -> usize {
        if !tx_async() {
            return usize::MAX;
        }
        // SAFETY: `Wire::room` is called with the UART lock held.
        unsafe { tx_state() }.free()
    }
}

/// The UART lock the way an owner takes it. Spin with the caller's interrupt
/// state between attempts, which is on in task context, so the masked window
/// is only the hold.
fn acquire_spinning_unmasked() -> UartGuard {
    loop {
        if let Some(g) = try_acquire() {
            return g;
        }
        while UART_LOCK.load(Ordering::Relaxed) {
            core::hint::spin_loop();
        }
    }
}

/// An owner's write, with no lock held. A ring-3 line, or deferred kernel
/// bytes that owner is draining. Copies [`TX_OWNER_PIECE`] into the TX ring
/// per hold and waits for room with the lock released. `translate` expands
/// `\n` to `\n\r`. Kernel bytes need that. Ring 3's pieces arrive already
/// translated by [`console_write_ring3`].
pub(crate) fn tx_write_wait(bytes: &[u8], translate: bool) {
    let mut rest = bytes;
    while !rest.is_empty() {
        if !tx_async() {
            // Not wired yet, or a halt/panic/reset began meanwhile.
            if translate {
                write_str_translated(rest);
            } else {
                hw_write(rest);
            }
            return;
        }
        let piece = &rest[..rest.len().min(TX_OWNER_PIECE)];
        let n = {
            let _guard = acquire_spinning_unmasked();
            // SAFETY: `_guard` holds the UART lock for this block.
            let tx = unsafe { tx_state() };
            if tx_async() {
                let n = tx.put(piece, translate);
                if n == 0 {
                    // Full: one FIFO load ourselves if there is room.
                    tx.fill(TX_KICK_BUDGET);
                }
                tx.kick();
                n
            } else {
                0
            }
        };
        rest = &rest[n..];
        if n == 0 {
            for _ in 0..64 {
                core::hint::spin_loop();
            }
        }
    }
}

/// TX half of the UART interrupt. Move what the FIFO takes, at most
/// [`TX_IRQ_BUDGET`], and never spin on the UART. When the ring is under
/// half full and a residual is stranded with no owner, pull one
/// [`crate::console_defer::DRAIN_CHUNK`] of it into the ring. Mask the
/// interrupt once the ring is empty. In bypass it only masks. The halting
/// hart owns the wire, and its lock may never be released.
fn tx_irq() {
    if !TX_ASYNC.load(Ordering::Relaxed) {
        return;
    }
    let _guard = loop {
        if let Some(g) = try_acquire() {
            break g;
        }
        if BYPASS.load(Ordering::Relaxed) || panic_foreign() {
            hw::tx_irq_set(false);
            return;
        }
        core::hint::spin_loop();
    };
    let low = {
        // SAFETY: `_guard` holds the UART lock; this reference ends here.
        let tx = unsafe { tx_state() };
        // Another CPU owns the console for its panic report. `fill` would
        // move nothing and the interrupt would fire back to back, keeping
        // this CPU from its stop IPI. The owner flushes the ring itself.
        if BYPASS.load(Ordering::Relaxed) || panic_foreign() {
            hw::tx_irq_set(false);
            tx.active = false;
            return;
        }
        if !tx.active {
            return;
        }
        tx.irqs += 1;
        tx.fill(TX_IRQ_BUDGET);
        tx.len < TX_RING_BYTES / 2
    };
    if low {
        // SAFETY: `_guard` holds the UART lock.
        let st = unsafe { defer_state() };
        if st.stranded() {
            st.help(&mut KernelWire);
            publish(st);
        }
    }
    // SAFETY: `_guard` holds the UART lock; the reference above has ended.
    let tx = unsafe { tx_state() };
    if tx.len == 0 && tx.active {
        hw::tx_irq_set(false);
        tx.active = false;
    }
}

/// Boot hook, once the UART interrupt is routed to a hart and its handler
/// calls [`irq_handler`]: console output goes through the TX ring from now
/// on. `console-tx-sync` (gate canary) leaves it synchronous.
pub fn enable_tx_irq() {
    #[cfg(not(feature = "console-tx-sync"))]
    TX_ASYNC.store(true, Ordering::Release);
}

/// `(tx_async, ring high-water bytes, tx interrupts)`, read under the UART lock.
pub fn console_tx_stats() -> (bool, usize, u64) {
    let _guard = acquire();
    // SAFETY: `_guard` holds the UART lock for this scope.
    let tx = unsafe { tx_state() };
    (TX_ASYNC.load(Ordering::Relaxed), tx.hwm, tx.irqs)
}

/// Kernel output. The caller holds the UART lock for the whole line.
/// `wcet`'s `try_acquire` report is the only caller, through [`Uart`]. It
/// defers behind a residual rather than draining it. Every other kernel
/// writer goes through [`kernel_emit`].
fn kernel_write_locked(bytes: &[u8]) {
    if BYPASS.load(Ordering::Relaxed) {
        // SAFETY: caller holds the UART lock (this function's contract).
        unsafe { tx_state() }.flush_sync();
        write_str_translated(bytes);
        return;
    }
    // SAFETY: caller holds the UART lock (this function's contract).
    let st = unsafe { defer_state() };
    st.kernel_write(bytes, &mut KernelWire);
    publish(st);
}

/// UART spinlock for an owner (ring 3, or a kernel writer draining a
/// residual) and for [`kernel_emit`]. Between attempts the caller's
/// interrupt state is left alone, on in task context, so only the hold is
/// masked. `RING3` marks the ring-3 owner's holds, which [`ring3_probe`] times.
struct KernelDeferLock<const RING3: bool>;

impl<const RING3: bool> crate::console_defer::DeferLock<DEFER_BYTES> for KernelDeferLock<RING3> {
    fn with<R>(&self, f: impl FnOnce(&mut crate::console_defer::ConsoleDefer<DEFER_BYTES>) -> R) -> R {
        let guard = acquire_spinning_unmasked();
        #[cfg(feature = "console-splice-smoke")]
        let t_hold = ring3_probe::start();
        // SAFETY: `guard` holds the UART lock until the end of this block.
        let st = unsafe { defer_state() };
        let r = f(&mut *st);
        publish(st);
        #[cfg(feature = "console-splice-smoke")]
        if RING3 {
            ring3_probe::end_hold(t_hold);
        }
        drop(guard);
        r
    }
}

/// First call from a halt path (`[FATAL]` sites, `unhandled_trap`, the panic
/// handler). Kernel output ignores ownership after this, and anything
/// deferred goes to the wire if the UART lock is free. True when it was.
/// The panic handler already peeks the lock this way.
#[export_name = "azos_console_bypass_for_halt"]
pub fn console_bypass_for_halt() -> bool {
    BYPASS.store(true, Ordering::SeqCst);
    flush_deferred_if_free()
}

/// A deliberate reset or power-off (`sys_reboot` / `sys_shutdown`, the
/// shell's `reboot` / `shutdown`, the secure-boot recovery steer). Kernel
/// output ignores ownership after this, and everything deferred goes to the
/// wire. Unlike [`console_bypass_for_halt`] this waits for the UART lock.
/// Nothing here is dying. A holder releases within one hold, and a line
/// printed just before the reset must not be left behind an owner that will
/// not drain it. The masked window of this last flush, up to one buffer,
/// does not matter.
///
/// The TX ring goes first. It is older than anything deferred. The call
/// returns only once the UART's transmitter is idle. A reset with bytes
/// still in the FIFO cuts them on a real board.
pub fn console_flush_for_reboot() {
    // Step out of an owner's way first. An owner (a ring-3 writer, or a
    // kernel writer draining a residual) copies a chunk out of the deferred
    // buffer and puts it on the wire with the UART lock released. Once BYPASS
    // is set, that chunk goes straight to the device from the owner's CPU at
    // the same time as the flush below, and a power-off cuts what it has not
    // written. That cut the last TAP line of a ktest run (`# ktest: 117 `)
    // and interleaved the flush's lines with the owner's bytes. Every owner
    // holds the line lock for its whole write, so taking it waits those
    // writes out, and no new owner starts. Only where the caller may sleep
    // (task context, no sleeping lock held, not real-time). A caller that
    // cannot, an interrupt handler or a halt path, flushes without waiting.
    let may_wait = !BYPASS.load(Ordering::Relaxed)
        && crate::console_defer::may_wait(
            crate::console_defer::may_own(
                azos_arch::ARCH.interrupts_enabled(),
                azos_sync::preempt::depth(),
                rt_console_caller() != RT_CALLER_NONE,
            ),
            azos_sync::held::caller_holds_any(),
        );
    let _line = if may_wait { CONSOLE_LINE_LOCK.lock_checked().ok() } else { None };
    BYPASS.store(true, Ordering::SeqCst);
    let _guard = acquire();
    // SAFETY: `_guard` holds the UART lock for this scope.
    unsafe { tx_state() }.flush_sync();
    // SAFETY: `_guard` holds the UART lock for this scope.
    let st = unsafe { defer_state() };
    if st.has_residual() {
        st.flush_residual(&mut |b: &[u8]| write_str_translated(b));
        publish(st);
    }
    hw::tx_wait_idle();
}

/// Set bypass without taking a lock. The panic handler calls this first.
/// If the UART lock is free, the TX ring goes to the wire synchronously, so
/// the panic text that follows (lock-free, [`puts`]) comes after output that
/// was already queued. If the lock is busy, its holder may be the hart that
/// died, and the ring is left behind. The panic text still goes out.
pub fn console_enter_bypass() {
    BYPASS.store(true, Ordering::SeqCst);
    if let Some(_guard) = try_acquire() {
        // SAFETY: `_guard` holds the UART lock for this scope.
        unsafe { tx_state() }.flush_sync();
    }
}

/// Hart that owns the console for its panic report. `Cpu::hart_id` plus one,
/// or 0 when nobody does. While it is set, a write to the UART from any
/// other CPU waits at the device until the report is out
/// ([`wait_panic_owner`]). That covers the TX ring's flush, the direct path
/// ([`write_str_translated`], [`puts`]), an owner's unqueued write
/// ([`tx_write_wait`] in bypass) and [`putc`]. The TX interrupt's fill must
/// not wait, so it moves nothing, and [`tx_irq`] on that CPU masks the
/// interrupt. Nothing is dropped. A CPU that did not park prints after the
/// report. The report releases the console before its filesystem write
/// ([`console_release_panic_owner`]).
///
/// The check sits at the device rather than on the UART lock. After
/// [`BYPASS`] every writer goes straight to the FIFO, some under the lock
/// (a kernel line) and some with no lock at all (a ring-3 owner's bytes, the
/// panic text itself). The CPU holding the lock may be the one that died.
/// The panic handler parks the other CPUs first (Kconfig `PANIC_QUIESCE`,
/// its stop IPI). This covers a CPU that did not park in time, with
/// interrupts masked through the whole wait. A write already past the check
/// finishes its one call. The stop IPI's wait is what drains those.
static PANIC_OWNER: AtomicUsize = AtomicUsize::new(0);

/// Another CPU owns the console for its panic report, so this CPU must not
/// touch the wire. One relaxed load when nobody owns it.
#[inline(always)]
fn panic_foreign() -> bool {
    let o = PANIC_OWNER.load(Ordering::Relaxed);
    o != 0 && o != azos_arch::Cpu::hart_id(&azos_arch::ARCH) + 1
}

/// This CPU owns the console for its panic or halt report.
#[inline(always)]
fn panic_owner_is_me() -> bool {
    PANIC_OWNER.load(Ordering::Relaxed) == azos_arch::Cpu::hart_id(&azos_arch::ARCH) + 1
}

/// Spin while another CPU owns the console for its panic report. The panic
/// handler never waits on this CPU. It only tries the UART lock. The wait
/// ends when the report does. If this CPU takes its tick or the stop IPI
/// first and parks, the wait never ends, which is the point.
#[inline(always)]
fn wait_panic_owner() {
    while panic_foreign() {
        core::hint::spin_loop();
    }
}

/// `hw::write_bytes`, after waiting out another CPU's panic report ([`PANIC_OWNER`]).
#[inline(always)]
fn hw_write(bytes: &[u8]) {
    wait_panic_owner();
    hw::write_bytes(bytes);
}

/// The panic handler's console claim, its first step after the actuator
/// stop. This CPU becomes the console's only writer ([`PANIC_OWNER`]). It
/// then parks the other CPUs and calls [`console_enter_bypass`], which puts
/// the TX ring on the wire if the UART lock is free. That is older output,
/// including a parked CPU's partial line, and the report's leading `\n`
/// ends it. False when another CPU already owns the console and is reporting
/// its own panic. The caller must park, not print.
pub fn console_claim_for_panic() -> bool {
    let me = azos_arch::Cpu::hart_id(&azos_arch::ARCH) + 1;
    match PANIC_OWNER.compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => true,
        Err(o) => o == me,
    }
}

/// The panic report's core lines are out: other CPUs may write again (the
/// console stays in bypass). Called before the crash-log write, which takes
/// filesystem locks blocking: a CPU that did not park could hold one of
/// them while it waits here for the console, and neither would ever move.
/// A CPU that masked its interrupts on purpose, like
/// `rt-panic-canary-safety`'s observer, prints after the report's core,
/// never inside it. A no-op on a CPU that does not own the console.
pub fn console_release_panic_owner() {
    let me = azos_arch::Cpu::hart_id(&azos_arch::ARCH) + 1;
    let _ = PANIC_OWNER.compare_exchange(me, 0, Ordering::AcqRel, Ordering::Relaxed);
}

/// Put deferred kernel output on the wire if the UART lock is free, with a
/// note first so a reader knows it is older than what precedes it. Returns
/// whether the lock was free.
pub fn flush_deferred_if_free() -> bool {
    let Some(_guard) = try_acquire() else { return false };
    // SAFETY: `_guard` holds the UART lock for this scope.
    unsafe { tx_state() }.flush_sync();
    // SAFETY: `_guard` holds the UART lock for this scope.
    let st = unsafe { defer_state() };
    if st.has_residual() {
        write_str_translated(b"[CONSOLE] deferred kernel output follows\n");
        st.flush_residual(&mut |b: &[u8]| write_str_translated(b));
        publish(st);
    }
    true
}

/// `(high_water_bytes, total_dropped_lines, total_deferred_bytes)`, read
/// under the UART lock. Callable from any context that may `kprintln!`.
pub fn console_defer_stats() -> (usize, u32, u64) {
    let _guard = acquire();
    // SAFETY: `_guard` holds the UART lock for this scope.
    let st = unsafe { defer_state() };
    (st.high_water(), st.total_dropped_lines(), st.total_deferred())
}

/// `console-splice-smoke` only. How long [`console_write_ring3`] holds the
/// UART lock (interrupts masked) per hold, and how long one call takes.
/// Units are [`azos_time::now`] ticks: 10 MHz on QEMU `virt` riscv64, the
/// generic counter's frequency on aarch64. Compiled out of every other build.
#[cfg(feature = "console-splice-smoke")]
pub mod ring3_probe {
    use core::sync::atomic::{AtomicU64, Ordering};

    static MAX_HOLD: AtomicU64 = AtomicU64::new(0);
    static HOLDS: AtomicU64 = AtomicU64::new(0);
    static TOTAL_HOLD: AtomicU64 = AtomicU64::new(0);
    static MAX_CALL: AtomicU64 = AtomicU64::new(0);
    static CALLS: AtomicU64 = AtomicU64::new(0);
    static TOTAL_CALL: AtomicU64 = AtomicU64::new(0);

    #[inline]
    pub(super) fn start() -> u64 {
        azos_time::now()
    }

    #[inline]
    pub(super) fn end_hold(t0: u64) {
        let d = azos_time::now().wrapping_sub(t0);
        MAX_HOLD.fetch_max(d, Ordering::Relaxed);
        HOLDS.fetch_add(1, Ordering::Relaxed);
        TOTAL_HOLD.fetch_add(d, Ordering::Relaxed);
    }

    #[inline]
    pub(super) fn end_call(t0: u64) {
        let d = azos_time::now().wrapping_sub(t0);
        MAX_CALL.fetch_max(d, Ordering::Relaxed);
        CALLS.fetch_add(1, Ordering::Relaxed);
        TOTAL_CALL.fetch_add(d, Ordering::Relaxed);
    }

    /// `(max_hold, holds, total_hold, max_call, calls, total_call)`.
    pub fn read() -> (u64, u64, u64, u64, u64, u64) {
        (
            MAX_HOLD.load(Ordering::Relaxed),
            HOLDS.load(Ordering::Relaxed),
            TOTAL_HOLD.load(Ordering::Relaxed),
            MAX_CALL.load(Ordering::Relaxed),
            CALLS.load(Ordering::Relaxed),
            TOTAL_CALL.load(Ordering::Relaxed),
        )
    }

    /// Zero the counters. A later read covers only the smoke's own writes.
    pub fn reset() {
        for c in [&MAX_HOLD, &HOLDS, &TOTAL_HOLD, &MAX_CALL, &CALLS, &TOTAL_CALL] {
            c.store(0, Ordering::Relaxed);
        }
    }
}

/// `console-splice-smoke` only. Every UART lock hold of any writer (kernel
/// lines, the ring-3 owner's steps, flushes), from acquire to release. The
/// lock masks interrupts on its hart for that span, so the maximum is the
/// longest masked window the console produced. Same ticks as [`ring3_probe`].
/// Compiled out of every other build.
#[cfg(feature = "console-splice-smoke")]
pub mod lock_probe {
    use core::sync::atomic::{AtomicU64, Ordering};

    use core::sync::atomic::AtomicUsize;
    use azos_arch::Cpu;

    static MAX_HOLD: AtomicU64 = AtomicU64::new(0);
    static HOLDS: AtomicU64 = AtomicU64::new(0);
    static TOTAL_HOLD: AtomicU64 = AtomicU64::new(0);
    /// Bytes put on the wire inside one hold, and the largest such count.
    /// The masked window in bytes, without the host-scheduling noise that
    /// dominates the tick maxima under QEMU.
    static HOLD_BYTES: AtomicU64 = AtomicU64::new(0);
    static MAX_HOLD_BYTES: AtomicU64 = AtomicU64::new(0);
    /// Bytes the TX ring moved into the FIFO inside one hold, and the largest
    /// such count. Unlike [`wire`], a fill never waits. It writes only what
    /// the FIFO takes at that moment, so on a real UART one hold moves at
    /// most one FIFO. Under QEMU, which transmits instantly, an interrupt's
    /// refill may move up to `TX_IRQ_BUDGET`.
    static HOLD_FILL: AtomicU64 = AtomicU64::new(0);
    static MAX_HOLD_FILL: AtomicU64 = AtomicU64::new(0);
    /// Idle passes that found a stranded residual and drained it.
    pub(super) static IDLE_DRAINS: AtomicU64 = AtomicU64::new(0);
    /// `hart_id + 1` of the lock holder, or 0 when nobody holds it. Interrupts
    /// are masked on the holder, so a write from that hart is inside the hold.
    static HOLDER: AtomicUsize = AtomicUsize::new(0);

    #[inline]
    pub(super) fn begin_hold() {
        HOLD_BYTES.store(0, Ordering::Relaxed);
        HOLD_FILL.store(0, Ordering::Relaxed);
        // percpu-hint: a hold statistic: begin_hold runs under the console lock with interrupts masked
        HOLDER.store(azos_arch::ARCH.hart_id() + 1, Ordering::Relaxed);
    }

    /// Count a wire write of `n` bytes when this hart holds the lock.
    #[inline]
    pub(super) fn wire(n: usize) {
        // percpu-hint: a hold statistic: a stale hart miscounts one write inside or outside a hold
        if HOLDER.load(Ordering::Relaxed) == azos_arch::ARCH.hart_id() + 1 {
            HOLD_BYTES.fetch_add(n as u64, Ordering::Relaxed);
        }
    }

    /// A non-blocking FIFO fill of `n` bytes from the TX ring.
    #[inline]
    pub(super) fn fill(n: usize) {
        // percpu-hint: a hold statistic: a stale hart miscounts one fill inside or outside a hold
        if HOLDER.load(Ordering::Relaxed) == azos_arch::ARCH.hart_id() + 1 {
            HOLD_FILL.fetch_add(n as u64, Ordering::Relaxed);
        }
    }

    /// Largest number of bytes one hold moved from the TX ring to the FIFO.
    pub fn max_fill() -> u64 {
        MAX_HOLD_FILL.load(Ordering::Relaxed)
    }

    #[inline]
    pub(super) fn end_hold(t0: u64) {
        let d = azos_time::now().wrapping_sub(t0);
        MAX_HOLD.fetch_max(d, Ordering::Relaxed);
        HOLDS.fetch_add(1, Ordering::Relaxed);
        TOTAL_HOLD.fetch_add(d, Ordering::Relaxed);
        HOLDER.store(0, Ordering::Relaxed);
        MAX_HOLD_BYTES.fetch_max(HOLD_BYTES.load(Ordering::Relaxed), Ordering::Relaxed);
        MAX_HOLD_FILL.fetch_max(HOLD_FILL.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    /// `(max_hold, holds, total_hold, max_hold_bytes, idle_drains)`.
    pub fn read() -> (u64, u64, u64, u64, u64) {
        (
            MAX_HOLD.load(Ordering::Relaxed),
            HOLDS.load(Ordering::Relaxed),
            TOTAL_HOLD.load(Ordering::Relaxed),
            MAX_HOLD_BYTES.load(Ordering::Relaxed),
            IDLE_DRAINS.load(Ordering::Relaxed),
        )
    }

    /// Zero the counters. A later read covers only the smoke's window.
    pub fn reset() {
        for c in [&MAX_HOLD, &HOLDS, &TOTAL_HOLD, &MAX_HOLD_BYTES, &MAX_HOLD_FILL, &IDLE_DRAINS] {
            c.store(0, Ordering::Relaxed);
        }
    }
}

/// Orders console owners. Preemptible, with priority inheritance. Held
/// across [`console_write_ring3`], and by a kernel writer while it drains a
/// residual as the owner ([`kernel_emit`] only `try_lock`s it). Ownership
/// is never contended.
static CONSOLE_LINE_LOCK: Mutex<()> = Mutex::new(());

/// `core::fmt::Write` for kernel output. Zero-sized.
///
/// Call it only with the UART lock held (`acquire` / `try_acquire`), as
/// `wcet`'s interrupt-context report does. While ring 3 owns the console, or
/// a residual is waiting, the bytes go into state that lock guards
/// ([`console_write_ring3`]). This writer never drains a residual. `kprint!`
/// and `kprintln!` go through [`kernel_print`], which does. The lock-free
/// writer is [`puts`].
pub struct Uart;

impl fmt::Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        kernel_write_locked(s.as_bytes());
        Ok(())
    }
}

// `azos_records::log` calls these by link name. The consts make a definition
// that drifts from the declaration a compile error.
const _: azos_records::log::LogFn = kernel_log;
const _: azos_records::log::PrintFn = kernel_print;
const _: azos_records::log::TryPrintFn = try_print;
const _: azos_records::log::BypassFn = console_bypass_for_halt;

/// `args` straight to the wire when the UART lock is free, otherwise nothing.
/// A report from interrupt context (`azos_wcet`'s bound violation) must not
/// spin on the lock.
#[export_name = "azos_console_try_print"]
pub fn try_print(args: fmt::Arguments<'_>) {
    if let Some(_guard) = try_acquire() {
        let _ = fmt::Write::write_fmt(&mut Uart, args);
    }
}

/// Unmask the UART's receive interrupt.
pub fn enable_irq() {
    hw::enable_irq();
}

/// UART interrupt, from the PLIC or APLIC external path on riscv64 and the
/// PL011 SPI arm on aarch64. One line carries both directions. RX goes into
/// the ring, then one bounded TX refill ([`tx_irq`]). True when the RX side
/// had work. aarch64 counts and wakes on that, so a TX interrupt must not
/// look like received input.
pub fn irq_handler() -> bool {
    let rx = hw::irq_handler();
    tx_irq();
    rx
}

/// x86_64 COM1, after [`irq_handler`] and before the EOI. Re-raise the
/// edge-triggered line if a cause is still pending (`com16550_pio::irq_rearm`).
/// Runs under the UART lock. It rewrites IER, which a writer on another CPU
/// read-modify-writes in `tx_irq_set` under the same lock. In bypass the
/// halting CPU owns the wire and may hold the lock, so this does nothing.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub fn irq_rearm() {
    if !IRQ_MODE.load(Ordering::Relaxed) {
        return;
    }
    let _guard = loop {
        if let Some(g) = try_acquire() {
            break g;
        }
        if BYPASS.load(Ordering::Relaxed) {
            return;
        }
        core::hint::spin_loop();
    };
    if !BYPASS.load(Ordering::Relaxed) {
        hw::irq_rearm();
    }
}

/// Level-triggered console lines (PLIC, GIC) stay asserted while a cause is
/// pending, so there is nothing to re-raise.
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
#[inline(always)]
pub fn irq_rearm() {}

// The ring says whether input is waiting. This crate sits below `azos_sched`
// and cannot wake a task. The reader publishes its TID here before it parks.
// The kernel's IRQ arm, which can reach the scheduler, takes that TID and
// wakes the task. Swapping the slot to 0 makes one arm worth at most one wake.
//
// aarch64's PL011 arm and riscv64's PLIC arm
// (`kernel/src/entry/riscv64/irq.rs`) take the waiter once boot has wired
// the RX interrupt. Only the console's input owner ([`CONSOLE_RX`]) arms
// it, so one slot is enough.

/// TID of the task parked on console input, or 0 when nobody is parked.
static RX_WAITER: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Set once boot has wired the RX interrupt and the IRQ arm that takes
/// [`RX_WAITER`]. Until then a reader keeps polling. Parking on a wake
/// nobody delivers would make the console deaf.
static RX_WAKE_WIRED: AtomicBool = AtomicBool::new(false);

/// The RX interrupt can wake a parked reader. See [`rx_waiter_arm`].
#[inline]
pub fn rx_wake_wired() -> bool {
    RX_WAKE_WIRED.load(Ordering::Acquire)
}

/// Boot calls this once the RX interrupt is live and its IRQ arm calls
/// [`rx_waiter_take`].
pub fn set_rx_wake_wired() {
    RX_WAKE_WIRED.store(true, Ordering::Release);
}

/// A reader about to park. The next RX interrupt wakes `tid`. Re-test
/// [`can_read`] after this store. A byte that landed between the last test
/// and the store is never announced otherwise.
#[inline]
pub fn rx_waiter_arm(tid: u32) {
    RX_WAITER.store(tid, Ordering::SeqCst);
    // Store of WAITER, then the load of head in the reader's re-test, against
    // the queue's head store then the load of WAITER in the IRQ arm. Dekker:
    // each side needs a full fence between its store and its load, or both
    // can miss the other's store and the byte sits in the ring with nobody woken.
    core::sync::atomic::fence(Ordering::SeqCst);
}

/// The reader is running again, woken or timed out or holding input from
/// its re-test. No wake is owed.
#[inline]
pub fn rx_waiter_disarm() {
    RX_WAITER.store(0, Ordering::SeqCst);
}

/// TID for the IRQ arm to wake, at most once per arm. 0 when nobody is parked.
#[inline]
pub fn rx_waiter_take() -> u32 {
    // The other half of [`rx_waiter_arm`]'s fence. The ring's head store in
    // `irq_handler` has to be visible before WAITER is read.
    core::sync::atomic::fence(Ordering::SeqCst);
    RX_WAITER.swap(0, Ordering::SeqCst)
}

/// A producer that is not a console byte wants the parked reader back. The
/// terminal server sleeps on the input event ring in the same wait.
static RX_NUDGE: AtomicBool = AtomicBool::new(false);

/// Ask the console wait to return early, with 0 bytes, so its caller looks
/// at whatever else it waits on. The producer calls this, then wakes the
/// reader the way it does for a byte ([`rx_waiter_take`]). Only the reader
/// that said it sleeps elsewhere gets nudged.
#[inline]
pub fn rx_nudge() {
    RX_NUDGE.store(true, Ordering::SeqCst);
}

/// A nudge is pending. The re-test after [`rx_waiter_arm`] is the Dekker
/// half of [`rx_nudge`] against the arm's fence.
#[inline]
pub fn rx_nudged() -> bool {
    RX_NUDGE.load(Ordering::SeqCst)
}

/// Take the pending nudge, if any.
#[inline]
pub fn rx_nudge_take() -> bool {
    RX_NUDGE.swap(false, Ordering::SeqCst)
}

/// The one reader of console input. The user shell, by TID, or the recovery
/// console ([`console_rx::RX_OWNER_KERNEL`]). See `console_rx.rs`.
pub static CONSOLE_RX: crate::console_rx::RxOwner = crate::console_rx::RxOwner::new();

/// `^C` while console input is lent ([`CONSOLE_RX`]) to a Linux job. Not
/// queued. Counted here, and the kernel's IRQ arm turns it into `SIGINT`
/// for that job ([`take_intr`]).
static INTR_PENDING: AtomicU32 = AtomicU32::new(0);
/// How many of those `^C`s there have been. A reader compares this to drop
/// the line it was editing.
static INTR_SEQ: AtomicU32 = AtomicU32::new(0);

/// True when `c` is the interrupt character of a lent console. The byte is
/// consumed here. Atomics only, so the RX interrupt can call it.
#[inline]
fn rx_intercept(c: u8) -> bool {
    if c == 0x03 && CONSOLE_RX.lendee() != 0 && !cfg!(feature = "console-isig-canary") {
        INTR_SEQ.fetch_add(1, Ordering::AcqRel);
        INTR_PENDING.fetch_add(1, Ordering::AcqRel);
        return true;
    }
    false
}

/// True when a lent console was interrupted since the last call. The IRQ arm reads this.
pub fn take_intr() -> bool {
    INTR_PENDING.swap(0, Ordering::AcqRel) != 0
}

/// Lent-console interrupts since boot.
pub fn intr_seq() -> u32 {
    INTR_SEQ.load(Ordering::Acquire)
}

/// Copy up to `out.len()` bytes of console input, without blocking. Returns
/// how many. The caller owns console input ([`CONSOLE_RX`]). Same source as
/// [`getc`]: the ring after [`enable_irq`], the device FIFO before that.
pub fn rx_read(out: &mut [u8]) -> usize {
    let mut n = 0;
    while n < out.len() && can_read() {
        out[n] = getc();
        n += 1;
    }
    n
}

/// Bytes queued in the RX ring.
pub fn rx_available() -> usize {
    RX.len()
}

/// One byte from the RX ring, or `None` when it is empty.
pub fn try_getc() -> Option<u8> {
    // SAFETY: the one consumer context; see [`RxHandle`].
    unsafe { &mut *RX_CONSUMER.0.get() }
        .get_or_insert_with(|| RX.consumer().expect("UART RX: second consumer"))
        .pop()
}
