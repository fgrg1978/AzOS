// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// UART driver.
///
/// NS16550A register model on riscv64: QEMU virt's byte-addressed 16550, the
/// VisionFive 2's DesignWare APB UART (`snps,dw-apb-uart`: `reg-shift = <2>`,
/// `reg-io-width = <4>`) and the K1's xscale UART (the same stride). The
/// window, the stride, the access width and the DesignWare LCR quirk are the
/// console node's (`/chosen/stdout-path`, read into `azos_board::Board` and
/// handed over by [`select_console`] before the first byte).
///
/// Phase 5: Added SMP-safe spinlock via AtomicBool.
/// Before `enable_smp_lock()` is called, no spinning occurs (safe for early boot).
///
/// Ported from kernel/drivers/uart.c
// Every per-ISA register or name below has a branch for these three; on an
// ISA with none the build stops here instead of losing the console.
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("uart: no console UART for this ISA");

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
// In scope for `azos_arch::ARCH`'s methods. This guard is the console
// path — the one that produced the shredded-marker failure on BOTH ISAs —
// so the interrupt masking around it goes through the cross-ISA contract
// rather than being written twice, once per ISA, with a chance to diverge.
use azos_arch::Interrupts;
use azos_sync::kmutex::Mutex;

// arch-only: the MMIO back ends' base; x86_64's COM1 is port I/O.
#[cfg(any(target_arch = "riscv64", all(target_arch = "aarch64", target_os = "none")))]
use azos_drv_base::platform::hw::UART_BASE;

// ---- IRQ ring buffer (shared across all platforms) ----

/// Ring buffer capacity for IRQ-driven UART RX.
const RX_BUF_CAP: usize = 256;

/// The interrupt-driven receive ring: a `Queue` whose one producer is the RX
/// interrupt handler and whose one consumer is the console reader. A full
/// ring drops the newest byte, as the hand-rolled ring did.
static RX: azos_rings::Queue<u8, RX_BUF_CAP> = azos_rings::Queue::new(azos_rings::Full::DropNewest);

/// A queue handle in a static. The handles are taken on first use; each is
/// used from one context only: the producer under `RX_PRODUCER_LOCK`
/// (interrupts off on its hart), the consumer by the owner of console input
/// ([`CONSOLE_RX`]), so neither cell is ever aliased.
struct RxHandle<H>(core::cell::UnsafeCell<Option<H>>);
// SAFETY: see above; the access rules are the ring's own (one producer, one
// consumer).
unsafe impl<H> Sync for RxHandle<H> {}
static RX_PRODUCER: RxHandle<azos_rings::Producer<'static, u8, RX_BUF_CAP>> = RxHandle(core::cell::UnsafeCell::new(None));
static RX_CONSUMER: RxHandle<azos_rings::Consumer<'static, u8, RX_BUF_CAP>> = RxHandle(core::cell::UnsafeCell::new(None));

/// Who may be the RX queue's producer: the queue has ONE producer at a time.
/// The UART's interrupt was the only one; a virtio-input keyboard
/// ([`rx_push`]) is a second, on its own line, and the two may be taken on
/// different harts. Taken with interrupts already off (both are interrupt
/// handlers), held for a handful of instructions.
static RX_PRODUCER_LOCK: AtomicBool = AtomicBool::new(false);

/// Set to true after `uart_enable_irq()` — changes `can_read()`/`getc()` behavior.
static IRQ_MODE: AtomicBool = AtomicBool::new(false);

/// Append `c` to the RX queue. A full queue drops the newest byte (counted by
/// the queue), as the hand-rolled ring did. Returns whether it was queued.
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

/// A byte that did not come from the UART (the virtio-input keyboard) into
/// the console's RX ring: the same ring, the same single owner of input
/// ([`CONSOLE_RX`]), the same `^C` interception as a UART byte. Interrupt
/// context. Returns whether it was queued: `false` when the ring is full,
/// when the interrupt-driven ring is not live yet (before [`enable_irq`] a
/// reader reads the device FIFO, not the ring), or when the byte was a `^C`
/// consumed for a lent console.
pub fn rx_push(c: u8) -> bool {
    if !IRQ_MODE.load(Ordering::Relaxed) || rx_intercept(c) {
        return false;
    }
    rx_ring_push(c)
}

// ---- SMP lock (shared across all platforms) ----

/// Global UART spinlock — only active after `enable_smp_lock()` is called.
static UART_LOCK: AtomicBool = AtomicBool::new(false);
/// Set to true when secondary CPUs are active to enable the spinlock.
static SMP_ACTIVE: AtomicBool = AtomicBool::new(false);

/// RAII guard that releases the UART lock on drop.
///
/// K-A16: IRQ-safe by construction (mirrors `CpuLockGuard` in
/// `crates/core/sched/src/scheduler.rs`): disables `sstatus.SIE` for the duration
/// the lock is held and restores the previous interrupt state on drop.
/// `acquire()` used to be a plain spin — a tick firing on the same hart
/// while a task held it (e.g. mid-`kprintln!`) could enter the timer ISR,
/// which itself prints (WCET probes, panic/fault paths), and spin forever
/// on a lock only the preempted holder could release — a same-hart
/// deadlock. Also applied to `try_acquire()`'s successful case: it never
/// spins so it was never *itself* deadlock-prone, but without this a tick
/// firing while a trap/panic handler is mid-print through its guard could
/// still nest into another UART caller — keeping both entry points on the
/// same IRQ-safe discipline is what makes it safe to add a new caller later
/// without re-opening this hazard.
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

/// Acquire exclusive access to the UART.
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
        t0: crate::timebase::now(),
    }
}

/// Try to acquire the UART lock without blocking.
/// Returns `None` if the lock is already held (e.g. called from ISR context).
pub fn try_acquire() -> Option<UartGuard> {
    let prev_sstatus = azos_arch::ARCH.disable_all();
    if SMP_ACTIVE.load(Ordering::Relaxed) {
        if UART_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // Restore interrupts before reporting failure — no guard will be
            // returned to do it for us.
            azos_arch::ARCH.restore(prev_sstatus);
            return None;
        }
    }
    #[cfg(feature = "console-splice-smoke")]
    lock_probe::begin_hold();
    Some(UartGuard {
        prev_sstatus,
        #[cfg(feature = "console-splice-smoke")]
        t0: crate::timebase::now(),
    })
}

/// Enable the SMP UART lock.
pub fn enable_smp_lock() {
    SMP_ACTIVE.store(true, Ordering::SeqCst);
}

// ============================================================
// `Console` — which device the console IS, as a runtime choice
// ============================================================
//
// `ns16550a` (RISC-V: QEMU/VF2/K1) and `pl011` (aarch64 QEMU `virt`) below
// share one call shape, picked at compile time by the single
// `use ns16550a as hw` / `use pl011 as hw` at "Public API" further down.
// `Console` gives the *output* half of that shape a name and each module a
// matching zero-sized `impl`, and [`console_register`] lets boot pick which
// one the ring-3 write path talks to — the same move `VirtioNetQueue`
// and the other NIC queues make in `crates/drivers/net/src/net_queue.rs` for the NIC
// side. The register model inside `ns16550a` (stride, access width, divisor,
// the DW8250 LCR erratum) is the console node's, chosen at boot.
//
// # Why only `write_bytes`
//
// This trait used to declare eight methods (`init`/`can_write`/
// `can_read_hw`/`putc_raw`/`write_bytes`/`getc_raw`/`enable_irq`/
// `irq_handler`) and have no caller at all. `lto = false` in this
// workspace, and behind `dyn` an UNCALLED trait method is not free: it
// keeps its implementation alive through the vtable, and every declared
// method costs a shim plus a vtable slot in a build that can never call it.
// The seven methods with no caller are gone from the trait; the free
// functions they wrapped are untouched and still reached through `hw::`,
// which is still a compile-time-resolved direct call. Add a method back
// here the day something calls it, not before.
//
// # What does NOT go through this
//
// The panic path (`puts` → [`write_str_translated`], used by
// `kernel/src/panic.rs`) and `kprint!`/`kprintln!` stay on the direct,
// statically-dispatched path — see [`write_str_translated`] for why that is
// deliberate and not an oversight. Console *input* (`can_read`/`getc`) is
// also untouched: nothing routes it, so nothing declares it.
//
// The trait is the console class trait, `azos_drv_api::console::Console`.
use azos_drv_api::console::Console;

#[path = "uart_hw.rs"]
mod uart_hw;
pub use uart_hw::*;

// The single dispatch point "Public API" below calls through: RISC-V's
// 16550 path is untouched, aarch64 gets PL011, and both compile to a direct
// call with no vtable/indirection (`hw::` resolves to one module per
// target, so this costs nothing beyond what naming `ns16550a::` directly
// already cost).
#[cfg(target_arch = "riscv64")]
use ns16550a as hw;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use arm_uart as hw;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use com16550_pio as hw;

#[path = "uart_console.rs"]
mod uart_console;
pub use uart_console::*;

// ============================================================
// TX ring: the UART fed by its TX interrupt
// ============================================================
//
// Before this, every byte reached the UART from the writer itself, spinning
// on the FIFO between loads. For a kernel line that spin ran inside the UART
// spinlock hold, interrupts masked: up to one line, or one 128-byte
// [`crate::console_defer::DRAIN_CHUNK`], of wire time (≈ 11 ms per 128 B at
// 115200 baud on the real boards). Now writers copy into this ring under the
// lock and the UART's own TX-empty interrupt moves it to the FIFO. No writer
// waits for the wire with interrupts masked:
//
// * Under the lock ([`KernelWire::put`]: kernel lines, a helper's chunk,
//   `wcet`'s ISR report): take what fits, never wait. What does not fit is
//   deferred by `console_defer` exactly as a line written while ring 3 owns
//   the console, and drained by the same machinery (a later writer, the idle
//   loop, or [`tx_irq`] itself, which pulls the next chunk of a stranded
//   residual when it refills).
// * An owner (ring 3, or a kernel writer draining a residual), lock released
//   ([`tx_write_wait`]): copies a piece per hold and waits for room only with
//   the lock released, in the caller's interrupt state. While it waits it
//   puts one FIFO load out itself if the FIFO has room, so a stalled or lost
//   interrupt delays output and never strands a task.
// * The interrupt ([`tx_irq`]): writes only what the FIFO takes at that
//   moment, never waiting — on a real UART one FIFO's worth per interrupt.
//   Under QEMU the UART transmits instantly and THRE/TX comes back at once,
//   so "while it takes more" would empty the whole ring inside one masked
//   handler; [`TX_IRQ_BUDGET`] bounds that. The price under QEMU is a run of
//   back-to-back interrupts on the boot hart until the ring is empty.
// * Synchronous, by design: the panic path ([`puts`], [`console_enter_bypass`]),
//   halts ([`console_bypass_for_halt`]) and resets ([`console_flush_for_reboot`]).
//   Each first empties the ring to the FIFO (it is older output), then
//   writes straight to the wire.
//
// Until [`enable_tx_irq`] (the boot hook that wires the UART interrupt), and
// for good once [`BYPASS`] is set, every path is the synchronous one it was
// before. The ring is guarded by the UART spinlock, like [`DEFER`].

/// TX ring size. A ring-3 writer that outruns the wire waits for room (with
/// interrupts on); a kernel line that does not fit is deferred, not dropped,
/// so this bounds latency of queued output, not correctness: ≈ 0.36 s of
/// wire at 115200 baud. Kconfig `CONSOLE_TX_RING_BYTES` (default 4096).
pub const TX_RING_BYTES: usize = azos_limits::CONSOLE_TX_RING_BYTES;

/// Bytes an owner copies into the ring per UART lock hold.
const TX_OWNER_PIECE: usize = 256;

/// Most bytes a writer's hold moves to the FIFO (priming it, or putting
/// one load out itself while it waits for ring room): one 16-byte FIFO.
const TX_KICK_BUDGET: usize = 16;

/// Most bytes one TX interrupt moves to the FIFO. On a real UART the FIFO
/// fills first (16 bytes), so this never binds; under QEMU, which transmits
/// instantly, it is the bound. One FIFO per interrupt there cost ten times
/// the throughput the console had before (aarch64 smoke: the
/// ring stayed full and the ring-3 writer stalled), so 256: the interrupt's
/// FIFO writes take the place of the old writer's, which ran under the
/// same lock with interrupts masked too, never with a wait in between.
/// Kconfig `CONSOLE_TX_IRQ_BUDGET` (default 256).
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

    /// Copy the longest prefix of `bytes` that fits (a `\n` only together
    /// with its `\r`). Returns how many input bytes went in.
    ///
    /// Runs without a `\n` go in as at most two block copies:
    /// this runs under the UART lock with interrupts masked, and the old
    /// byte-at-a-time push made a 230-byte report line a 3.5 us masked
    /// window under -icount.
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
            // `bytes[i]` is a `\n`: it goes in only together with its `\r`.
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

    /// Move what the FIFO takes right now, at most `budget` bytes, never
    /// waiting: `hw::tx_fill` writes only into free FIFO slots and stops at
    /// the first full one. On a real UART that is one FIFO's worth at most,
    /// whatever the budget (the line drains it at the baud rate). QEMU
    /// transmits instantly, so there the budget is what bounds it.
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

    /// Start transmission if it is idle: prime the FIFO (a PL011 interrupt
    /// is only owed once data went in), then unmask the TX interrupt — even
    /// if the FIFO took everything. That costs one interrupt that finds the
    /// ring empty and masks it again, and it is what keeps this to ONE FIFO
    /// load per hold: under QEMU the FIFO is empty again at once, and a
    /// kernel line arrives in several pieces, each of which would otherwise
    /// prime it again — the whole line on the wire inside one hold.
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

/// The kernel's [`crate::console_defer::Wire`]: under the UART lock, a
/// prefix into the TX ring (or, before [`enable_tx_irq`] and in bypass,
/// the synchronous write it always was); with the lock released, all of it,
/// waiting for room ([`tx_write_wait`]).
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

/// The UART lock as an owner takes it: spin with the caller's interrupt
/// state between attempts — ON in task context — so the masked window is
/// only the hold.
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

/// An owner's write (ring 3's line, or deferred kernel bytes it drains),
/// called with no lock held: copy into the TX ring one
/// [`TX_OWNER_PIECE`] per hold, waiting for room with the lock released.
/// `translate`: expand `\n` to `\n\r` (kernel bytes; ring 3's pieces arrive
/// already translated by [`console_write_ring3`]).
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

/// TX half of the UART interrupt: what the FIFO takes now (at most
/// [`TX_IRQ_BUDGET`]), then — ring low and a
/// residual stranded behind no owner — one [`crate::console_defer::DRAIN_CHUNK`]
/// of it into the ring; mask the interrupt once the ring is empty. Never
/// spins on the UART. In bypass it only masks: the halting hart owns the
/// wire now, and its lock may never be released.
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
        // Another CPU owns the console for its panic report: `fill` would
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

/// `(tx_async, ring_high_water_bytes, tx_interrupts)`, read under the UART
/// lock.
pub fn console_tx_stats() -> (bool, usize, u64) {
    let _guard = acquire();
    // SAFETY: `_guard` holds the UART lock for this scope.
    let tx = unsafe { tx_state() };
    (TX_ASYNC.load(Ordering::Relaxed), tx.hwm, tx.irqs)
}

/// Kernel output. **The caller holds the UART lock** for the whole line:
/// `wcet`'s `try_acquire` report is the only caller (through [`Uart`]). It
/// defers behind a residual rather than drain it; every other kernel writer
/// goes through [`kernel_emit`].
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

/// The UART spinlock as an owner (ring 3 or a draining kernel writer) and
/// [`kernel_emit`] take it: spin with the caller's interrupt state between
/// attempts — ON in task context — so the masked window is only the hold.
/// `RING3`: the ring-3 owner's holds, the ones [`ring3_probe`] times.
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

/// A halt path's first call (`[FATAL]` sites, `unhandled_trap`, the panic
/// handler): kernel output bypasses ownership from now on, and whatever was
/// deferred goes to the wire now if the UART lock is free. Returns whether
/// it was (the panic handler's existing lock peek).
pub fn console_bypass_for_halt() -> bool {
    BYPASS.store(true, Ordering::SeqCst);
    flush_deferred_if_free()
}

/// A deliberate reset or power-off (`sys_reboot`/`sys_shutdown`, the
/// shell's `reboot`/`shutdown`, the secure-boot recovery steer): kernel
/// output bypasses ownership from now on, and everything deferred goes to
/// the wire now. Unlike [`console_bypass_for_halt`] it WAITS for the UART
/// lock: nothing here is dying, a holder releases within one hold, and a
/// line printed just before the reset must not be left behind an owner
/// that will not drain it before the reset. The masked window of this last flush (up to
/// one buffer) no longer matters.
///
/// The TX ring goes first (it is older than anything deferred), and the
/// call returns only once the UART's transmitter is idle: a reset with
/// bytes still in the FIFO cuts them on a real board.
pub fn console_flush_for_reboot() {
    // Out of an owner's way first. An owner (a ring-3 writer, or a kernel
    // writer draining a residual) copies a chunk out of the deferred buffer
    // and puts it on the wire with the UART lock released; once BYPASS is
    // set its chunk goes straight to the device from its own CPU, at the same
    // time as the flush below, and a power-off cuts what it has not written
    // yet. That cut the last TAP line of a ktest run (`# ktest: 117 `), and
    // interleaved the flush's lines with the owner's bytes. Every owner holds
    // the line lock for its whole write, so taking it waits the writes in
    // flight out, and no new owner starts. Only where the caller may sleep
    // (task context, no sleeping lock held, not real-time); a caller that
    // cannot (an interrupt handler, a halt path) flushes as it always did.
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

/// Mark the bypass — lock-free, for the top of the panic handler — and put
/// the TX ring on the wire synchronously if the UART lock is free, so the
/// panic text that follows (lock-free, [`puts`]) comes after the output
/// that was already queued. If the lock is busy (its holder may be the
/// hart that died) the ring is left behind; the panic text still goes out.
pub fn console_enter_bypass() {
    BYPASS.store(true, Ordering::SeqCst);
    if let Some(_guard) = try_acquire() {
        // SAFETY: `_guard` holds the UART lock for this scope.
        unsafe { tx_state() }.flush_sync();
    }
}

/// The CPU that owns the console for its panic report: its `Cpu::hart_id`
/// plus one, 0 = none. While it is set, a write to the UART from any other
/// CPU waits at the device until the report is out ([`wait_panic_owner`]):
/// the TX ring's flush, the direct path ([`write_str_translated`],
/// [`puts`]), an owner's unqueued write ([`tx_write_wait`] in bypass) and
/// [`putc`]. The TX interrupt's fill, which must not wait, moves nothing,
/// and [`tx_irq`] on such a CPU masks the interrupt. Nothing is dropped: a
/// CPU that did not park prints after the report. The report releases the
/// console before its filesystem write ([`console_release_panic_owner`]).
///
/// Why a gate at the device and not a lock: after [`BYPASS`] every writer
/// goes straight to the FIFO, some under the UART lock (a kernel line) and
/// some with no lock at all (a ring-3 owner's bytes, the panic text
/// itself), and the CPU holding the lock may be the one that died. The
/// panic handler first parks the other CPUs (Kconfig `PANIC_QUIESCE`, its
/// stop IPI); this gate covers a CPU that did not park in time (interrupts
/// masked through the whole wait). A write already past the check finishes
/// its one call: the stop IPI's wait is what drains those.
static PANIC_OWNER: AtomicUsize = AtomicUsize::new(0);

/// A write from this CPU must not reach the wire now: another CPU owns the
/// console for its panic report. One relaxed load when nobody does.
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

/// Wait while another CPU owns the console for its panic report. The panic
/// handler never waits for this CPU (it only tries the UART lock), so the
/// wait ends when the report does — or never, if this CPU takes its tick or
/// the stop IPI first and parks, which is the point.
#[inline(always)]
fn wait_panic_owner() {
    while panic_foreign() {
        core::hint::spin_loop();
    }
}

/// `hw::write_bytes` behind the panic owner's gate ([`PANIC_OWNER`]).
#[inline(always)]
fn hw_write(bytes: &[u8]) {
    wait_panic_owner();
    hw::write_bytes(bytes);
}

/// The panic handler's console claim, its first step after the actuator
/// stop: this CPU becomes the console's only writer ([`PANIC_OWNER`]).
/// Then it parks the other CPUs and calls [`console_enter_bypass`], which
/// puts the TX ring on the wire if the UART lock is free — older output,
/// including a parked CPU's partial line, which the report's leading `\n`
/// then ends. Returns false when another CPU already owns the console (it
/// is reporting its own panic): the caller must park, not print.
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

/// Gate-only measurement for the `console-splice-smoke` reproducer: how long
/// [`console_write_ring3`] holds the UART lock (interrupts masked) per hold,
/// and how long one call takes end to end. Units are [`crate::timebase::now`]
/// ticks (10 MHz on QEMU `virt` riscv64; the generic counter's frequency on
/// aarch64). Compiled out of every other build.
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
        crate::timebase::now()
    }

    #[inline]
    pub(super) fn end_hold(t0: u64) {
        let d = crate::timebase::now().wrapping_sub(t0);
        MAX_HOLD.fetch_max(d, Ordering::Relaxed);
        HOLDS.fetch_add(1, Ordering::Relaxed);
        TOTAL_HOLD.fetch_add(d, Ordering::Relaxed);
    }

    #[inline]
    pub(super) fn end_call(t0: u64) {
        let d = crate::timebase::now().wrapping_sub(t0);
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

    /// Zero every counter, so a reading covers only the smoke's own writes.
    pub fn reset() {
        for c in [&MAX_HOLD, &HOLDS, &TOTAL_HOLD, &MAX_CALL, &CALLS, &TOTAL_CALL] {
            c.store(0, Ordering::Relaxed);
        }
    }
}

/// Gate-only measurement for the `console-splice-smoke` reproducer: every
/// UART lock hold of any writer (kernel lines, the ring-3 owner's steps,
/// flushes), acquire to release. The lock masks interrupts on its hart for
/// exactly that span, so the maximum is the longest interrupts-masked window
/// the console produced. Same ticks as [`ring3_probe`]. Compiled out of
/// every other build.
#[cfg(feature = "console-splice-smoke")]
pub mod lock_probe {
    use core::sync::atomic::{AtomicU64, Ordering};

    use core::sync::atomic::AtomicUsize;
    use azos_arch::Cpu;

    static MAX_HOLD: AtomicU64 = AtomicU64::new(0);
    static HOLDS: AtomicU64 = AtomicU64::new(0);
    static TOTAL_HOLD: AtomicU64 = AtomicU64::new(0);
    /// Bytes put on the wire inside one hold, and the largest such count:
    /// the masked window in bytes, free of the host-scheduling noise that
    /// dominates the tick maxima under QEMU.
    static HOLD_BYTES: AtomicU64 = AtomicU64::new(0);
    static MAX_HOLD_BYTES: AtomicU64 = AtomicU64::new(0);
    /// Bytes the TX ring moved into the FIFO inside one hold, and
    /// the largest such count. Unlike [`wire`], a fill never waits: it writes
    /// only what the FIFO takes at that moment, so on a real UART one hold
    /// moves at most one FIFO's worth; under QEMU (instant transmit) an
    /// interrupt's refill may move up to `TX_IRQ_BUDGET`.
    static HOLD_FILL: AtomicU64 = AtomicU64::new(0);
    static MAX_HOLD_FILL: AtomicU64 = AtomicU64::new(0);
    /// Idle passes that found a stranded residual and drained it.
    pub(super) static IDLE_DRAINS: AtomicU64 = AtomicU64::new(0);
    /// `hart_id + 1` of the lock holder, 0 = none. Interrupts are masked on
    /// the holder, so a write from that hart is a write inside the hold.
    static HOLDER: AtomicUsize = AtomicUsize::new(0);

    #[inline]
    pub(super) fn begin_hold() {
        HOLD_BYTES.store(0, Ordering::Relaxed);
        HOLD_FILL.store(0, Ordering::Relaxed);
        // percpu-hint: a hold statistic: begin_hold runs under the console lock with interrupts masked
        HOLDER.store(azos_arch::ARCH.hart_id() + 1, Ordering::Relaxed);
    }

    /// A wire write of `n` bytes: counted if this hart holds the lock.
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
        let d = crate::timebase::now().wrapping_sub(t0);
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

    /// Zero every counter, so a reading covers only the smoke's window.
    pub fn reset() {
        for c in [&MAX_HOLD, &HOLDS, &TOTAL_HOLD, &MAX_HOLD_BYTES, &MAX_HOLD_FILL, &IDLE_DRAINS] {
            c.store(0, Ordering::Relaxed);
        }
    }
}

/// Orders console owners among themselves (preemptible, priority
/// inheritance): held across [`console_write_ring3`], and by a kernel writer
/// while it drains a residual as the owner ([`kernel_emit`], `try_lock`
/// only), so ownership is never contended.
static CONSOLE_LINE_LOCK: Mutex<()> = Mutex::new(());

/// A zero-size writer that implements `core::fmt::Write` for KERNEL output.
///
/// **Use it only with the UART lock held** (`acquire`/`try_acquire`), as
/// `wcet`'s interrupt-context report does: while ring 3 owns the console, or
/// a residual waits, its bytes are deferred into state that lock guards (see
/// [`console_write_ring3`]). It never drains a residual; `kprint!`/
/// `kprintln!` go through [`kernel_print`], which does. The lock-free writer
/// is [`puts`].
pub struct Uart;

impl fmt::Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        kernel_write_locked(s.as_bytes());
        Ok(())
    }
}

// ---- Kernel log levels ----
//
// Linux numbering (`KERN_ERR` 3 .. `KERN_DEBUG` 7). A build keeps the lines
// at or below `CONFIG_LOG_LEVEL` (config/kernel/Kconfig.trace); a line above
// it sits behind a constant-false `if`, so its format string, its formatting
// code and its call are not in the image and its arguments are not
// evaluated. The arguments still type-check, so a variable read only by a
// compiled-out line raises no unused warning at any level.
//
// Which macro a line takes:
// - `kerr!`: something failed or was refused and the system is worse for
//   it (a fault that kills a task, a boot self-check that failed, a driver
//   given up on, a halting refusal).
// - `kwarn!`: a security refusal or a safety event the system handled
//   (a capability or seccomp denial, a verification failure, an e-stop,
//   a watchdog stop), or a degraded mode.
// - `kinfo!` / `kprintln!` / `kprint!`: progress and status.
// - `kdebug!`: diagnostics for a developer.
// - `kconsole!` / `kconsoleln!`: not a log line. Output a person asked for
//   (the shell's commands) and the panic report: always printed.

/// Kernel log levels (Linux numbering).
pub mod level {
    /// `KERN_ERR`.
    pub const ERR: usize = 3;
    /// `KERN_WARNING`.
    pub const WARN: usize = 4;
    /// `KERN_INFO`: what a plain `kprintln!` logs at.
    pub const INFO: usize = 6;
    /// `KERN_DEBUG`.
    pub const DEBUG: usize = 7;
}

/// This build's log level (`CONFIG_LOG_LEVEL`; `azos_limits`' build script
/// refuses any value but 3, 4, 6 or 7).
pub const LOG_LEVEL: usize = azos_limits::LOG_LEVEL;

/// One kernel log line at `$lvl`, or nothing when the build's level is
/// below it. Use the named macros.
#[doc(hidden)]
#[macro_export]
macro_rules! __klog {
    ($lvl:expr, $nl:expr, $($arg:tt)*) => {{
        if const { $crate::uart::LOG_LEVEL >= $lvl } {
            $crate::uart::kernel_log($lvl, module_path!(), format_args!($($arg)*), $nl);
        }
    }};
}

/// Print formatted output to UART (SMP-safe), no newline, at info level:
/// one kernel line, see [`uart::kernel_print`](crate::uart::kernel_print).
#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => { $crate::__klog!($crate::uart::level::INFO, false, $($arg)*) };
}

/// Print formatted output to UART with newline (SMP-safe), at info level.
#[macro_export]
macro_rules! kprintln {
    () => { $crate::__klog!($crate::uart::level::INFO, false, "\n") };
    ($($arg:tt)*) => { $crate::__klog!($crate::uart::level::INFO, true, $($arg)*) };
}

/// A kernel log line at err level (see the level guide above `level`).
#[macro_export]
macro_rules! kerr {
    () => { $crate::__klog!($crate::uart::level::ERR, false, "\n") };
    ($($arg:tt)*) => { $crate::__klog!($crate::uart::level::ERR, true, $($arg)*) };
}

/// A kernel log line at warn level.
#[macro_export]
macro_rules! kwarn {
    () => { $crate::__klog!($crate::uart::level::WARN, false, "\n") };
    ($($arg:tt)*) => { $crate::__klog!($crate::uart::level::WARN, true, $($arg)*) };
}

/// A kernel log line at info level (same as `kprintln!`).
#[macro_export]
macro_rules! kinfo {
    () => { $crate::__klog!($crate::uart::level::INFO, false, "\n") };
    ($($arg:tt)*) => { $crate::__klog!($crate::uart::level::INFO, true, $($arg)*) };
}

/// A kernel log line at debug level.
#[macro_export]
macro_rules! kdebug {
    () => { $crate::__klog!($crate::uart::level::DEBUG, false, "\n") };
    ($($arg:tt)*) => { $crate::__klog!($crate::uart::level::DEBUG, true, $($arg)*) };
}

/// Console output that is not a log line, no newline: printed at every
/// level (the shell's command output, the panic report).
#[macro_export]
macro_rules! kconsole {
    ($($arg:tt)*) => {{
        $crate::uart::kernel_print(format_args!($($arg)*), false);
    }};
}

/// [`kconsole!`] with a newline.
#[macro_export]
macro_rules! kconsoleln {
    () => { $crate::kconsole!("\n") };
    ($($arg:tt)*) => {{
        $crate::uart::kernel_print(format_args!($($arg)*), true);
    }};
}

// ---- IRQ-driven RX ----

/// Enable UART RX interrupt.
pub fn enable_irq() {
    hw::enable_irq();
}

/// UART IRQ handler — called from the PLIC/APLIC external interrupt path
/// (riscv64) and the PL011 SPI arm (aarch64). One line carries both
/// directions: RX into the ring, then one bounded TX refill ([`tx_irq`]).
/// Returns whether the RX side had work (aarch64 counts and wakes on it, so
/// a TX interrupt is not reported as received input).
pub fn irq_handler() -> bool {
    let rx = hw::irq_handler();
    tx_irq();
    rx
}

/// x86_64 COM1, after [`irq_handler`] and before the EOI: re-raise the
/// edge-triggered line if a cause is still pending (`com16550_pio::irq_rearm`).
/// Under the UART lock: it rewrites IER, which a writer on another CPU
/// read-modify-writes (`tx_irq_set`) under the same lock. In bypass the
/// halting CPU owns the wire and maybe the lock: nothing.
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
/// pending: nothing to re-raise.
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
#[inline(always)]
pub fn irq_rearm() {}

// ---- RX wake: a reader parked until the RX interrupt fires ----
//
// The ring above says whether input is there; nothing in this crate can wake
// a task (it sits below `azos_sched`). So the reader publishes its TID
// here before it parks, and the kernel's IRQ arm, which can reach the
// scheduler, takes it and wakes that task by TID. Taking (swap to 0) makes
// one arm worth at most one wake.
//
// Both ISAs: aarch64's PL011 arm and riscv64's
// PLIC arm (`kernel/src/entry/riscv64/irq.rs`) take the waiter once the boot
// code has wired the RX interrupt. Only the console's input owner
// ([`CONSOLE_RX`]) arms it, so one slot is enough.

/// TID of the task parked on console input, 0 = none.
static RX_WAITER: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Set once the boot code has wired the RX interrupt AND the IRQ arm that
/// takes [`RX_WAITER`]. Until then a reader must keep polling: parking on a
/// wake nobody delivers would make the console deaf.
static RX_WAKE_WIRED: AtomicBool = AtomicBool::new(false);

/// The RX interrupt wakes a parked reader (see [`rx_waiter_arm`]).
#[inline]
pub fn rx_wake_wired() -> bool {
    RX_WAKE_WIRED.load(Ordering::Acquire)
}

/// Boot code: the RX interrupt is live and its IRQ arm calls
/// [`rx_waiter_take`].
pub fn set_rx_wake_wired() {
    RX_WAKE_WIRED.store(true, Ordering::Release);
}

/// A reader about to park: the next RX interrupt wakes `tid`. The reader
/// must re-test [`can_read`] AFTER this, or a byte that landed between its
/// last test and this store is never announced.
#[inline]
pub fn rx_waiter_arm(tid: u32) {
    RX_WAITER.store(tid, Ordering::SeqCst);
    // Store(WAITER) -> load(head) in the reader's re-test, against
    // the queue's head store -> load(WAITER) in the IRQ arm (Dekker): each side
    // needs a full fence between its store and its load, or both can miss
    // the other's store and the byte sits in the ring with nobody woken.
    core::sync::atomic::fence(Ordering::SeqCst);
}

/// The reader is running again (woken, timed out, or found input on its
/// re-test): no wake is owed any more.
#[inline]
pub fn rx_waiter_disarm() {
    RX_WAITER.store(0, Ordering::SeqCst);
}

/// IRQ arm: the TID to wake, at most once per arm; 0 if nobody is parked.
#[inline]
pub fn rx_waiter_take() -> u32 {
    // The other half of [`rx_waiter_arm`]'s fence: the ring's head store
    // (in `irq_handler`) must be visible before WAITER is read.
    core::sync::atomic::fence(Ordering::SeqCst);
    RX_WAITER.swap(0, Ordering::SeqCst)
}

/// A producer that is not a console byte wants the parked reader back (the
/// terminal server sleeps on the input event ring in the same wait).
static RX_NUDGE: AtomicBool = AtomicBool::new(false);

/// Ask the console wait to return early (0 bytes), so its caller looks at
/// whatever else it waits on. The producer calls this, then wakes the reader
/// the way it does for a byte ([`rx_waiter_take`]); only the reader that
/// announced it sleeps elsewhere gets nudged.
#[inline]
pub fn rx_nudge() {
    RX_NUDGE.store(true, Ordering::SeqCst);
}

/// Is a nudge pending? The re-test after [`rx_waiter_arm`] (the Dekker half of
/// [`rx_nudge`] against the arm's fence).
#[inline]
pub fn rx_nudged() -> bool {
    RX_NUDGE.load(Ordering::SeqCst)
}

/// Take the pending nudge, if any.
#[inline]
pub fn rx_nudge_take() -> bool {
    RX_NUDGE.swap(false, Ordering::SeqCst)
}

// ---- Console input owner ----

/// The one reader of console input: the user shell (its TID) or the recovery
/// console ([`console_rx::RX_OWNER_KERNEL`]). See `console_rx.rs`.
pub static CONSOLE_RX: crate::console_rx::RxOwner = crate::console_rx::RxOwner::new();

/// `^C` received while console input is lent ([`CONSOLE_RX`]) to a
/// Linux job: not queued, counted here; the kernel's IRQ arm turns it into
/// `SIGINT` for that job ([`take_intr`]).
static INTR_PENDING: AtomicU32 = AtomicU32::new(0);
/// Every such `^C` since boot: what a reader compares to drop the line it
/// was editing.
static INTR_SEQ: AtomicU32 = AtomicU32::new(0);

/// RX interrupt: is byte `c` the interrupt character of a lent console?
/// Then it is consumed here. Atomics only.
#[inline]
fn rx_intercept(c: u8) -> bool {
    if c == 0x03 && CONSOLE_RX.lendee() != 0 && !cfg!(feature = "console-isig-canary") {
        INTR_SEQ.fetch_add(1, Ordering::AcqRel);
        INTR_PENDING.fetch_add(1, Ordering::AcqRel);
        return true;
    }
    false
}

/// IRQ arm: was a lent console interrupted since the last call?
pub fn take_intr() -> bool {
    INTR_PENDING.swap(0, Ordering::AcqRel) != 0
}

/// How many lent-console interrupts there have been.
pub fn intr_seq() -> u32 {
    INTR_SEQ.load(Ordering::Acquire)
}

/// Copy up to `out.len()` bytes from the RX ring (non-blocking). Returns how
/// many. The caller must own console input ([`CONSOLE_RX`]).
/// Reads the ring in IRQ mode and the device FIFO otherwise, as [`getc`].
pub fn rx_read(out: &mut [u8]) -> usize {
    let mut n = 0;
    while n < out.len() && can_read() {
        out[n] = getc();
        n += 1;
    }
    n
}

/// Returns the number of characters available in the RX ring buffer.
pub fn rx_available() -> usize {
    RX.len()
}

/// Read one character from the RX ring buffer (non-blocking).
pub fn try_getc() -> Option<u8> {
    // SAFETY: the one consumer context; see [`RxHandle`].
    unsafe { &mut *RX_CONSUMER.0.get() }
        .get_or_insert_with(|| RX.consumer().expect("UART RX: second consumer"))
        .pop()
}
