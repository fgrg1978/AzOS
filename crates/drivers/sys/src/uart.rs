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

// ============================================================
// NS16550A UART (QEMU / VF2 / K1)
// ============================================================

#[cfg(target_arch = "riscv64")]
mod ns16550a {
    use azos_drvkit::Mmio;
    use super::*;

    /// Kconfig `UART_CONSOLE_DIVISOR`: the baud-rate divisor `init` programs;
    /// 0 keeps the firmware's line settings.
    const UART_DIVISOR: u8 = azos_limits::UART_CONSOLE_DIVISOR as u8;

    /// The console's window and register model ([`super::select_console`]),
    /// one word so a register access is one load: the window (8-aligned) with
    /// `reg-shift` in bits 0-1 and the 32-bit access flag in bit 2.
    pub(super) static PORT: AtomicUsize = AtomicUsize::new(UART_BASE);
    pub(super) const SHIFT: usize = 0b011;
    pub(super) const WIDE: usize = 0b100;
    /// The DesignWare LCR retry (`snps,dw-apb-uart`), read on an LCR write only.
    pub(super) static DW: AtomicBool = AtomicBool::new(false);

    /// [`super::select_no_console`]'s registers: byte-addressed, the line
    /// status (register 5) "transmitter empty, no data"; the writes land in
    /// the other bytes.
    #[repr(C, align(8))]
    pub(super) struct Sink([core::sync::atomic::AtomicU8; 8]);
    pub(super) static SINK: Sink = Sink([
        const { core::sync::atomic::AtomicU8::new(0) },
        const { core::sync::atomic::AtomicU8::new(0) },
        const { core::sync::atomic::AtomicU8::new(0) },
        const { core::sync::atomic::AtomicU8::new(0) },
        const { core::sync::atomic::AtomicU8::new(0) },
        const { core::sync::atomic::AtomicU8::new(LSR_THR_EMPTY | LSR_TEMT) },
        const { core::sync::atomic::AtomicU8::new(0) },
        const { core::sync::atomic::AtomicU8::new(0) },
    ]);

    /// The register `reg`'s address and whether it takes 32-bit accesses.
    #[inline(always)]
    fn reg_addr(reg: usize) -> (usize, bool) {
        let p = PORT.load(Ordering::Relaxed);
        ((p & !(SHIFT | WIDE)).wrapping_add(reg << (p & SHIFT)), p & WIDE != 0)
    }

    // Register offsets
    const REG_THR: usize = 0;
    const REG_RBR: usize = 0;
    const REG_IER: usize = 1;
    const REG_FCR: usize = 2;
    const REG_LCR: usize = 3;
    const REG_MCR: usize = 4;
    const REG_LSR: usize = 5;

    const LSR_DATA_READY: u8 = 1 << 0;
    const LSR_THR_EMPTY: u8 = 1 << 5;
    /// Transmitter empty: FIFO and shift register both drained.
    const LSR_TEMT: u8 = 1 << 6;

    const LCR_8BITS: u8 = 0x03;
    const LCR_DLAB: u8 = 1 << 7;

    const FCR_ENABLE_FIFO: u8 = 0x01;
    const FCR_CLEAR_RX: u8 = 0x02;
    const FCR_CLEAR_TX: u8 = 0x04;

    const IER_RX_AVAIL: u8 = 1 << 0;
    /// ETBEI: interrupt while the transmit holding register (with FIFOs on:
    /// the TX FIFO) is empty.
    const IER_THR_EMPTY: u8 = 1 << 1;

    // ---- Register access ----
    //
    // QEMU's `hw/char/serial.c` 16550 is byte-addressed (`reg-shift = 0`, 8-bit
    // accesses). The JH7110's DesignWare UART and the K1's xscale UART put
    // register N at `base + N*4` and need 32-bit accesses (`reg-shift = 2`,
    // `reg-io-width = 4`): a byte read there polls the wrong register. The low
    // byte carries the 16550 register.
    /// The register `reg`, as a window of its own, and whether it takes
    /// 32-bit accesses.
    #[inline(always)]
    fn reg_window(reg: usize) -> (azos_drvkit::Window, bool) {
        let (addr, wide) = reg_addr(reg);
        // SAFETY: the boot maps the window `select_console` chose, and `addr`
        // is one of the eight 16550 registers at the port's stride in it.
        (unsafe { azos_drvkit::Window::new(addr) }, wide)
    }

    #[inline(always)]
    fn read_reg(reg: usize) -> u8 {
        match reg_window(reg) {
            (w, true) => w.read32(0) as u8,
            (w, false) => w.read8(0),
        }
    }

    #[inline(always)]
    fn write_reg(reg: usize, val: u8) {
        match reg_window(reg) {
            (w, true) => w.write32(0, val as u32),
            (w, false) => w.write8(0, val),
        }
    }

    // ---- LCR write, busy-detect-safe on real DW-APB-UART silicon ----
    //
    // On a real DesignWare APB UART core (unlike QEMU's generic 16550
    // model), a write to LCR while the core is mid-transaction (e.g. a
    // frame still shifting out from U-Boot's own console use of this same
    // UART, moments before jumping to this kernel) is silently DISCARDED —
    // no fault, no indication, the register just keeps its old value. This
    // is a documented DW8250 erratum-class quirk, not specific to JH7110.
    // Faithful port of Linux's `dw8250_check_lcr` / `dw8250_idle_enter`
    // (`drivers/tty/serial/8250/8250_dw.c`, `8250_dwlib.h`): write LCR,
    // read it back (masking the stick-parity bit, irrelevant here), and if
    // it didn't take, clear the FIFOs and poll the DW-specific "UART
    // Status Register" busy bit before retrying the write once.
    // `DW_UART_USR` = register index `0x1f` (byte offset `0x7C` at this
    // IP's `reg-shift = 2`), `DW_UART_USR_BUSY = BIT(0)` — both confirmed
    // against Linux mainline `drivers/tty/serial/8250/8250_dwlib.h`:
    // <https://raw.githubusercontent.com/torvalds/linux/master/drivers/tty/serial/8250/8250_dwlib.h>
    const REG_USR: usize = 0x1f;
    const USR_BUSY: u8 = 1 << 0;
    const LCR_SPAR: u8 = 1 << 5;

    fn set_lcr(value: u8) {
        write_reg(REG_LCR, value);
        if !DW.load(Ordering::Relaxed) || (read_reg(REG_LCR) & !LCR_SPAR) == (value & !LCR_SPAR) {
            return; // write took immediately — the common case
        }
        // Write was dropped: the core was busy. Mirror dw8250_idle_enter's
        // clear-FIFO-then-poll-USR loop (4 retries, "always enough in
        // tests" per the Linux comment this is ported from) before
        // retrying the LCR write once.
        let mut retries: u8 = 4;
        loop {
            write_reg(REG_FCR, FCR_ENABLE_FIFO | FCR_CLEAR_RX | FCR_CLEAR_TX);
            if read_reg(REG_USR) & USR_BUSY == 0 {
                break;
            }
            retries -= 1;
            if retries == 0 {
                break; // give up quietly, same as Linux's write_err path
            }
            for _ in 0..256 {
                core::hint::spin_loop();
            }
        }
        write_reg(REG_LCR, value);
    }

    pub fn init() {
        write_reg(REG_IER, 0x00);

        if UART_DIVISOR != 0 {
            set_lcr(LCR_DLAB);
            write_reg(REG_RBR, UART_DIVISOR);
            write_reg(REG_IER, 0x00);
        }

        set_lcr(LCR_8BITS);
        write_reg(REG_FCR, FCR_ENABLE_FIFO | FCR_CLEAR_RX | FCR_CLEAR_TX);
        write_reg(REG_MCR, 0x03);
    }

    #[inline]
    pub fn can_write() -> bool {
        read_reg(REG_LSR) & LSR_THR_EMPTY != 0
    }

    #[inline]
    pub fn can_read_hw() -> bool {
        read_reg(REG_LSR) & LSR_DATA_READY != 0
    }

    pub fn putc_raw(c: u8) {
        while !can_write() {}
        write_reg(REG_THR, c);
    }

    /// Size of the 16550A transmit FIFO, enabled in [`init`] via
    /// `FCR_ENABLE_FIFO`. Kconfig `UART_16550_TX_FIFO_DEPTH` (default 16).
    const TX_FIFO_DEPTH: usize = azos_limits::UART_16550_TX_FIFO_DEPTH;

    /// Write a whole slice, polling the line-status register once per FIFO
    /// load instead of once per byte.
    ///
    /// `LSR_THR_EMPTY` with the FIFO on means "the transmit FIFO can accept
    /// data", not "one byte fits" — so after a single successful poll it is
    /// safe to push up to [`TX_FIFO_DEPTH`] bytes. Doing it a byte at a time
    /// costs one MMIO read per byte for no reason, and MMIO is exactly what
    /// is expensive here: under QEMU TCG every access traps to the device
    /// model, and on real hardware the poll spins until the shift register
    /// drains at the line rate.
    ///
    /// Measured from ring 3 before this existed (`userspace/bench/latbench`):
    /// `write(fd, 64 bytes)` cost 241 us against a 2.3 us syscall floor —
    /// about 3.7 us per byte, all of it MMIO polling. At 115200 baud on real
    /// hardware the same line is ~5.6 ms, against reflex's 25 ms control
    /// period.
    ///
    /// This does not make console output asynchronous — a full FIFO still
    /// blocks the caller. Fixing that properly means a TX ring drained by the
    /// THR-empty interrupt, which trades away the guarantee that a panic
    /// message reaches the wire before the board resets.
    pub fn write_bytes(bytes: &[u8]) {
        let mut i = 0;
        while i < bytes.len() {
            while !can_write() {}
            let n = (bytes.len() - i).min(TX_FIFO_DEPTH);
            for &b in &bytes[i..i + n] {
                write_reg(REG_THR, b);
            }
            i += n;
        }
    }

    pub fn getc_raw() -> u8 {
        while !can_read_hw() {}
        read_reg(REG_RBR)
    }

    pub fn enable_irq() {
        IRQ_MODE.store(true, Ordering::Release);
        let ier = read_reg(REG_IER);
        write_reg(REG_IER, ier | IER_RX_AVAIL);
    }

    /// RX half of the interrupt. Returns whether it moved a byte. Only once
    /// [`enable_irq`] has switched readers to the ring: the same line now
    /// also carries the TX interrupt, and a polled console's bytes must stay
    /// in the FIFO for `getc_raw`.
    pub fn irq_handler() -> bool {
        if !IRQ_MODE.load(Ordering::Relaxed) {
            return false;
        }
        let mut any = false;
        while read_reg(REG_LSR) & LSR_DATA_READY != 0 {
            let c = read_reg(REG_RBR);
            any = true;
            if super::rx_intercept(c) {
                continue;
            }
            super::rx_ring_push(c);
        }
        any
    }

    /// One FIFO load from `src`, never waiting: THRE with the FIFOs on means
    /// the whole TX FIFO is empty, so up to [`TX_FIFO_DEPTH`] bytes fit;
    /// otherwise nothing is written. Returns how many bytes went.
    pub fn tx_fill(src: &[u8]) -> usize {
        if read_reg(REG_LSR) & LSR_THR_EMPTY == 0 {
            return 0;
        }
        let n = src.len().min(TX_FIFO_DEPTH);
        for &b in &src[..n] {
            write_reg(REG_THR, b);
        }
        n
    }

    /// Unmask/mask the TX-empty interrupt (ETBEI). With THRE already set,
    /// unmasking raises it at once (16550 behaviour, and QEMU's model).
    pub fn tx_irq_set(on: bool) {
        let ier = read_reg(REG_IER);
        write_reg(REG_IER, if on { ier | IER_THR_EMPTY } else { ier & !IER_THR_EMPTY });
    }

    /// Wait until the last byte has left the shift register (a reset right
    /// after would cut it on a real board).
    pub fn tx_wait_idle() {
        while read_reg(REG_LSR) & LSR_TEMT == 0 {}
    }

    /// Zero-sized [`super::Console`] adapter over the free functions above —
    /// same pattern as `VirtioNetQueue` in `virtio/net.rs`.
    pub struct Ns16550aConsole;

    impl super::Console for Ns16550aConsole {
        #[inline] fn write_bytes(&self, bytes: &[u8]) { super::tx_write_wait(bytes, false) }
    }
}

// ============================================================
// PL011 UART (aarch64 — QEMU `virt` machine)
// ============================================================
//
// The 16550 register model above has no aarch64 equivalent: QEMU's `virt`
// machine (and every real Arm SoC this tree might target later) wires a PL011
// at the platform UART base instead — a different register layout, not just
// a different address. Same public shape as `ns16550a` (`init`/`can_write`/
// `can_read_hw`/`putc_raw`/`write_bytes`/`getc_raw`/`enable_irq`/
// `irq_handler`) so the dispatch below (`use pl011 as hw` /
// `use ns16550a as hw`) stays a single, zero-cost `hw::` call site instead of
// a second copy of every function in "Public API".
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod pl011 {
    use azos_drvkit::Mmio;
    use super::*;

    // Register offsets (PrimeCell PL011 TRM, ARM DDI 0183).
    const REG_DR:    usize = 0x000; // Data register (RX/TX)
    const REG_FR:    usize = 0x018; // Flag register
    const REG_LCR_H: usize = 0x02C; // Line control
    const REG_CR:    usize = 0x030; // Control
    const REG_IMSC:  usize = 0x038; // Interrupt mask set/clear
    const REG_MIS:   usize = 0x040; // Masked interrupt status
    const REG_ICR:   usize = 0x044; // Interrupt clear

    // Flag register bits.
    const FR_RXFE: u32 = 1 << 4; // Receive FIFO empty
    const FR_TXFF: u32 = 1 << 5; // Transmit FIFO full — "one more byte fits"
                                  // is `!TXFF`, NOT the same test as the
                                  // 16550's THR-empty bit above: THRE means
                                  // "FIFO accepts data", TXFF alone means
                                  // "FIFO is full". `can_write` below is
                                  // deliberately `!TXFF`, and the FIFO-batch
                                  // write path uses TXFE (below), not TXFF,
                                  // for exactly that reason.
    const FR_TXFE: u32 = 1 << 7; // Transmit FIFO completely empty
    const FR_BUSY: u32 = 1 << 3; // Transmitting (FIFO or shift register)

    // Line control bits.
    const LCRH_FEN:     u32 = 1 << 4;      // Enable FIFOs
    const LCRH_WLEN_8:  u32 = 0b11 << 5;   // 8 data bits

    // Control register bits.
    const CR_UARTEN: u32 = 1 << 0;
    const CR_TXE:    u32 = 1 << 8;
    const CR_RXE:    u32 = 1 << 9;

    // Interrupt bits (same positions in IMSC/RIS/MIS/ICR).
    const INT_RX:  u32 = 1 << 4; // RXIM — receive FIFO
    const INT_RT:  u32 = 1 << 6; // RTIM — receive timeout (partial FIFO)
    const INT_TX:  u32 = 1 << 5; // TXIM — transmit FIFO at/below its level

    #[inline(always)]
    fn read_reg(reg: usize) -> u32 {
        super::console_regs().read32(reg)
    }

    #[inline(always)]
    fn write_reg(reg: usize, val: u32) {
        super::console_regs().write32(reg, val)
    }

    /// Baud-rate divisor (`IBRD`/`FBRD`) is deliberately left unprogrammed:
    /// QEMU's PL011 model isn't timing-accurate and works at its power-on
    /// default regardless, and this tree has no confirmed input-clock
    /// frequency for a real PL011 instance to compute a divisor from —
    /// inventing one would be exactly the kind of unverified register value
    /// this project refuses to guess (see `platform::hw`'s `WDT_CLK_HZ`
    /// caveat for the same discipline applied to a different register).
    pub fn init() {
        write_reg(REG_CR, 0); // Disable while configuring.
        write_reg(REG_IMSC, 0); // All interrupts masked.
        write_reg(REG_ICR, 0x7FF); // Clear anything latched.
        write_reg(REG_LCR_H, LCRH_WLEN_8 | LCRH_FEN); // 8N1, FIFOs on.
        write_reg(REG_CR, CR_UARTEN | CR_TXE | CR_RXE);
    }

    #[inline]
    pub fn can_write() -> bool {
        read_reg(REG_FR) & FR_TXFF == 0
    }

    #[inline]
    pub fn can_read_hw() -> bool {
        read_reg(REG_FR) & FR_RXFE == 0
    }

    pub fn putc_raw(c: u8) {
        while !can_write() {}
        write_reg(REG_DR, c as u32);
    }

    /// Same FIFO depth (16 bytes) and same "poll once, push a batch"
    /// strategy as `ns16550a::write_bytes` — but gated on `FR_TXFE`
    /// (FIFO *completely* empty), not `FR_TXFF` (FIFO *not full*): "not
    /// full" only promises room for one more byte, and treating it as
    /// license to push sixteen would drop the tail of every line longer
    /// than however many slots were actually free.
    const TX_FIFO_DEPTH: usize = 16;

    pub fn write_bytes(bytes: &[u8]) {
        let mut i = 0;
        while i < bytes.len() {
            while read_reg(REG_FR) & FR_TXFE == 0 {}
            let n = (bytes.len() - i).min(TX_FIFO_DEPTH);
            for &b in &bytes[i..i + n] {
                write_reg(REG_DR, b as u32);
            }
            i += n;
        }
    }

    pub fn getc_raw() -> u8 {
        while !can_read_hw() {}
        read_reg(REG_DR) as u8
    }

    pub fn enable_irq() {
        IRQ_MODE.store(true, Ordering::Release);
        let imsc = read_reg(REG_IMSC);
        write_reg(REG_IMSC, imsc | INT_RX | INT_RT);
    }

    /// RX half of the interrupt. Returns whether RX had work: RX/RX-timeout
    /// status pending, or a byte moved (a TX interrupt that finds bytes in
    /// the RX FIFO drains them, and the parked reader must still be woken).
    /// Only once [`enable_irq`] switched readers to the ring: under
    /// `pl011-rx-irq-canary` the line carries TX interrupts only and the
    /// polled console's bytes must stay in the FIFO.
    pub fn irq_handler() -> bool {
        if !IRQ_MODE.load(Ordering::Relaxed) {
            return false;
        }
        let mut any = read_reg(REG_MIS) & (INT_RX | INT_RT) != 0;
        while read_reg(REG_FR) & FR_RXFE == 0 {
            let c = read_reg(REG_DR) as u8;
            any = true;
            if super::rx_intercept(c) {
                continue;
            }
            super::rx_ring_push(c);
        }
        // Clear whatever RX-side status is latched (RXIM + the receive
        // timeout that fires for a partial, below-trigger-level FIFO) —
        // matches what was actually drained above.
        write_reg(REG_ICR, INT_RX | INT_RT);
        any
    }

    /// Up to [`TX_FIFO_DEPTH`] bytes from `src`, one `!TXFF` test per byte
    /// ("one more fits"), never waiting. Returns how many bytes went.
    pub fn tx_fill(src: &[u8]) -> usize {
        let mut n = 0;
        while n < src.len() && n < TX_FIFO_DEPTH && read_reg(REG_FR) & FR_TXFF == 0 {
            write_reg(REG_DR, src[n] as u32);
            n += 1;
        }
        n
    }

    /// Unmask/mask the TX interrupt. The caller primes the FIFO first
    /// ([`super::TxRing::kick`]): a PL011 raises TXRIS when its FIFO level
    /// passes the trigger level, so an interrupt is only owed once data
    /// went in. TXIC is never written: QEMU's model sets TX after every
    /// `DR` write and the next refill depends on it.
    pub fn tx_irq_set(on: bool) {
        let imsc = read_reg(REG_IMSC);
        write_reg(REG_IMSC, if on { imsc | INT_TX } else { imsc & !INT_TX });
    }

    /// Wait until the last byte has left the shift register.
    pub fn tx_wait_idle() {
        while read_reg(REG_FR) & FR_BUSY != 0 {}
    }

}

/// The BCM2835 auxiliary ("mini") UART (`brcm,bcm2835-aux-uart`): the
/// Raspberry Pi 3's console on GPIO 14/15, the one its firmware names in
/// `stdout-path` (the PL011 drives the Bluetooth chip there). A 16550-shaped
/// register file on a 4-byte stride with 32-bit accesses (BCM2835 ARM
/// Peripherals §2.2; Linux drives it with 8250_bcm2835aux, `reg-shift = 2`),
/// an 8-byte FIFO each way and the 16550's IER/LSR bit positions.
///
/// The block's enable bit (`AUX_ENABLES`, in the parent `brcm,bcm2835-aux`
/// node) and the baud divisor are the firmware's: it sets both when it hands
/// the board over with this UART as the console (`enable_uart=1`), as it
/// leaves the PL011's divisor, which this driver does not program either.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod bcm2835_aux {
    use azos_drvkit::Mmio;
    use super::*;

    const REG_IO:   usize = 0x00; // data (RX/TX)
    const REG_IER:  usize = 0x04; // interrupt enable
    const REG_IIR:  usize = 0x08; // interrupt identify / FIFO clear
    const REG_LCR:  usize = 0x0C; // line control
    const REG_MCR:  usize = 0x10; // modem control
    const REG_LSR:  usize = 0x14; // line status
    const REG_CNTL: usize = 0x20; // extra control: RX/TX enable

    const IER_RX: u32 = 1 << 0;
    const IER_TX: u32 = 1 << 1;
    const IIR_CLEAR_FIFOS: u32 = 0b11 << 1;
    const LCR_8BIT: u32 = 0b11;
    const CNTL_RX_TX: u32 = 0b11;
    const LSR_DR: u32 = 1 << 0;   // a byte waits in the RX FIFO
    const LSR_TXE: u32 = 1 << 5;  // the TX FIFO takes at least one more byte
    const LSR_IDLE: u32 = 1 << 6; // TX FIFO empty and the shifter idle

    /// TX FIFO depth.
    const TX_FIFO_DEPTH: usize = 8;

    #[inline(always)]
    fn read_reg(reg: usize) -> u32 {
        super::console_regs().read32(reg)
    }

    #[inline(always)]
    fn write_reg(reg: usize, val: u32) {
        super::console_regs().write32(reg, val)
    }

    pub fn init() {
        write_reg(REG_CNTL, 0);
        write_reg(REG_IER, 0);
        write_reg(REG_LCR, LCR_8BIT);
        write_reg(REG_MCR, 0);
        write_reg(REG_IIR, IIR_CLEAR_FIFOS);
        write_reg(REG_CNTL, CNTL_RX_TX);
    }

    #[inline]
    pub fn can_write() -> bool {
        read_reg(REG_LSR) & LSR_TXE != 0
    }

    #[inline]
    pub fn can_read_hw() -> bool {
        read_reg(REG_LSR) & LSR_DR != 0
    }

    pub fn putc_raw(c: u8) {
        while !can_write() {}
        write_reg(REG_IO, c as u32);
    }

    /// One `LSR_TXE` test per byte: the register says "one more fits", not
    /// how many, so there is no batch of eight.
    pub fn write_bytes(bytes: &[u8]) {
        for &b in bytes {
            putc_raw(b);
        }
    }

    pub fn getc_raw() -> u8 {
        while !can_read_hw() {}
        read_reg(REG_IO) as u8
    }

    pub fn enable_irq() {
        IRQ_MODE.store(true, Ordering::Release);
        write_reg(REG_IER, read_reg(REG_IER) | IER_RX);
    }

    /// RX half of the interrupt: drain the FIFO into the ring. The RX
    /// interrupt is level and clears as the FIFO empties.
    pub fn irq_handler() -> bool {
        if !IRQ_MODE.load(Ordering::Relaxed) {
            return false;
        }
        let mut any = false;
        while read_reg(REG_LSR) & LSR_DR != 0 {
            let c = read_reg(REG_IO) as u8;
            any = true;
            if super::rx_intercept(c) {
                continue;
            }
            super::rx_ring_push(c);
        }
        any
    }

    /// Up to [`TX_FIFO_DEPTH`] bytes from `src`, never waiting.
    pub fn tx_fill(src: &[u8]) -> usize {
        let mut n = 0;
        while n < src.len() && n < TX_FIFO_DEPTH && read_reg(REG_LSR) & LSR_TXE != 0 {
            write_reg(REG_IO, src[n] as u32);
            n += 1;
        }
        n
    }

    /// Unmask/mask the TX-empty interrupt.
    pub fn tx_irq_set(on: bool) {
        let ier = read_reg(REG_IER);
        write_reg(REG_IER, if on { ier | IER_TX } else { ier & !IER_TX });
    }

    /// Wait until the last byte has left the shift register.
    pub fn tx_wait_idle() {
        while read_reg(REG_LSR) & LSR_IDLE == 0 {}
    }
}

/// The aarch64 console UART: a PL011 at QEMU `virt`'s fixed address until the
/// boot reads the device tree, then whichever UART its `stdout-path` names
/// ([`select_console`]). One relaxed load picks the back end on each call.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod arm_uart {
    use super::{bcm2835_aux as aux, pl011};

    #[inline(always)]
    fn aux() -> bool {
        super::CONSOLE_KIND.load(core::sync::atomic::Ordering::Relaxed) == super::ConsoleUart::Bcm2835Aux as u8
    }

    pub fn init() { if aux() { aux::init() } else { pl011::init() } }
    #[inline] pub fn can_write() -> bool { if aux() { aux::can_write() } else { pl011::can_write() } }
    #[inline] pub fn can_read_hw() -> bool { if aux() { aux::can_read_hw() } else { pl011::can_read_hw() } }
    pub fn putc_raw(c: u8) { if aux() { aux::putc_raw(c) } else { pl011::putc_raw(c) } }
    pub fn write_bytes(bytes: &[u8]) { if aux() { aux::write_bytes(bytes) } else { pl011::write_bytes(bytes) } }
    pub fn getc_raw() -> u8 { if aux() { aux::getc_raw() } else { pl011::getc_raw() } }
    pub fn enable_irq() { if aux() { aux::enable_irq() } else { pl011::enable_irq() } }
    pub fn irq_handler() -> bool { if aux() { aux::irq_handler() } else { pl011::irq_handler() } }
    pub fn tx_fill(src: &[u8]) -> usize { if aux() { aux::tx_fill(src) } else { pl011::tx_fill(src) } }
    pub fn tx_irq_set(on: bool) { if aux() { aux::tx_irq_set(on) } else { pl011::tx_irq_set(on) } }
    pub fn tx_wait_idle() { if aux() { aux::tx_wait_idle() } else { pl011::tx_wait_idle() } }

    /// Zero-sized [`super::Console`] adapter over the free functions above —
    /// same pattern as `Ns16550aConsole`.
    pub struct ArmConsole;

    impl super::Console for ArmConsole {
        #[inline] fn write_bytes(&self, bytes: &[u8]) { super::tx_write_wait(bytes, false) }
    }
}

/// Which UART register file the aarch64 console is ([`select_console`]).
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ConsoleUart {
    /// ARM PrimeCell PL011 (`arm,pl011`): QEMU `virt`, and the Raspberry Pi's
    /// UART0.
    Pl011 = 0,
    /// The BCM2835 mini UART (`brcm,bcm2835-aux-uart`).
    Bcm2835Aux = 1,
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static CONSOLE_BASE: AtomicUsize = AtomicUsize::new(UART_BASE);
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static CONSOLE_KIND: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(ConsoleUart::Pl011 as u8);

/// Make the UART at `base` (a physical address, identity-mapped as Device by
/// the boot) of kind `kind` the console. Boot CPU only, before [`init`]: the
/// device tree's `stdout-path` decides (`entry::aarch64::boot_hooks::
/// pre_console`); without one the console stays the PL011 at
/// `platform::hw::UART_BASE`.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn select_console(base: usize, kind: ConsoleUart) {
    CONSOLE_BASE.store(base, Ordering::Relaxed);
    CONSOLE_KIND.store(kind as u8, Ordering::Relaxed);
}

/// The console UART's register window (its physical address): what the boot
/// maps as a device window. aarch64: the UART [`select_console`] chose.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline(always)]
pub fn mmio_base() -> usize {
    CONSOLE_BASE.load(Ordering::Relaxed)
}
/// The console UART's registers.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline(always)]
fn console_regs() -> azos_drvkit::Window {
    // SAFETY: the boot maps [`mmio_base`] as a device window, and the console
    // modules touch only their UART's registers in it.
    unsafe { azos_drvkit::Window::new(mmio_base()) }
}
/// The console UART's register window: the one [`select_console`] chose.
#[cfg(target_arch = "riscv64")]
#[inline(always)]
pub fn mmio_base() -> usize {
    if NO_CONSOLE.load(Ordering::Relaxed) {
        return 0;
    }
    ns16550a::PORT.load(Ordering::Relaxed) & !(ns16550a::SHIFT | ns16550a::WIDE)
}

/// No console: a tree that names none this kernel drives, on a machine
/// whose RAM covers QEMU virt's UART window, where the default would store
/// into memory. The registers become a word of the kernel's own whose line
/// status always reads "transmitter empty, no data": output is dropped,
/// nothing is read, no device window is mapped ([`mmio_base`] is 0).
#[cfg(target_arch = "riscv64")]
pub fn select_no_console() {
    use ns16550a::{DW, PORT, SINK};
    PORT.store(core::ptr::addr_of!(SINK) as usize, Ordering::Relaxed);
    DW.store(false, Ordering::Relaxed);
    NO_CONSOLE.store(true, Ordering::Relaxed);
}

#[cfg(target_arch = "riscv64")]
static NO_CONSOLE: AtomicBool = AtomicBool::new(false);

/// Make the 16550 at `base` (a physical address the boot maps as a device
/// window) the console: register `n` at `base + (n << reg_shift)`, accessed
/// 32 bits wide when `wide`, with the DesignWare LCR retry when `dw`, and its
/// interrupt `irq` (0: the node names none the boot reads, and line 10 stays).
/// Boot CPU only, before [`init`]; without a call the
/// console stays QEMU virt's UART at `platform::hw::UART_BASE`, line 10. A
/// window that is not 8-aligned, or a stride past 3, is not taken.
#[cfg(target_arch = "riscv64")]
pub fn select_console(base: usize, reg_shift: u8, wide: bool, dw: bool, irq: u32) -> bool {
    use ns16550a::{DW, PORT, SHIFT, WIDE};
    if base & (SHIFT | WIDE) != 0 || reg_shift as usize > SHIFT {
        return false;
    }
    PORT.store(base | reg_shift as usize | if wide { WIDE } else { 0 }, Ordering::Relaxed);
    DW.store(dw, Ordering::Relaxed);
    if irq != 0 {
        CONSOLE_IRQ.store(irq, Ordering::Relaxed);
    }
    true
}
/// COM1's port number: x86_64's console is port I/O, never mapped
/// (`ArchEntry::CONSOLE_MMIO` is false there).
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[inline(always)]
pub fn mmio_base() -> usize {
    azos_drv_base::platform::hw::UART_BASE
}

// ============================================================
// x86_64: the PC's COM1 is a 16550 too, but behind PORT I/O (0x3F8,
// `in`/`out` through `azos_arch::cpu::outb`/`inb`), not MMIO, with its IRQ on
// IOAPIC GSI 4 (ISA IRQ 4 or its MADT override).
// ============================================================

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
mod com16550_pio {
    //! COM1: polled for the boot banner and the panic path; once the boot
    //! hook has routed the line, RX by interrupt (`enable_irq`) and TX from
    //! the console's ring by the THR-empty interrupt (`enable_tx_irq`), one
    //! FIFO load per interrupt, as the MMIO 16550.
    const COM1: u16 = 0x3F8;
    /// The 16550's eight registers, `COM1..COM1 + 8`.
    const REGS: u16 = 8;
    const REG_THR: u16 = 0;
    const REG_IER: u16 = 1;
    const REG_FCR: u16 = 2;
    const REG_LCR: u16 = 3;
    const REG_MCR: u16 = 4;
    const REG_LSR: u16 = 5;
    const LSR_DR: u8 = 0x01;
    const LSR_THRE: u8 = 0x20;
    const LSR_TEMT: u8 = 0x40;
    const IER_RX_AVAIL: u8 = 0x01;
    const IER_THR_EMPTY: u8 = 0x02;
    /// The 16550A transmit FIFO (`init` turns it on): THRE with the FIFOs on
    /// means all of it is free. Kconfig `UART_16550_TX_FIFO_DEPTH`.
    const TX_FIFO_DEPTH: usize = azos_limits::UART_16550_TX_FIFO_DEPTH;

    #[inline(always)]
    fn outb(reg: u16, v: u8) { azos_arch::cpu::outb(COM1 + reg, v) }
    #[inline(always)]
    fn inb(reg: u16) -> u8 { azos_arch::cpu::inb(COM1 + reg) }

    /// 115200 8N1, FIFOs on, interrupts off (polled). The registers are
    /// the kernel's from here: no ring-3 grant may open them.
    pub fn init() {
        azos_arch::ioport::reserve(COM1, COM1 + REGS - 1);
        outb(REG_IER, 0x00);
        outb(REG_LCR, 0x80);
        outb(REG_THR, 0x01);
        outb(REG_IER, 0x00);
        outb(REG_LCR, 0x03);
        outb(REG_FCR, 0xC7);
        outb(REG_MCR, 0x0B);
    }
    pub fn can_write() -> bool { inb(REG_LSR) & LSR_THRE != 0 }
    pub fn can_read_hw() -> bool { inb(REG_LSR) & LSR_DR != 0 }
    pub fn putc_raw(c: u8) {
        while !can_write() {
            core::hint::spin_loop();
        }
        outb(REG_THR, c);
    }
    /// The synchronous path (boot before the ring, panic, halt, reset): one
    /// LSR read per FIFO load, not per byte. Each port access is a VM exit
    /// under a hypervisor, and on hardware the wait is the line rate.
    pub fn write_bytes(bytes: &[u8]) {
        for chunk in bytes.chunks(TX_FIFO_DEPTH) {
            while !can_write() {
                core::hint::spin_loop();
            }
            for &b in chunk {
                outb(REG_THR, b);
            }
        }
    }
    pub fn getc_raw() -> u8 { inb(REG_THR) }
    /// RX interrupts on (IER bit 0); MCR OUT2 (set by `init`) gates the
    /// line to the PIC/IOAPIC on a PC. The IOAPIC route is the boot hook's.
    pub fn enable_irq() {
        super::IRQ_MODE.store(true, super::Ordering::Release);
        outb(REG_IER, inb(REG_IER) | IER_RX_AVAIL);
    }
    /// Drain the RX FIFO into the shared ring (the 16550 MMIO back end's
    /// loop, over port I/O). True if a byte arrived.
    pub fn irq_handler() -> bool {
        if !super::IRQ_MODE.load(super::Ordering::Relaxed) {
            return false;
        }
        let mut any = false;
        while inb(REG_LSR) & LSR_DR != 0 {
            let c = inb(REG_THR);
            any = true;
            if super::rx_intercept(c) {
                continue;
            }
            super::rx_ring_push(c);
        }
        any
    }
    /// Writes into free FIFO room only (THRE: the whole FIFO is empty).
    pub fn tx_fill(src: &[u8]) -> usize {
        if !can_write() {
            return 0;
        }
        let n = src.len().min(TX_FIFO_DEPTH);
        for &b in &src[..n] {
            outb(REG_THR, b);
        }
        n
    }
    /// Unmask/mask the THR-empty interrupt (IER bit 1, ETBEI). With THRE
    /// already set, unmasking raises it at once (16550, and QEMU's model).
    /// Called under the UART lock.
    pub fn tx_irq_set(on: bool) {
        let ier = inb(REG_IER);
        outb(REG_IER, if on { ier | IER_THR_EMPTY } else { ier & !IER_THR_EMPTY });
    }
    /// End of the COM1 interrupt, UART lock held. ISA IRQ 4 is EDGE-triggered
    /// at the IOAPIC, and one 16550 output carries RX and THR-empty: if a
    /// cause is still pending here (a byte arrived after the RX drain while
    /// THR-empty held the line up, or the reverse), the line never dropped
    /// since the edge that was taken and no new one will come — the console
    /// would go deaf and its TX ring would stall. Masking every cause and
    /// restoring them makes the 16550 drop the output and raise it again for
    /// whatever is still pending: a fresh edge, taken after the EOI. Nothing
    /// pending: no write. (A level-triggered PLIC/GIC line needs none of this.)
    pub fn irq_rearm() {
        let ier = inb(REG_IER);
        let lsr = inb(REG_LSR);
        let rx = ier & IER_RX_AVAIL != 0 && lsr & LSR_DR != 0;
        let tx = ier & IER_THR_EMPTY != 0 && lsr & LSR_THRE != 0;
        if rx || tx {
            outb(REG_IER, 0);
            outb(REG_IER, ier);
        }
    }
    pub fn tx_wait_idle() {
        while inb(REG_LSR) & LSR_TEMT == 0 {
            core::hint::spin_loop();
        }
    }

    /// The x86 console: same driver shape as the MMIO 16550.
    pub struct Com16550Console;
    impl super::Console for Com16550Console {
        #[inline] fn write_bytes(&self, bytes: &[u8]) { super::tx_write_wait(bytes, false) }
    }
}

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
static CONSOLE_IRQ: AtomicU32 = AtomicU32::new(10);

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
pub fn kernel_print(args: fmt::Arguments<'_>, newline: bool) {
    print_line(args, newline, None);
}

/// [`kernel_print`] for a log line (`kerr!` .. `kdebug!`, `kprintln!`): the
/// same bytes on the console, and one structured record
/// ([`klog`](crate::klog)) of `level` from `module`, the Rust module the macro
/// was written in. The record is the formatted line without its newline; a
/// line with no newline at all (`kprint!`) is a fragment, flagged so.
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
fn rt_console_caller() -> u8 {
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
static STRANDED: AtomicBool = AtomicBool::new(false);

#[inline]
fn publish(st: &crate::console_defer::ConsoleDefer<DEFER_BYTES>) {
    STRANDED.store(st.stranded(), Ordering::Relaxed);
}

/// Whether a console residual is stranded (one relaxed load): an idle hart
/// must then not sleep to its ceiling (`timebase::set_next_tick_tickless`).
#[inline]
pub fn console_stranded() -> bool {
    STRANDED.load(Ordering::Relaxed)
}

/// Idle loop, every pass (task context, no lock held): drain a residual that
/// a budget-limited release left with no later writer to carry it — on a
/// quiet system it would otherwise wait for the next print. One relaxed load
/// when nothing is stranded.
#[inline]
pub fn console_idle_drain() {
    let stranded = STRANDED.load(Ordering::Relaxed);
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
static BYPASS: AtomicBool = AtomicBool::new(false);

/// # Safety
/// The caller holds the UART lock (an [`acquire`] or [`try_acquire`] guard)
/// and does not keep the reference past it.
#[inline]
unsafe fn defer_state() -> &'static mut crate::console_defer::ConsoleDefer<DEFER_BYTES> {
    unsafe { &mut *DEFER.0.get() }
}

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
