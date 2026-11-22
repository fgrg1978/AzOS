// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("uart: no console UART for this ISA");

// NS16550A on riscv64: QEMU virt, the VisionFive 2, and the K1.

#[cfg(target_arch = "riscv64")]
pub(super) mod ns16550a {
    use azos_drvkit::Mmio;
    use super::*;

    /// Baud-rate divisor `init` programs (Kconfig `UART_CONSOLE_DIVISOR`).
    /// 0 leaves the firmware's line settings alone.
    const UART_DIVISOR: u8 = azos_limits::UART_CONSOLE_DIVISOR as u8;

    /// The console window and register model ([`super::select_console`]),
    /// packed so a register access is one load. The window is 8-aligned.
    /// `reg-shift` is in bits 0-1 and the 32-bit access flag is bit 2.
    pub(super) static PORT: AtomicUsize = AtomicUsize::new(UART_BASE);
    pub(super) const SHIFT: usize = 0b011;
    pub(super) const WIDE: usize = 0b100;
    /// DesignWare LCR retry (`snps,dw-apb-uart`). Read only when writing LCR.
    pub(super) static DW: AtomicBool = AtomicBool::new(false);

    /// [`super::select_no_console`]'s stand-in registers, byte-addressed. Line
    /// status (register 5) reads "transmitter empty, no data". Writes land in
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

    /// Address of register `reg`, and whether that register wants 32-bit accesses.
    #[inline(always)]
    fn reg_addr(reg: usize) -> (usize, bool) {
        let p = PORT.load(Ordering::Relaxed);
        ((p & !(SHIFT | WIDE)).wrapping_add(reg << (p & SHIFT)), p & WIDE != 0)
    }

    const REG_THR: usize = 0;
    const REG_RBR: usize = 0;
    const REG_IER: usize = 1;
    const REG_FCR: usize = 2;
    const REG_LCR: usize = 3;
    const REG_MCR: usize = 4;
    const REG_LSR: usize = 5;

    const LSR_DATA_READY: u8 = 1 << 0;
    const LSR_THR_EMPTY: u8 = 1 << 5;
    /// FIFO and shift register both drained.
    const LSR_TEMT: u8 = 1 << 6;

    const LCR_8BITS: u8 = 0x03;
    const LCR_DLAB: u8 = 1 << 7;

    const FCR_ENABLE_FIFO: u8 = 0x01;
    const FCR_CLEAR_RX: u8 = 0x02;
    const FCR_CLEAR_TX: u8 = 0x04;

    const IER_RX_AVAIL: u8 = 1 << 0;
    /// ETBEI. Interrupt while the transmit holding register is empty. With
    /// FIFOs on, that register is the TX FIFO.
    const IER_THR_EMPTY: u8 = 1 << 1;

    // QEMU's `hw/char/serial.c` 16550 is byte-addressed (`reg-shift = 0`,
    // 8-bit accesses). The JH7110 DesignWare UART and the K1 xscale UART put
    // register N at `base + N*4` and need 32-bit accesses (`reg-shift = 2`,
    // `reg-io-width = 4`). A byte read there polls the wrong register. The
    // low byte carries the 16550 register.
    /// Register `reg` as a window of its own, and whether it takes 32-bit accesses.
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

    // A real DesignWare APB UART, unlike QEMU's generic 16550, silently
    // drops a write to LCR while the core is mid-transaction. No fault, and
    // the register keeps its old value. U-Boot can still be shifting a frame
    // out of this same UART when it jumps here. DW8250 erratum, not specific
    // to the JH7110. Same sequence as Linux `dw8250_check_lcr` /
    // `dw8250_idle_enter` (`drivers/tty/serial/8250/8250_dw.c`,
    // `8250_dwlib.h`): write LCR, read it back (the stick-parity bit is
    // masked off, it is irrelevant here), and if the write did not take,
    // clear the FIFOs and poll the DesignWare UART Status Register busy bit
    // before retrying the write once. `DW_UART_USR` is register index `0x1f`
    // (byte offset `0x7C` at `reg-shift = 2`). `DW_UART_USR_BUSY` is bit 0.
    const REG_USR: usize = 0x1f;
    const USR_BUSY: u8 = 1 << 0;
    const LCR_SPAR: u8 = 1 << 5;

    fn set_lcr(value: u8) {
        write_reg(REG_LCR, value);
        if !DW.load(Ordering::Relaxed) || (read_reg(REG_LCR) & !LCR_SPAR) == (value & !LCR_SPAR) {
            return; // the write took, which is the common case
        }
        // The write was dropped. The core was busy. Linux `dw8250_idle_enter`
        // clears the FIFOs and polls USR, four tries, which its comment calls
        // enough. Then the LCR write is retried once.
        let mut retries: u8 = 4;
        loop {
            write_reg(REG_FCR, FCR_ENABLE_FIFO | FCR_CLEAR_RX | FCR_CLEAR_TX);
            if read_reg(REG_USR) & USR_BUSY == 0 {
                break;
            }
            retries -= 1;
            if retries == 0 {
                break; // Linux's write_err path gives up the same way, with no error out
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

    /// 16550A transmit FIFO, turned on in [`init`] by `FCR_ENABLE_FIFO`.
    /// Kconfig `UART_16550_TX_FIFO_DEPTH` (default 16).
    const TX_FIFO_DEPTH: usize = azos_limits::UART_16550_TX_FIFO_DEPTH;

    /// Write a whole slice, polling the line-status register once per FIFO
    /// load instead of once per byte.
    ///
    /// `LSR_THR_EMPTY` with the FIFO on means the transmit FIFO can accept
    /// data, not that one byte fits. After one successful poll it is safe to
    /// push up to [`TX_FIFO_DEPTH`] bytes. A byte loop costs one MMIO read
    /// per byte. Under QEMU TCG every access traps to the device model, and
    /// on hardware the poll spins until the shift register drains at the
    /// line rate.
    ///
    /// `userspace/bench/latbench` measured `write(fd, 64 bytes)` at 241 us
    /// against a 2.3 us syscall floor, about 3.7 us per byte, all of it MMIO
    /// polling. At 115200 baud the same line is about 5.6 ms, against
    /// reflex's 25 ms control period.
    ///
    /// A full FIFO still blocks the caller. A TX ring drained by the
    /// THR-empty interrupt is what removes that wait, and it gives up the
    /// guarantee that a panic message reaches the wire before the board resets.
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

    /// RX half of the interrupt. True when it moved a byte. Only after
    /// [`enable_irq`] has switched readers to the ring. The same line also
    /// carries the TX interrupt, and a polled console's bytes have to stay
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

    /// One FIFO load from `src`, never waiting. THRE with the FIFOs on means
    /// the whole TX FIFO is empty, so up to [`TX_FIFO_DEPTH`] bytes fit.
    /// Otherwise nothing is written. Returns how many bytes went.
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

    /// Unmask or mask the TX-empty interrupt (ETBEI). With THRE already set,
    /// unmasking raises it at once. That is 16550 behaviour, and QEMU's model.
    pub fn tx_irq_set(on: bool) {
        let ier = read_reg(REG_IER);
        write_reg(REG_IER, if on { ier | IER_THR_EMPTY } else { ier & !IER_THR_EMPTY });
    }

    /// Wait until the last byte has left the shift register. A reset before
    /// that cuts the byte on a real board.
    pub fn tx_wait_idle() {
        while read_reg(REG_LSR) & LSR_TEMT == 0 {}
    }

    /// Zero-sized [`super::Console`] over the free functions above. Same
    /// shape as `VirtioNetQueue` in `virtio/net.rs`.
    pub struct Ns16550aConsole;

    impl super::Console for Ns16550aConsole {
        #[inline] fn write_bytes(&self, bytes: &[u8]) { super::tx_write_wait(bytes, false) }
    }
}

// PL011, the aarch64 console UART. QEMU `virt` wires one at the platform
// UART base, and so does every real Arm SoC this tree targets. Different
// register layout from the 16550, not just a different address. Same public
// shape as `ns16550a` (`init`, `can_write`, `can_read_hw`, `putc_raw`,
// `write_bytes`, `getc_raw`, `enable_irq`, `irq_handler`) so `hw::` stays
// one direct call per target.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) mod pl011 {
    use azos_drvkit::Mmio;
    use super::*;

    // Register offsets (PrimeCell PL011 TRM, ARM DDI 0183).
    const REG_DR:    usize = 0x000; // data (RX/TX)
    const REG_FR:    usize = 0x018; // flags
    const REG_LCR_H: usize = 0x02C; // line control
    const REG_CR:    usize = 0x030; // control
    const REG_IMSC:  usize = 0x038; // interrupt mask
    const REG_MIS:   usize = 0x040; // masked interrupt status
    const REG_ICR:   usize = 0x044; // interrupt clear

    // Flag register bits.
    const FR_RXFE: u32 = 1 << 4; // receive FIFO empty
    // Transmit FIFO full. "One more byte fits" is `!TXFF`. That is not the
    // 16550 THR-empty test. THRE means the FIFO accepts a burst. TXFF means
    // the FIFO is full. `can_write` is `!TXFF` on purpose, and the batch
    // write uses TXFE below, not TXFF.
    const FR_TXFF: u32 = 1 << 5;
    const FR_TXFE: u32 = 1 << 7; // transmit FIFO completely empty
    const FR_BUSY: u32 = 1 << 3; // FIFO or shift register still sending

    // Line control.
    const LCRH_FEN:     u32 = 1 << 4;      // FIFOs on
    const LCRH_WLEN_8:  u32 = 0b11 << 5;   // 8 data bits

    // Control.
    const CR_UARTEN: u32 = 1 << 0;
    const CR_TXE:    u32 = 1 << 8;
    const CR_RXE:    u32 = 1 << 9;

    // Same bit positions in IMSC, RIS, MIS and ICR.
    const INT_RX:  u32 = 1 << 4; // RXIM, receive FIFO
    const INT_RT:  u32 = 1 << 6; // RTIM, receive timeout on a partial FIFO
    const INT_TX:  u32 = 1 << 5; // TXIM, transmit FIFO at or below its level

    #[inline(always)]
    fn read_reg(reg: usize) -> u32 {
        super::console_regs().read32(reg)
    }

    #[inline(always)]
    fn write_reg(reg: usize, val: u32) {
        super::console_regs().write32(reg, val)
    }

    /// The baud divisor (`IBRD` / `FBRD`) is left unprogrammed. QEMU's PL011
    /// is not timing-accurate and runs at its power-on default anyway, and
    /// this tree has no confirmed input-clock frequency for a real PL011 to
    /// compute a divisor from. Inventing one would be an unverified register
    /// value. `platform::hw`'s `WDT_CLK_HZ` is the same refusal on another
    /// register.
    pub fn init() {
        write_reg(REG_CR, 0); // off while the line control is programmed
        write_reg(REG_IMSC, 0); // every interrupt masked
        write_reg(REG_ICR, 0x7FF); // clear anything latched
        write_reg(REG_LCR_H, LCRH_WLEN_8 | LCRH_FEN); // 8N1, FIFOs on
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

    /// Same 16-byte FIFO and the same poll-once batch as
    /// `ns16550a::write_bytes`, but gated on `FR_TXFE` (FIFO completely
    /// empty), not `FR_TXFF` (FIFO not full). "Not full" only promises room
    /// for one more byte. Pushing sixteen on that test would drop the tail
    /// of every line longer than the slots that were actually free.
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
        // ICR drops the latches for the sources just drained: RX, and the
        // receive timeout that fires when the FIFO sits below its trigger.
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
pub(super) mod bcm2835_aux {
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
pub(super) mod arm_uart {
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

    /// Zero-sized [`super::Console`] over the free functions above, the same
    /// shape as `Ns16550aConsole`.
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

// x86_64: COM1 is a 16550 behind port I/O at 0x3F8 (`in`/`out` through
// `azos_arch::cpu::outb`/`inb`), not MMIO. Its IRQ is IOAPIC GSI 4
// (ISA IRQ 4, or that line's MADT override).

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(super) mod com16550_pio {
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
    /// End of the COM1 interrupt, UART lock held. ISA IRQ 4 is edge-triggered
    /// at the IOAPIC, and one 16550 output carries both RX and THR-empty. If
    /// a cause is still pending (a byte arrived after the RX drain while
    /// THR-empty held the line up, or the reverse), the line never fell after
    /// the edge that was taken, so no new edge will come. The console would
    /// go deaf and its TX ring would stall. Masking every cause and restoring
    /// them makes the 16550 drop the output and raise it again for whatever
    /// is still pending: a fresh edge, taken after the EOI. Nothing pending
    /// means no write. A level-triggered PLIC or GIC line does not need this.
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
