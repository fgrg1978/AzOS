// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("uart: no console UART for this ISA");

#[cfg(target_arch = "riscv64")]
pub(super) mod ns16550a {
    use azos_drvkit::Mmio;
    use super::*;

    /// 0 leaves the firmware's line settings alone.
    const UART_DIVISOR: u8 = azos_limits::UART_CONSOLE_DIVISOR as u8;

    /// `reg-shift` in bits 0-1, the 32-bit access flag in bit 2. The window is 8-aligned.
    pub(super) static PORT: AtomicUsize = AtomicUsize::new(UART_BASE);
    pub(super) const SHIFT: usize = 0b011;
    pub(super) const WIDE: usize = 0b100;
    /// DesignWare LCR retry (`snps,dw-apb-uart`). Read only when writing LCR.
    pub(super) static DW: AtomicBool = AtomicBool::new(false);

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

    azos_common::ro_hook! {
        /// Bytes go here instead of a device ([`super::select_firmware_console`]). The registers are [`SINK`] then: always ready to send, never anything to read.
        pub(super) static FIRMWARE: fn(u8);
    }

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
    const LSR_TEMT: u8 = 1 << 6;

    const LCR_8BITS: u8 = 0x03;
    const LCR_DLAB: u8 = 1 << 7;

    const FCR_ENABLE_FIFO: u8 = 0x01;
    const FCR_CLEAR_RX: u8 = 0x02;
    const FCR_CLEAR_TX: u8 = 0x04;

    const IER_RX_AVAIL: u8 = 1 << 0;
    const IER_THR_EMPTY: u8 = 1 << 1;

    // JH7110 and the K1 put register N at `base + N*4` and want 32-bit accesses. A byte read polls the wrong register.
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

    // A DesignWare UART drops an LCR write while busy. USR is index 0x1f, bit 0. Same recovery as Linux dw8250: clear FIFOs, poll, retry once.
    const REG_USR: usize = 0x1f;
    const USR_BUSY: u8 = 1 << 0;
    const LCR_SPAR: u8 = 1 << 5;

    fn set_lcr(value: u8) {
        write_reg(REG_LCR, value);
        if !DW.load(Ordering::Relaxed) || (read_reg(REG_LCR) & !LCR_SPAR) == (value & !LCR_SPAR) {
            return; // usual case: the write landed
        }
        let mut retries: u8 = 4;
        loop {
            write_reg(REG_FCR, FCR_ENABLE_FIFO | FCR_CLEAR_RX | FCR_CLEAR_TX);
            if read_reg(REG_USR) & USR_BUSY == 0 {
                break;
            }
            retries -= 1;
            if retries == 0 {
                break; // give up, as Linux dw8250's write_err does; nothing reports the miss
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

    #[inline(always)]
    fn send(b: u8) {
        match FIRMWARE.get() {
            Some(put) => put(b),
            None => write_reg(REG_THR, b),
        }
    }

    pub fn putc_raw(c: u8) {
        while !can_write() {}
        send(c);
    }

    const TX_FIFO_DEPTH: usize = azos_limits::UART_16550_TX_FIFO_DEPTH;

    /// `LSR_THR_EMPTY` means the FIFO can take `TX_FIFO_DEPTH` bytes, not one. A full FIFO still blocks.
    pub fn write_bytes(bytes: &[u8]) {
        let mut i = 0;
        while i < bytes.len() {
            while !can_write() {}
            let n = (bytes.len() - i).min(TX_FIFO_DEPTH);
            for &b in &bytes[i..i + n] {
                send(b);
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
    /// carries TX, and a polled console's bytes have to stay in the FIFO
    /// for `getc_raw`.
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
            super::rx_line(c);
        }
        any
    }

    /// One FIFO load from `src`, never waiting. THRE with the FIFOs on means
    /// the whole TX FIFO is empty, so up to [`TX_FIFO_DEPTH`] bytes fit.
    /// Otherwise nothing is written. How many bytes went.
    pub fn tx_fill<F: FnMut() -> bool>(src: &[u8], share: &mut crate::tx_ring::Share<F>) -> usize {
        if read_reg(REG_LSR) & LSR_THR_EMPTY == 0 {
            return 0;
        }
        let mut n = 0;
        while n < src.len().min(TX_FIFO_DEPTH) && share.more() {
            send(src[n]);
            n += 1;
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

    /// Zero-sized [`super::Console`] over the free functions above.
    pub struct Ns16550aConsole;

    impl super::Console for Ns16550aConsole {
        #[inline] fn write_bytes(&self, bytes: &[u8]) { super::tx_write_wait(bytes, false) }
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) mod pl011 {
    use azos_drvkit::Mmio;
    use super::*;

    const REG_DR:    usize = 0x000; // data (RX/TX)
    const REG_FR:    usize = 0x018; // flags
    const REG_LCR_H: usize = 0x02C; // line control
    const REG_CR:    usize = 0x030; // control
    const REG_IMSC:  usize = 0x038; // interrupt mask
    const REG_MIS:   usize = 0x040; // masked interrupt status
    const REG_ICR:   usize = 0x044; // interrupt clear

    const FR_RXFE: u32 = 1 << 4; // receive FIFO empty
    // `!TXFF` is one free byte. The batch write uses TXFE, which means the FIFO can take a burst.
    const FR_TXFF: u32 = 1 << 5;
    const FR_TXFE: u32 = 1 << 7; // transmit FIFO completely empty
    /// Nothing to send, nothing received: what the flags of [`super::arm_uart::SINK`] always say.
    pub(super) const FR_IDLE: u32 = FR_TXFE | FR_RXFE;
    const FR_BUSY: u32 = 1 << 3; // FIFO or shift register still sending

    const LCRH_FEN:     u32 = 1 << 4;      // FIFOs on
    const LCRH_WLEN_8:  u32 = 0b11 << 5;   // 8 data bits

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

    /// Divisor left unprogrammed. No confirmed input clock to compute one from.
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

    /// `FR_TXFE`, not `FR_TXFF`. "Not full" is one byte. Sixteen on that test would drop the tail.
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

    /// Whether RX had work. Under `pl011-rx-irq-canary` the line carries TX interrupts only and polled bytes stay in the FIFO.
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
            super::rx_line(c);
        }
        write_reg(REG_ICR, INT_RX | INT_RT);
        any
    }

    /// One `!TXFF` test per byte, never waiting.
    pub fn tx_fill<F: FnMut() -> bool>(src: &[u8], share: &mut crate::tx_ring::Share<F>) -> usize {
        let mut n = 0;
        while n < src.len() && n < TX_FIFO_DEPTH && read_reg(REG_FR) & FR_TXFF == 0 && share.more() {
            write_reg(REG_DR, src[n] as u32);
            n += 1;
        }
        n
    }

    /// TXRIS fires when the FIFO passes the trigger, so the FIFO is primed
    /// first. TXIC is never written: QEMU sets TX after every `DR` write.
    pub fn tx_irq_set(on: bool) {
        let imsc = read_reg(REG_IMSC);
        write_reg(REG_IMSC, if on { imsc | INT_TX } else { imsc & !INT_TX });
    }

    pub fn tx_wait_idle() {
        while read_reg(REG_FR) & FR_BUSY != 0 {}
    }

}

/// BCM2835 ARM Peripherals §2.2. 4-byte stride, 8-byte FIFO. Firmware owns the enable and the divisor.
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

    /// One `LSR_TXE` test per byte. The register says "one more fits", not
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

    /// RX half of the interrupt: drain the FIFO into the ring. The interrupt
    /// is level-triggered and clears as the FIFO empties.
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
            super::rx_line(c);
        }
        any
    }

    /// Up to [`TX_FIFO_DEPTH`] bytes from `src`, never waiting.
    pub fn tx_fill<F: FnMut() -> bool>(src: &[u8], share: &mut crate::tx_ring::Share<F>) -> usize {
        let mut n = 0;
        while n < src.len() && n < TX_FIFO_DEPTH && read_reg(REG_LSR) & LSR_TXE != 0 && share.more() {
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

/// The aarch64 console UART. A PL011 at QEMU `virt`'s fixed address until
/// boot reads the device tree, then whichever UART `stdout-path` names
/// ([`select_console`]). One relaxed load picks the back end on each call.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) mod arm_uart {
    use super::{bcm2835_aux as aux, pl011, ConsoleUart, UART_BASE};
    use core::sync::atomic::{AtomicU32, AtomicU8, AtomicUsize, Ordering};

    pub(super) static BASE: AtomicUsize = AtomicUsize::new(UART_BASE);
    pub(super) static KIND: AtomicU8 = AtomicU8::new(ConsoleUart::Pl011 as u8);
    /// The PL011's registers up to `ICR`, a word each of the kernel's own.
    pub(super) static SINK: [AtomicU32; 18] = {
        let mut regs = [const { AtomicU32::new(0) }; 18];
        regs[6] = AtomicU32::new(pl011::FR_IDLE);
        regs
    };

    #[inline(always)]
    fn aux() -> bool {
        KIND.load(Ordering::Relaxed) == super::ConsoleUart::Bcm2835Aux as u8
    }

    pub fn init() { if aux() { aux::init() } else { pl011::init() } }
    #[inline] pub fn can_write() -> bool { if aux() { aux::can_write() } else { pl011::can_write() } }
    #[inline] pub fn can_read_hw() -> bool { if aux() { aux::can_read_hw() } else { pl011::can_read_hw() } }
    pub fn putc_raw(c: u8) { if aux() { aux::putc_raw(c) } else { pl011::putc_raw(c) } }
    pub fn write_bytes(bytes: &[u8]) { if aux() { aux::write_bytes(bytes) } else { pl011::write_bytes(bytes) } }
    pub fn getc_raw() -> u8 { if aux() { aux::getc_raw() } else { pl011::getc_raw() } }
    pub fn enable_irq() { if aux() { aux::enable_irq() } else { pl011::enable_irq() } }
    pub fn irq_handler() -> bool { if aux() { aux::irq_handler() } else { pl011::irq_handler() } }
    pub fn tx_fill<F: FnMut() -> bool>(src: &[u8], share: &mut crate::tx_ring::Share<F>) -> usize { if aux() { aux::tx_fill(src, share) } else { pl011::tx_fill(src, share) } }
    pub fn tx_irq_set(on: bool) { if aux() { aux::tx_irq_set(on) } else { pl011::tx_irq_set(on) } }
    pub fn tx_wait_idle() { if aux() { aux::tx_wait_idle() } else { pl011::tx_wait_idle() } }

    /// Zero-sized [`super::Console`] over the free functions above.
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

/// No console: the tree names none this kernel drives. The registers become [`arm_uart::SINK`], so output is dropped and
/// nothing is read.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn select_no_console() {
    select_console(core::ptr::addr_of!(arm_uart::SINK) as usize, ConsoleUart::Pl011);
    NO_CONSOLE.store(true, Ordering::Relaxed);
    NO_OUTPUT.store(true, Ordering::Relaxed);
}

/// Make the UART at `base` (a physical address the boot identity-maps as
/// Device) of kind `kind` the console. Boot CPU only, before [`init`]. Without
/// a call the console is the PL011 at `platform::hw::UART_BASE`, which only a
/// boot with no device tree on a QEMU build may keep.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn select_console(base: usize, kind: ConsoleUart) {
    arm_uart::BASE.store(base, Ordering::Relaxed);
    arm_uart::KIND.store(kind as u8, Ordering::Relaxed);
}

/// The console UART's register window, physical address. What the boot maps
/// as a device window. On aarch64, the UART [`select_console`] chose, 0 when there is none.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline(always)]
pub fn mmio_base() -> usize {
    if NO_CONSOLE.load(Ordering::Relaxed) { 0 } else { arm_uart::BASE.load(Ordering::Relaxed) }
}
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline(always)]
fn console_regs() -> azos_drvkit::Window {
    // SAFETY: the boot maps the UART's page as a device window, and the console
    // modules touch only their UART's registers in it; or it is [`arm_uart::SINK`].
    unsafe { azos_drvkit::Window::new(arm_uart::BASE.load(Ordering::Relaxed)) }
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

/// No console: the tree names none this kernel drives. The registers become a word of the kernel's own. Line status
/// always reads "transmitter empty, no data": output is dropped, nothing is
/// read, and no device window is mapped ([`mmio_base`] is 0).
#[cfg(target_arch = "riscv64")]
pub fn select_no_console() {
    use ns16550a::{DW, PORT, SINK};
    PORT.store(core::ptr::addr_of!(SINK) as usize, Ordering::Relaxed);
    DW.store(false, Ordering::Relaxed);
    set_console_irq(0);
    NO_CONSOLE.store(true, Ordering::Relaxed);
    NO_OUTPUT.store(true, Ordering::Relaxed);
}

/// The firmware's console, output only: [`select_no_console`], and each byte goes to `put`. Boot CPU only, before [`init`].
#[cfg(target_arch = "riscv64")]
pub fn select_firmware_console(put: fn(u8)) {
    select_no_console();
    ns16550a::FIRMWARE.set(put);
    NO_OUTPUT.store(false, Ordering::Relaxed);
}

/// The registers are the kernel's own memory.
#[cfg(any(target_arch = "riscv64", all(target_arch = "aarch64", target_os = "none")))]
static NO_CONSOLE: AtomicBool = AtomicBool::new(false);

/// Nothing takes what is written: no UART answers, and no firmware prints it.
pub(super) static NO_OUTPUT: AtomicBool = AtomicBool::new(false);

/// Make the 16550 at `base` (a physical address the boot maps as a device
/// window) the console. Register `n` lives at `base + (n << reg_shift)`,
/// 32 bits wide when `wide`, with the DesignWare LCR retry when `dw`.
/// `irq` 0 means the node names none the boot reads: the console is polled.
/// Boot CPU only, before [`init`]. A window that is not 8-aligned, or a
/// stride past 3, is refused.
#[cfg(target_arch = "riscv64")]
pub fn select_console(base: usize, reg_shift: u8, wide: bool, dw: bool, irq: u32) -> bool {
    use ns16550a::{DW, PORT, SHIFT, WIDE};
    if base & (SHIFT | WIDE) != 0 || reg_shift as usize > SHIFT {
        return false;
    }
    PORT.store(base | reg_shift as usize | if wide { WIDE } else { 0 }, Ordering::Relaxed);
    DW.store(dw, Ordering::Relaxed);
    set_console_irq(irq);
    true
}
/// COM1's port number. x86_64's console is port I/O, never mapped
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
    //! COM1 is polled for the boot banner and the panic path. Once the boot
    //! hook has routed the line, RX is by interrupt (`enable_irq`) and TX
    //! comes from the console ring on THR-empty (`enable_tx_irq`), one FIFO
    //! load per interrupt, same as the MMIO 16550.
    const COM1: u16 = 0x3F8;
    /// The 16550's eight registers, `COM1..COM1 + 8`.
    const REGS: u16 = 8;
    const REG_THR: u16 = 0;
    const REG_IER: u16 = 1;
    const REG_FCR: u16 = 2;
    const REG_LCR: u16 = 3;
    const REG_MCR: u16 = 4;
    const REG_LSR: u16 = 5;
    const LINE_8N1: u8 = 0x03;
    const LSR_DR: u8 = 0x01;
    const LSR_THRE: u8 = 0x20;
    const LSR_TEMT: u8 = 0x40;
    const IER_RX_AVAIL: u8 = 0x01;
    const IER_THR_EMPTY: u8 = 0x02;
    /// The 16550A transmit FIFO (`init` turns it on). THRE with the FIFOs on
    /// means all of it is free. Kconfig `UART_16550_TX_FIFO_DEPTH`.
    const TX_FIFO_DEPTH: usize = azos_limits::UART_16550_TX_FIFO_DEPTH;

    #[inline(always)]
    fn outb(reg: u16, v: u8) { azos_arch::cpu::outb(COM1 + reg, v) }
    #[inline(always)]
    fn inb(reg: u16) -> u8 { azos_arch::cpu::inb(COM1 + reg) }

    /// 115200 8N1, FIFOs on, interrupts off (polled). From here the registers
    /// belong to the kernel: no ring-3 grant may open them.
    pub fn init() {
        azos_arch::ioport::reserve(COM1, COM1 + REGS - 1);
        outb(REG_IER, 0x00);
        outb(REG_LCR, 0x80);
        outb(REG_THR, 0x01);
        outb(REG_IER, 0x00);
        outb(REG_LCR, LINE_8N1);
        // A port nothing answers at reads as all ones.
        super::NO_OUTPUT.store(inb(REG_LCR) != LINE_8N1, core::sync::atomic::Ordering::Relaxed);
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
    /// under a hypervisor. On hardware the wait is the line rate.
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
    /// RX interrupts on (IER bit 0). MCR OUT2, set by `init`, gates the line
    /// to the PIC or IOAPIC on a PC. The IOAPIC route is the boot hook's.
    pub fn enable_irq() {
        super::IRQ_MODE.store(true, super::Ordering::Release);
        outb(REG_IER, inb(REG_IER) | IER_RX_AVAIL);
    }
    /// Drain the RX FIFO into the shared ring. The 16550 MMIO loop, over
    /// port I/O. True if a byte arrived.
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
            super::rx_line(c);
        }
        any
    }
    /// Writes into free FIFO room only. THRE means the whole FIFO is empty.
    pub fn tx_fill<F: FnMut() -> bool>(src: &[u8], share: &mut crate::tx_ring::Share<F>) -> usize {
        if !can_write() {
            return 0;
        }
        let mut n = 0;
        while n < src.len().min(TX_FIFO_DEPTH) && share.more() {
            outb(REG_THR, src[n]);
            n += 1;
        }
        n
    }
    /// Unmask or mask the THR-empty interrupt (IER bit 1, ETBEI). With THRE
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
    /// the edge that was taken, so no new edge comes. The console goes deaf
    /// and its TX ring stalls. Masking every cause and restoring them makes
    /// the 16550 drop the output and raise it again for whatever is still
    /// pending: a fresh edge, taken after the EOI. Nothing pending means no
    /// write. A level-triggered PLIC or GIC line does not need this.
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

    pub struct Com16550Console;
    impl super::Console for Com16550Console {
        #[inline] fn write_bytes(&self, bytes: &[u8]) { super::tx_write_wait(bytes, false) }
    }
}
