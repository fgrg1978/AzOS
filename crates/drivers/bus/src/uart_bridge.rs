// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// JH7110 UART1 (`snps,dw-apb-uart`) at 0x10010000, 115200 8N1, register
/// stride 4 (`reg-shift = 2`). QEMU and K1 stub it. On a robot the line is the
/// e-stop channel (`PKT_ESTOP`); otherwise it is `Uart` port 1.

use core::sync::atomic::AtomicBool;

/// E-stop owns the line: the kernel reads every byte and `Uart` will not attach.
static ESTOP_LINE: AtomicBool = AtomicBool::new(false);

/// Whether this build has the bridge hardware.
pub const BRIDGE_IN_BUILD: bool = cfg!(feature = "starfive");

/// Claim the line for e-stop and initialise it, before any ring-3 attach. `true` when the UART answers.
pub fn bridge_claim_for_estop() -> bool {
    ESTOP_LINE.store(true, core::sync::atomic::Ordering::Release);
    bridge_init() == 0
}

fn claimed_for_estop() -> bool {
    ESTOP_LINE.load(core::sync::atomic::Ordering::Acquire)
}

#[cfg(not(feature = "starfive"))]
pub fn bridge_init() -> i32 { -1 }

#[cfg(not(feature = "starfive"))]
pub fn bridge_is_ready() -> bool { false }

#[cfg(not(feature = "starfive"))]
pub fn bridge_send(_data: &[u8]) -> i32 { -1 }

#[cfg(not(feature = "starfive"))]
pub fn bridge_recv(_buf: &mut [u8]) -> i32 { 0 }

/// `(0, 0)`: this build has no bridge to lose bytes on.
#[cfg(not(feature = "starfive"))]
pub fn bridge_losses() -> (u32, u32) { (0, 0) }

#[cfg(not(feature = "starfive"))]
pub fn bridge_info() {
    azos_records::kprintln!("[BRIDGE] Not available (no VF2 UART1)");
}

#[cfg(feature = "starfive")]
mod uart1 {
    use azos_drvkit::Mmio;
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

    /// The bridge UART's window ([`bridge_attach`]); 0 while none is.
    static BASE: AtomicUsize = AtomicUsize::new(0);

    /// Mapped window of the bridge UART (`UART_BRIDGE_BASE`).
    pub fn bridge_attach(base: usize) {
        BASE.store(base, Ordering::Release);
    }

    #[inline(always)]
    fn base() -> usize {
        BASE.load(Ordering::Acquire)
    }

    const THR: usize = 0;
    const RBR: usize = 0;
    const IER: usize = 1;
    const FCR: usize = 2;
    const LCR: usize = 3;
    const MCR: usize = 4;
    const LSR: usize = 5;

    const LSR_DATA_READY: u8 = 1 << 0;
    /// OE: the unread byte is already gone. Reading LSR clears the bit.
    const LSR_OVERRUN:    u8 = 1 << 1;
    const LSR_THR_EMPTY:  u8 = 1 << 5;
    const LCR_8BITS:      u8 = 0x03;
    const LCR_DLAB:       u8 = 1 << 7;
    const LCR_SPAR:       u8 = 1 << 5;
    const FCR_FIFO:       u8 = 0x07; // enable + clear RX + clear TX

    // `DW_UART_USR` (Linux `8250_dwlib.h`): the core drops an LCR write while busy.
    const USR: usize = 0x1f;
    const USR_BUSY: u8 = 1 << 0;

    // JH7110 UART1 clock: same as UART0 → divisor 13 for 115200 baud.
    const DIVISOR: u8 = 13;

    static INIT_DONE: AtomicBool = AtomicBool::new(false);

    const RX_CAP: usize = 512;
    static mut RX_BUF: [u8; RX_CAP] = [0u8; RX_CAP];
    static RX_HEAD: AtomicUsize = AtomicUsize::new(0);
    static RX_TAIL: AtomicUsize = AtomicUsize::new(0);

    /// Bytes dropped because the software ring was full. A silent drop here is a missing command.
    static RX_DROPPED: AtomicU32 = AtomicU32::new(0);
    /// Overruns: bytes lost in the UART before the driver read them.
    static RX_OVERRUN: AtomicU32 = AtomicU32::new(0);

    // reg-shift=2: 4-byte stride, 32-bit access, value in the low byte.
    #[inline(always)]
    fn regs() -> azos_drvkit::Window {
        // SAFETY: the kernel maps UART1's window before `bridge_attach`.
        unsafe { azos_drvkit::Window::new(base()) }
    }

    #[inline(always)]
    fn rd(reg: usize) -> u8 {
        regs().read32(reg << 2) as u8
    }

    #[inline(always)]
    fn wr(reg: usize, val: u8) {
        regs().write32(reg << 2, val as u32)
    }

    // A DW APB UART drops an LCR write while `USR_BUSY` (Linux `dw8250_check_lcr`).
    fn set_lcr(value: u8) {
        wr(LCR, value);
        if (rd(LCR) & !LCR_SPAR) == (value & !LCR_SPAR) {
            return;
        }
        let mut retries: u8 = 4;
        loop {
            wr(FCR, FCR_FIFO);
            if rd(USR) & USR_BUSY == 0 {
                break;
            }
            retries -= 1;
            if retries == 0 {
                break;
            }
            for _ in 0..256 {
                core::hint::spin_loop();
            }
        }
        wr(LCR, value);
    }

    /// Initialize UART1 at 115200 baud, 8N1, FIFO enabled.
    pub fn bridge_init() -> i32 {
        if INIT_DONE.load(Ordering::Acquire) {
            return 0;
        }
        if base() == 0 {
            return -1;
        }
        wr(IER, 0x00);
        set_lcr(LCR_DLAB);
        wr(RBR, DIVISOR);
        wr(IER, 0x00);
        set_lcr(LCR_8BITS);
        wr(FCR, FCR_FIFO);
        wr(MCR, 0x03);

        let lsr = rd(LSR);
        if lsr == 0xFF {
            // 0xFF: nothing driving the bus.
            azos_records::kprintln!("[BRIDGE] UART1 @ {:#010x} not responding", base());
            return -1;
        }
        if !loopback() {
            azos_records::kprintln!("[BRIDGE] UART1 @ {:#010x} did not carry a byte back in loopback", base());
            return -1;
        }

        INIT_DONE.store(true, Ordering::Release);
        azos_records::kprintln!("[BRIDGE] UART1 @ {:#010x} ready (115200 8N1)", base());
        0
    }

    /// One byte through MCR loopback: TX and RX work. The far side is not involved.
    fn loopback() -> bool {
        const MCR_LOOP: u8 = 1 << 4;
        const PROBE: u8 = 0xA5;
        wr(MCR, 0x03 | MCR_LOOP);
        while rd(LSR) & LSR_DATA_READY != 0 {
            let _ = rd(RBR);
        }
        wr(THR, PROBE);
        let mut got = false;
        for _ in 0..100_000 {
            if rd(LSR) & LSR_DATA_READY != 0 {
                got = rd(RBR) == PROBE;
                break;
            }
            core::hint::spin_loop();
        }
        wr(MCR, 0x03);
        while rd(LSR) & LSR_DATA_READY != 0 {
            let _ = rd(RBR);
        }
        got
    }

    pub fn bridge_is_ready() -> bool {
        INIT_DONE.load(Ordering::Acquire)
    }

    fn poll_rx() {
        loop {
            // Reading LSR clears OE, so overrun is taken from this same read.
            let lsr = rd(LSR);
            if lsr & LSR_OVERRUN != 0 {
                RX_OVERRUN.fetch_add(1, Ordering::Relaxed);
            }
            if lsr & LSR_DATA_READY == 0 { break; }

            let c = rd(RBR);
            let head = RX_HEAD.load(Ordering::Relaxed);
            let next = (head + 1) % RX_CAP;
            if next != RX_TAIL.load(Ordering::Acquire) {
                unsafe { RX_BUF[head] = c; }
                RX_HEAD.store(next, Ordering::Release);
            } else {
                RX_DROPPED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// `(ring_dropped, hardware_overruns)` since boot. A loss looks like a bad frame unless counted.
    pub fn bridge_losses() -> (u32, u32) {
        (
            RX_DROPPED.load(Ordering::Relaxed),
            RX_OVERRUN.load(Ordering::Relaxed),
        )
    }

    /// Send bytes, draining RX while THR is busy. The FIFO is 16 bytes and the
    /// link is full duplex, so an unattended receiver overruns during a send.
    pub fn bridge_send(data: &[u8]) -> i32 {
        if !INIT_DONE.load(Ordering::Acquire) { return -1; }
        for &b in data {
            while rd(LSR) & LSR_THR_EMPTY == 0 {
                // `poll_rx` only fills the ring, so this wait cannot re-enter `bridge_send`.
                poll_rx();
                core::hint::spin_loop();
            }
            wr(THR, b);
        }
        data.len() as i32
    }

    /// Bytes copied into `buf`. `0` when none are waiting.
    pub fn bridge_recv(buf: &mut [u8]) -> i32 {
        if !INIT_DONE.load(Ordering::Acquire) { return 0; }

        poll_rx();

        let mut count = 0usize;
        while count < buf.len() {
            let tail = RX_TAIL.load(Ordering::Relaxed);
            if tail == RX_HEAD.load(Ordering::Acquire) {
                break;
            }
            buf[count] = unsafe { RX_BUF[tail] };
            RX_TAIL.store((tail + 1) % RX_CAP, Ordering::Release);
            count += 1;
        }
        count as i32
    }

    pub fn bridge_info() {
        if !INIT_DONE.load(Ordering::Acquire) {
            azos_records::kprintln!("[BRIDGE] UART1 not initialized");
            return;
        }
        let lsr = rd(LSR);
        azos_records::kprintln!("[BRIDGE] UART1 @ {:#010x} (115200 8N1)", base());
        // Printed at zero too: a line that appears only on failure cannot show "none".
        let (dropped, overruns) = bridge_losses();
        azos_records::kwarn!("[BRIDGE]   lost: {} ring-full, {} hw overrun", dropped, overruns);
        azos_records::kprintln!("[BRIDGE]   LSR={:#04x} (data_ready={}, thr_empty={})",
            lsr,
            if lsr & LSR_DATA_READY != 0 { "yes" } else { "no" },
            if lsr & LSR_THR_EMPTY  != 0 { "yes" } else { "no" });
        let head = RX_HEAD.load(Ordering::Relaxed);
        let tail = RX_TAIL.load(Ordering::Relaxed);
        let used = (head + RX_CAP - tail) % RX_CAP;
        azos_records::kprintln!("[BRIDGE]   RX buffer: {}/{} bytes", used, RX_CAP);
    }
}

#[cfg(feature = "starfive")]
pub use uart1::*;

// One port, line fixed at 115200 8N1. The host checks the capability's op class,
// resolves [`BridgePort::queues`], and calls [`BridgePort::pump`]. Bytes stay in the queues.

use azos_devif::uart::{self as iface, Chunk, ChunkSink, ChunkSource, RxQueue, TxQueue};
use azos_devif::{outcome, Cap, Out};

/// The port number the bridge answers to (`endpoint = "uart.1"`).
pub const BRIDGE_PORT: u32 = 1;

/// Chunks one [`BridgePort::pump`] moves in each direction, so a flood on one
/// queue cannot keep the service loop from the other.
const PUMP_CHUNKS: usize = 8;

/// `Uart` over UART1. `Clone` so the host can pump with its lock released.
#[derive(Clone)]
pub struct BridgePort {
    port: u32,
    rings: Option<(Cap<RxQueue>, Cap<TxQueue>)>,
    /// Receive chunks the queue had no room for.
    rx_full: u32,
    /// Transmit chunks the line did not take whole.
    tx_lost: u32,
    /// `bridge_losses()` summed as of the last chunk pushed, to flag the next
    /// chunk when more were lost since.
    losses_seen: u32,
    /// A chunk was dropped on a full queue: flag the next one.
    gap: bool,
}

impl BridgePort {
    pub const fn new(port: u32) -> Self {
        BridgePort { port, rings: None, rx_full: 0, tx_lost: 0, losses_seen: 0, gap: false }
    }

    /// The queues attached, for the host to resolve.
    pub fn queues(&self) -> Option<(Cap<RxQueue>, Cap<TxQueue>)> {
        self.rings
    }

    fn losses() -> u32 {
        let (dropped, overruns) = bridge_losses();
        dropped.wrapping_add(overruns)
    }

    /// Chunks moved from the line to `rx` and from `tx` to the line. Zero while unattached.
    pub fn pump(&mut self, rx: &mut impl ChunkSink, tx: &mut impl ChunkSource) -> usize {
        if self.rings.is_none() {
            return 0;
        }
        let mut moved = 0;
        for _ in 0..PUMP_CHUNKS {
            let mut buf = [0u8; iface::CHUNK_DATA];
            let n = bridge_recv(&mut buf);
            if n <= 0 {
                break;
            }
            let lost = Self::losses();
            let mut flags = 0;
            if self.gap || lost != self.losses_seen {
                flags |= iface::CHUNK_OVERRUN;
            }
            if rx.push(&Chunk::new(&buf[..n as usize], flags)) {
                self.gap = false;
                self.losses_seen = lost;
            } else {
                self.rx_full = self.rx_full.wrapping_add(1);
                self.gap = true;
            }
            moved += 1;
        }
        for _ in 0..PUMP_CHUNKS {
            let Some(chunk) = tx.pop() else { break };
            if bridge_send(chunk.bytes()) != chunk.len as i32 {
                self.tx_lost = self.tx_lost.wrapping_add(1);
            }
            moved += 1;
        }
        moved
    }
}

impl azos_devif::Uart for BridgePort {
    fn configure(&mut self, baud: u32, data_bits: u32, parity: u32, stop_bits: u32) -> Out<()> {
        if !(iface::BAUD_MIN..=iface::BAUD_MAX).contains(&baud)
            || !(5..=8).contains(&data_bits)
            || parity > iface::PARITY_EVEN
            || !(1..=2).contains(&stop_bits)
        {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        if self.port != BRIDGE_PORT {
            return Out::err(outcome::NO_RESOURCE);
        }
        if !bridge_is_ready() {
            return Out::err(outcome::NOT_READY);
        }
        // The line is fixed in `bridge_init`; anything else is unsupported.
        if (baud, data_bits, parity, stop_bits) == (115_200, 8, iface::PARITY_NONE, 1) {
            Out::ok(())
        } else {
            Out::err(outcome::UNSUPPORTED)
        }
    }

    fn attach(&mut self, rx: Cap<RxQueue>, tx: Cap<TxQueue>) -> Out<()> {
        if self.port != BRIDGE_PORT {
            return Out::err(outcome::NO_RESOURCE);
        }
        if !bridge_is_ready() {
            return Out::err(outcome::NOT_READY);
        }
        if self.rings.is_some() || claimed_for_estop() {
            return Out::err(outcome::BUSY);
        }
        self.losses_seen = Self::losses();
        self.gap = false;
        self.rings = Some((rx, tx));
        Out::ok(())
    }

    fn detach(&mut self) -> Out<()> {
        self.rings = None;
        Out::ok(())
    }

    fn status(&self) -> Out<iface::Status> {
        if self.port != BRIDGE_PORT {
            return Out::err(outcome::NO_RESOURCE);
        }
        Out::ok(iface::Status { rx_lost: self.rx_full.wrapping_add(Self::losses()), tx_lost: self.tx_lost })
    }
}
