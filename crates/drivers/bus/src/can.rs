// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The board's CAN controller behind the `Can` interface (`azos_devif::can`).
//!
//! One controller, from one of two backends:
//!
//! - **MCP2515** (Kconfig `CAN_MCP2515`, [`crate::mcp2515`]): a chip on a SPI
//!   chip select, attached by the kernel when the device tree names one that
//!   answers ([`can_attach_mcp2515`]). A service step ([`can_service`]) reads
//!   its receive buffers into the ring below and follows its error state; the
//!   kernel's `can-svc` task runs it, and the chip's INT line, read through
//!   the `Gpio` interface, says when there is something to read.
//! - **Loopback** (Kconfig `CAN_LOOPBACK`): no wire. A sent frame that passes
//!   the filters is received. The QEMU images and the host tests use it.
//!
//! With neither (or an MCP2515 configured but not found and no loopback), the
//! controller is not started and the interface answers `NOT_READY`.
//!
//! The filters are matched here for both backends, exactly as the contract
//! says; the MCP2515 is programmed with a superset of them, so its own
//! filters only spare the SPI bus the frames nobody wants.
//!
//! Locking: the chip is held in a claim (`HW`), kept across its SPI
//! transfers and its mode changes, which wait for the frame on the wire; the
//! ring, the filters and the state are under a spinlock held for a few
//! instructions. Every op that touches the chip takes the claim first and
//! the spinlock inside it, never the other way round.

use azos_sync::SpinLock;

/// Maximum CAN data payload bytes (CAN 2.0).
pub const CAN_MAX_DLC: usize = 8;

/// RX ring buffer capacity (frames).
const CAN_RX_CAP: usize = 16;

/// Maximum number of ID filters.
pub const CAN_MAX_FILTERS: usize = 8;

fn now_ns() -> u64 {
    (azos_time::now() as u128 * 1_000_000_000 / azos_time::freq().max(1) as u128) as u64
}

/// Standard CAN ID mask (11 bits).
const CAN_STD_ID_MASK: u32 = 0x7FF;

/// Extended CAN ID mask (29 bits).
const CAN_EXT_ID_MASK: u32 = 0x1FFF_FFFF;

/// Default bitrate: 500 kbps (automotive/industrial standard).
pub const CAN_DEFAULT_BITRATE: u32 = 500_000;

/// CAN 2.0B frame (standard or extended).
#[derive(Clone, Copy)]
pub struct CanFrame {
    /// Arbitration ID (11-bit standard or 29-bit extended).
    pub id: u32,
    /// Payload length in bytes (0-8).
    pub len: u8,
    /// Payload data.
    pub data: [u8; CAN_MAX_DLC],
    /// Extended frame flag (29-bit ID).
    pub extended: bool,
    /// Remote Transmission Request.
    pub rtr: bool,
    /// Receive time, nanoseconds since reset; 0 until the RX ring stamps it.
    pub ts_ns: u64,
}

impl CanFrame {
    pub const fn new() -> Self {
        CanFrame { id: 0, len: 0, data: [0u8; CAN_MAX_DLC], extended: false, rtr: false, ts_ns: 0 }
    }

    /// Clamp `data` to `CAN_MAX_DLC` bytes and copy it in, filling `len`;
    /// the ID mask each constructor applies is the only thing that differs.
    fn with_payload(mut self, data: &[u8]) -> Self {
        self.len = data.len().min(CAN_MAX_DLC) as u8;
        self.data[..self.len as usize].copy_from_slice(&data[..self.len as usize]);
        self
    }

    /// Create a standard frame (11-bit ID).
    pub fn standard(id: u32, data: &[u8]) -> Self {
        let mut f = Self::new();
        f.id = id & CAN_STD_ID_MASK;
        f.with_payload(data)
    }

    /// Create an extended frame (29-bit ID).
    pub fn extended_frame(id: u32, data: &[u8]) -> Self {
        let mut f = Self::new();
        f.id = id & CAN_EXT_ID_MASK;
        f.extended = true;
        f.with_payload(data)
    }
}

/// CAN ID filter.
#[derive(Clone, Copy)]
struct CanFilter {
    id: u32,
    mask: u32,
}

/// CAN bus state.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum CanState {
    Uninit,
    Active,
    BusOff,
}

/// Which controller serves the interface.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CanBackend {
    None,
    Loopback,
    Mcp2515,
}

#[cfg(feature = "can-mcp2515")]
#[allow(unused_imports)]
pub use hw::{can_attach_mcp2515, Chip, LinePin, Timebase};

#[cfg(feature = "can-mcp2515")]
mod hw {
    use crate::mcp2515::{Clock, IntLine, Mcp2515};
    use crate::spi::SpiPort;
    use azos_devif::gpio::GpioDirect;
    use azos_devif::spi::SpiDirect;
    use azos_devif::{outcome, Gpio, Out};

    /// The timebase, in microseconds.
    pub struct Timebase;

    impl Clock for Timebase {
        fn now_us(&mut self) -> u64 {
            let f = azos_time::freq().max(1);
            let t = azos_time::now();
            t / f * 1_000_000 + t % f * 1_000_000 / f
        }
    }

    /// The pin the chip's INT output is wired to: its `Gpio` read is the
    /// board controller's level read, handed over by the kernel.
    pub struct LinePin {
        pub pin: u32,
        pub read: fn(u32) -> i32,
    }

    impl Gpio for LinePin {
        fn read(&self) -> Out<u32> {
            match (self.read)(self.pin) {
                l @ (0 | 1) => Out::ok(l as u32),
                _ => Out::err(outcome::FAULT),
            }
        }
        fn write(&mut self, _level: u32) -> Out<()> {
            Out::err(outcome::REFUSED)
        }
        fn set_dir(&mut self, _dir: u32) -> Out<()> {
            Out::err(outcome::REFUSED)
        }
    }

    pub type Chip = Mcp2515<SpiDirect<SpiPort>, Timebase>;

    pub struct Attached {
        pub chip: Chip,
        pub int: Option<IntLine<GpioDirect<LinePin>>>,
    }

    pub static HW: azos_sync::claim::Claim<Option<Attached>> = azos_sync::claim::Claim::new(None);
    pub static ATTACHED: AtomicBool = AtomicBool::new(false);
    /// The chip the boot attached, until the first task-context use moves it
    /// into [`HW`]: the boot runs before a claim (a sleeping lock) may be taken.
    static STAGED: azos_sync::SpinLock<Option<Attached>> = azos_sync::SpinLock::new(None);

    /// Hand the controller a chip the kernel found and probed; the loopback,
    /// if any, is no longer used. `int`: the INT line, when the tree wires one.
    pub fn can_attach_mcp2515(chip: Chip, int: Option<LinePin>) {
        let bitrate = chip.bitrate();
        *STAGED.lock() = Some(Attached { chip, int: int.map(|p| IntLine::new(GpioDirect(p))) });
        ATTACHED.store(true, Ordering::Release);
        let mut drv = super::CAN.lock();
        drv.bitrate = bitrate;
        drv.state = super::CanState::Active;
    }

    /// Run `f` on the attached chip, holding its claim (task context); `None`
    /// without one.
    pub fn with_chip<R>(f: impl FnOnce(&mut Attached) -> R) -> Option<R> {
        if !ATTACHED.load(Ordering::Acquire) {
            return None;
        }
        let mut hw = HW.acquire();
        if hw.is_none() {
            *hw = STAGED.lock().take();
        }
        hw.as_mut().map(f)
    }

    use core::sync::atomic::{AtomicBool, Ordering};
}

/// The received frames and the filters they pass.
struct RxSide {
    buf: [CanFrame; CAN_RX_CAP],
    head: usize,
    tail: usize,
    count: u32,
    err_count: u32,
    filters: [CanFilter; CAN_MAX_FILTERS],
    filter_count: u8,
}

impl RxSide {
    const fn new() -> Self {
        RxSide {
            buf: [CanFrame::new(); CAN_RX_CAP],
            head: 0,
            tail: 0,
            count: 0,
            err_count: 0,
            filters: [CanFilter { id: 0, mask: 0 }; CAN_MAX_FILTERS],
            filter_count: 0,
        }
    }

    fn push(&mut self, mut frame: CanFrame) -> bool {
        if !cfg!(feature = "can-rx-unstamped-canary") {
            frame.ts_ns = now_ns().max(1);
        }
        let next = (self.head + 1) % CAN_RX_CAP;
        if next == self.tail {
            return false;
        }
        self.buf[self.head] = frame;
        self.head = next;
        true
    }

    fn pop(&mut self) -> Option<CanFrame> {
        if self.head == self.tail {
            return None;
        }
        let frame = self.buf[self.tail];
        self.tail = (self.tail + 1) % CAN_RX_CAP;
        Some(frame)
    }

    fn available(&self) -> usize {
        if self.head >= self.tail { self.head - self.tail } else { CAN_RX_CAP - self.tail + self.head }
    }

    fn filters(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.filters[..self.filter_count as usize].iter().map(|f| (f.id, f.mask))
    }

    /// Take a received frame: dropped when no filter passes it, counted as
    /// an error when the ring is full (discard and count, as the UDP path).
    fn deliver(&mut self, frame: CanFrame) {
        if !can_filters_pass(self.filters(), frame.id) {
            return;
        }
        if self.push(frame) {
            self.count = self.count.wrapping_add(1);
        } else {
            self.err_count = self.err_count.wrapping_add(1);
        }
    }
}

/// The contract's match: no filter passes everything, else an identifier
/// `x` passes a filter when `x & mask == id & mask`, whatever its format.
pub fn can_filters_pass(mut filters: impl Iterator<Item = (u32, u32)>, x: u32) -> bool {
    if cfg!(feature = "can-hw-filter-only-canary") {
        return true;
    }
    let mut none = true;
    let hit = filters.any(|(id, mask)| {
        none = false;
        x & mask == id & mask
    });
    hit || none
}

struct CanDriver {
    state: CanState,
    bitrate: u32,
    tx_count: u32,
    rx: RxSide,
}

impl CanDriver {
    const fn new() -> Self {
        Self { state: CanState::Uninit, bitrate: CAN_DEFAULT_BITRATE, tx_count: 0, rx: RxSide::new() }
    }

    fn backend(&self) -> CanBackend {
        if hw_attached() {
            CanBackend::Mcp2515
        } else if cfg!(feature = "can-loopback") && self.state != CanState::Uninit {
            CanBackend::Loopback
        } else {
            CanBackend::None
        }
    }

    /// The filter list, for the chip.
    #[cfg(feature = "can-mcp2515")]
    fn filter_list(&self) -> ([(u32, u32); CAN_MAX_FILTERS], usize) {
        let mut list = [(0u32, 0u32); CAN_MAX_FILTERS];
        for (slot, f) in list.iter_mut().zip(self.rx.filters()) {
            *slot = f;
        }
        (list, self.rx.filter_count as usize)
    }
}

fn hw_attached() -> bool {
    #[cfg(feature = "can-mcp2515")]
    return hw::ATTACHED.load(core::sync::atomic::Ordering::Acquire);
    #[cfg(not(feature = "can-mcp2515"))]
    false
}

/// Change the filter list with `edit` under the spinlock, then program the
/// chip from it (holding the chip's claim throughout, so two changes do not
/// interleave); a refusal puts the list back.
fn change_filters(edit: impl FnOnce(&mut RxSide) -> Result<(), u32>) -> Result<(), u32> {
    let mut edit = Some(edit);
    #[cfg(feature = "can-mcp2515")]
    if let Some(r) = hw::with_chip(|a| {
        let (kept, list, n) = {
            let mut drv = CAN.lock();
            let kept = (drv.rx.filters, drv.rx.filter_count);
            edit.take().map_or(Ok(()), |e| e(&mut drv.rx))?;
            let (list, n) = drv.filter_list();
            (kept, list, n)
        };
        let r = a.chip.set_filters(&list[..n]).map_err(hw_code);
        if r.is_err() {
            let mut drv = CAN.lock();
            (drv.rx.filters, drv.rx.filter_count) = kept;
        }
        r
    }) {
        return r;
    }
    edit.take().map_or(Ok(()), |e| e(&mut CAN.lock().rx))
}

/// The interface's outcome for a chip error.
#[cfg(feature = "can-mcp2515")]
fn hw_code(e: crate::mcp2515::Error) -> u32 {
    use crate::mcp2515::Error;
    match e {
        Error::Busy | Error::Mode => outcome::BUSY,
        Error::Listening => outcome::NOT_READY,
        Error::Bitrate => outcome::UNSUPPORTED,
        Error::BusOff | Error::Bus | Error::NotPresent | Error::Oscillator => outcome::FAULT,
    }
}

static CAN: SpinLock<CanDriver> = SpinLock::new(CanDriver::new());

/// Start the controller: the attached MCP2515 already is; otherwise the
/// loopback when it is built; otherwise nothing, and the state stays
/// `Uninit`. Returns the backend that serves the interface.
pub fn can_init() -> CanBackend {
    can_init_with_bitrate(CAN_DEFAULT_BITRATE)
}

/// [`can_init`] at `bitrate` (the loopback only: an attached chip keeps the
/// bitrate it was probed with).
pub fn can_init_with_bitrate(bitrate: u32) -> CanBackend {
    let mut drv = CAN.lock();
    if hw_attached() {
        azos_records::kprintln!("[CAN] MCP2515 at {} bps", drv.bitrate);
        return CanBackend::Mcp2515;
    }
    if cfg!(feature = "can-loopback") {
        drv.bitrate = bitrate;
        drv.state = CanState::Active;
        azos_records::kprintln!("[CAN] loopback at {} bps (no wire)", bitrate);
        CanBackend::Loopback
    } else {
        azos_records::kprintln!("[CAN] no controller");
        CanBackend::None
    }
}

/// Which backend serves the interface now.
pub fn can_backend() -> CanBackend {
    CAN.lock().backend()
}

/// Send a frame: `NOT_READY` before the controller is started or while the
/// MCP2515 listens for the bus's rate, `FAULT` off
/// the bus or on a failed transfer, `BUSY` when the chip has no transmit
/// buffer the frame may take.
pub fn can_send(frame: &CanFrame) -> Result<(), u32> {
    let ready = || match CAN.lock().state {
        CanState::Uninit => Err(outcome::NOT_READY),
        CanState::BusOff => Err(outcome::FAULT),
        CanState::Active => Ok(()),
    };
    #[cfg(feature = "can-mcp2515")]
    if let Some(r) = hw::with_chip(|a| {
        ready()?;
        a.chip.send(&frame.to_iface()).map_err(hw_code)?;
        let mut drv = CAN.lock();
        drv.tx_count = drv.tx_count.wrapping_add(1);
        Ok(())
    }) {
        return r;
    }
    ready()?;
    let mut drv = CAN.lock();
    drv.rx.deliver(*frame);
    drv.tx_count = drv.tx_count.wrapping_add(1);
    Ok(())
}

/// Receive a CAN frame. Returns None if buffer empty.
pub fn can_recv() -> Option<CanFrame> {
    CAN.lock().rx.pop()
}

/// Inject a frame into the RX ring as if received (tests). A full ring drops
/// it and counts an error; the filters do not apply.
pub fn can_inject(frame: &CanFrame) {
    let mut drv = CAN.lock();
    if !drv.rx.push(*frame) {
        azos_records::kwarn!("[CAN] RX buffer full, frame dropped");
        drv.rx.err_count = drv.rx.err_count.wrapping_add(1);
    } else {
        drv.rx.count = drv.rx.count.wrapping_add(1);
    }
}

/// Set the bitrate: the loopback has no wire to retime; the MCP2515 is
/// reprogrammed (`UNSUPPORTED` when its oscillator cannot make the rate).
pub fn can_set_bitrate(bitrate: u32) -> Result<(), u32> {
    #[cfg(feature = "can-mcp2515")]
    if let Some(r) = hw::with_chip(|a| {
        a.chip.set_bitrate(bitrate).map_err(hw_code)?;
        CAN.lock().bitrate = bitrate;
        Ok(())
    }) {
        return r;
    }
    CAN.lock().bitrate = bitrate;
    Ok(())
}

/// Rejoin the bus after bus-off, or join it for an MCP2515 still listening
/// for the rate. `false` before the controller is started or when the chip
/// did not take normal mode; served and unchanged when it is on the bus.
pub fn can_recover() -> bool {
    let step = |rejoin: &mut dyn FnMut() -> bool| {
        let state = CAN.lock().state;
        match state {
            CanState::Uninit => false,
            CanState::Active => rejoin(),
            CanState::BusOff => {
                if !rejoin() {
                    return false;
                }
                CAN.lock().state = CanState::Active;
                true
            }
        }
    };
    #[cfg(feature = "can-mcp2515")]
    if let Some(r) = hw::with_chip(|a| step(&mut || a.chip.recover().is_ok())) {
        return r;
    }
    step(&mut || true)
}

/// Add an ID filter. `BUSY` when the list is full; the chip's refusal
/// leaves the list as it was.
pub fn can_add_filter(id: u32, mask: u32) -> Result<(), u32> {
    change_filters(|rx| {
        let idx = rx.filter_count as usize;
        if idx >= CAN_MAX_FILTERS {
            return Err(outcome::BUSY);
        }
        rx.filters[idx] = CanFilter { id, mask };
        rx.filter_count += 1;
        Ok(())
    })
}

/// Clear all filters (accept all frames).
pub fn can_clear_filters() -> Result<(), u32> {
    change_filters(|rx| {
        rx.filter_count = 0;
        Ok(())
    })
}

/// Get number of frames available to receive.
pub fn can_available() -> usize {
    CAN.lock().rx.available()
}

/// Get CAN bus state.
pub fn can_get_state() -> CanState {
    CAN.lock().state
}

/// Get statistics: (rx_count, tx_count, err_count).
pub fn can_stats() -> (u32, u32, u32) {
    let drv = CAN.lock();
    (drv.rx.count, drv.tx_count, drv.rx.err_count)
}

/// One service step of the attached MCP2515: nothing when its INT line says
/// it has nothing to say, else every received frame into the ring through
/// the filters, its overflows counted as errors, and its bus-off taken as the
/// controller's. `false` when no chip is attached (the caller stops).
pub fn can_service() -> bool {
    #[cfg(feature = "can-mcp2515")]
    return hw::with_chip(|a| {
        if a.int.as_mut().and_then(|l| l.asserted()) == Some(false) {
            return;
        }
        let r = a.chip.service(&mut |f| CAN.lock().rx.deliver(CanFrame::from_iface(&f)));
        let mut drv = CAN.lock();
        match r {
            Ok(s) => {
                drv.rx.err_count = drv.rx.err_count.wrapping_add(s.overflowed);
                if s.bus_off {
                    drv.state = CanState::BusOff;
                    drop(drv);
                    azos_records::kwarn!("[CAN] MCP2515 bus-off: held off the bus until recover");
                }
            }
            Err(_) => drv.rx.err_count = drv.rx.err_count.wrapping_add(1),
        }
    })
    .is_some();
    #[cfg(not(feature = "can-mcp2515"))]
    false
}

/// Print CAN bus status.
pub fn can_info() {
    {
        let drv = CAN.lock();
        let state_str = match drv.state {
            CanState::Uninit => "Uninitialized",
            CanState::Active => "Active",
            CanState::BusOff => "Bus-Off",
        };
        azos_records::kconsoleln!("[CAN] {:?}: {} @ {} bps", drv.backend(), state_str, drv.bitrate);
        azos_records::kconsoleln!("[CAN] RX: {} frames ({} buffered), TX: {}, ERR: {}",
                          drv.rx.count, drv.rx.available(), drv.tx_count, drv.rx.err_count);
        azos_records::kconsoleln!("[CAN] Filters: {}/{}", drv.rx.filter_count, CAN_MAX_FILTERS);
    }
    #[cfg(feature = "can-mcp2515")]
    hw::with_chip(|a| {
        let s = a.chip.stats();
        let rxs = a.chip.rx_status().unwrap_or(0);
        azos_records::kconsoleln!(
            "[CAN] MCP2515{}: TEC {} REC {} EFLG {:#04x}{}{} overflow {} bus-off {} RX STATUS {:#04x}",
            if a.chip.joined() { "" } else { " (listening)" }, s.tec, s.rec, s.eflg,
            if s.tx_passive() { " tx-passive" } else { "" },
            if s.rx_passive() { " rx-passive" } else { "" },
            s.overflow, s.bus_off, rxs);
    });
}

// ---------------------------------------------------------------------------
// The `Can` interface (azos_devif::can)
// ---------------------------------------------------------------------------
//
// The host checks the op class the capability carries (`WRITE` sends, `READ`
// receives and observes, `EXEC` controls the bus) before it calls in; this
// layer checks the frame against the controller and maps its answer to the
// interface's outcome.

use azos_devif::can as iface;
use azos_devif::{outcome, Out};

/// The `Can` interface over the one controller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CanPort;

impl CanFrame {
    pub fn from_iface(f: &iface::Frame) -> CanFrame {
        let mut data = [0u8; CAN_MAX_DLC];
        f.copy_to(&mut data);
        CanFrame {
            id: f.id,
            len: f.len as u8,
            data,
            extended: f.flags & iface::FLAG_EXTENDED != 0,
            rtr: f.flags & iface::FLAG_RTR != 0,
            ts_ns: 0,
        }
    }

    pub fn to_iface(&self) -> iface::Frame {
        let flags = if self.extended { iface::FLAG_EXTENDED } else { 0 } | if self.rtr { iface::FLAG_RTR } else { 0 };
        let n = (self.len as usize).min(CAN_MAX_DLC);
        // A remote request carries no data, whatever the buffer held.
        let data: &[u8] = if self.rtr { &[] } else { &self.data[..n] };
        let mut f = iface::Frame::new(self.id, flags, data);
        f.len = n as u32;
        f.ts_ns = self.ts_ns;
        f
    }
}

fn served(r: Result<(), u32>) -> Out<()> {
    match r {
        Ok(()) => Out::ok(()),
        Err(c) => Out::err(c),
    }
}

impl azos_devif::Can for CanPort {
    fn send(&mut self, frame: iface::Frame) -> Out<()> {
        if let Err(c) = frame.check_send() {
            return Out::err(c);
        }
        served(can_send(&CanFrame::from_iface(&frame)))
    }

    fn recv(&mut self) -> Out<iface::Frame> {
        match can_recv() {
            Some(f) => Out::ok(f.to_iface()),
            None => Out::err(outcome::NOT_READY),
        }
    }

    fn add_filter(&mut self, id: u32, mask: u32) -> Out<()> {
        served(can_add_filter(id, mask))
    }

    fn clear_filters(&mut self) -> Out<()> {
        served(can_clear_filters())
    }

    fn set_bitrate(&mut self, bps: u32) -> Out<()> {
        if !(iface::BITRATE_MIN..=iface::BITRATE_MAX).contains(&bps) {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        served(can_set_bitrate(bps))
    }

    fn state(&self) -> Out<u32> {
        Out::ok(match can_get_state() {
            CanState::Uninit => iface::STATE_UNINIT,
            CanState::Active => iface::STATE_ACTIVE,
            CanState::BusOff => iface::STATE_BUS_OFF,
        })
    }

    fn recover(&mut self) -> Out<()> {
        if can_recover() { Out::ok(()) } else { Out::err(outcome::NOT_READY) }
    }
}
