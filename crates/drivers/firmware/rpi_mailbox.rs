// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! VideoCore property-tag mailbox (channel 8). A call spins at most [`SPIN_LIMIT`] polls and never blocks.
//! Once the address is posted the firmware owns the buffer until it answers. A give-up leaves the mailbox pending, and a move while pending stays [`MailboxError::Moved`].

#![cfg_attr(target_os = "none", no_std)]
#![deny(missing_docs)]

use azos_drvkit::{Mmio, Width};

/// The property-tags channel, ARM to VideoCore.
pub const CHANNEL_PROPERTY: u32 = 8;

/// Offset of the read side's data register.
pub const REG_READ: usize = 0x00;
/// Offset of the read side's status register.
pub const REG_READ_STATUS: usize = 0x18;
/// Offset of the write side's data register.
pub const REG_WRITE: usize = 0x20;
/// Offset of the write side's status register.
pub const REG_WRITE_STATUS: usize = 0x38;
/// Read status: nothing to read.
pub const STATUS_EMPTY: u32 = 1 << 30;
/// Write status: no room to write.
pub const STATUS_FULL: u32 = 1 << 31;

/// Polls of a status register before a call gives up.
pub const SPIN_LIMIT: u32 = 1_000_000;
/// Words a pending mailbox reads, at most, looking for its overdue answer.
const MAX_DRAIN: u32 = 16;

/// Message code: a request.
pub const CODE_REQUEST: u32 = 0;
/// Message code: the firmware processed the request.
pub const CODE_RESPONSE_OK: u32 = 0x8000_0000;
/// Message code: the firmware could not parse the request.
pub const CODE_RESPONSE_ERROR: u32 = 0x8000_0001;
/// Tag code bit: the firmware answered this tag. The low 31 bits are the value length in bytes.
pub const TAG_RESPONSE: u32 = 1 << 31;

/// Tag: get a clock's current rate (`clock id` -> `clock id, Hz`).
pub const TAG_GET_CLOCK_RATE: u32 = 0x0003_0002;
/// Tag: get a clock's maximum rate.
pub const TAG_GET_MAX_CLOCK_RATE: u32 = 0x0003_0004;
/// Tag: get a clock's minimum rate.
pub const TAG_GET_MIN_CLOCK_RATE: u32 = 0x0003_0007;
/// Tag: get a sensor's temperature (`sensor id` -> `sensor id, m°C`).
pub const TAG_GET_TEMPERATURE: u32 = 0x0003_0006;
/// Tag: get the temperature at which the firmware throttles or shuts down.
pub const TAG_GET_MAX_TEMPERATURE: u32 = 0x0003_000A;
/// Tag: set a clock's rate (`clock id, Hz, skip turbo` -> `clock id, Hz`).
pub const TAG_SET_CLOCK_RATE: u32 = 0x0003_8002;

/// Clock id of the ARM cores.
pub const CLOCK_ARM: u32 = 3;
/// Set power: `device id`, `state` (bit 0 on, bit 1 wait). Answer: id and state reached (bit 0 on, bit 1 no such device).
pub const TAG_SET_POWER_STATE: u32 = 0x0002_8001;
/// [`TAG_SET_POWER_STATE`]'s state bits: on.
pub const POWER_ON: u32 = 1 << 0;
/// In a request, wait until the device is in the state asked.
pub const POWER_WAIT: u32 = 1 << 1;
/// In an answer, the firmware has no such device.
pub const POWER_NO_DEVICE: u32 = 1 << 1;
/// USB host controller device id in the power tags (U-Boot `BCM2835_MBOX_POWER_DEVID_USB_HCD`, Linux `RPI_OLD_POWER_DOMAIN_USB`).
pub const POWER_DEVICE_USB_HCD: u32 = 3;

/// Power-tag device id for `power-domains = <&power N>` (`raspberrypi,bcm2835-power`). Only USB (domain 6) is listed.
pub const fn power_device_for_domain(domain: u32) -> Option<u32> {
    /// `RPI_POWER_DOMAIN_USB`.
    const DOMAIN_USB: u32 = 6;
    match domain {
        DOMAIN_USB => Some(POWER_DEVICE_USB_HCD),
        _ => None,
    }
}
/// Temperature id of the SoC.
pub const TEMP_SOC: u32 = 0;

/// Words for any typed request: header (2), widest tag (3 + 3), end tag, rounded up to 16 bytes.
pub const MSG_WORDS: usize = 12;

const HEADER: usize = 2;
const TAG_HEADER: usize = 3;

/// Why a message could not be built, posted or understood.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxError {
    /// The buffer is too small for the tag.
    NoRoom,
    /// The firmware did not answer within [`SPIN_LIMIT`] polls.
    Timeout,
    /// No VideoCore-reachable address. Nothing was posted, or the firmware would write its answer somewhere else.
    BadAddress,
    /// The firmware refused the message ([`CODE_RESPONSE_ERROR`]) or answered with an unknown code.
    Refused,
    /// No response for the tag asked, or the value is shorter than the request expects.
    NoResponse,
    /// The answer is for a message other than the one posted.
    Mismatch,
    /// An earlier call gave up and the firmware has not answered. The buffer is still the firmware's, so nothing was posted.
    Pending,
    /// No device with that id ([`POWER_NO_DEVICE`]), or the firmware did not reach the state asked.
    NoDevice,
    /// Moved while an answer was owed. The firmware may still write the old address, so this mailbox never posts again.
    Moved,
}

/// `N` words. The mailbox takes the address in its high 28 bits, so the buffer is 16-byte aligned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct MsgBuf<const N: usize> {
    words: [u32; N],
    /// Words in use, header and end tag included, once [`MsgBuf::finish`] has run.
    len: usize,
}

impl<const N: usize> MsgBuf<N> {
    /// An empty request: header only.
    pub const fn new() -> Self {
        Self { words: [0; N], len: HEADER }
    }

    /// Start over.
    pub fn clear(&mut self) {
        self.words = [0; N];
        self.len = HEADER;
    }

    /// The words, as the firmware sees them.
    pub fn words(&self) -> &[u32; N] {
        &self.words
    }

    /// Append a tag. `value_words` is the value buffer (at least `value.len()`, since the answer may be longer). Returns the value's word index.
    pub fn tag(&mut self, id: u32, value: &[u32], value_words: usize) -> Result<usize, MailboxError> {
        let vw = value_words.max(value.len());
        if self.len + TAG_HEADER + vw + 1 > N {
            return Err(MailboxError::NoRoom);
        }
        let at = self.len;
        self.words[at] = id;
        self.words[at + 1] = (vw * 4) as u32;
        self.words[at + 2] = CODE_REQUEST;
        self.words[at + TAG_HEADER..at + TAG_HEADER + value.len()].copy_from_slice(value);
        for w in &mut self.words[at + TAG_HEADER + value.len()..at + TAG_HEADER + vw] {
            *w = 0;
        }
        self.len = at + TAG_HEADER + vw;
        Ok(at + TAG_HEADER)
    }

    /// End tag and total size in bytes. A message is sent only after this.
    pub fn finish(&mut self) {
        self.words[self.len] = 0;
        self.words[0] = ((self.len + 1) * 4) as u32;
        self.words[1] = CODE_REQUEST;
    }

    /// The value words the firmware wrote for tag `id`, after a call.
    pub fn response(&self, id: u32) -> Result<&[u32], MailboxError> {
        match self.words[1] {
            CODE_RESPONSE_OK => {}
            _ => return Err(MailboxError::Refused),
        }
        let end = (self.words[0] as usize / 4).min(N);
        let mut at = HEADER;
        while at + TAG_HEADER <= end && self.words[at] != 0 {
            let size = self.words[at + 1] as usize / 4;
            let code = self.words[at + 2];
            let value = at + TAG_HEADER;
            if value + size > end {
                return Err(MailboxError::NoResponse);
            }
            if self.words[at] == id {
                if code & TAG_RESPONSE == 0 {
                    return Err(MailboxError::NoResponse);
                }
                let written = ((code & !TAG_RESPONSE) as usize).div_ceil(4).min(size);
                return Ok(&self.words[value..value + written]);
            }
            at = value + size;
        }
        Err(MailboxError::NoResponse)
    }

    /// Request: the temperature of sensor `id`.
    pub fn get_temperature(id: u32) -> Self {
        Self::single(TAG_GET_TEMPERATURE, &[id], 2)
    }
    /// Request: the temperature at which sensor `id` is a danger.
    pub fn get_max_temperature(id: u32) -> Self {
        Self::single(TAG_GET_MAX_TEMPERATURE, &[id], 2)
    }
    /// Request: the current rate of clock `id`.
    pub fn get_clock_rate(id: u32) -> Self {
        Self::single(TAG_GET_CLOCK_RATE, &[id], 2)
    }
    /// Request: the minimum rate of clock `id`.
    pub fn get_min_clock_rate(id: u32) -> Self {
        Self::single(TAG_GET_MIN_CLOCK_RATE, &[id], 2)
    }
    /// Request: the maximum rate of clock `id`.
    pub fn get_max_clock_rate(id: u32) -> Self {
        Self::single(TAG_GET_MAX_CLOCK_RATE, &[id], 2)
    }
    /// Set clock `id` to `hz`. `skip_turbo` = 1 keeps the firmware from changing the turbo setting. 0 lets it.
    pub fn set_clock_rate(id: u32, hz: u32, skip_turbo: u32) -> Self {
        Self::single(TAG_SET_CLOCK_RATE, &[id, hz, skip_turbo], 3)
    }

    /// Request: power device `id` on (or off), waiting for the change.
    pub fn set_power_state(id: u32, on: bool) -> Self {
        Self::single(TAG_SET_POWER_STATE, &[id, if on { POWER_ON } else { 0 } | POWER_WAIT], 2)
    }

    /// Whether device `id` is on. [`MailboxError::NoDevice`] if the firmware has none, or answered for another device.
    pub fn power_state(&self, id: u32) -> Result<bool, MailboxError> {
        let v = self.response(TAG_SET_POWER_STATE)?;
        let (&dev, &state) = (v.first().ok_or(MailboxError::NoResponse)?, v.get(1).ok_or(MailboxError::NoResponse)?);
        if dev != id || state & POWER_NO_DEVICE != 0 {
            return Err(MailboxError::NoDevice);
        }
        Ok(state & POWER_ON != 0)
    }

    /// One tag. `N` must hold it. The typed requests need [`MSG_WORDS`].
    fn single(id: u32, value: &[u32], value_words: usize) -> Self {
        let mut b = Self::new();
        // A buffer too small for one tag still finishes: no tag, so `response` finds none.
        let _ = b.tag(id, value, value_words);
        b.finish();
        b
    }

    /// Temperature answer, milli-degrees Celsius.
    pub fn temperature(&self, tag: u32) -> Result<i32, MailboxError> {
        let v = self.response(tag)?;
        v.get(1).map(|&m| m as i32).ok_or(MailboxError::NoResponse)
    }

    /// Decode a clock answer (`get`, `min`, `max` or `set`): Hz.
    pub fn clock_rate(&self, tag: u32) -> Result<u32, MailboxError> {
        let v = self.response(tag)?;
        v.get(1).copied().ok_or(MailboxError::NoResponse)
    }
}

impl<const N: usize> Default for MsgBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Register window, plus the message buffer's bus address and cache maintenance.
pub trait MailboxPort: Mmio {
    /// VideoCore bus address of `len` bytes at `buf` (16-byte aligned), or `None` if any byte is unreachable. Nothing is posted then.
    fn bus_addr(&self, buf: *const u8, len: usize) -> Option<u32>;
    /// Make the CPU's writes to `buf` visible to the VideoCore. An uncached buffer does nothing.
    fn clean(&mut self, buf: *mut u8, len: usize) {
        let _ = (buf, len);
    }
    /// Drop the CPU's cached copy of `buf` so the next read sees the VideoCore's write. An uncached buffer does nothing.
    fn invalidate(&mut self, buf: *mut u8, len: usize) {
        let _ = (buf, len);
    }
}

/// Mailbox and the buffer the firmware writes. Keep it at a fixed address. A move while pending cannot vouch for the old one.
pub struct Mailbox<P> {
    port: P,
    buf: MsgBuf<MSG_WORDS>,
    /// Posted word and buffer address, set until that answer is read.
    owed: Option<Owed>,
}

#[derive(Clone, Copy)]
struct Owed {
    word: u32,
    buf_at: usize,
}

impl<P: MailboxPort> Mailbox<P> {
    /// Wrap `port`.
    pub const fn new(port: P) -> Self {
        Self { port, buf: MsgBuf::new(), owed: None }
    }

    /// The port.
    pub fn port(&mut self) -> &mut P {
        &mut self.port
    }

    /// Is an answer owed (an earlier call gave up)?
    pub fn pending(&self) -> bool {
        self.owed.is_some()
    }

    fn buf_ptr(&mut self) -> *mut u8 {
        self.buf.words.as_mut_ptr() as *mut u8
    }

    /// Look once for the answer an earlier call gave up on. Success means the buffer is ours again.
    fn reclaim(&mut self) -> Result<(), MailboxError> {
        let Some(owed) = self.owed else { return Ok(()) };
        if owed.buf_at != self.buf_ptr() as usize {
            return Err(MailboxError::Moved);
        }
        // At most [`MAX_DRAIN`] waiting words. A word for another buffer is skipped.
        let mut seen = 0;
        while self.port.read32(REG_READ_STATUS) & STATUS_EMPTY == 0 {
            if self.port.read32(REG_READ) == owed.word {
                self.owed = None;
                return Ok(());
            }
            seen += 1;
            if seen > MAX_DRAIN {
                break;
            }
        }
        Err(MailboxError::Pending)
    }

    /// Post `req` and wait. The firmware writes the mailbox's own buffer, which is returned for decoding.
    fn transact(&mut self, req: MsgBuf<MSG_WORDS>) -> Result<&MsgBuf<MSG_WORDS>, MailboxError> {
        self.reclaim()?;
        self.buf = req;
        let ptr = self.buf_ptr();
        let bytes = self.buf.words[0] as usize;
        let Some(bus) = self.port.bus_addr(ptr as *const u8, bytes) else {
            // Nothing was posted: the buffer is still ours.
            return Err(MailboxError::BadAddress);
        };
        let word = (bus & !0xF) | CHANNEL_PROPERTY;
        self.port.clean(ptr, bytes);

        let mut spins = 0;
        while self.port.read32(REG_WRITE_STATUS) & STATUS_FULL != 0 {
            spins += 1;
            if spins > SPIN_LIMIT {
                // Nothing was posted: the buffer is still ours.
                return Err(MailboxError::Timeout);
            }
        }
        self.port.write32(REG_WRITE, word);
        // From here the buffer is the firmware's until it answers.
        self.owed = Some(Owed { word, buf_at: ptr as usize });

        // Other channels may arrive first. The whole wait is bounded, so a flood of foreign words cannot hold the caller.
        let mut foreign = 0;
        loop {
            let mut spins = 0;
            while self.port.read32(REG_READ_STATUS) & STATUS_EMPTY != 0 {
                spins += 1;
                if spins > SPIN_LIMIT {
                    return Err(MailboxError::Timeout);
                }
            }
            let got = self.port.read32(REG_READ);
            if got == word {
                break;
            }
            if got & 0xF == CHANNEL_PROPERTY {
                // Our channel, another buffer: not this call's answer, and ours is still owed.
                return Err(MailboxError::Mismatch);
            }
            foreign += 1;
            if foreign > SPIN_LIMIT {
                return Err(MailboxError::Timeout);
            }
        }
        self.owed = None;
        self.port.invalidate(ptr, bytes);
        match self.buf.words[1] {
            CODE_RESPONSE_OK => Ok(&self.buf),
            _ => Err(MailboxError::Refused),
        }
    }

    /// The SoC temperature, milli-degrees Celsius.
    pub fn soc_temperature(&mut self) -> Result<i32, MailboxError> {
        self.transact(MsgBuf::get_temperature(TEMP_SOC))?.temperature(TAG_GET_TEMPERATURE)
    }

    /// The ARM clock's current rate, Hz.
    pub fn arm_clock_rate(&mut self) -> Result<u32, MailboxError> {
        self.transact(MsgBuf::get_clock_rate(CLOCK_ARM))?.clock_rate(TAG_GET_CLOCK_RATE)
    }

    /// The ARM clock's minimum rate, Hz.
    pub fn arm_min_clock_rate(&mut self) -> Result<u32, MailboxError> {
        self.transact(MsgBuf::get_min_clock_rate(CLOCK_ARM))?.clock_rate(TAG_GET_MIN_CLOCK_RATE)
    }

    /// The ARM clock's maximum rate, Hz.
    pub fn arm_max_clock_rate(&mut self) -> Result<u32, MailboxError> {
        self.transact(MsgBuf::get_max_clock_rate(CLOCK_ARM))?.clock_rate(TAG_GET_MAX_CLOCK_RATE)
    }

    /// Power device `id` on and wait. [`MailboxError::NoDevice`] if the firmware has none, or it stayed off.
    pub fn power_on(&mut self, id: u32) -> Result<(), MailboxError> {
        match self.transact(MsgBuf::set_power_state(id, true))?.power_state(id)? {
            true => Ok(()),
            false => Err(MailboxError::NoDevice),
        }
    }

    /// Set the ARM clock to `hz` and return the rate the firmware settled on. Turbo is left alone.
    pub fn set_arm_clock_rate(&mut self, hz: u32) -> Result<u32, MailboxError> {
        self.transact(MsgBuf::set_clock_rate(CLOCK_ARM, hz, 1))?.clock_rate(TAG_SET_CLOCK_RATE)
    }
}

/// Where a known board maps ARM RAM into the VideoCore's view: `alias` is OR-ed in, and only addresses below what it leaves free are reachable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BusWindow {
    alias: u32,
}

/// Uncached alias of the 32-bit-bus Pis (BCM2835/6/7 and BCM2711 legacy view) at 0xC000_0000. It reaches the first GiB.
pub const ALIAS_UNCACHED: u32 = 0xC000_0000;

/// SoCs whose bus map is known. An unmeasured SoC is not given the firmware's DMA.
/// BCM2712 (Pi 5) is the identity map: `bcm2712.dtsi` (Linux v7.3.10) has no `dma-ranges` on `soc` or `/firmware`, and the mailbox word stops at 4 GiB. A tree declaration, not a boot on the board.
const KNOWN_SOCS: [(&[u8], BusWindow); 5] = [
    (b"brcm,bcm2835", BusWindow::UNCACHED),
    (b"brcm,bcm2836", BusWindow::UNCACHED),
    (b"brcm,bcm2837", BusWindow::UNCACHED),
    (b"brcm,bcm2711", BusWindow::UNCACHED),
    (b"brcm,bcm2712", BusWindow::IDENTITY),
];

impl BusWindow {
    /// The window of the 32-bit-bus Pis: [`ALIAS_UNCACHED`], first GiB of RAM.
    pub const UNCACHED: Self = Self { alias: ALIAS_UNCACHED };

    /// BCM2712 (Pi 5): bus address is the physical address, as far as a 32-bit mailbox word reaches (4 GiB).
    pub const IDENTITY: Self = Self { alias: 0 };

    /// Window for root `compatible` (`root` is NUL-separated, as the tree stores it). The first string that names a known SoC decides.
    pub fn for_root_compatible(root: &[u8]) -> Option<Self> {
        root.split(|&b| b == 0).find_map(|s| KNOWN_SOCS.iter().find(|(c, _)| *c == s).map(|&(_, w)| w))
    }

    /// Bus address of `len` bytes at `phys`, or `None` if any byte is outside the alias (the OR must not change it, and it must fit 32 bits). Identity maps the first 4 GiB.
    pub fn bus_addr(&self, phys: u64, len: usize) -> Option<u32> {
        let reach = u64::from(!self.alias) + 1;
        let end = phys.checked_add(len as u64)?;
        if end > reach {
            return None;
        }
        Some(phys as u32 | self.alias)
    }
}

/// Kernel address to physical, and cache maintenance of the message buffer.
pub trait DmaHooks {
    /// Physical address of `buf`.
    fn phys(&self, buf: *const u8) -> u64;
    /// Make the CPU's writes to `buf` visible to the VideoCore.
    fn clean(&mut self, buf: *mut u8, len: usize);
    /// Drop the CPU's cached copy of `buf` so the next read sees what the VideoCore wrote.
    fn invalidate(&mut self, buf: *mut u8, len: usize);
}

/// Registers from the `brcm,bcm2835-mbox` `reg`, the board's bus window, and the platform hooks.
pub struct MmioPort<R, H> {
    regs: R,
    window: BusWindow,
    hooks: H,
}

impl<R: Mmio, H: DmaHooks> MmioPort<R, H> {
    /// A port over the mailbox registers `regs`.
    ///
    /// # Safety
    /// The [`Mailbox`] over this port must live in memory the VideoCore can reach through `window`. The port checks the address, not that `window` is the board's.
    pub const unsafe fn new(regs: R, window: BusWindow, hooks: H) -> Self {
        Self { regs, window, hooks }
    }
}

impl<R: Mmio, H> Mmio for MmioPort<R, H> {
    #[inline(always)]
    fn load(&self, off: usize, w: Width) -> u64 {
        self.regs.load(off, w)
    }
    #[inline(always)]
    fn store(&self, off: usize, w: Width, v: u64) {
        self.regs.store(off, w, v)
    }
    #[inline(always)]
    fn base(&self) -> usize {
        self.regs.base()
    }
}

impl<R: Mmio, H: DmaHooks> MailboxPort for MmioPort<R, H> {
    fn bus_addr(&self, buf: *const u8, len: usize) -> Option<u32> {
        self.window.bus_addr(self.hooks.phys(buf), len)
    }
    fn clean(&mut self, buf: *mut u8, len: usize) {
        self.hooks.clean(buf, len);
    }
    fn invalidate(&mut self, buf: *mut u8, len: usize) {
        self.hooks.invalidate(buf, len);
    }
}
