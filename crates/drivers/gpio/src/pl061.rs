// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ARM PrimeCell PL061 GPIO (`arm,pl061`): eight lines, the GPIO of QEMU's aarch64 `virt` (its power key is line 3).
//! `GPIODATA` is 256 words: address bits 9:2 mask the access, so a read returns and a write changes only the
//! lines whose mask bit is set. One store with one mask bit drives one line and cannot disturb its neighbours.
//! `GPIODIR` (1 = output) and `GPIOIE` are the read-modify-writes; the caller serializes them.

use crate::chips::{line_mask, Arena, DeviceState, Fault, GpioChip, RegisterError};
use crate::gpio::GpioDir;
use azos_drvkit::Mmio;
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicUsize, Ordering};

pub const PINS: u32 = 8;

pub mod reg {
    pub const GPIODATA: usize = 0x000;
    pub const GPIODIR: usize = 0x400;
    pub const GPIOIS: usize = 0x404;
    pub const GPIOIBE: usize = 0x408;
    pub const GPIOIEV: usize = 0x40C;
    pub const GPIOIE: usize = 0x410;
    pub const GPIOMIS: usize = 0x418;
    pub const GPIOIC: usize = 0x41C;
    pub const PERIPH_ID0: usize = 0xFE0;
}

/// PeriphID0..3 then PCellID0..3, low byte of each word.
pub const ID: [u8; 8] = [0x61, 0x10, 0x04, 0x00, 0x0D, 0xF0, 0x05, 0xB1];

/// The `GPIODATA` word whose address masks exactly the lines of `mask`.
const fn data_off(mask: u32) -> usize {
    if cfg!(feature = "pl061-mask-canary") { reg::GPIODATA + (0xFF << 2) } else { reg::GPIODATA + ((mask as usize) << 2) }
}

const fn bit(pin: u32) -> Option<u32> {
    if pin < PINS { Some(1 << pin) } else { None }
}

pub struct Pl061<B> {
    bus: B,
}

impl<B: Mmio> Pl061<B> {
    pub const fn new(bus: B) -> Self {
        Self { bus }
    }

    /// The PrimeCell id registers name a PL061.
    pub fn identify(&self) -> bool {
        ID.iter().enumerate().all(|(i, &b)| self.bus.read32(reg::PERIPH_ID0 + 4 * i) & 0xFF == b as u32)
    }

    pub fn level(&self, pin: u32) -> Option<bool> {
        let b = bit(pin)?;
        Some(self.bus.read32(data_off(b)) & b != 0)
    }

    pub fn set_level(&self, pin: u32, high: bool) -> bool {
        let Some(b) = bit(pin) else { return false };
        self.bus.write32(data_off(b), if high { b } else { 0 });
        true
    }

    /// The lines of `mask`, in their places: one load.
    pub fn levels(&self, mask: u32) -> u32 {
        self.bus.read32(data_off(mask)) & mask
    }

    /// Drive the lines of `mask` to the same bits of `levels`: one store. Refused, nothing driven, unless all are outputs.
    pub fn set_levels(&self, mask: u32, levels: u32) -> bool {
        if self.bus.read32(reg::GPIODIR) & mask != mask {
            return false;
        }
        self.bus.write32(data_off(mask), levels & mask);
        true
    }

    pub fn is_output(&self, pin: u32) -> Option<bool> {
        let b = bit(pin)?;
        Some(self.bus.read32(reg::GPIODIR) & b != 0)
    }

    /// True only when the read-back holds the new direction.
    pub fn set_output(&self, pin: u32, output: bool) -> bool {
        let Some(b) = bit(pin) else { return false };
        let cur = self.bus.read32(reg::GPIODIR);
        self.bus.write32(reg::GPIODIR, if output { cur | b } else { cur & !b });
        (self.bus.read32(reg::GPIODIR) & b != 0) == output
    }

    /// Before the line is routed: every line masked, edge-sensitive, and nothing left latched.
    pub fn edge_irq_init(&self) {
        self.bus.write32(reg::GPIOIE, 0);
        self.bus.write32(reg::GPIOIS, 0);
        self.bus.write32(reg::GPIOIC, 0xFF);
    }

    /// Both edges of `pin` raise the line (`on`), or neither.
    pub fn set_both_edges(&self, pin: u32, on: bool) -> bool {
        let Some(b) = bit(pin) else { return false };
        self.put(reg::GPIOIBE, b, on);
        self.put(reg::GPIOIE, b, on);
        true
    }

    /// The rising edge of `pin` raises the line, or its falling one, and the other does not. An edge already latched is dropped.
    pub fn set_one_edge(&self, pin: u32, rising: bool) -> bool {
        let Some(b) = bit(pin) else { return false };
        self.put(reg::GPIOIBE, b, false);
        self.put(reg::GPIOIEV, b, rising);
        self.bus.write32(reg::GPIOIC, b);
        self.put(reg::GPIOIE, b, true);
        true
    }

    fn put(&self, off: usize, b: u32, on: bool) {
        let v = self.bus.read32(off) & !b;
        self.bus.write32(off, if on { v | b } else { v });
    }

    /// An unmasked edge of `pin` is latched: clear it (write-1-to-clear, this bit only).
    pub fn take(&self, pin: u32) -> bool {
        let Some(b) = bit(pin) else { return false };
        if self.bus.read32(reg::GPIOMIS) & b == 0 {
            return false;
        }
        self.bus.write32(reg::GPIOIC, b);
        true
    }
}

/// One key on a PL061 whose line the kernel owns: an edge of the key's is a press.
pub struct Key<B> {
    gpio: Pl061<B>,
    pin: u32,
}

impl<B: Mmio> Key<B> {
    /// `pin` interrupts as it goes active, and no other pin does. `None` for a block that is no PL061 or a pin it does not have. The
    /// line must not be enabled yet.
    pub fn arm(bus: B, pin: u32, active_low: bool) -> Option<Self> {
        let gpio = Pl061::new(bus);
        if !gpio.identify() {
            return None;
        }
        gpio.edge_irq_init();
        (gpio.set_output(pin, false) && gpio.set_one_edge(pin, !active_low)).then_some(Key { gpio, pin })
    }

    /// The key was pressed since the last call. Drops the controller's line.
    pub fn take(&self) -> bool {
        self.gpio.take(self.pin)
    }
}

/// One bound PL061 behind the `Gpio` interface. Base 0 is unbound: every op faults.
pub struct Pl061Chip {
    base: AtomicUsize,
    dir: SpinLock<()>,
}

impl Pl061Chip {
    pub const fn new() -> Self {
        Pl061Chip { base: AtomicUsize::new(0), dir: SpinLock::new(()) }
    }

    fn regs(&self) -> Result<Pl061<azos_drvkit::Window>, Fault> {
        match self.base.load(Ordering::Acquire) {
            0 => Err(Fault),
            // SAFETY: a non-zero base is the window the bus mapped for this device at `bring_up`.
            base => Ok(Pl061::new(unsafe { azos_drvkit::Window::new(base) })),
        }
    }
}

impl GpioChip for Pl061Chip {
    fn pins(&self) -> u32 {
        PINS
    }

    fn read(&self, pin: u32) -> Result<u32, Fault> {
        self.regs()?.level(pin).map(u32::from).ok_or(Fault)
    }

    fn write(&self, pin: u32, level: u32) -> Result<(), Fault> {
        let r = self.regs()?;
        if r.is_output(pin) != Some(true) {
            return Err(Fault);
        }
        if r.set_level(pin, level & 1 != 0) { Ok(()) } else { Err(Fault) }
    }

    fn set_dir(&self, pin: u32, dir: GpioDir) -> Result<(), Fault> {
        let r = self.regs()?;
        let _g = self.dir.lock();
        if r.set_output(pin, dir == GpioDir::Output) { Ok(()) } else { Err(Fault) }
    }

    fn read_lines(&self, first: u32, n: u32) -> Result<u32, Fault> {
        let mask = line_mask(first, n, PINS)?;
        Ok(self.regs()?.levels(mask) >> first)
    }

    fn write_lines(&self, first: u32, n: u32, levels: u32) -> Result<(), Fault> {
        let mask = line_mask(first, n, PINS)?;
        // A line that turns input between the look at the directions and the store would not be driven.
        let _g = self.dir.lock();
        if self.regs()?.set_levels(mask, levels << first) { Ok(()) } else { Err(Fault) }
    }

    fn may_sleep(&self) -> bool {
        false
    }
}

impl DeviceState for Pl061Chip {
    fn reset(&self) {
        self.base.store(0, Ordering::Release);
    }
}

/// Why a PL061 node did not become a controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pl061Error {
    Register(RegisterError),
    /// The id registers do not name a PL061.
    NotPl061,
}

impl From<RegisterError> for Pl061Error {
    fn from(e: RegisterError) -> Self {
        Pl061Error::Register(e)
    }
}

pub static PL061S: Arena<Pl061Chip, { azos_limits::GPIO_CONTROLLERS as usize }> =
    Arena::new([const { Pl061Chip::new() }; azos_limits::GPIO_CONTROLLERS as usize]);

/// Check the block at `base`, mask its edges and publish it in its place. Lines keep the direction and level the firmware left.
pub fn bring_up(chip: &Pl061Chip, base: usize) -> Result<(), Pl061Error> {
    // SAFETY: `base` is the device's mapped window, handed by the caller's probe.
    let r = Pl061::new(unsafe { azos_drvkit::Window::new(base) });
    if !r.identify() {
        return Err(Pl061Error::NotPl061);
    }
    r.edge_irq_init();
    chip.base.store(base, Ordering::Release);
    Ok(())
}
