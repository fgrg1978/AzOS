// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One record per driver: generated ids ([`DriverIds`]) and the host's ops.
//! An unbind is checked against [`Env::held`]. Anything the device still holds keeps it bound ([`crate::UnbindError::Leaked`]).

use crate::bus::{Drivers, Handle, ProbeError};
use crate::device::Device;
pub use crate::tables::DriverIds;

pub trait Host: 'static {
    /// Resources for the bind in progress. PCI bring-up lends configuration space for one stage, so the environment borrows.
    type Env<'a>: Env;
}

pub type Op<H> = for<'a, 'b> fn(&'b mut <H as Host>::Env<'a>, Handle, &Device) -> Result<(), ProbeError>;

pub enum Unbind<H: Host> {
    /// Quiesce (DMA stopped and confirmed, in-flight work ended in error), drop the interrupt and the window, so the device can be bound again or handed to ring 3.
    Op(Op<H>),
    /// Hardware the kernel drives outside the bus (the console, the interrupt controllers, the PCI host): never released.
    Pinned,
    /// No unbind yet. The device stays bound.
    Unsupported,
}

pub enum Power<H: Host> {
    /// Stop the device, park its queues, and bring it back.
    Op { suspend: Op<H>, resume: Op<H> },
    /// Nothing to save. The binding only records that the kernel drives hardware whose own bring-up restores it.
    Stateless,
    /// Cannot be taken down. A suspend is refused while the device is bound.
    Unsupported,
}

impl<H: Host> Clone for Unbind<H> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<H: Host> Copy for Unbind<H> {}

impl<H: Host> Clone for Power<H> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<H: Host> Copy for Power<H> {}

pub struct Ops<H: Host> {
    pub probe: Op<H>,
    pub unbind: Unbind<H>,
    pub power: Power<H>,
}

pub struct Record<H: Host> {
    pub ids: &'static DriverIds,
    pub ops: &'static Ops<H>,
}

impl<H: Host> Record<H> {
    pub fn name(&self) -> &'static str {
        self.ids.name
    }
}

/// What the device still holds, by the host's books. Empty after a clean unbind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// An interrupt line still bound to the driver.
    pub irq: Option<u32>,
    /// The device may still DMA (its queues are live).
    pub dma: bool,
    /// The driver still uses the register window.
    pub window: bool,
}

impl Held {
    pub const NONE: Held = Held { irq: None, dma: false, window: false };

    pub fn is_empty(&self) -> bool {
        *self == Held::NONE
    }
}

pub trait Env {
    /// Clocks, resets, power domains and pin state of the device's node, before the driver is asked.
    fn resources(&mut self, _driver: &str, _h: Handle, _dev: &Device) -> Result<(), ProbeError> {
        Ok(())
    }
    fn release(&mut self, _driver: &str, _h: Handle, _dev: &Device) {}
    /// What the device holds now, by the host's own books, not the driver's.
    fn held(&mut self, h: Handle, dev: &Device) -> Held;
}

pub struct Records<'r, 'e, H: Host> {
    pub records: &'r [Record<H>],
    pub env: &'r mut H::Env<'e>,
}

pub fn find<'r, H: Host>(records: &'r [Record<H>], name: &str) -> Option<&'r Record<H>> {
    records.iter().find(|r| r.name() == name)
}

impl<H: Host> Records<'_, '_, H> {
    fn ops(&self, driver: &str) -> Result<&'static Ops<H>, ProbeError> {
        find(self.records, driver).map(|r| r.ops).ok_or(ProbeError::NoSuchDriver)
    }
}

impl<H: Host> Drivers for Records<'_, '_, H> {
    fn resources(&mut self, driver: &str, h: Handle, dev: &Device) -> Result<(), ProbeError> {
        self.env.resources(driver, h, dev)
    }

    fn release(&mut self, driver: &str, h: Handle, dev: &Device) {
        self.env.release(driver, h, dev)
    }

    fn probe(&mut self, driver: &str, h: Handle, dev: &Device) -> Result<(), ProbeError> {
        (self.ops(driver)?.probe)(self.env, h, dev)
    }

    fn remove(&mut self, driver: &str, h: Handle, dev: &Device) -> Result<(), ProbeError> {
        match self.ops(driver)?.unbind {
            Unbind::Op(f) => f(self.env, h, dev),
            Unbind::Pinned => Err(ProbeError::Pinned),
            Unbind::Unsupported => Err(ProbeError::Unsupported),
        }
    }

    fn held(&mut self, h: Handle, dev: &Device) -> Held {
        self.env.held(h, dev)
    }

    fn suspend(&mut self, driver: &str, h: Handle, dev: &Device) -> Result<(), ProbeError> {
        match self.ops(driver)?.power {
            Power::Op { suspend, .. } => suspend(self.env, h, dev),
            Power::Stateless => Ok(()),
            Power::Unsupported => Err(ProbeError::Unsupported),
        }
    }

    fn resume(&mut self, driver: &str, h: Handle, dev: &Device) -> Result<(), ProbeError> {
        match self.ops(driver)?.power {
            Power::Op { resume, .. } => resume(self.env, h, dev),
            Power::Stateless => Ok(()),
            Power::Unsupported => Err(ProbeError::Unsupported),
        }
    }
}
