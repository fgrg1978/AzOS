// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Virtio-mmio transport, version 2 (virtio 1.x, section 4.2). Register file below `0x100`, configuration space above, little-endian.
//! `VIRTIO_F_VERSION_1` is mandatory, so the net header is the 12-byte one. A register access that is not 32-bit and aligned reads 0.
//! `DRIVER_OK` sticks only after the device grants `FEATURES_OK`, and that grant sticks until a reset. A corrupt queue sets `NEEDS_RESET` until `Status` is written 0.

use crate::guest::GuestMem;
use crate::virtq::{Virtq, VqError, QUEUE_MAX};
use azos_virtio_proto::{
    feature, VIRTIO_MAGIC, VIRTIO_MMIO_CONFIG, VIRTIO_MMIO_CONFIG_GENERATION, VIRTIO_MMIO_DEVICE_FEATURES,
    VIRTIO_MMIO_DEVICE_FEATURES_SEL, VIRTIO_MMIO_DEVICE_ID, VIRTIO_MMIO_DRIVER_FEATURES,
    VIRTIO_MMIO_DRIVER_FEATURES_SEL, VIRTIO_MMIO_INTERRUPT_ACK, VIRTIO_MMIO_INTERRUPT_STATUS, VIRTIO_MMIO_INT_CONFIG,
    VIRTIO_MMIO_INT_VRING, VIRTIO_MMIO_MAGIC, VIRTIO_MMIO_QUEUE_AVAIL_HIGH, VIRTIO_MMIO_QUEUE_AVAIL_LOW,
    VIRTIO_MMIO_QUEUE_DESC_HIGH, VIRTIO_MMIO_QUEUE_DESC_LOW, VIRTIO_MMIO_QUEUE_NOTIFY, VIRTIO_MMIO_QUEUE_NUM,
    VIRTIO_MMIO_QUEUE_NUM_MAX, VIRTIO_MMIO_QUEUE_READY, VIRTIO_MMIO_QUEUE_SEL, VIRTIO_MMIO_QUEUE_USED_HIGH,
    VIRTIO_MMIO_QUEUE_USED_LOW, VIRTIO_MMIO_STATUS, VIRTIO_MMIO_VENDOR_ID, VIRTIO_MMIO_VERSION,
    VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FAILED, VIRTIO_STATUS_FEATURES_OK, VIRTIO_STATUS_NEEDS_RESET,
};

pub const WINDOW: u64 = 0x200;
const CONFIG: u64 = VIRTIO_MMIO_CONFIG as u64;

const VENDOR: u32 = 0x534F_7A41; // "AzOS"

pub const MAX_QUEUES: usize = 2;

pub trait Device {
    /// The virtio device id (1 net, 2 block, 3 console).
    fn id(&self) -> u32;
    /// The feature bits offered, [`feature::VERSION_1`] among them.
    fn features(&self) -> u64;
    /// Queues in use (at most [`MAX_QUEUES`]).
    fn queues(&self) -> usize;
    /// Read the configuration space at `off` (bytes past its end read 0).
    fn read_config(&self, off: usize, out: &mut [u8]);
    /// The driver kicked queue `q`. `Ok(true)`: buffers went back, so interrupt the guest.
    fn notify(&mut self, q: usize, vqs: &mut [Virtq; MAX_QUEUES], mem: &mut dyn GuestMem) -> Result<bool, VqError>;
    /// Host-side work, or a request left over the budget. Same answer as [`Device::notify`].
    fn poll(&mut self, vqs: &mut [Virtq; MAX_QUEUES], mem: &mut dyn GuestMem) -> Result<bool, VqError>;
    /// A request is parked until the next [`Device::poll`] because the work budget ran out.
    fn busy(&self) -> bool {
        false
    }
    /// The driver turned `queue` off: what was in flight from it is gone, and must not reach the queue put in its place.
    fn disable_queue(&mut self, _queue: usize) {}
    /// Drop in-flight work. It belonged to queues the reset threw away.
    fn reset(&mut self) {}
}

pub struct Transport<D: Device> {
    pub dev: D,
    status: u32,
    dev_feat_sel: u32,
    drv_feat_sel: u32,
    drv_feat: u64,
    queue_sel: u32,
    vqs: [Virtq; MAX_QUEUES],
    int_status: u32,
    /// Register accesses dropped for their width or alignment.
    pub bad_accesses: u32,
}

impl<D: Device> Transport<D> {
    pub fn new(dev: D) -> Self {
        Transport {
            dev,
            status: 0,
            dev_feat_sel: 0,
            drv_feat_sel: 0,
            drv_feat: 0,
            queue_sel: 0,
            vqs: [Virtq::EMPTY; MAX_QUEUES],
            int_status: 0,
            bad_accesses: 0,
        }
    }

    pub fn irq_level(&self) -> bool {
        self.int_status != 0
    }

    fn running(&self) -> bool {
        self.status & VIRTIO_STATUS_DRIVER_OK != 0 && self.status & (VIRTIO_STATUS_NEEDS_RESET | VIRTIO_STATUS_FAILED) == 0
    }

    fn reset(&mut self) {
        self.dev.reset();
        self.status = 0;
        self.dev_feat_sel = 0;
        self.drv_feat_sel = 0;
        self.drv_feat = 0;
        self.queue_sel = 0;
        self.int_status = 0;
        for q in &mut self.vqs {
            q.reset();
        }
    }

    /// A queue was found corrupt: stop serving and tell the driver.
    fn needs_reset(&mut self) {
        self.status |= VIRTIO_STATUS_NEEDS_RESET;
        self.int_status |= VIRTIO_MMIO_INT_CONFIG;
    }

    fn used_indices(&self) -> [u16; MAX_QUEUES] {
        self.vqs.each_ref().map(|q| q.used_idx)
    }

    /// `before`: the used indices ahead of the pass. A pass that ends in an error may have completed buffers first.
    fn served(&mut self, r: Result<bool, VqError>, before: [u16; MAX_QUEUES]) {
        if self.used_indices() != before {
            self.int_status |= VIRTIO_MMIO_INT_VRING;
        }
        if r.is_err() {
            self.needs_reset();
        }
    }

    pub fn busy(&self) -> bool {
        self.running() && self.dev.busy()
    }

    pub fn poll(&mut self, mem: &mut dyn GuestMem) {
        if self.running() {
            let before = self.used_indices();
            let r = self.dev.poll(&mut self.vqs, mem);
            self.served(r, before);
        }
    }

    /// One access at `off`, `len` bytes wide. `val` is the store. Returns the loaded value.
    pub fn access(&mut self, off: u64, write: bool, len: usize, val: u64, mem: &mut dyn GuestMem) -> u64 {
        if off >= CONFIG {
            return self.config(off - CONFIG, write, len);
        }
        if len != 4 || off % 4 != 0 {
            self.bad_accesses += 1;
            return 0;
        }
        if write {
            self.write_reg(off, val as u32, mem);
            0
        } else {
            self.read_reg(off) as u64
        }
    }

    /// Read-only. Every field the models offer is fixed by the host, so a write is dropped.
    fn config(&mut self, off: u64, write: bool, len: usize) -> u64 {
        if !matches!(len, 1 | 2 | 4 | 8) || off % len as u64 != 0 {
            self.bad_accesses += 1;
            return 0;
        }
        if write {
            return 0;
        }
        let mut b = [0u8; 8];
        self.dev.read_config(off as usize, &mut b[..len]);
        u64::from_le_bytes(b)
    }

    fn q(&self) -> Option<&Virtq> {
        self.vqs.get(self.queue_sel as usize).filter(|_| (self.queue_sel as usize) < self.dev.queues())
    }

    fn q_mut(&mut self) -> Option<&mut Virtq> {
        let ok = (self.queue_sel as usize) < self.dev.queues();
        self.vqs.get_mut(self.queue_sel as usize).filter(|_| ok)
    }

    fn read_reg(&self, off: u64) -> u32 {
        match off as u32 {
            VIRTIO_MMIO_MAGIC => VIRTIO_MAGIC,
            VIRTIO_MMIO_VERSION => 2,
            VIRTIO_MMIO_DEVICE_ID => self.dev.id(),
            VIRTIO_MMIO_VENDOR_ID => VENDOR,
            VIRTIO_MMIO_DEVICE_FEATURES => (self.dev.features() >> (32 * (self.dev_feat_sel & 1))) as u32,
            VIRTIO_MMIO_QUEUE_NUM_MAX => self.q().map_or(0, |_| QUEUE_MAX as u32),
            VIRTIO_MMIO_QUEUE_READY => self.q().map_or(0, |q| q.ready as u32),
            VIRTIO_MMIO_INTERRUPT_STATUS => self.int_status,
            VIRTIO_MMIO_STATUS => self.status,
            VIRTIO_MMIO_CONFIG_GENERATION => 0,
            _ => 0,
        }
    }

    fn write_reg(&mut self, off: u64, v: u32, mem: &mut dyn GuestMem) {
        match off as u32 {
            VIRTIO_MMIO_DEVICE_FEATURES_SEL => self.dev_feat_sel = v,
            VIRTIO_MMIO_DRIVER_FEATURES_SEL => self.drv_feat_sel = v,
            VIRTIO_MMIO_DRIVER_FEATURES if self.status & VIRTIO_STATUS_FEATURES_OK == 0 => {
                let sh = 32 * (self.drv_feat_sel & 1);
                self.drv_feat = (self.drv_feat & !(0xFFFF_FFFFu64 << sh)) | (v as u64) << sh;
            }
            VIRTIO_MMIO_QUEUE_SEL => self.queue_sel = v,
            VIRTIO_MMIO_QUEUE_NUM => {
                if let Some(q) = self.q_mut().filter(|q| !q.ready) {
                    q.num = v.min(u16::MAX as u32) as u16;
                }
            }
            VIRTIO_MMIO_QUEUE_READY => {
                let valid = self.q().is_some_and(|q| q.valid(mem));
                if let Some(q) = self.q_mut() {
                    if v & 1 == 0 {
                        let (num, d, a, u) = (q.num, q.desc, q.avail, q.used);
                        q.reset();
                        (q.num, q.desc, q.avail, q.used) = (num, d, a, u);
                        self.dev.disable_queue(self.queue_sel as usize);
                    } else if valid {
                        q.ready = true;
                    }
                }
            }
            VIRTIO_MMIO_QUEUE_NOTIFY => {
                let q = v as usize;
                if self.running() && q < self.dev.queues() && self.vqs[q].ready {
                    let before = self.used_indices();
                    let r = self.dev.notify(q, &mut self.vqs, mem);
                    self.served(r, before);
                }
            }
            VIRTIO_MMIO_INTERRUPT_ACK => self.int_status &= !v,
            VIRTIO_MMIO_STATUS => self.write_status(v),
            VIRTIO_MMIO_QUEUE_DESC_LOW => self.set_addr(v, false, |q| &mut q.desc),
            VIRTIO_MMIO_QUEUE_DESC_HIGH => self.set_addr(v, true, |q| &mut q.desc),
            VIRTIO_MMIO_QUEUE_AVAIL_LOW => self.set_addr(v, false, |q| &mut q.avail),
            VIRTIO_MMIO_QUEUE_AVAIL_HIGH => self.set_addr(v, true, |q| &mut q.avail),
            VIRTIO_MMIO_QUEUE_USED_LOW => self.set_addr(v, false, |q| &mut q.used),
            VIRTIO_MMIO_QUEUE_USED_HIGH => self.set_addr(v, true, |q| &mut q.used),
            _ => {}
        }
    }

    fn set_addr(&mut self, v: u32, high: bool, field: impl FnOnce(&mut Virtq) -> &mut u64) {
        if let Some(q) = self.q_mut().filter(|q| !q.ready) {
            let f = field(q);
            *f = if high { (*f & 0xFFFF_FFFF) | (v as u64) << 32 } else { (*f & !0xFFFF_FFFF) | v as u64 };
        }
    }

    fn write_status(&mut self, v: u32) {
        if v == 0 {
            self.reset();
            return;
        }
        let mut s = v;
        // The device keeps what it has flagged, and what it granted; the
        // driver cannot clear either without a reset.
        s |= self.status & (VIRTIO_STATUS_NEEDS_RESET | VIRTIO_STATUS_FAILED | VIRTIO_STATUS_FEATURES_OK);
        if s & VIRTIO_STATUS_FEATURES_OK != 0 && self.status & VIRTIO_STATUS_FEATURES_OK == 0 {
            let offered = self.dev.features();
            if self.drv_feat & !offered != 0 || self.drv_feat & feature::VERSION_1 == 0 {
                s &= !VIRTIO_STATUS_FEATURES_OK;
            }
        }
        // Queues are served only on features the device accepted.
        #[cfg(not(feature = "canary-driver-ok-unchecked"))]
        if s & VIRTIO_STATUS_FEATURES_OK == 0 {
            s &= !VIRTIO_STATUS_DRIVER_OK;
        }
        self.status = s;
    }
}
