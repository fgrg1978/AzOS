// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a virtio driver asks of whatever carries its device, and the bring-up every carrier shares (virtio 1.2 section 3.1.1).

use crate::feature;
use crate::{
    RESET_WAIT_US, VIRTIO_STATUS_ACK, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FAILED,
    VIRTIO_STATUS_FEATURES_OK,
};

/// How often a configuration read is taken again when the device changes it meanwhile.
const CONFIG_TRIES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Features {
    pub offered: u64,
    pub accepted: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The device did not offer `VERSION_1`. No silent fallback to legacy.
    NotModern,
    /// The driver's addresses go through an IOMMU and the device does not offer `ACCESS_PLATFORM`: it would take them for
    /// physical ones, past the unit.
    NoPlatformAccess,
    /// The device cleared `FEATURES_OK`: a feature set it refused, or a failure for some other reason.
    FeaturesRejected,
    /// Status did not read back 0 after the reset: the device may still use the rings it had.
    ResetTimeout,
}

pub trait Transport {
    fn read_status(&self) -> u32;
    fn write_status(&self, v: u32);
    fn device_features(&self, word: u32) -> u32;
    fn set_driver_features(&self, word: u32, bits: u32);
    /// The interface before virtio 1.0: no feature word 1, a queue in one block of pages.
    fn legacy(&self) -> bool {
        false
    }
    /// Legacy only: the page size queue addresses are counted in.
    fn announce_page_size(&self) {}
    fn generation(&self) -> u32;
    /// The 32-bit word at `off` of the device's configuration; 0 past its end.
    fn config32(&self, off: u32) -> u32;
    /// The most entries queue `queue` can have; 0 when there is no such queue.
    fn queue_max(&self, queue: u32) -> u32;
    /// Give the device queue `queue`: `num` entries at the bus addresses `bus` (descriptors, driver area, device area; legacy: the
    /// first only). `false`: it did not take it.
    fn start_queue(&self, queue: u32, num: u16, bus: [u64; 3]) -> bool;
    /// Ring the doorbell of `queue`, after every ring write before it.
    fn notify(&self, queue: u32);

    /// Reset, and wait until status reads back 0: only then has the device stopped its DMA. `wait` polls its second argument
    /// for at most its first, in microseconds. `false`: it never did.
    fn stop(&self, wait: impl FnOnce(u64, &dyn Fn() -> bool) -> bool) -> bool
    where
        Self: Sized,
    {
        self.write_status(0);
        wait(RESET_WAIT_US, &|| self.read_status() == 0)
    }

    /// From a reset device (`stopped`: what [`Transport::stop`] said) to FEATURES_OK. The queues come next, then
    /// [`Transport::driver_ok`]. `want` is taken as far as the device offers it, `VERSION_1` and `ACCESS_PLATFORM` with it.
    /// `translated`: the bus addresses the driver will hand out are an IOMMU's.
    fn handshake(&self, stopped: bool, want: u64, translated: bool) -> Result<Features, Refused> {
        if !stopped {
            return Err(Refused::ResetTimeout);
        }
        if self.legacy() {
            self.announce_page_size();
        }
        self.add_status(VIRTIO_STATUS_ACK);
        self.add_status(VIRTIO_STATUS_DRIVER);
        self.negotiate(want, translated)
    }

    fn negotiate(&self, want: u64, translated: bool) -> Result<Features, Refused> {
        let modern = !self.legacy();
        let offered = u64::from(self.device_features(0)) | if modern { u64::from(self.device_features(1)) << 32 } else { 0 };
        let platform = offered & feature::ACCESS_PLATFORM != 0 || cfg!(feature = "platform-access-optional-canary");
        let refused = if modern && offered & feature::VERSION_1 == 0 {
            Some(Refused::NotModern)
        } else if translated && !platform {
            Some(Refused::NoPlatformAccess)
        } else {
            None
        };
        if let Some(why) = refused {
            self.write_status(VIRTIO_STATUS_FAILED);
            return Err(why);
        }
        let accepted = offered & (want | feature::VERSION_1 | feature::ACCESS_PLATFORM);
        self.set_driver_features(0, feature::word(accepted, 0));
        if modern {
            self.set_driver_features(1, feature::word(accepted, 1));
        }
        self.add_status(VIRTIO_STATUS_FEATURES_OK);
        if self.read_status() & VIRTIO_STATUS_FEATURES_OK == 0 && !cfg!(feature = "features-ok-unread-canary") {
            self.write_status(VIRTIO_STATUS_FAILED);
            return Err(Refused::FeaturesRejected);
        }
        Ok(Features { offered, accepted })
    }

    fn add_status(&self, bits: u32) {
        self.write_status(self.read_status() | bits);
    }

    fn driver_ok(&self) {
        self.add_status(VIRTIO_STATUS_DRIVER_OK);
    }

    /// What `read` reads of the configuration while the device leaves it alone (section 2.5.1). `None`: it kept changing it.
    fn config<T>(&self, read: impl Fn(&Self) -> T) -> Option<T>
    where
        Self: Sized,
    {
        (0..CONFIG_TRIES).find_map(|_| {
            let before = self.generation();
            let v = read(self);
            (self.generation() == before || cfg!(feature = "config-torn-canary")).then_some(v)
        })
    }

    /// [`Transport::config`] of the 64-bit field at `off`.
    fn config64(&self, off: u32) -> Option<u64>
    where
        Self: Sized,
    {
        self.config(|t| u64::from(t.config32(off)) | u64::from(t.config32(off + 4)) << 32)
    }
}
