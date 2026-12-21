// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// VirtIO entropy source (device id 4), polled, for seeding the kernel pool.
/// One device-writable buffer on queue 0. No interrupt. Boards with no VirtIO MMIO window report `NotPresent` and do not touch that range.

use super::{Virtq, VIRTQ_DESC_F_WRITE, virtq_alloc_desc};

/// Outcome of [`read_seed`]. "No device" and "present but unusable" stay distinct up to the boot line. Only the second is a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedRead {
    /// The whole buffer was filled from the device. The value is its length.
    Read(usize),
    /// No entropy device on this platform or at any VirtIO MMIO slot.
    NotPresent,
    /// The probe answered but the bytes did not arrive. Later calls return `Failed` without retrying.
    Failed(&'static str),
}

/// One device-writable buffer, no chain. `None` when the queue has no free descriptor.
///
/// # Safety
/// `vq` must be an initialised queue, and `addr` must name `len` bytes that
/// stay valid for as long as the device owns the descriptor.
pub unsafe fn arm_read(vq: &mut Virtq, addr: u64, len: u32) -> Option<usize> {
    let idx = virtq_alloc_desc(vq)?;
    let d = vq.desc.add(idx);
    (*d).addr  = addr;
    (*d).len   = len;
    (*d).flags = VIRTQ_DESC_F_WRITE;
    (*d).next  = 0;
    Some(idx)
}

/// Take the entropy device at `base`. The first [`read_seed`] brings it up. `Err` if the window is not an entropy device, or one is taken already.
#[cfg(any(feature = "starfive", feature = "spacemit"))]
pub fn bind(_base: usize) -> Result<(), ()> { Err(()) }

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
pub fn bind(base: usize) -> Result<(), ()> {
    device::bind(base)
}

/// Reset a device [`read_seed`] brought up, confirm the stop, and keep its queue and buffer for a later [`bind`] of the same device.
/// `Err` for another device, a dead one, or one that never confirmed its reset (then latched dead).
#[cfg(any(feature = "starfive", feature = "spacemit"))]
pub fn unbind(_base: usize) -> Result<(), ()> { Err(()) }

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
pub fn unbind(base: usize) -> Result<(), ()> {
    device::unbind(base)
}

/// Take the device at `base` down for suspend, as [`unbind`] does, keeping it bound. The first read after resume programs it again.
#[cfg(any(feature = "starfive", feature = "spacemit"))]
pub fn suspend(_base: usize) -> Result<(), ()> { Err(()) }

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
pub fn suspend(base: usize) -> Result<(), ()> {
    device::suspend(base)
}

/// Fill `out` from the entropy device. The first call probes. Later calls reuse it, within `device::TIMEOUT_US`.
#[cfg(any(feature = "starfive", feature = "spacemit"))]
pub fn read_seed(out: &mut [u8]) -> SeedRead {
    let _ = out;
    SeedRead::NotPresent
}

/// Fill `out` from the entropy device. The first call probes. Later calls reuse it, within `device::TIMEOUT_US`.
#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
pub fn read_seed(out: &mut [u8]) -> SeedRead {
    device::read_seed(out)
}

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
mod device {
    use super::{arm_read, SeedRead};
    use super::super::{
        Dma, VirtioDev, Virtq, VIRTIO_DEV_RNG,
        probe, init as virtio_init, reset_confirmed, unmap_all, virtq_init, virtq_remap, virtq_reprogram, virtq_unmap,
        Release,
        virtq_submit, virtq_poll_with_len,
        virtq_free_desc, mmio_read, mmio_write, VIRTIO_MMIO_STATUS, VIRTIO_STATUS_DRIVER_OK,
    };
    use azos_dma::Direction;
    use azos_sync::SpinLock;

    /// Longer requests take several round trips.
    const BUF_BYTES: usize = 64;

    /// Alone in its cache lines, so a non-coherent device's writes cannot share a line with neighbouring state.
    #[repr(C, align(128))]
    struct Buf([u8; BUF_BYTES]);

    /// Budget for one `read_seed`, microseconds. A wall-clock deadline bounds a dead device at any clock rate. A spin count would not.
    pub(super) const TIMEOUT_US: u64 = 500_000;

    struct RngState {
        /// The transport the bus bound. 0: none, and `read_seed` reports `NotPresent`.
        base:  usize,
        dev:   VirtioDev,
        vq:    Virtq,
        /// Driver-owned DMA target. `static` storage, so a completion after a timeout writes here and nowhere else.
        buf:   Buf,
        /// The device's DMA domain, and the bus address of `buf`.
        dma:     Dma,
        buf_bus: u64,
        ready: bool,
        /// Reset after it was up. `vq` and the mapping of `buf` stay `dev`'s until the next bring-up reprograms them.
        parked: bool,
        /// `vq` and `buf` are mapped in `dma`. An unbind clears this and takes them out of the device's domain.
        mapped: bool,
        dead:  bool,
    }

    // SAFETY: the raw pointers inside are only used under `RNG`'s lock.
    unsafe impl Send for RngState {}

    static RNG: SpinLock<RngState> = SpinLock::new(RngState {
        base:  0,
        dev:   VirtioDev::zeroed(),
        vq:    Virtq::zeroed(),
        buf:   Buf([0u8; BUF_BYTES]),
        dma:     Dma::fallback(),
        buf_bus: 0,
        ready: false,
        parked: false,
        mapped: false,
        dead:  false,
    });

    /// The device at `base` must be an entropy device, and the driver must not already hold one.
    pub(super) fn bind(base: usize) -> Result<(), ()> {
        let mut st = RNG.lock();
        let mut dev = VirtioDev::zeroed();
        if st.base != 0 || unsafe { probe(base, &mut dev) }.is_err() || dev.device_id != VIRTIO_DEV_RNG {
            return Err(());
        }
        // The kept queue is in the parked device's DMA domain.
        if st.parked && st.dev.base as usize != base {
            return Err(());
        }
        st.base = base;
        Ok(())
    }

    fn stop(st: &mut RngState) -> Result<(), ()> {
        if st.ready {
            // SAFETY: the transport the bring-up programmed, still mapped.
            if !unsafe { reset_confirmed(st.dev.base) } {
                st.dead = true;
                return Err(());
            }
            st.ready = false;
            st.parked = true;
        }
        Ok(())
    }

    pub(super) fn unbind(base: usize) -> Result<(), ()> {
        let mut st = RNG.lock();
        if st.base != base || st.dead {
            return Err(());
        }
        stop(&mut st)?;
        if st.mapped {
            let dma = st.dma;
            let legacy = st.dev.version == 1;
            let r = unmap_all([(st.buf_bus, BUF_BYTES)], |bus, len| dma.unmap(bus, len));
            // SAFETY: the device is reset (`stop`); the queue is the driver's.
            let r = r.and(unsafe { virtq_unmap(&mut st.vq, &dma, legacy) });
            // Unmapped either way: the next bring-up maps everything again.
            st.mapped = false;
            if r == Release::Partial {
                return Err(());
            }
        }
        st.base = 0;
        Ok(())
    }

    pub(super) fn suspend(base: usize) -> Result<(), ()> {
        let mut st = RNG.lock();
        if st.base != base || st.dead {
            return Err(());
        }
        stop(&mut st)
    }

    pub(super) fn read_seed(out: &mut [u8]) -> SeedRead {
        let mut guard = RNG.lock();
        let st = &mut *guard;
        if st.dead {
            return SeedRead::Failed("device latched dead by an earlier failure");
        }

        if !st.ready {
            if st.base == 0 {
                return SeedRead::NotPresent;
            }
            let mut found = None;
            {
                let mut dev = VirtioDev::zeroed();
                if unsafe { probe(st.base, &mut dev) }.is_ok() && dev.device_id == VIRTIO_DEV_RNG {
                    found = Some(dev);
                }
            }
            let Some(mut dev) = found else { return SeedRead::NotPresent; };

            if unsafe { virtio_init(&mut dev) }.is_err() {
                st.dead = true;
                return SeedRead::Failed("device did not accept FEATURES_OK");
            }
            if st.parked {
                if !st.mapped {
                    // An unbind took the queue and the buffer out of the domain.
                    st.dma = Dma::mmio(st.base);
                    let dma = st.dma;
                    let legacy = dev.version == 1;
                    let mapped = dma.map(st.buf.0.as_ptr(), BUF_BYTES, Direction::FromDevice).map_err(|_| ()).and_then(|bus| {
                        st.buf_bus = bus;
                        // SAFETY: the device is reset; the queue is the driver's.
                        unsafe { virtq_remap(&mut st.vq, &dma, legacy) }?;
                        dma.enable()
                    });
                    if mapped.is_err() {
                        st.dead = true;
                        return SeedRead::Failed("the kept queue could not be mapped again");
                    }
                    st.mapped = true;
                }
                // SAFETY: the device is reset and the queue is its own.
                if unsafe { virtq_reprogram(&dev, 0, &mut st.vq) }.is_err() {
                    st.dead = true;
                    return SeedRead::Failed("request queue 0 would not program again");
                }
                st.parked = false;
            } else {
                st.dma = Dma::mmio(st.base);
                let dma = st.dma;
                match dma.map(st.buf.0.as_ptr(), BUF_BYTES, Direction::FromDevice) {
                    Ok(bus) => st.buf_bus = bus,
                    // Static buffer, never freed: nothing more to keep on an unconfirmed map.
                    Err(_) => {
                        st.dead = true;
                        return SeedRead::Failed("staging buffer not mappable");
                    }
                }
                // A device that probes but offers no request queue is present and failed, not absent.
                if unsafe { virtq_init(&mut dev, 0, &mut st.vq, &dma) }.is_err() || dma.enable().is_err() {
                    st.dead = true;
                    return SeedRead::Failed("request queue 0 could not be set up");
                }
                st.mapped = true;
            }
            // The device serves requests only after DRIVER_OK.
            unsafe {
                let s = mmio_read(dev.base, VIRTIO_MMIO_STATUS);
                mmio_write(dev.base, VIRTIO_MMIO_STATUS, s | VIRTIO_STATUS_DRIVER_OK);
            }
            st.dev = dev;
            st.ready = true;
        }

        let deadline = azos_time::now()
            + TIMEOUT_US * azos_time::TIMER_FREQ / 1_000_000;
        let mut filled = 0;
        while filled < out.len() {
            let want = (out.len() - filled).min(BUF_BYTES);
            let addr = st.buf_bus;
            // Nothing stale of ours in the lines a non-coherent device is about to write.
            unsafe { st.dma.sync_for_device(st.buf.0.as_ptr(), BUF_BYTES, Direction::FromDevice) };
            let Some(idx) = (unsafe { arm_read(&mut st.vq, addr, want as u32) }) else {
                st.dead = true;
                return SeedRead::Failed("no free descriptor");
            };
            unsafe { virtq_submit(&st.dev, 0, idx, &mut st.vq) };

            let got: Result<usize, &'static str> = loop {
                match unsafe { virtq_poll_with_len(&mut st.vq) } {
                    // `len` is device-written: cap it at what was offered.
                    Some((id, len)) if id == idx => break Ok(len.min(want)),
                    Some(_) => break Err("foreign completion id"),
                    None => {
                        if azos_time::now() >= deadline {
                            break Err("read timeout");
                        }
                    }
                }
            };
            match got {
                Ok(n) => {
                    unsafe { virtq_free_desc(&mut st.vq, idx) };
                    unsafe { st.dma.sync_for_cpu(st.buf.0.as_ptr(), BUF_BYTES, Direction::FromDevice) };
                    out[filled..filled + n].copy_from_slice(&st.buf.0[..n]);
                    filled += n;
                }
                Err(why) => {
                    // VirtIO has no cancel, so the descriptor stays with the device. It points only at `buf`, and the driver latches dead so neither is reused.
                    st.dead = true;
                    return SeedRead::Failed(why);
                }
            }
        }
        // The staging copy of the seed has no reason to outlive the call.
        for b in st.buf.0.iter_mut() { *b = 0; }
        SeedRead::Read(filled)
    }
}
