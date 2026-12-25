// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Device, interrupt, DMA, port and NIC-queue calls.
//! A device, a line and a NIC queue are row grants for the task's life, so their `CapRef` handles do not drop.
//! A forged word can be named without a `Cap` that would close the grant.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, Ordering};

use azos_abi::call_error::DeviceError;
use azos_abi::cap::targets::{self, Irq, Mmio, NicQueue, Port, Shm};
use azos_abi::cap::{ioport_range, Cap, CapPerms, CapRef, CapTarget};
use azos_abi::invoke::{
    DEVICE_DMA_MAP, DEVICE_DMA_UNMAP, DEVICE_IOPORT_ENABLE, DEVICE_IRQ_ACK, DEVICE_IRQ_CPU_ANY, DEVICE_MMIO_MAP,
    DEVICE_CONFIG_BYTES, DEVICE_WINDOW_CONFIG,
    PORT_BIND, QUEUE_NICQ_ATTACH, QUEUE_NICQ_DETACH, QUEUE_NICQ_FILTER, QUEUE_NICQ_KICK,
};
use azos_abi::syscall_nr::{CAP_INFO_LOOKUP, PORT_BIND_F_REMOVE, PORT_SRC_IRQ, PORT_SRC_MSI, SHM_CREATE_KIND_SHIFT, SHM_KIND_CONTIG, SYS_CAP_INFO, SYS_MO_MAP};
use azos_rings::region::{BytesProducer, Publish, SharedMap, SpscBytes};

use super::{invoke, invoke_values, syscall2, syscall4};

/// A hardware-bus device this task holds.
#[derive(Debug)]
pub struct Device {
    cap: CapRef<'static, Mmio>,
}

impl Device {
    /// The capability.
    #[inline(always)]
    pub fn cap(&self) -> CapRef<'static, Mmio> {
        self.cap
    }
}

/// Where the data of a [`dma_map`] moves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u64)]
pub enum DmaDir {
    /// The device reads the memory.
    ToDevice = azos_abi::invoke::DMA_TO_DEVICE,
    /// The device writes the memory.
    FromDevice = azos_abi::invoke::DMA_FROM_DEVICE,
    Bidirectional = azos_abi::invoke::DMA_BIDIRECTIONAL,
}

/// A device-reachable region from [`dma_map`]. It borrows the device and the region; drop unmaps it.
#[derive(Debug)]
pub struct DmaMapping<'a> {
    device: CapRef<'a, Mmio>,
    region: CapRef<'a, Shm>,
    bus: u64,
    len: u64,
    coherent: bool,
}

impl DmaMapping<'_> {
    /// The address the device is to be given.
    #[inline(always)]
    pub fn bus(&self) -> u64 {
        self.bus
    }

    /// Its length in bytes.
    #[inline(always)]
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the device is cache-coherent with the CPU.
    /// If not, the driver cleans and invalidates around each transfer.
    #[inline(always)]
    pub fn coherent(&self) -> bool {
        self.coherent
    }
}

impl Drop for DmaMapping<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        let _ = unmap_word(self.device, self.region);
    }
}

/// What [`irq_ack`] left the line as.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ack {
    /// Unmasked: the next interrupt is delivered.
    Live,
    /// The handler's budget is spent, so the line stays masked until its reservation is replenished.
    Held,
}

/// Ports opened for the calling threads. `in`/`out` run in ring 3 and #GP outside an open range, which ends the task.
/// Drop closes the capability and so the range in every thread of this task.
#[derive(Debug)]
pub struct IoPorts {
    cap: Cap<targets::IoPorts>,
    first: u16,
    last: u16,
}

impl IoPorts {
    /// The capability that grants the range.
    #[inline(always)]
    pub fn grant(&self) -> CapRef<'_, targets::IoPorts> {
        self.cap.as_ref()
    }

    /// The first and last port of the range.
    #[inline(always)]
    pub fn bounds(&self) -> (u16, u16) {
        (self.first, self.last)
    }

    /// `in al, dx`: one byte from `port`. A port outside every open range faults in hardware, not in this function.
    #[inline]
    pub fn inb(&self, port: u16) -> u8 {
        #[cfg(target_arch = "x86_64")]
        {
            let v: u8;
            // SAFETY: a port read; the kernel opened the range (or the CPU
            // refuses the port with #GP, the task's fault).
            unsafe { core::arch::asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack, preserves_flags)) };
            v
        }
        // No port space: `ioport_open` fails with NoDevice, so no `IoPorts` exists to call this on.
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = port;
            0xFF
        }
    }

    /// `out dx, al`: a byte to `port`. As [`inb`](Self::inb).
    #[inline]
    pub fn outb(&self, port: u16, v: u8) {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: a port write; as `inb`.
        unsafe {
            core::arch::asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags))
        };
        // No port space: as `inb`.
        #[cfg(not(target_arch = "x86_64"))]
        let _ = (port, v);
    }

    /// One `in` of 1, 2 or 4 `bytes` from `port`; `None` when they are not all in this range, or for another size.
    pub fn read(&self, port: u16, bytes: u8) -> Option<u32> {
        if !self.holds(port, bytes) {
            return None;
        }
        #[cfg(target_arch = "x86_64")]
        {
            let v: u32;
            // SAFETY: a port read of a range the kernel opened.
            unsafe {
                match bytes {
                    1 => return Some(u32::from(self.inb(port))),
                    2 => core::arch::asm!("in ax, dx", "movzx eax, ax", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags)),
                    _ => core::arch::asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags)),
                }
            }
            Some(v)
        }
        #[cfg(not(target_arch = "x86_64"))]
        None
    }

    /// One `out` of the low `bytes` of `v`. `false` as [`read`](Self::read) answers `None`.
    pub fn write(&self, port: u16, bytes: u8, v: u32) -> bool {
        if !self.holds(port, bytes) {
            return false;
        }
        #[cfg(target_arch = "x86_64")]
        // SAFETY: a port write to a range the kernel opened.
        unsafe {
            match bytes {
                1 => self.outb(port, v as u8),
                2 => core::arch::asm!("out dx, ax", in("dx") port, in("ax") v as u16, options(nomem, nostack, preserves_flags)),
                _ => core::arch::asm!("out dx, eax", in("dx") port, in("eax") v, options(nomem, nostack, preserves_flags)),
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = v;
        true
    }

    fn holds(&self, port: u16, bytes: u8) -> bool {
        matches!(bytes, 1 | 2 | 4) && self.first <= port && u32::from(port) + u32::from(bytes) - 1 <= u32::from(self.last)
    }
}

/// A NIC queue run on two rings ([`nicq_attach`]). Drop detaches it and releases the rings; the queue's grant stays.
#[derive(Debug)]
pub struct NicRings {
    // The queue is detached (in `drop`) before the ring regions close.
    queue: CapRef<'static, NicQueue>,
    _rx: Cap<Shm>,
    _tx: Cap<Shm>,
    rx: SpscBytes<'static>,
    tx: BytesProducer<'static>,
    mac: [u8; 6],
    frame_max: usize,
    stamp: u8,
    /// The kernel granted `nic_queue::ATTACH_NEED_WAKEUP`.
    polled: bool,
    /// The last kick was refused. The ring asks for a kick once, so without this no later push would.
    owed: AtomicBool,
}

impl NicRings {
    /// The queue's capability, for [`nicq_kick`].
    #[inline(always)]
    pub fn queue(&self) -> CapRef<'static, NicQueue> {
        self.queue
    }

    /// The receive ring: the kernel fills it with frames and completions.
    #[inline(always)]
    pub fn rx(&self) -> SpscBytes<'_> {
        self.rx
    }

    /// The transmit ring's producer, to look at: the kernel drains the ring at each kick, and between them as [`nicq_publish`] says.
    #[inline(always)]
    pub fn tx(&self) -> &BytesProducer<'_> {
        &self.tx
    }

    /// Put `head` and then `body` on the transmit ring as one item. What it returns goes to [`nicq_publish`].
    #[inline(always)]
    pub fn push_parts(&mut self, acq_ns: u64, head: &[u8], body: &[u8]) -> Publish {
        self.tx.push_parts(acq_ns, head, body)
    }

    /// The interface's MAC.
    #[inline(always)]
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// The longest frame a slot carries.
    #[inline(always)]
    pub fn frame_max(&self) -> usize {
        self.frame_max
    }

    /// The stamps that descriptors may carry (`azos_abi::nic_queue::STAMP_SW`, and `STAMP_HW` when the NIC stamps itself).
    #[inline(always)]
    pub fn stamp(&self) -> u8 {
        self.stamp
    }
}

impl Drop for NicRings {
    #[inline(always)]
    fn drop(&mut self) {
        let _ = invoke_values::<QUEUE_NICQ_DETACH>(self.queue.raw(), [0; 4]);
    }
}

/// The hardware-bus device `handle` names, if this task's row grants it. `NotFound` otherwise.
#[inline(always)]
pub fn open(handle: u32) -> Result<Device, DeviceError> {
    Ok(Device { cap: view_of::<Mmio>(handle)? })
}

/// The interrupt line `line`, if this task's row grants it. `NotFound` otherwise.
#[inline(always)]
pub fn irq(line: u32) -> Result<CapRef<'static, Irq>, DeviceError> {
    view_of::<Irq>(line)
}

/// The NIC queue `resource` (`azos_abi::nic_queue::resource`), if this task's row grants it. `NotFound` otherwise.
#[inline(always)]
pub fn nicq(resource: u32) -> Result<CapRef<'static, NicQueue>, DeviceError> {
    view_of::<NicQueue>(resource)
}

/// Map `dev`'s window 0, writable when `access` has `WRITE`, and return its base. [`mmio_map_part`] says how much of a long one.
/// `Cap(Denied)` when the grant does not carry that access; `NoDevice` when a kernel driver or another process has the device.
#[inline(always)]
pub fn mmio_map(dev: &Device, access: CapPerms) -> Result<NonNull<u8>, DeviceError> {
    mmio_map_part(dev, access, 0, 0, 0).map(|(base, _)| base)
}

/// Map `len` bytes of `dev`'s window `window` (a BAR's number, an entry of `reg`) from byte `offset`, and return their address and
/// how many are mapped. `len` 0 is all there are, up to the kernel's limit or a page of interrupt messages; ask for what follows by
/// `offset`. `Invalid` when the part starts inside a page or is not in the window; `NoDevice` also for a window the device has not.
#[inline(always)]
pub fn mmio_map_part(dev: &Device, access: CapPerms, window: u32, offset: u64, len: u64) -> Result<(NonNull<u8>, usize), DeviceError> {
    match invoke_values::<DEVICE_MMIO_MAP>(dev.cap.raw(), [access.bits() as u64, window as u64, offset, len]) {
        (0, r) => NonNull::new(r[0] as usize as *mut u8).map(|base| (base, r[1] as usize)).ok_or(DeviceError::NoDevice),
        (e, _) => Err(device_error(e)),
    }
}

/// Map what the driver of the PCI function `dev` may read of its configuration space: a read-only copy of the header and the
/// capabilities, without the MSI message, and how many bytes it is. `NoDevice` for a device that is no PCI function.
#[inline(always)]
pub fn config_map(dev: &Device) -> Result<(NonNull<u8>, usize), DeviceError> {
    let (base, len) = mmio_map_part(dev, CapPerms::READ, DEVICE_WINDOW_CONFIG as u32, 0, 0)?;
    // On a platform device the number is a register window.
    if len as u64 == DEVICE_CONFIG_BYTES { Ok((base, len)) } else { Err(DeviceError::NoDevice) }
}

/// Bind `line` to `port` with key `key` on CPU `cpu` (`None`: the kernel chooses; the event says which).
/// Each interrupt masks the line and queues one `PORT_EVENT_IRQ`; [`irq_ack`] unmasks it.
/// Returns the handle to acknowledge with, kept while the line is served; `None`: acknowledge with `line`.
/// With `IRQ_THREADED` the caller is the handler and must hold a hard reservation (`Refused` otherwise).
/// `Taken` if another task binds the line, `NoDevice` if the controller cannot deliver it.
/// `Cap(NoSpace)` if the binding table is full.
#[inline(always)]
pub fn irq_bind(line: CapRef<'_, Irq>, port: CapRef<'_, Port>, key: u64, cpu: Option<u32>) -> Result<Option<Cap<Irq>>, DeviceError> {
    let cpu = match cpu {
        Some(c) => c as u64,
        None => DEVICE_IRQ_CPU_ANY,
    };
    match invoke_values::<PORT_BIND>(port.raw(), [PORT_SRC_IRQ, line.raw() as u64, key, cpu]).0 {
        0 => Ok(None),
        r if r > 0 => Cap::from_raw(r as azos_abi::cap::HandleWord).map(Some).ok_or(DeviceError::Invalid),
        r => Err(device_error(r)),
    }
}

/// Remove this task's binding of `line` from `port`. The line comes back masked. `NotFound` if the task binds none.
#[inline(always)]
pub fn irq_unbind(line: CapRef<'_, Irq>, port: CapRef<'_, Port>) -> Result<(), DeviceError> {
    done(invoke_values::<PORT_BIND>(port.raw(), [PORT_SRC_IRQ | PORT_BIND_F_REMOVE, line.raw() as u64, 0, 0]).0)
}

/// Bind MSI-X vector `vector` of the PCI function `dev`, whose registers this process has mapped, to `port` with key `key` on
/// CPU `cpu` (`None`: the kernel chooses). Each message is one `PORT_EVENT_IRQ`, which [`irq_ack`] acknowledges
/// through the handle this returns; the driver only tells its device to use the vector. `Unsupported` where the platform does not hold a function to its own messages.
#[inline(always)]
pub fn msi_bind(dev: &Device, vector: u16, port: CapRef<'_, Port>, key: u64, cpu: Option<u32>) -> Result<Cap<Irq>, DeviceError> {
    let at = u64::from(vector) << 32 | u64::from(cpu.unwrap_or(u32::MAX));
    match invoke_values::<PORT_BIND>(port.raw(), [PORT_SRC_MSI, dev.cap.raw() as u64, key, at]).0 {
        r if r > 0 => Cap::from_raw(r as azos_abi::cap::HandleWord).ok_or(DeviceError::Invalid),
        r => Err(device_error(r)),
    }
}

/// Remove the binding of vector `vector` of `dev`: the kernel masks its entry.
#[inline(always)]
pub fn msi_unbind(dev: &Device, vector: u16, port: CapRef<'_, Port>) -> Result<(), DeviceError> {
    match invoke_values::<PORT_BIND>(port.raw(), [PORT_SRC_MSI | PORT_BIND_F_REMOVE, dev.cap.raw() as u64, 0, u64::from(vector) << 32]).0 {
        0 => Ok(()),
        r => Err(device_error(r)),
    }
}

/// Acknowledge through `line`: the handle [`irq_bind`] answered, or the line's own when it answered none. Call it once the device was quietened.
#[inline(always)]
pub fn irq_ack(line: CapRef<'_, Irq>) -> Result<Ack, DeviceError> {
    match invoke_values::<DEVICE_IRQ_ACK>(line.raw(), [0; 4]).0 {
        0 => Ok(Ack::Live),
        r if r > 0 => Ok(Ack::Held),
        r => Err(device_error(r)),
    }
}

/// Let `dev` reach `region` (read-write, physically contiguous, `SHM_KIND_CONTIG`); data moves `dir`.
/// `Invalid` if the region is not that kind. `NoDevice` if a kernel driver owns the device, or no IOMMU confines
/// the device on a build without `DMA_RING3_WITHOUT_IOMMU`.
/// `Taken` if the region is already bound, `Cap(NoSpace)` if no binding is free, `Io` if the domain refused.
#[inline(always)]
pub fn dma_map<'a>(dev: &'a Device, region: &'a Cap<Shm>, dir: DmaDir) -> Result<DmaMapping<'a>, DeviceError> {
    // SAFETY: no word is an address, and a program that can name `region` reaches its pages as shared memory only.
    match unsafe { invoke(dev.cap.raw(), DEVICE_DMA_MAP, [region.raw() as u64, dir as u64, 0, 0]) } {
        (0, r) => Ok(DmaMapping { device: dev.cap(), region: region.as_ref(), bus: r[0], len: r[1], coherent: r[2] != 0 }),
        (e, _) => Err(device_error(e)),
    }
}

/// End `mapping` now and report the result. `Io` if the device could not be shown stopped or the unmap failed.
/// The kernel then keeps the frames, and the device gets no ring-3 memory again this boot.
/// The binding is over either way, and nothing is retried.
#[inline(always)]
pub fn dma_unmap(mapping: DmaMapping<'_>) -> Result<(), DeviceError> {
    let r = unmap_word(mapping.device, mapping.region);
    #[cfg(not(feature = "dma-unmapped-twice-canary"))]
    core::mem::forget(mapping);
    #[cfg(feature = "dma-unmapped-twice-canary")]
    drop(mapping);
    done(r)
}

/// End the [`dma_map`] binding of `region` for `dev` when the host kept the binding past a forgotten [`DmaMapping`].
/// Same results as [`dma_unmap`].
#[inline(always)]
pub fn dma_unbind(dev: &Device, region: CapRef<'_, Shm>) -> Result<(), DeviceError> {
    done(unmap_word(dev.cap, region))
}

#[inline(always)]
fn unmap_word(device: CapRef<'_, Mmio>, region: CapRef<'_, Shm>) -> isize {
    invoke_values::<DEVICE_DMA_UNMAP>(device.raw(), [region.raw() as u64, 0, 0, 0]).0
}

/// Open `count` ports from `first` for this thread: the row grant `ioport.<first>.<count>`, then [`ioport_enable`].
/// A second thread opens them for itself. `Invalid` if the range is empty or past the port space.
/// `NotFound` if the row grants none, `NoDevice` on an ISA without port space (riscv64, aarch64).
/// `Cap(NoSpace)` when this thread already has `X86_IOPORT_RANGES` ranges open.
#[inline(always)]
pub fn ioport_open(first: u16, count: u16) -> Result<IoPorts, DeviceError> {
    let range = ioport_range(first as u32, count as u32).ok_or(DeviceError::Invalid)?;
    // SAFETY: the word a lookup of this type answered, never 0.
    let cap: Cap<targets::IoPorts> = unsafe { Cap::from_raw_unchecked(lookup_word::<targets::IoPorts>(range)?) };
    if let Err(e) = ioport_enable(cap.as_ref()) {
        // The word is the row's grant, shared by every thread: closing it would take the range back from them.
        let _grant = cap.into_raw();
        return Err(e);
    }
    Ok(IoPorts { cap, first, last: first + (count - 1) })
}

/// Open the ports of `ports` to the calling thread (`DEVICE_IOPORT_ENABLE`).
#[inline(always)]
pub fn ioport_enable(ports: CapRef<'_, targets::IoPorts>) -> Result<(), DeviceError> {
    done(invoke_values::<DEVICE_IOPORT_ENABLE>(ports.raw(), [0; 4]).0)
}

/// Give the ports up now and report the result. Dropping them does the same without a result.
#[inline(always)]
pub fn ioport_close(ports: IoPorts) -> Result<(), DeviceError> {
    done(unsafe { super::syscall1(azos_abi::syscall_nr::SYS_CAP_CLOSE, ports.cap.into_raw() as u64) })
}

/// Take `queue` off the kernel stack onto two rings of `slots` slots: one the kernel fills, one it drains.
/// Each sits in a contiguous region made and mapped here. `Invalid` for fewer than two slots.
/// `NoDevice` if there is no NIC or no such queue, `Taken` (the kernel's `Busy`) if the queue is already attached.
/// `Refused` (and recorded) for the queue carrying this node's stack or the e-stop and link path.
/// `Unsupported` without `NET_NIC_QUEUES`. A region that is not made or mapped returns that refusal.
#[inline(always)]
pub fn nicq_attach(queue: CapRef<'static, NicQueue>, slots: u32) -> Result<NicRings, DeviceError> {
    let pages = azos_abi::nic_queue::ring_bytes(slots).div_ceil(super::page_size());
    let region = || {
        let shm = super::mem::create(pages as u64, super::SHM_RW | SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT)
            .map_err(|e| device_error(e.word()))?;
        map(&shm).map(|at| (shm, at))
    };
    let (rx, rx_at) = region()?;
    let (tx, tx_at) = region()?;
    // SAFETY: no word is an address; the kernel writes the two regions made above, which only the rings below read.
    let r = match unsafe { invoke(queue.raw(), QUEUE_NICQ_ATTACH, [rx.raw() as u64, tx.raw() as u64, azos_abi::nic_queue::ATTACH_NEED_WAKEUP, 0]) } {
        (0, r) => r,
        (e, _) => return Err(device_error(e)),
    };
    let (frame_max, slot_bytes) = azos_abi::nic_queue::geometry_of_word(r[1]);
    let ring = |at| {
        // SAFETY: a region of `pages` pages made and mapped above, which only the two rings use, and `NicRings` lends a ring only
        // while its region is open.
        let map = unsafe { SharedMap::<'static>::from_mapping(at, pages * super::page_size()) }?;
        SpscBytes::from_header(map).filter(|r| r.slot_bytes() == slot_bytes)
    };
    let Some((rx_ring, tx_ring)) = ring(rx_at).zip(ring(tx_at)) else {
        // A header the kernel did not write is no ring.
        let _ = invoke_values::<QUEUE_NICQ_DETACH>(queue.raw(), [0; 4]);
        return Err(DeviceError::Invalid);
    };
    Ok(NicRings {
        queue,
        _rx: rx,
        _tx: tx,
        rx: rx_ring,
        tx: BytesProducer::attach(tx_ring),
        mac: azos_abi::nic_queue::mac_of_word(r[0]),
        frame_max: frame_max as usize,
        stamp: r[2] as u8,
        polled: azos_abi::nic_queue::granted_of_word(r[2]) & azos_abi::nic_queue::ATTACH_NEED_WAKEUP != 0,
        owed: AtomicBool::new(false),
    })
}

/// Receive the multicast group `mac` on the attached queue: from the first join on, only the groups joined. They go with the
/// attachment. `Invalid` for an address that is no group; the kernel's own bound (`NET_NICQ_GROUPS`) refuses one too many.
#[inline(always)]
pub fn nicq_join(rings: &NicRings, mac: [u8; 6]) -> Result<(), DeviceError> {
    group(rings, mac, 1)
}

/// Stop receiving a group [`nicq_join`] named. With none left the queue receives no multicast. `NotFound` if it was not joined.
#[inline(always)]
pub fn nicq_leave(rings: &NicRings, mac: [u8; 6]) -> Result<(), DeviceError> {
    group(rings, mac, 0)
}

#[inline(always)]
fn group(rings: &NicRings, mac: [u8; 6], join: u64) -> Result<(), DeviceError> {
    done(invoke_values::<QUEUE_NICQ_FILTER>(rings.queue().raw(), [azos_abi::nic_queue::mac_word(mac), join, 0, 0]).0)
}

/// Get what the last push on `rings`' transmit ring announced sent; `pushed` is what that push answered. A call only when nobody
/// drains the ring: under load the kernel's poller does, so a completion may come after this returns.
/// `NotFound` once the attachment has ended. After an error the frames are still on the ring, and the next publish asks again.
#[inline(always)]
pub fn nicq_publish(rings: &NicRings, pushed: Publish) -> Result<(), DeviceError> {
    if rings.polled && pushed != Publish::Wake && !rings.owed.load(Ordering::Relaxed) {
        return Ok(());
    }
    let r = match nicq_kick(rings.queue()) {
        // Whoever has the ring sees the push.
        Err(DeviceError::Taken) if rings.polled => Ok(()),
        r => r.map(|_| ()),
    };
    rings.owed.store(r.is_err(), Ordering::Relaxed);
    r
}

/// Send what this task pushed on `queue`'s transmit ring, and return how many frames the NIC took.
/// Slots a NIC with no room did not take stay on the ring: kick again once it has sent some.
/// `NotFound` if this task has no attachment, `Taken` if another of its threads is draining the ring.
#[inline(always)]
pub fn nicq_kick(queue: CapRef<'_, NicQueue>) -> Result<u32, DeviceError> {
    match invoke_values::<QUEUE_NICQ_KICK>(queue.raw(), [0; 4]).0 {
        r if r >= 0 => Ok(r as u32),
        r => Err(device_error(r)),
    }
}

#[inline(always)]
fn map(region: &Cap<Shm>) -> Result<usize, DeviceError> {
    match unsafe { syscall2(SYS_MO_MAP, region.raw() as u64, 0) } {
        r if r > 0 => Ok(r as usize),
        r => Err(device_error(r)),
    }
}

/// The word of the `T` grant on `resource` in this task's table.
#[inline(always)]
fn lookup_word<T: CapTarget>(resource: u32) -> Result<azos_abi::cap::HandleWord, DeviceError> {
    match unsafe { syscall4(SYS_CAP_INFO, 0, CAP_INFO_LOOKUP, T::TYPE.raw() as u64, resource as u64) } {
        r if r > 0 => Ok(r as azos_abi::cap::HandleWord),
        r => Err(device_error(r)),
    }
}

/// A view of the `T` grant on `resource`, held for the task's life.
#[inline(always)]
fn view_of<T: CapTarget>(resource: u32) -> Result<CapRef<'static, T>, DeviceError> {
    let w = lookup_word::<T>(resource)?;
    CapRef::from_raw(w).ok_or(DeviceError::Cap(azos_abi::cap::CapError::WrongKind))
}

#[inline(always)]
fn done(r: isize) -> Result<(), DeviceError> {
    if r == 0 {
        Ok(())
    } else {
        Err(device_error(r))
    }
}

#[cold]
#[inline(never)]
fn device_error(w: isize) -> DeviceError {
    DeviceError::from_word(w)
}

/// The line or slot `line`, bound to `port` with key `key`, as `azos_drvkit::ring3::PortIrq` calls it.
#[cfg(feature = "drvkit")]
pub struct KitIrq<'p> {
    pub line: CapRef<'p, Irq>,
    pub port: CapRef<'p, Port>,
    pub key: u64,
}

#[cfg(feature = "drvkit")]
impl azos_drvkit::ring3::IrqSys for KitIrq<'_> {
    #[inline(always)]
    fn now_ns(&self) -> u64 {
        super::vdso_now_ns()
    }
    fn next(&self, deadline_ns: u64) -> Option<azos_drvkit::ring3::Event> {
        use azos_drvkit::ring3::Event;
        match super::port::wait(self.port, deadline_ns) {
            Ok(Some(ev)) if ev.source_type == azos_abi::syscall_nr::PORT_EVENT_IRQ && ev.key == self.key => Some(Event::Irq),
            Ok(Some(_)) => Some(Event::Other),
            _ => None,
        }
    }
    fn ack(&self) -> Result<azos_drvkit::Ack, ()> {
        match irq_ack(self.line) {
            Ok(Ack::Live) => Ok(azos_drvkit::Ack::Live),
            Ok(Ack::Held) => Ok(azos_drvkit::Ack::Held),
            Err(_) => Err(()),
        }
    }
}

/// This task's device `dev`, as `azos_drvkit::ring3::Ring3Dma` calls it: one contiguous object per buffer.
#[cfg(feature = "drvkit")]
pub struct KitDma<'d> {
    pub dev: &'d Device,
}

#[cfg(feature = "drvkit")]
impl azos_drvkit::ring3::DmaSys for KitDma<'_> {
    fn page(&self) -> usize {
        super::page_size()
    }

    fn bind(&self, pages: usize, dir: azos_drvkit::Direction) -> Result<azos_drvkit::ring3::Bound, azos_drvkit::DmaError> {
        use azos_drvkit::{Direction, DmaError};
        let obj = super::mem::create(pages as u64, super::SHM_RW | SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT)
            .map_err(|_| DmaError::NoMemory)?;
        let cpu = super::mem::map(&obj).map_err(|_| DmaError::NoMemory)?;
        let dir = match dir {
            Direction::ToDevice => DmaDir::ToDevice,
            Direction::FromDevice => DmaDir::FromDevice,
            Direction::Bidirectional => DmaDir::Bidirectional,
        };
        // Once mapped, a refusal here or in `unbind` releases the mapping and the handle together (`SYS_MO_UNMAP`).
        let bound = dma_map(self.dev, &obj, dir).map(|m| {
            let b = azos_drvkit::ring3::Bound { handle: obj.raw(), cpu: cpu.as_ptr(), bus: m.bus(), len: m.len() as usize, coherent: m.coherent() };
            // The binding outlives this call: `unbind` ends it.
            core::mem::forget(m);
            b
        });
        match bound {
            Ok(b) => {
                let _ = obj.into_raw();
                Ok(b)
            }
            Err(_) => {
                let _ = super::mem::release(obj);
                Err(DmaError::Refused)
            }
        }
    }

    fn unbind(&self, handle: azos_abi::cap::HandleWord) -> Result<(), azos_drvkit::DmaError> {
        let region = Cap::<Shm>::from_raw(handle).ok_or(azos_drvkit::DmaError::Refused)?;
        let r = dma_unbind(self.dev, region.as_ref()).map_err(|_| azos_drvkit::DmaError::Refused);
        let _ = super::mem::release(region);
        r
    }
}
