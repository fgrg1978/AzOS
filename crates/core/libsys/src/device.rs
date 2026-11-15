// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Devices, typed: a device of the hardware bus and its register window
//! ([`Device`]), its interrupt line on a port, the memory it may reach
//! ([`DmaMapping`], unmapped on drop), a range of I/O ports ([`IoPorts`],
//! closed on drop) and a NIC queue run on two rings ([`NicRings`], given back
//! to the stack on drop).
//!
//! A device, a line and a NIC queue are grants of the task's topology row,
//! held for the task's life: a close would end them for good. Their handles
//! are `CapRef<'static, T>` views with no drop, so letting one go costs
//! nothing and leaves the grant in place.
//!
//! Every trap is a free function here, so a program's syscall row can be
//! derived from its `sys::device::NAME(..)` calls (`tests/host/seccomp-tests`).
//! The traps on a line, a port or a queue take a [`CapRef`]: the handle is
//! borrowed, and a forged word can be named without a `Cap` that would close
//! it.

use core::ptr::NonNull;

use azos_abi::call_error::DeviceError;
use azos_abi::cap::targets::{self, Irq, Mmio, NicQueue, Port, Shm};
use azos_abi::cap::{ioport_range, Cap, CapPerms, CapRef, CapTarget};
use azos_abi::invoke::{
    DEVICE_DMA_MAP, DEVICE_DMA_UNMAP, DEVICE_IOPORT_ENABLE, DEVICE_IRQ_ACK, DEVICE_IRQ_CPU_ANY, DOMAIN_MMIO_MAP,
    DOMAIN_SELF, PORT_BIND, QUEUE_NICQ_ATTACH, QUEUE_NICQ_DETACH, QUEUE_NICQ_KICK,
};
use azos_abi::syscall_nr::{CAP_INFO_LOOKUP, PORT_BIND_F_REMOVE, PORT_SRC_IRQ, SYS_CAP_INFO, SYS_MO_MAP};
use azos_rings::region::SpscBytes;

use super::{invoke, syscall2, syscall4};

/// A device of the hardware bus this task holds: its capability, and the
/// bus's handle for it (the name of its directory in the introspection tree's
/// `devices/`), which `DOMAIN_MMIO_MAP` takes.
#[derive(Debug)]
pub struct Device {
    cap: CapRef<'static, Mmio>,
    handle: u32,
}

impl Device {
    /// The capability.
    #[inline(always)]
    pub fn cap(&self) -> CapRef<'static, Mmio> {
        self.cap
    }

    /// The bus's handle.
    #[inline(always)]
    pub fn bus_handle(&self) -> u32 {
        self.handle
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

/// A region a device may reach, made by [`dma_map`]. It borrows the device
/// and the region, so neither goes while the device can reach the memory;
/// dropping it ends the binding ([`dma_unmap`] says how that went).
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

    /// Whether the device is cache-coherent with the CPU; when not, the
    /// driver cleans and invalidates around each transfer.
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
    /// The handler's budget is spent: the line stays masked until its
    /// reservation is replenished.
    Held,
}

/// The ports of one I/O-port capability, open to the threads that opened
/// them ([`ioport_open`]). `in`/`out` on them run in ring 3; on any port no
/// open range holds they fault (#GP), and the task ends with a fault.
/// Dropping it closes the capability, which closes the range in every thread
/// of this task.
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

    /// `in al, dx`: a byte from `port`. A port outside every open range
    /// faults: that is the hardware's check, not this function's.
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
        // No port space: `ioport_open` never succeeds here (the kernel
        // answers NoDevice), so no `IoPorts` exists to call this on.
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
}

/// A NIC queue taken from the kernel's stack and run on two rings
/// ([`nicq_attach`]). Dropping it gives the queue back to the stack
/// (`QUEUE_NICQ_DETACH`) and releases both rings; the queue's grant stays.
#[derive(Debug)]
pub struct NicRings {
    // The queue is detached (in `drop`) before the ring regions close.
    queue: CapRef<'static, NicQueue>,
    _rx: Cap<Shm>,
    _tx: Cap<Shm>,
    rx: SpscBytes,
    tx: SpscBytes,
    mac: [u8; 6],
    frame_max: usize,
    stamp: u8,
}

impl NicRings {
    /// The queue's capability, for [`nicq_kick`].
    #[inline(always)]
    pub fn queue(&self) -> CapRef<'static, NicQueue> {
        self.queue
    }

    /// The receive ring: the kernel fills it with frames and completions.
    #[inline(always)]
    pub fn rx(&self) -> SpscBytes {
        self.rx
    }

    /// The transmit ring: the kernel drains it at each kick.
    #[inline(always)]
    pub fn tx(&self) -> SpscBytes {
        self.tx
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

    /// The stamp the receive descriptors carry (`azos_abi::nic_queue::STAMP_HW`
    /// or `STAMP_SW`).
    #[inline(always)]
    pub fn stamp(&self) -> u8 {
        self.stamp
    }
}

impl Drop for NicRings {
    #[inline(always)]
    fn drop(&mut self) {
        let _ = invoke(self.queue.raw(), QUEUE_NICQ_DETACH, [0; 4]);
    }
}

/// The device of the hardware bus whose handle is `handle`, if this task's
/// row grants it: `NotFound` otherwise.
#[inline(always)]
pub fn open(handle: u32) -> Result<Device, DeviceError> {
    Ok(Device { cap: view_of::<Mmio>(handle)?, handle })
}

/// The interrupt line `line`, if this task's row grants it: `NotFound`
/// otherwise.
#[inline(always)]
pub fn irq(line: u32) -> Result<CapRef<'static, Irq>, DeviceError> {
    view_of::<Irq>(line)
}

/// The NIC queue `resource` (`azos_abi::nic_queue::resource`), if this
/// task's row grants it: `NotFound` otherwise.
#[inline(always)]
pub fn nicq(resource: u32) -> Result<CapRef<'static, NicQueue>, DeviceError> {
    view_of::<NicQueue>(resource)
}

/// Map the register window of `dev` into this task, writable when `access`
/// carries `WRITE`: its base. `Refused` when the capability does not carry the
/// access, `Invalid` for a device with no window or one a kernel driver owns.
#[inline(always)]
pub fn mmio_map(dev: &Device, access: CapPerms) -> Result<NonNull<u8>, DeviceError> {
    let r = invoke(DOMAIN_SELF.as_raw(), DOMAIN_MMIO_MAP, [dev.handle as u64, access.bits() as u64, 0, 0]).0;
    match NonNull::new(r as usize as *mut u8) {
        Some(p) if r > 0 => Ok(p),
        _ => Err(device_error(r)),
    }
}

/// Have the interrupt line `line` report to `port` with event key `key`,
/// routed to CPU `cpu` (`None`: the kernel chooses): the CPU it went to.
/// Every interrupt masks the line and queues one `PORT_EVENT_IRQ` event on the
/// port; [`irq_ack`] unmasks it. With Kconfig `IRQ_THREADED` the caller is the
/// line's handler and must run on a hard reservation (`Refused` otherwise).
/// `Taken` when another task binds the line, `NoDevice` when the interrupt
/// controller cannot deliver it, `Cap(NoSpace)` when the binding table is
/// full.
#[inline(always)]
pub fn irq_bind(line: CapRef<'_, Irq>, port: CapRef<'_, Port>, key: u64, cpu: Option<u32>) -> Result<u32, DeviceError> {
    let cpu = match cpu {
        Some(c) => c as u64,
        None => DEVICE_IRQ_CPU_ANY,
    };
    match invoke(port.raw(), PORT_BIND, [PORT_SRC_IRQ, line.raw() as u64, key, cpu]).0 {
        r if r >= 0 => Ok(r as u32),
        r => Err(device_error(r)),
    }
}

/// Remove this task's binding of `line` from `port`; the line is handed back
/// masked. `NotFound` when the task binds none.
#[inline(always)]
pub fn irq_unbind(line: CapRef<'_, Irq>, port: CapRef<'_, Port>) -> Result<(), DeviceError> {
    done(invoke(port.raw(), PORT_BIND, [PORT_SRC_IRQ | PORT_BIND_F_REMOVE, line.raw() as u64, 0, 0]).0)
}

/// Acknowledge `line` once its device was quietened. `NotFound` when nobody
/// binds the line.
#[inline(always)]
pub fn irq_ack(line: CapRef<'_, Irq>) -> Result<Ack, DeviceError> {
    match invoke(line.raw(), DEVICE_IRQ_ACK, [0; 4]).0 {
        0 => Ok(Ack::Live),
        r if r > 0 => Ok(Ack::Held),
        r => Err(device_error(r)),
    }
}

/// Let `dev` reach `region` (a read-write, physically contiguous region,
/// `SHM_KIND_CONTIG`), the data moving `dir`. `Invalid` for a region that is
/// not such a one, `NoDevice` for a device a kernel driver owns or that no
/// IOMMU confines on a build without Kconfig `DMA_RING3_WITHOUT_IOMMU`,
/// `Taken` for a region bound already, `Cap(NoSpace)` when no binding is
/// free, `Io` when the domain refused.
#[inline(always)]
pub fn dma_map<'a>(dev: &'a Device, region: &'a Cap<Shm>, dir: DmaDir) -> Result<DmaMapping<'a>, DeviceError> {
    match invoke(dev.cap.raw(), DEVICE_DMA_MAP, [region.raw() as u64, dir as u64, 0, 0]) {
        (0, r) => Ok(DmaMapping { device: dev.cap(), region: region.as_ref(), bus: r[0], len: r[1], coherent: r[2] != 0 }),
        (e, _) => Err(device_error(e)),
    }
}

/// End `mapping` now, and say how it went: `Io` when the device could not be
/// shown stopped or the unmap failed (the kernel then keeps the region's
/// frames, and the device gets no ring-3 memory again this boot). Either way
/// the binding is over for this task: nothing is retried.
#[inline(always)]
pub fn dma_unmap(mapping: DmaMapping<'_>) -> Result<(), DeviceError> {
    let r = unmap_word(mapping.device, mapping.region);
    #[cfg(not(feature = "dma-unmapped-twice-canary"))]
    core::mem::forget(mapping);
    #[cfg(feature = "dma-unmapped-twice-canary")]
    drop(mapping);
    done(r)
}

/// End the binding [`dma_map`] made of `region` for `dev`, named by the two
/// handles: for a host that keeps the binding past its [`DmaMapping`] (which it
/// forgot), as `azos_drvkit::ring3` does for a buffer it hands out. The same
/// answers as [`dma_unmap`].
#[inline(always)]
pub fn dma_unbind(dev: &Device, region: CapRef<'_, Shm>) -> Result<(), DeviceError> {
    done(unmap_word(dev.cap, region))
}

#[inline(always)]
fn unmap_word(device: CapRef<'_, Mmio>, region: CapRef<'_, Shm>) -> isize {
    invoke(device.raw(), DEVICE_DMA_UNMAP, [region.raw() as u64, 0, 0, 0]).0
}

/// Open the `count` ports from `first` to the calling thread: the capability
/// this task's row grants for exactly that range (`ioport.<first>.<count>`),
/// then [`ioport_enable`] on it. A second thread opens them for itself.
/// `Invalid` for an empty range or one past the port space, `NotFound` when
/// the row grants no such range, `NoDevice` on an ISA with no port space
/// (riscv64, aarch64), `Cap(NoSpace)` when the thread has Kconfig
/// `X86_IOPORT_RANGES` ranges open already.
#[inline(always)]
pub fn ioport_open(first: u16, count: u16) -> Result<IoPorts, DeviceError> {
    let range = ioport_range(first as u32, count as u32).ok_or(DeviceError::Invalid)?;
    // SAFETY: the word a lookup of this type answered, never 0.
    let cap: Cap<targets::IoPorts> = unsafe { Cap::from_raw_unchecked(lookup_word::<targets::IoPorts>(range)?) };
    if let Err(e) = ioport_enable(cap.as_ref()) {
        // The word is the row's grant, shared by every thread of the task: a
        // close would take the range back from the threads that opened it.
        let _grant = cap.into_raw();
        return Err(e);
    }
    Ok(IoPorts { cap, first, last: first + (count - 1) })
}

/// Open the ports of `ports` to the calling thread (`DEVICE_IOPORT_ENABLE`).
#[inline(always)]
pub fn ioport_enable(ports: CapRef<'_, targets::IoPorts>) -> Result<(), DeviceError> {
    done(invoke(ports.raw(), DEVICE_IOPORT_ENABLE, [0; 4]).0)
}

/// Give the ports up now and say how it went; dropping them does the same
/// silently.
#[inline(always)]
pub fn ioport_close(ports: IoPorts) -> Result<(), DeviceError> {
    done(unsafe { super::syscall1(azos_abi::syscall_nr::SYS_CAP_CLOSE, ports.cap.into_raw() as u64) })
}

/// Take `queue` from the kernel's stack and run it on the rings in `rx` (the
/// kernel fills it) and `tx` (the kernel drains it), each a zero-filled,
/// read-write, physically contiguous region of `bytes` bytes. Both are mapped
/// here first; the kernel writes each ring's geometry into its header.
/// `Invalid` for a region too small for two slots, read-only, shared or not
/// contiguous, `NoDevice` for no NIC or no such queue, `Taken` for a queue
/// attached already, `Refused` (recorded) for the queue that carries the
/// node's own stack or the path the e-stop and the link arrive by,
/// `Unsupported` without Kconfig `NET_NIC_QUEUES`. A region that does not map
/// answers its refusal in this family.
#[inline(always)]
pub fn nicq_attach(queue: CapRef<'static, NicQueue>, rx: Cap<Shm>, tx: Cap<Shm>, bytes: usize) -> Result<NicRings, DeviceError> {
    let rx_at = map(&rx)?;
    let tx_at = map(&tx)?;
    let r = match invoke(queue.raw(), QUEUE_NICQ_ATTACH, [rx.raw() as u64, tx.raw() as u64, 0, 0]) {
        (0, r) => r,
        (e, _) => return Err(device_error(e)),
    };
    let Some((rx_ring, tx_ring)) = SpscBytes::from_header(rx_at, bytes).zip(SpscBytes::from_header(tx_at, bytes)) else {
        // A header the kernel did not write is no ring.
        let _ = invoke(queue.raw(), QUEUE_NICQ_DETACH, [0; 4]);
        return Err(DeviceError::Invalid);
    };
    Ok(NicRings {
        queue,
        _rx: rx,
        _tx: tx,
        rx: rx_ring,
        tx: tx_ring,
        mac: azos_abi::nic_queue::mac_of_word(r[0]),
        frame_max: r[1] as usize,
        stamp: r[2] as u8,
    })
}

/// Send what this task pushed on the transmit ring of `queue`: the frames
/// sent. `NotFound` when the task has no attachment on the queue, `Taken`
/// when another of its threads is draining the ring.
#[inline(always)]
pub fn nicq_kick(queue: CapRef<'_, NicQueue>) -> Result<u32, DeviceError> {
    match invoke(queue.raw(), QUEUE_NICQ_KICK, [0; 4]).0 {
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
fn lookup_word<T: CapTarget>(resource: u32) -> Result<u32, DeviceError> {
    match unsafe { syscall4(SYS_CAP_INFO, 0, CAP_INFO_LOOKUP, T::TYPE.raw() as u64, resource as u64) } {
        r if r > 0 => Ok(r as u32),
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

/// The line (or slot) `line`, bound to `port` with event key `key`
/// ([`irq_bind`]), as the calls `azos_drvkit::ring3::PortIrq` makes.
#[cfg(feature = "drvkit")]
pub struct KitIrq<'p> {
    pub line: CapRef<'static, Irq>,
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

/// The device `dev` of this task's row, as the calls
/// `azos_drvkit::ring3::Ring3Dma` makes: one contiguous object per buffer.
#[cfg(feature = "drvkit")]
pub struct KitDma<'d> {
    pub dev: &'d Device,
}

#[cfg(feature = "drvkit")]
impl azos_drvkit::ring3::DmaSys for KitDma<'_> {
    fn page(&self) -> usize {
        super::PAGE_SIZE
    }

    fn bind(&self, pages: usize, dir: azos_drvkit::Direction) -> Result<azos_drvkit::ring3::Bound, azos_drvkit::DmaError> {
        use azos_abi::syscall_nr::{SHM_CREATE_KIND_SHIFT, SHM_KIND_CONTIG};
        use azos_drvkit::{Direction, DmaError};
        let obj = super::mem::create(pages as u64, super::SHM_RW | SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT)
            .map_err(|_| DmaError::NoMemory)?;
        let cpu = super::mem::map(&obj).map_err(|_| DmaError::NoMemory)?;
        let dir = match dir {
            Direction::ToDevice => DmaDir::ToDevice,
            Direction::FromDevice => DmaDir::FromDevice,
            Direction::Bidirectional => DmaDir::Bidirectional,
        };
        // From here the object is mapped: the mapping and the handle go
        // together (`SYS_MO_UNMAP`), on a refusal here or in `unbind`.
        let obj = core::mem::ManuallyDrop::new(obj);
        let handle = obj.raw();
        let Ok(m) = dma_map(self.dev, &obj, dir) else {
            let _ = super::shm_release_typed(handle);
            return Err(DmaError::Refused);
        };
        let b = azos_drvkit::ring3::Bound { handle, cpu: cpu.as_ptr(), bus: m.bus(), len: m.len() as usize, coherent: m.coherent() };
        // The binding outlives this call: `unbind` ends it.
        core::mem::forget(m);
        Ok(b)
    }

    fn unbind(&self, handle: u32) -> Result<(), azos_drvkit::DmaError> {
        let region = CapRef::<Shm>::from_raw(handle).ok_or(azos_drvkit::DmaError::Refused)?;
        let r = dma_unbind(self.dev, region).map_err(|_| azos_drvkit::DmaError::Refused);
        let _ = super::shm_release_typed(handle);
        r
    }
}
