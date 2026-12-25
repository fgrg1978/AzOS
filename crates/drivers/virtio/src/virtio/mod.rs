// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! VirtIO MMIO queues, legacy (v1) and modern (v2).

pub mod slots;
pub mod blk;
pub mod blk_proto;
pub mod gpu;
pub mod gpu_proto;
pub mod input;
pub mod input_cfg;
#[cfg(feature = "iommu")]
pub mod iommu;
pub mod kit_dma;
pub mod net;
#[cfg(feature = "pci")]
pub mod pci;
#[cfg(feature = "pci")]
mod pci_rings;
pub mod rng;
pub mod snd;
pub mod snd_proto;

use core::sync::atomic::{fence, Ordering};

use azos_arch::PAGE_SIZE;
use azos_dma::{Direction, DmaDomain, DmaError, DomainKind};
use azos_drvkit::{Mmio, Ticks, Window};

pub use azos_virtio_proto::{
    VIRTIO_DEV_BLOCK, VIRTIO_DEV_GPU, VIRTIO_DEV_INPUT, VIRTIO_DEV_NET, VIRTIO_DEV_RNG, VIRTIO_DEV_SND,
    VIRTIO_MAGIC, VIRTIO_MMIO_CONFIG, VIRTIO_MMIO_DEVICE_FEATURES, VIRTIO_MMIO_DEVICE_FEATURES_SEL,
    VIRTIO_MMIO_DEVICE_ID, VIRTIO_MMIO_DRIVER_FEATURES, VIRTIO_MMIO_DRIVER_FEATURES_SEL,
    VIRTIO_MMIO_GUEST_PAGE_SIZE, VIRTIO_MMIO_INTERRUPT_ACK, VIRTIO_MMIO_INTERRUPT_STATUS, VIRTIO_MMIO_MAGIC,
    VIRTIO_MMIO_QUEUE_ALIGN, VIRTIO_MMIO_QUEUE_AVAIL_HIGH, VIRTIO_MMIO_QUEUE_AVAIL_LOW,
    VIRTIO_MMIO_QUEUE_DESC_HIGH, VIRTIO_MMIO_QUEUE_DESC_LOW, VIRTIO_MMIO_QUEUE_NOTIFY, VIRTIO_MMIO_QUEUE_NUM,
    VIRTIO_MMIO_QUEUE_NUM_MAX, VIRTIO_MMIO_QUEUE_PFN, VIRTIO_MMIO_QUEUE_READY, VIRTIO_MMIO_QUEUE_SEL,
    VIRTIO_MMIO_QUEUE_USED_HIGH, VIRTIO_MMIO_QUEUE_USED_LOW, VIRTIO_MMIO_STATUS, VIRTIO_MMIO_VENDOR_ID,
    VIRTIO_MMIO_VERSION, VIRTIO_STATUS_ACK, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FAILED, VIRTIO_STATUS_FEATURES_OK, VIRTQ_AVAIL_F_NO_INTERRUPT, VIRTQ_DESC_F_NEXT,
    VIRTQ_DESC_F_WRITE, VIRTQ_USED_F_NO_NOTIFY, vring_need_event, VirtqDesc, VirtqUsedElem,
};
use azos_virtio_proto::feature;
pub use azos_virtio_proto::transport::{Features, Refused, Transport};

/// Feature bit 29: each side publishes the ring index where it wants the next notification, instead of NO_INTERRUPT / NO_NOTIFY.
pub const VIRTIO_F_EVENT_IDX: u32 = feature::word(feature::EVENT_IDX, 0);

/// Entries a driver asks for when its use has no size of its own (Kconfig `VIRTIO_QUEUE_SIZE`). The device may offer fewer.
pub const VIRTIO_QUEUE_SIZE: usize = azos_limits::VIRTIO_QUEUE_SIZE as usize;

/// Short queues use the first `num` entries. The split-ring entry offsets are independent of capacity.
pub const VIRTQ_CAPACITY: usize = {
    let mut c = blk_proto::queue_entries(azos_limits::VIRTIO_BLK_INFLIGHT as usize);
    if azos_limits::NET_VIRTIO_RXQ_SIZE as usize > c { c = azos_limits::NET_VIRTIO_RXQ_SIZE as usize; }
    if azos_limits::NET_VIRTIO_TXQ_SIZE as usize > c { c = azos_limits::NET_VIRTIO_TXQ_SIZE as usize; }
    c
};
// One page of descriptors (16 B each), and `free_count`/`free_head` are u16.
const _: () = assert!(VIRTQ_CAPACITY <= 256 && VIRTQ_CAPACITY.is_power_of_two());

/// First VirtIO-MMIO slot of RISC-V QEMU `virt` (`hw/riscv/virt.c`'s `VIRT_VIRTIO`), for a boot with no device tree. The
/// transports of the machine are [`slots::SLOTS`].
#[cfg(not(any(all(target_arch = "aarch64", target_os = "none"), all(target_arch = "x86_64", target_os = "none"))))]
pub const VIRTIO_MMIO_BASE: usize = 0x1000_1000;
#[cfg(not(any(all(target_arch = "aarch64", target_os = "none"), all(target_arch = "x86_64", target_os = "none"))))]
pub const VIRTIO_MMIO_STRIDE: usize = 0x1000;
#[cfg(not(any(all(target_arch = "aarch64", target_os = "none"), all(target_arch = "x86_64", target_os = "none"))))]
pub const VIRTIO_MMIO_COUNT: usize = 8;

/// aarch64 QEMU `virt`: 32 slots, stride 0x200, base 0x0A00_0000.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use azos_drv_base::platform::hw::{
    VIRTIO_MMIO_BASE, VIRTIO_MMIO_STRIDE, VIRTIO_MMIO_COUNT,
};

/// x86_64 microvm window from Kconfig `X86_VIRTIO_MMIO_*`. Each transport's GSI comes from boot discovery.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use azos_drv_base::platform::hw::{
    VIRTIO_MMIO_BASE, VIRTIO_MMIO_STRIDE, VIRTIO_MMIO_COUNT,
};

/// Driver area. `used_event` (VIRTIO_F_EVENT_IDX) sits at `ring[num]`, past the queue's own entries, so it is not a field.
#[repr(C, packed)]
pub struct VirtqAvail {
    pub flags:      u16,
    pub idx:        u16,
    pub ring:       [u16; VIRTQ_CAPACITY],
}

/// Device area. `avail_event` (VIRTIO_F_EVENT_IDX) sits at `ring[num]`, for the same reason as [`VirtqAvail`].
#[repr(C, packed)]
pub struct VirtqUsed {
    pub flags:       u16,
    pub idx:         u16,
    pub ring:        [VirtqUsedElem; VIRTQ_CAPACITY],
}

const _: () = {
    use azos_virtio_proto as p;
    use core::mem::offset_of;
    assert!(offset_of!(VirtqAvail, idx) as u64 == p::VIRTQ_AVAIL_IDX_OFF);
    assert!(offset_of!(VirtqAvail, ring) as u64 == p::VIRTQ_AVAIL_RING_OFF);
    assert!(offset_of!(VirtqUsed, idx) as u64 == p::VIRTQ_USED_IDX_OFF);
    assert!(offset_of!(VirtqUsed, ring) as u64 == p::VIRTQ_USED_RING_OFF);
};

/// Storage that owns whole pages. The IOMMU grants a device access by page, so a buffer the device may write must not share
/// a page with driver state it must not reach (the queue's private links, the lock, the counters).
#[repr(C)]
pub struct DmaPages<T> {
    _page: [azos_arch_api::PageAlign; 0],
    v: T,
}

impl<T> DmaPages<T> {
    pub const fn new(v: T) -> Self {
        DmaPages { _page: [], v }
    }
}

impl<T> core::ops::Deref for DmaPages<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.v
    }
}

impl<T> core::ops::DerefMut for DmaPages<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.v
    }
}

/// Whether the pages `[a, a + alen)` and `[b, b + blen)` touch share a page.
#[cfg(test)]
pub(crate) fn share_a_page(a: usize, alen: usize, b: usize, blen: usize) -> bool {
    let page = azos_arch_api::PAGE_SIZE;
    let (a0, a1) = (a & !(page - 1), (a + alen + page - 1) & !(page - 1));
    let (b0, b1) = (b & !(page - 1), (b + blen + page - 1) & !(page - 1));
    a0 < b1 && b0 < a1
}

const NO_LINK: u16 = u16::MAX;

pub struct Virtq {
    pub desc:          *mut VirtqDesc,
    pub avail:         *mut VirtqAvail,
    pub used:          *mut VirtqUsed,
    pub num:           u16,
    pub free_head:     u16,
    pub free_count:    u16,
    pub last_used_idx: u16,
    pub desc_used:     [bool; VIRTQ_CAPACITY],
    /// Driver-private threading, never the device-writable table's `next`: a free descriptor's successor in the free list, an
    /// in-flight one's successor in its chain ([`NO_LINK`] at the end).
    link:              [u16; VIRTQ_CAPACITY],
    /// Chain heads published and not yet reclaimed or freed.
    posted:            [bool; VIRTQ_CAPACITY],
    /// Used entries whose `id` was out of range. The entry is still consumed, or the queue would stick on it.
    pub bad_completions: u16,
    /// VIRTIO_F_EVENT_IDX: kicks follow `avail_event`, interrupts follow `used_event`, and both flag fields are ignored (virtio 1.x 2.7.7, 2.7.10).
    pub event_idx: bool,
    /// `avail.idx` as published. The word in the driver area is never read back: a device could have written it.
    avail_idx: u16,
    /// `avail.idx` at the last [`virtq_kick_decision`], the `old` of the EVENT_IDX test.
    pub kick_idx: u16,
    /// DMA domain when the device is not cache-coherent. Ring access then cleans what the device reads and flushes what it writes.
    nc: Option<&'static dyn DmaDomain>,
    /// Bus addresses of the descriptor table, driver area and device area (legacy: the first only). A reset device is programmed again over this memory.
    pub bus: [u64; 3],
}

impl Virtq {
    pub const fn zeroed() -> Self {
        Virtq {
            desc:          core::ptr::null_mut(),
            avail:         core::ptr::null_mut(),
            used:          core::ptr::null_mut(),
            num:           0,
            free_head:     0,
            free_count:    0,
            last_used_idx: 0,
            desc_used:     [false; VIRTQ_CAPACITY],
            link:          [0; VIRTQ_CAPACITY],
            posted:        [false; VIRTQ_CAPACITY],
            bad_completions: 0,
            event_idx:     false,
            avail_idx:     0,
            kick_idx:      0,
            nc:            None,
            bus:           [0; 3],
        }
    }

    /// Make `[p, p + len)` of the driver area visible to a non-coherent device.
    #[inline(always)]
    unsafe fn clean<T>(&self, p: *const T, len: usize) {
        if let Some(d) = self.nc {
            unsafe { azos_dma::cache::sync_for_device(d, p as usize, len, Direction::ToDevice) };
        }
    }

    /// Drop the CPU's cached copy of the device area so the next read sees the device's write.
    #[inline(always)]
    unsafe fn refresh<T>(&self, p: *const T, len: usize) {
        if let Some(d) = self.nc {
            unsafe { azos_dma::cache::sync_for_cpu(d, p as usize, len, Direction::FromDevice) };
        }
    }
}

#[derive(Clone, Copy)]
pub struct VirtioDev {
    pub base:      *mut u32,
    pub device_id: u32,
    pub version:   u32,
}

impl VirtioDev {
    pub const fn zeroed() -> Self {
        VirtioDev { base: core::ptr::null_mut(), device_id: 0, version: 0 }
    }

    fn regs(&self) -> Window {
        // SAFETY: `base` is the mapped virtio-mmio window `probe` read, and the offsets used are its registers.
        unsafe { Window::new(self.base as usize) }
    }

    fn get(&self, reg: u32) -> u32 {
        self.regs().read32(reg as usize)
    }

    fn set(&self, reg: u32, v: u32) {
        self.regs().write32(reg as usize, v);
    }
}

impl Transport for VirtioDev {
    fn read_status(&self) -> u32 {
        self.get(VIRTIO_MMIO_STATUS)
    }

    fn write_status(&self, v: u32) {
        self.set(VIRTIO_MMIO_STATUS, v);
    }

    fn device_features(&self, word: u32) -> u32 {
        self.set(VIRTIO_MMIO_DEVICE_FEATURES_SEL, word);
        self.get(VIRTIO_MMIO_DEVICE_FEATURES)
    }

    fn set_driver_features(&self, word: u32, bits: u32) {
        self.set(VIRTIO_MMIO_DRIVER_FEATURES_SEL, word);
        self.set(VIRTIO_MMIO_DRIVER_FEATURES, bits);
    }

    fn legacy(&self) -> bool {
        self.version == 1
    }

    fn announce_page_size(&self) {
        self.set(VIRTIO_MMIO_GUEST_PAGE_SIZE, azos_arch::PAGE_SIZE as u32);
    }

    fn generation(&self) -> u32 {
        if self.legacy() { 0 } else { self.get(azos_virtio_proto::VIRTIO_MMIO_CONFIG_GENERATION) }
    }

    fn config32(&self, off: u32) -> u32 {
        self.get(VIRTIO_MMIO_CONFIG + off)
    }

    fn queue_max(&self, queue: u32) -> u32 {
        self.set(VIRTIO_MMIO_QUEUE_SEL, queue);
        self.get(VIRTIO_MMIO_QUEUE_NUM_MAX)
    }

    fn start_queue(&self, queue: u32, num: u16, bus: [u64; 3]) -> bool {
        self.set(VIRTIO_MMIO_QUEUE_SEL, queue);
        self.set(VIRTIO_MMIO_QUEUE_NUM, u32::from(num));
        if self.legacy() {
            let page = azos_arch::PAGE_SIZE;
            self.set(VIRTIO_MMIO_QUEUE_ALIGN, page as u32);
            self.set(VIRTIO_MMIO_QUEUE_PFN, (bus[0] / page as u64) as u32);
        } else {
            for (reg, addr) in [VIRTIO_MMIO_QUEUE_DESC_LOW, VIRTIO_MMIO_QUEUE_AVAIL_LOW, VIRTIO_MMIO_QUEUE_USED_LOW].into_iter().zip(bus) {
                self.regs().write64_lo_hi(reg as usize, addr);
            }
            self.set(VIRTIO_MMIO_QUEUE_READY, 1);
        }
        true
    }

    /// `io_wmb` orders the ring writes before the register write. [`virtq_publish`]'s fence does not.
    fn notify(&self, queue: u32) {
        azos_dma::order::io_wmb();
        self.set(VIRTIO_MMIO_QUEUE_NOTIFY, queue);
    }
}

/// The device of a driver that takes either transport.
#[derive(Clone, Copy)]
pub enum Link {
    Mmio(VirtioDev),
    #[cfg(feature = "pci")]
    Pci(pci::VirtioPciDevice<Window>),
}

macro_rules! on_link {
    ($link:expr, $t:ident => $e:expr) => {
        match $link {
            Link::Mmio($t) => $e,
            #[cfg(feature = "pci")]
            Link::Pci($t) => $e,
        }
    };
}

impl Link {
    /// Where the kernel has the device's registers: what names it.
    pub fn window(&self) -> usize {
        match self {
            Link::Mmio(d) => d.base as usize,
            #[cfg(feature = "pci")]
            Link::Pci(d) => d.window(),
        }
    }
}

impl Transport for Link {
    fn read_status(&self) -> u32 {
        on_link!(self, t => t.read_status())
    }
    fn write_status(&self, v: u32) {
        on_link!(self, t => t.write_status(v))
    }
    fn device_features(&self, word: u32) -> u32 {
        on_link!(self, t => t.device_features(word))
    }
    fn set_driver_features(&self, word: u32, bits: u32) {
        on_link!(self, t => t.set_driver_features(word, bits))
    }
    fn legacy(&self) -> bool {
        on_link!(self, t => t.legacy())
    }
    fn announce_page_size(&self) {
        on_link!(self, t => t.announce_page_size())
    }
    fn generation(&self) -> u32 {
        on_link!(self, t => t.generation())
    }
    fn config32(&self, off: u32) -> u32 {
        on_link!(self, t => t.config32(off))
    }
    fn queue_max(&self, queue: u32) -> u32 {
        on_link!(self, t => t.queue_max(queue))
    }
    fn start_queue(&self, queue: u32, num: u16, bus: [u64; 3]) -> bool {
        on_link!(self, t => t.start_queue(queue, num, bus))
    }
    #[inline(always)]
    fn notify(&self, queue: u32) {
        on_link!(self, t => t.notify(queue))
    }
}

/// Reset the device and wait for it ([`Transport::stop`]) on the kernel's clock.
pub fn stopped(t: &impl Transport) -> bool {
    t.stop(|us, done| azos_time::Timebase.wait_us(us, done))
}

/// [`Transport::handshake`] from whatever state the device is in.
pub fn begin(t: &impl Transport, want: u64, translated: bool) -> Result<Features, Refused> {
    t.handshake(stopped(t), want, translated)
}

#[inline(always)]
pub unsafe fn mmio_read(base: *mut u32, offset: u32) -> u32 {
    azos_drvkit::Window::new(base as usize).read32(offset as usize)
}

#[inline(always)]
pub unsafe fn mmio_write(base: *mut u32, offset: u32, val: u32) {
    azos_drvkit::Window::new(base as usize).write32(offset as usize, val);
}

/// Read the interrupt cause and acknowledge it, ordered before any later look at a used ring. Returns the cause.
///
/// # Safety
/// `base` is the mapped virtio-mmio window of an initialised device.
#[inline(always)]
pub unsafe fn mmio_ack_irq(base: *mut u32) -> u32 {
    let status = mmio_read(base, VIRTIO_MMIO_INTERRUPT_STATUS);
    if status != 0 {
        mmio_write(base, VIRTIO_MMIO_INTERRUPT_ACK, status);
        azos_dma::order::ack_mb();
    }
    status
}

/// The device's DMA domain. A buffer is mapped once to a bus address. A translating domain refuses every page that was not mapped.
/// Mappings here are `static` storage or a ring page, so they live as long as the kernel. A non-coherent domain needs a sync around each transfer.
#[derive(Clone, Copy)]
pub struct Dma {
    domain: &'static dyn DmaDomain,
}

fn failed(what: core::fmt::Arguments, e: &DmaError) {
    azos_records::kerr!("[VIRTIO] DMA {}: {:?}", what, e);
}

impl Dma {
    /// Domain used until init replaces it.
    pub const fn fallback() -> Dma {
        Dma { domain: azos_dma::registry::fallback() }
    }

    /// Domain of the virtio-mmio device at `base`, with the coherence the firmware declared.
    pub fn mmio(base: usize) -> Dma {
        Dma { domain: azos_dma::registry::domain_for_mmio(base as u64) }
    }

    #[cfg(test)]
    pub fn over(domain: &'static dyn DmaDomain) -> Dma {
        Dma { domain }
    }

    /// PCI function with requester id `rid` (`bus << 8 | dev << 3 | fn`).
    pub fn pci(rid: u32) -> Dma {
        Dma { domain: azos_dma::registry::domain_for(Some(rid)) }
    }

    pub fn coherent(&self) -> bool {
        self.domain.coherent()
    }

    /// The bus addresses are an IOMMU's: a device that takes them for physical ones must not be driven.
    pub fn translated(&self) -> bool {
        matches!(self.domain.kind(), DomainKind::Iommu(_))
    }

    fn non_coherent(&self) -> Option<&'static dyn DmaDomain> {
        if self.domain.coherent() { None } else { Some(self.domain) }
    }

    /// Bus address of `pa`. [`DmaError::MaybeMapped`] means the domain may still map the range, so memory given back on failure must be kept.
    pub fn map_phys(&self, pa: u64, len: usize, dir: Direction) -> Result<u64, DmaError> {
        self.domain.map(pa, len, dir).map(|b| b.0).inspect_err(|e| failed(format_args!("map of {:#x}+{:#x} refused", pa, len), e))
    }

    /// `ptr` must be physically contiguous (kernel image or one page-allocator block).
    pub fn map<T: ?Sized>(&self, ptr: *const T, len: usize, dir: Direction) -> Result<u64, DmaError> {
        self.map_phys(azos_mm::addr::virt_to_phys(ptr as *const u8 as usize) as u64, len, dir)
    }

    /// Undo [`Dma::map_phys`] with the same `bus` and `len`.
    pub fn unmap(&self, bus: u64, len: usize) -> Result<(), ()> {
        self.domain.unmap(azos_dma::DmaAddr(bus), len).map_err(|e| failed(format_args!("unmap of {:#x}+{:#x} failed", bus, len), &e))
    }

    /// Pay the flush earlier unmaps owe. Their frames go back to the allocator only after this succeeds.
    pub fn settle(&self) -> Result<(), ()> {
        self.domain.settle().map_err(|e| failed(format_args!("flush after unmap failed"), &e))
    }

    /// Start enforcement. A translating domain then refuses every unmapped page. Call after the buffers are mapped, before the device starts.
    pub fn enable(&self) -> Result<(), ()> {
        self.domain.enable().map_err(|e| failed(format_args!("domain would not start"), &e))
    }

    /// What to program in the device so that the message `(address, data)` arrives ([`azos_dma::DmaDomain::message`]).
    pub fn message(&self, message: (u64, u32)) -> Result<(u64, u32), ()> {
        self.domain.message(message).map_err(|e| failed(format_args!("domain refused the interrupt doorbell {:#x}", message.0), &e))
    }

    /// Hand `[ptr, ptr + len)` to the device for a transfer of `dir`.
    ///
    /// # Safety
    /// The range must be mapped kernel memory.
    #[inline(always)]
    pub unsafe fn sync_for_device(&self, ptr: *const u8, len: usize, dir: Direction) {
        unsafe { azos_dma::cache::sync_for_device(self.domain, ptr as usize, len, dir) }
    }

    /// Take `[ptr, ptr + len)` back from the device after a transfer of `dir`.
    ///
    /// # Safety
    /// The range must be mapped kernel memory.
    #[inline(always)]
    pub unsafe fn sync_for_cpu(&self, ptr: *const u8, len: usize, dir: Direction) {
        unsafe { azos_dma::cache::sync_for_cpu(self.domain, ptr as usize, len, dir) }
    }
}

/// Virtual address for a physical page from the page allocator.
#[inline]
pub fn dma_page_ptr(pa: usize) -> usize {
    azos_mm::addr::phys_to_virt(pa)
}

pub unsafe fn probe(base_addr: usize, dev: &mut VirtioDev) -> Result<(), ()> {
    let base = base_addr as *mut u32;

    let magic = mmio_read(base, VIRTIO_MMIO_MAGIC);
    if magic != VIRTIO_MAGIC {
        return Err(());
    }

    let version = mmio_read(base, VIRTIO_MMIO_VERSION);
    if version != 1 && version != 2 {
        return Err(());
    }

    let device_id = mmio_read(base, VIRTIO_MMIO_DEVICE_ID);
    if device_id == 0 {
        return Err(());
    }

    dev.base      = base;
    dev.device_id = device_id;
    dev.version   = version;
    Ok(())
}

pub unsafe fn init(dev: &mut VirtioDev) -> Result<(), ()> {
    init_with(dev, 0).map(|_| ())
}

/// [`init`], also accepting the word-0 feature bits in `want_low` that the device offers. Returns the bits accepted.
pub unsafe fn init_with(dev: &mut VirtioDev, want_low: u32) -> Result<u32, ()> {
    begin(dev, u64::from(want_low), false).map(|f| f.accepted as u32).map_err(|_| ())
}

/// Queue of [`VIRTIO_QUEUE_SIZE`] entries, or fewer if the device offers fewer. Legacy and modern.
pub unsafe fn virtq_init(dev: &impl Transport, queue_idx: u32, vq: &mut Virtq, dma: &Dma) -> Result<(), ()> {
    virtq_init_sized(dev, queue_idx, vq, VIRTIO_QUEUE_SIZE, dma)
}

/// [`virtq_init`] for `want` entries (a power of two, at most [`VIRTQ_CAPACITY`]). The device may grant fewer.
pub unsafe fn virtq_init_sized(
    dev: &impl Transport,
    queue_idx: u32,
    vq: &mut Virtq,
    want: usize,
    dma: &Dma,
) -> Result<(), ()> {

    let queue_size = azos_virtio_proto::queue_entries(want, VIRTQ_CAPACITY, dev.queue_max(queue_idx)).ok_or(())?;
    vq.num = queue_size;
    vq.nc = dma.non_coherent();

    if dev.legacy() {
        let (desc_size, used_offset, total_size) = legacy_layout(queue_size);
        let page_sz = PAGE_SIZE;
        let pages_needed = (total_size + page_sz - 1) / page_sz;

        // The device gets one PFN and finds the used ring at `used_offset`. Separate pages are not contiguous.
        let first_page = azos_dma::PageSource::alloc(&azos_mm::dma_pages::DmaPages, pages_needed * page_sz).ok_or(())? as usize;
        let queue_mem = dma_page_ptr(first_page) as *mut u8;
        let bus = dma.map_phys(first_page as u64, pages_needed * page_sz, Direction::Bidirectional).map_err(|_| ())?;

        vq.desc  = queue_mem as *mut VirtqDesc;
        vq.avail = queue_mem.add(desc_size) as *mut VirtqAvail;
        vq.used  = queue_mem.add(used_offset) as *mut VirtqUsed;
        vq.bus   = [bus, 0, 0];
    } else {
        virtq_alloc_rings(vq, queue_size, dma)?;
    }
    virtq_reprogram(dev, queue_idx, vq)
}

/// Descriptor-table bytes, used-ring offset and total bytes of a legacy queue. The used ring is page-aligned.
fn legacy_layout(num: u16) -> (usize, usize, usize) {
    let desc_size  = 16 * num as usize;
    let avail_size = 6 + 2 * num as usize;
    let page_sz    = PAGE_SIZE;
    let used_offset = ((desc_size + avail_size + page_sz - 1) / page_sz) * page_sz;
    let used_size  = 6 + 8 * num as usize;
    (desc_size, used_offset, used_offset + used_size)
}

/// Empty the rings in place: zeroed, every descriptor free, cursors at 0. Call after status reads back 0, before the queue is offered again.
pub unsafe fn virtq_reset_rings(vq: &mut Virtq, legacy: bool) {
    let page = PAGE_SIZE;
    let (_, used_offset, total) = legacy_layout(vq.num);
    if legacy {
        core::ptr::write_bytes(vq.desc as *mut u8, 0, total);
    } else {
        core::ptr::write_bytes(vq.desc  as *mut u8, 0, page);
        core::ptr::write_bytes(vq.avail as *mut u8, 0, page);
        core::ptr::write_bytes(vq.used  as *mut u8, 0, page);
    }
    init_free_list(vq, vq.num);
    // A non-coherent device reads the zeroed rings from RAM. Write them back, then drop the used ring's lines.
    if legacy {
        vq.clean(vq.desc, total);
        vq.refresh(vq.used, total - used_offset);
    } else {
        vq.clean(vq.desc, page);
        vq.clean(vq.avail, page);
        vq.refresh(vq.used, page);
    }
    vq.avail_idx = 0;
    vq.kick_idx = 0;
}

/// Program queue `queue_idx` over `vq`'s existing memory, rings emptied first. Does not allocate or map again.
pub unsafe fn virtq_reprogram(dev: &impl Transport, queue_idx: u32, vq: &mut Virtq) -> Result<(), ()> {
    if vq.desc.is_null() || vq.num == 0 {
        return Err(());
    }
    if dev.queue_max(queue_idx) < vq.num as u32 {
        return Err(());
    }
    virtq_reset_rings(vq, dev.legacy());
    if dev.start_queue(queue_idx, vq.num, vq.bus) { Ok(()) } else { Err(()) }
}

/// What the device may do with the descriptor table, the driver area and the device area: it writes the last one only
/// (virtio 1.3 2.7.5, 2.7.6). A legacy queue is one block, which it writes.
pub(crate) const RING_DIRS: [Direction; 3] = [Direction::ToDevice, Direction::ToDevice, Direction::Bidirectional];

/// Bytes of `vq`'s rings as mapped: one block when legacy, one page each otherwise.
fn ring_spans(vq: &Virtq, legacy: bool) -> [(*const u8, usize); 3] {
    let page = PAGE_SIZE;
    if legacy {
        let (_, _, total) = legacy_layout(vq.num);
        [(vq.desc as *const u8, total.div_ceil(page) * page), (core::ptr::null(), 0), (core::ptr::null(), 0)]
    } else {
        [(vq.desc as *const u8, page), (vq.avail as *const u8, page), (vq.used as *const u8, page)]
    }
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    /// Every mapping is out of the domain.
    Clean,
    /// Some unmap was refused: that mapping may still be live.
    Partial,
}

impl Release {
    pub fn and(self, other: Release) -> Release {
        if self == Release::Clean { other } else { Release::Partial }
    }
}

/// Unmap every `(bus, len)` (`len` 0 is none), including the ones after a refusal.
pub fn unmap_all<I: IntoIterator<Item = (u64, usize)>>(spans: I, mut unmap: impl FnMut(u64, usize) -> Result<(), ()>) -> Release {
    let mut r = Release::Clean;
    for (bus, len) in spans {
        if len != 0 && unmap(bus, len).is_err() {
            r = Release::Partial;
        }
    }
    r
}

/// Take `vq`'s rings out of `dma`. The device must already be reset. Memory stays. [`virtq_remap`] may map a `Partial` range again.
///
/// # Safety
/// The device is reset and `vq` was set up by [`virtq_init_sized`].
pub unsafe fn virtq_unmap(vq: &mut Virtq, dma: &Dma, legacy: bool) -> Release {
    let spans = ring_spans(vq, legacy);
    let r = unmap_all((0..3).map(|i| (vq.bus[i], spans[i].1)), |bus, len| dma.unmap(bus, len));
    vq.bus = [0; 3];
    r
}

/// Map `vq`'s rings into `dma` again after [`virtq_unmap`].
///
/// # Safety
/// As [`virtq_unmap`].
pub unsafe fn virtq_remap(vq: &mut Virtq, dma: &Dma, legacy: bool) -> Result<(), ()> {
    let mut bus = [0u64; 3];
    for (i, (ptr, len)) in ring_spans(vq, legacy).into_iter().enumerate() {
        if len != 0 {
            bus[i] = dma.map(ptr, len, if legacy { Direction::Bidirectional } else { RING_DIRS[i] }).map_err(|_| ())?;
        }
    }
    vq.bus = bus;
    vq.nc = dma.non_coherent();
    Ok(())
}

pub use azos_virtio_proto::RESET_WAIT_US;

/// Write status 0 and wait at most [`RESET_WAIT_US`] for it to read back 0. `false` means it never confirmed.
///
/// # Safety
/// `base` is a mapped virtio-mmio window.
pub unsafe fn reset_confirmed(base: *mut u32) -> bool {
    stopped(&VirtioDev { base, device_id: 0, version: 2 })
}

pub(crate) fn init_free_list(vq: &mut Virtq, queue_size: u16) {
    vq.free_head     = 0;
    vq.free_count    = queue_size;
    vq.last_used_idx = 0;

    for i in 0..queue_size as usize {
        vq.link[i] = if i + 1 < queue_size as usize { (i + 1) as u16 } else { NO_LINK };
        vq.desc_used[i] = false;
        vq.posted[i] = false;
    }
}

pub unsafe fn virtq_alloc_desc(vq: &mut Virtq) -> Option<usize> {
    if vq.free_count == 0 {
        return None;
    }
    let idx = vq.free_head as usize;
    // A corrupt free list can leave `free_head` at `NO_LINK` while `free_count` is nonzero. Indexing that panics the board. Fail the allocation.
    if idx >= vq.num as usize || vq.desc_used[idx] {
        return None;
    }
    vq.free_head    = vq.link[idx];
    vq.link[idx]    = NO_LINK;
    vq.free_count  -= 1;
    vq.desc_used[idx] = true;
    Some(idx)
}

pub unsafe fn virtq_free_desc(vq: &mut Virtq, idx: usize) {
    if idx >= vq.num as usize || !vq.desc_used[idx] {
        return;
    }
    let d = vq.desc.add(idx);
    // Clear `flags` so a device that follows a freed descriptor stops there.
    // Zero `addr` and `len` so a device that re-reads a stale descriptor sees an empty buffer.
    (*d).addr  = 0;
    (*d).len   = 0;
    (*d).flags = 0;
    (*d).next  = 0;
    vq.link[idx]             = vq.free_head;
    vq.free_head             = idx as u16;
    vq.free_count           += 1;
    vq.desc_used[idx]        = false;
    vq.posted[idx]           = false;
}

/// Chain `to` after `from`, both allocated: the table says so for the device and the driver's own record for itself.
/// Set `from`'s other flags first.
pub unsafe fn virtq_link(vq: &mut Virtq, from: usize, to: usize) {
    let d = vq.desc.add(from);
    (*d).flags |= VIRTQ_DESC_F_NEXT;
    (*d).next   = to as u16;
    vq.link[from] = to as u16;
}

/// Free the chain `head` heads, by the driver's record of it: whatever the device wrote into the table is not followed.
/// `false`, nothing freed: `head` is no published chain in flight (a mid-chain id, a repeat or a stale one).
pub unsafe fn virtq_reclaim_chain(vq: &mut Virtq, head: usize) -> bool {
    const TABLE_WALK: bool = cfg!(all(test, feature = "virtio-chain-table-walk-canary"));
    if head >= vq.num as usize || (!TABLE_WALK && !vq.posted[head]) {
        return false;
    }
    let mut idx = head;
    for _ in 0..vq.num {
        let next = if TABLE_WALK {
            let d = vq.desc.add(idx);
            if (*d).flags & VIRTQ_DESC_F_NEXT != 0 { (*d).next } else { NO_LINK }
        } else {
            vq.link[idx]
        } as usize;
        virtq_free_desc(vq, idx);
        if next >= vq.num as usize || !vq.desc_used[next] {
            break;
        }
        idx = next;
    }
    true
}

pub unsafe fn virtq_submit(dev: &impl Transport, queue_idx: u32, desc_head: usize, vq: &mut Virtq) {
    if virtq_publish(vq, desc_head) {
        dev.notify(queue_idx);
    }
}

/// Publish `desc_head` on the avail ring so the device sees the entry before the index. An uninitialised queue or out-of-range head returns false.
#[inline(always)]
pub unsafe fn virtq_publish(vq: &mut Virtq, desc_head: usize) -> bool {
    if desc_head >= vq.num as usize || vq.avail.is_null() {
        return false;
    }
    let avail_idx = vq.avail_idx as usize % vq.num as usize;
    (*vq.avail).ring[avail_idx] = desc_head as u16;
    vq.posted[desc_head] = true;

    // Descriptors and the ring entry are written back before the index. One clean of the whole ring could write the index line first.
    vq.clean(vq.desc, vq.num as usize * core::mem::size_of::<VirtqDesc>());
    vq.clean(core::ptr::addr_of!((*vq.avail).ring[avail_idx]), 2);

    // The device reads the ring as another hart would (virtio weak barrier, Linux `virtio_wmb`).
    fence(Ordering::Release);

    vq.avail_idx = vq.avail_idx.wrapping_add(1);
    (*vq.avail).idx = vq.avail_idx;
    vq.clean(core::ptr::addr_of!((*vq.avail).idx), 2);
    true
}

/// Three zeroed ring pages for a transport that takes their addresses (virtio-pci common cfg). Free list threaded for `queue_size` (`1..=VIRTQ_CAPACITY`).
/// Returns bus addresses `(desc, avail, used)`, also stored in [`Virtq::bus`].
pub unsafe fn virtq_alloc_rings(vq: &mut Virtq, queue_size: u16, dma: &Dma) -> Result<(u64, u64, u64), ()> {
    if queue_size == 0 || queue_size as usize > VIRTQ_CAPACITY {
        return Err(());
    }
    let desc_page  = azos_dma::PageSource::alloc(&azos_mm::dma_pages::DmaPages, PAGE_SIZE).ok_or(())? as usize;
    let avail_page = azos_dma::PageSource::alloc(&azos_mm::dma_pages::DmaPages, PAGE_SIZE).ok_or(())? as usize;
    let used_page  = azos_dma::PageSource::alloc(&azos_mm::dma_pages::DmaPages, PAGE_SIZE).ok_or(())? as usize;
    let desc_va  = dma_page_ptr(desc_page);
    let avail_va = dma_page_ptr(avail_page);
    let used_va  = dma_page_ptr(used_page);
    core::ptr::write_bytes(desc_va  as *mut u8, 0, PAGE_SIZE);
    core::ptr::write_bytes(avail_va as *mut u8, 0, PAGE_SIZE);
    core::ptr::write_bytes(used_va  as *mut u8, 0, PAGE_SIZE);
    vq.desc  = desc_va  as *mut VirtqDesc;
    vq.avail = avail_va as *mut VirtqAvail;
    vq.used  = used_va  as *mut VirtqUsed;
    vq.num   = queue_size;
    vq.nc    = dma.non_coherent();
    init_free_list(vq, queue_size);
    let page = PAGE_SIZE;
    vq.clean(vq.desc, page);
    vq.clean(vq.avail, page);
    vq.refresh(vq.used, page);
    vq.bus = [
        dma.map_phys(desc_page as u64, page, RING_DIRS[0]).map_err(|_| ())?,
        dma.map_phys(avail_page as u64, page, RING_DIRS[1]).map_err(|_| ())?,
        dma.map_phys(used_page as u64, page, RING_DIRS[2]).map_err(|_| ())?,
    ];
    Ok((vq.bus[0], vq.bus[1], vq.bus[2]))
}

/// Re-thread the free list for fewer entries than [`virtq_alloc_rings`] allocated.
pub unsafe fn virtq_resize(vq: &mut Virtq, queue_size: u16) {
    if queue_size == 0 || queue_size as usize > VIRTQ_CAPACITY || vq.desc.is_null() {
        return;
    }
    vq.num = queue_size;
    init_free_list(vq, queue_size);
    vq.clean(vq.desc, PAGE_SIZE);
}

/// Write `avail.flags`. Only [`VIRTQ_AVAIL_F_NO_INTERRUPT`] is defined.
#[inline(always)]
pub unsafe fn virtq_set_avail_flags(vq: &mut Virtq, flags: u16) {
    if vq.avail.is_null() {
        return;
    }
    core::ptr::write_volatile(core::ptr::addr_of_mut!((*vq.avail).flags), flags);
    vq.clean(core::ptr::addr_of!((*vq.avail).flags), 2);
}

/// After new avail entries, does the device want a doorbell? False while [`VIRTQ_USED_F_NO_NOTIFY`] is set.
/// A stale read can only add a doorbell, never lose one, if it follows the `avail.idx` store. The device clears the flag and then re-reads the index, so this is a full fence (virtio 1.x 2.7.13.3).
#[inline(always)]
pub unsafe fn virtq_device_wants_kick(vq: &Virtq) -> bool {
    if vq.used.is_null() {
        return false;
    }
    fence(Ordering::SeqCst);
    vq.refresh(core::ptr::addr_of!((*vq.used).flags), 2);
    core::ptr::read_volatile(core::ptr::addr_of!((*vq.used).flags)) & VIRTQ_USED_F_NO_NOTIFY == 0
}

/// `used_event`, the word after `ring[num]` in the driver area.
#[inline(always)]
unsafe fn used_event_ptr(vq: &Virtq) -> *mut u16 {
    (vq.avail as *mut u8).add(4 + 2 * vq.num as usize) as *mut u16
}

/// `avail_event`, the word after `ring[num]` in the device area.
#[inline(always)]
unsafe fn avail_event_ptr(vq: &Virtq) -> *const u16 {
    (vq.used as *const u8).add(4 + 8 * vq.num as usize) as *const u16
}

/// Ring the doorbell? Without EVENT_IDX, [`virtq_device_wants_kick`]. With it, only once `avail.idx` passes the device's `avail_event`. Same full fence.
#[inline(always)]
pub unsafe fn virtq_kick_decision(vq: &mut Virtq) -> bool {
    if !vq.event_idx || vq.used.is_null() || vq.num == 0 {
        return virtq_device_wants_kick(vq);
    }
    fence(Ordering::SeqCst);
    let new = vq.avail_idx;
    let old = vq.kick_idx;
    vq.kick_idx = new;
    vq.refresh(avail_event_ptr(vq), 2);
    vring_need_event(core::ptr::read_volatile(avail_event_ptr(vq)), new, old)
}

/// Arm (`on`) or disarm interrupts. With EVENT_IDX, `used_event` is the next entry, or half the index space ahead (32,768) to disarm. Otherwise `avail.flags`.
/// A hint either way. The caller re-checks the ring after arming.
#[inline(always)]
pub unsafe fn virtq_set_interrupts(vq: &mut Virtq, on: bool) {
    if vq.avail.is_null() {
        return;
    }
    if vq.event_idx && vq.num != 0 {
        let ev = if on { vq.last_used_idx } else { vq.last_used_idx.wrapping_add(0x8000) };
        core::ptr::write_volatile(used_event_ptr(vq), ev);
        vq.clean(used_event_ptr(vq), 2);
    } else {
        virtq_set_avail_flags(vq, if on { 0 } else { VIRTQ_AVAIL_F_NO_INTERRUPT });
    }
}

/// Arm the next interrupt `events` completions from here, at most half the ring. `false`, the next one armed, where the device counts no
/// events (EVENT_IDX was not negotiated). The caller re-checks the ring after arming, and polls: fewer completions raise nothing.
#[inline]
pub unsafe fn virtq_interrupt_after(vq: &mut Virtq, events: u16) -> bool {
    if vq.avail.is_null() || !vq.event_idx || vq.num == 0 {
        virtq_set_interrupts(vq, true);
        return false;
    }
    let ahead = events.clamp(1, (vq.num / 2).max(1)) - 1;
    core::ptr::write_volatile(used_event_ptr(vq), vq.last_used_idx.wrapping_add(ahead));
    vq.clean(used_event_ptr(vq), 2);
    true
}

/// Virtio-mmio doorbell for `queue_idx`.
#[inline(always)]
pub unsafe fn virtq_notify_mmio(dev: &VirtioDev, queue_idx: u32) {
    dev.notify(queue_idx);
}

/// Virtio-pci doorbell: queue index, 16 bits, at `notify` (virtio 1.x 4.1.5.2), ordered like [`virtq_notify_mmio`].
#[inline(always)]
pub unsafe fn virtq_notify_pci(notify: usize, queue: u16) {
    azos_dma::order::io_wmb();
    azos_drvkit::Window::new(notify).write16(0, queue);
}

/// Whether `used.idx` has moved. Does not consume the entry.
#[inline(always)]
pub unsafe fn virtq_has_used(vq: &Virtq) -> bool {
    if vq.num == 0 || vq.used.is_null() {
        return false;
    }
    vq.refresh(core::ptr::addr_of!((*vq.used).idx), 2);
    core::ptr::read_volatile(core::ptr::addr_of!((*vq.used).idx)) != vq.last_used_idx
}

/// Completed descriptor head, or none if the queue is empty. Drops the used-ring `len`. RX wants [`virtq_poll_with_len`].
pub unsafe fn virtq_poll(vq: &mut Virtq) -> Option<usize> {
    virtq_poll_with_len(vq).map(|(id, _)| id)
}

/// [`virtq_poll`] plus the device-reported byte count. RX needs it, because the payload is shorter than the buffer.
/// The caller caps `len` against its own buffer. `id` is checked against the queue.
pub unsafe fn virtq_poll_with_len(vq: &mut Virtq) -> Option<(usize, usize)> {
    if vq.num == 0 || vq.used.is_null() {
        return None;
    }

    // The device writes `used.idx`. A plain load can be hoisted out of a busy-wait.
    vq.refresh(core::ptr::addr_of!((*vq.used).idx), 2);
    let used_idx_now = core::ptr::read_volatile(core::ptr::addr_of!((*vq.used).idx));
    if vq.last_used_idx == used_idx_now {
        return None;
    }

    // Acquire after the new index, before the ring entry and the caller's DMA read. RISC-V
    // can take the later loads early, so the entry is stale without this fence.
    fence(Ordering::Acquire);

    let used_idx = (vq.last_used_idx as usize) % vq.num as usize;
    let elem = core::ptr::addr_of!((*vq.used).ring[used_idx]);
    vq.refresh(elem, core::mem::size_of::<VirtqUsedElem>());
    let id  = core::ptr::read_volatile(core::ptr::addr_of!((*elem).id))  as usize;
    let len = core::ptr::read_volatile(core::ptr::addr_of!((*elem).len)) as usize;
    vq.last_used_idx = vq.last_used_idx.wrapping_add(1);

    // Consume an invalid ID so the next poll can advance. The caller sees the same `None` as for an empty ring.
    let qsize = vq.num as usize;
    if id >= qsize {
        vq.bad_completions = vq.bad_completions.saturating_add(1);
        return None;
    }

    Some((id, len))
}

pub unsafe fn read_config32(dev: &VirtioDev, offset: u32) -> u32 {
    mmio_read(dev.base, VIRTIO_MMIO_CONFIG + offset)
}
