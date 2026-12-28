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
#[cfg(test)]
mod virtq_lies;

#[cfg(feature = "iommu")]
use core::sync::atomic::AtomicU8;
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

/// Ring memory a queue owns from its construction for as long as the kernel runs.
pub struct RingSpan {
    at: core::ptr::NonNull<u8>,
    len: usize,
}

impl RingSpan {
    /// `None` for a null `at`.
    ///
    /// # Safety
    /// `[at, at + len)` is mapped kernel memory that no other code reads or writes, and it is never given back.
    pub unsafe fn new(at: *mut u8, len: usize) -> Option<RingSpan> {
        core::ptr::NonNull::new(at).map(|at| RingSpan { at, len })
    }

    /// Zeroed whole pages of the DMA page allocator, at least `len` bytes, and their physical address.
    fn pages(len: usize) -> Option<(RingSpan, u64)> {
        let len = len.div_ceil(PAGE_SIZE) * PAGE_SIZE;
        let pa = azos_dma::PageSource::alloc(&azos_mm::dma_pages::DmaPages, len)? as usize;
        let va = dma_page_ptr(pa) as *mut u8;
        // SAFETY: the allocator just gave these pages out; they are mapped in the kernel's window and never freed.
        let span = unsafe {
            core::ptr::write_bytes(va, 0, len);
            RingSpan::new(va, len)?
        };
        Some((span, pa as u64))
    }

    /// The span as plain bytes the device shares, for buffers instead of a ring.
    #[cfg(feature = "iommu")]
    fn into_cells(self) -> &'static [AtomicU8] {
        // SAFETY: `new`'s contract: mapped for good and this span's alone, and the span ends here. Any byte is a valid `AtomicU8`.
        unsafe { core::slice::from_raw_parts(self.at.as_ptr() as *const AtomicU8, self.len) }
    }

    fn addr(&self) -> usize {
        self.at.as_ptr() as usize
    }

    /// `pages` zeroed pages of leaked host memory, in one block.
    #[cfg(test)]
    pub fn leaked(pages: usize) -> RingSpan {
        const PAGE: usize = azos_arch_api::PAGE_SIZE;
        let block: &'static mut [DmaPages<[u8; PAGE]>] = Box::leak((0..pages).map(|_| DmaPages::new([0; PAGE])).collect::<Vec<_>>().into_boxed_slice());
        RingSpan { at: core::ptr::NonNull::from(&mut *block).cast(), len: pages * PAGE }
    }

    /// The bytes `[off, off + len)` of this span: a ring placed wrong on purpose.
    #[cfg(test)]
    pub fn part(&self, off: usize, len: usize) -> RingSpan {
        assert!(off + len <= self.len);
        RingSpan { at: core::ptr::NonNull::new(self.at.as_ptr().wrapping_add(off)).unwrap(), len }
    }
}

/// Where a queue's three rings are.
pub enum Rings {
    /// Descriptor table, driver area and device area, each in a span of its own.
    Split([RingSpan; 3]),
    /// One page-aligned block in the legacy layout: the device area on the first page boundary after the other two (virtio 1.3 2.7.2 legacy interface).
    Legacy(RingSpan),
}

/// Why [`Virtq::over`] refused its rings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingFault {
    /// The size is no power of two in `1..=VIRTQ_CAPACITY` (virtio 1.3 2.7: Queue Size).
    Size,
    /// A ring off its alignment (16, 2 and 4 bytes, virtio 1.3 2.7 table "Virtqueue Part Alignment"), or a legacy block off a page.
    Align,
    /// A ring longer than the memory given for it.
    Short,
    /// Two rings share bytes.
    Overlap,
}

/// A descriptor as the table holds it. The device may have written it: data, never a link to follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

/// Where a chain head stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Head {
    /// Not a published head.
    No,
    /// In the driver area: the device owns the chain.
    Posted,
    /// The device returned it once. The chain is still allocated.
    Returned,
}

/// A split virtqueue over rings it owns. [`Virtq::over`] checks them once; every method is then safe, and what the device
/// writes back (used ids, `used.flags`, `avail_event`) is checked or only steers a hint.
pub struct Virtq {
    desc:          *mut VirtqDesc,
    avail:         *mut VirtqAvail,
    used:          *mut VirtqUsed,
    num:           u16,
    free_head:     u16,
    free_count:    u16,
    last_used_idx: u16,
    desc_used:     [bool; VIRTQ_CAPACITY],
    /// Driver-private threading, never the device-writable table's `next`: a free descriptor's successor in the free list, an
    /// in-flight one's successor in its chain ([`NO_LINK`] at the end).
    link:          [u16; VIRTQ_CAPACITY],
    head:          [Head; VIRTQ_CAPACITY],
    /// Used entries refused: an `id` out of range, or no head in the device's hands (a mid-chain id, a repeat). Each is still consumed.
    pub bad_completions: u16,
    /// VIRTIO_F_EVENT_IDX: kicks follow `avail_event`, interrupts follow `used_event`, and both flag fields are ignored (virtio 1.x 2.7.7, 2.7.10).
    pub event_idx: bool,
    /// `avail.idx` as published. The word in the driver area is never read back: a device could have written it.
    avail_idx:     u16,
    /// `avail.idx` at the last [`Virtq::kick_decision`], the `old` of the EVENT_IDX test.
    kick_idx:      u16,
    /// DMA domain when the device is not cache-coherent. Ring access then cleans what the device reads and flushes what it writes.
    nc:            Option<&'static dyn DmaDomain>,
    /// Bus addresses of the descriptor table, driver area and device area (legacy: the first only). A reset device is programmed again over this memory.
    pub bus:       [u64; 3],
    /// Bytes owned at `desc`, `avail` and `used` (legacy: the whole block at `desc`, then 0, 0).
    own:           [usize; 3],
    legacy:        bool,
}

// SAFETY: the rings are this queue's alone (`RingSpan::new`) and reached only through it; nothing ties them to a CPU.
unsafe impl Send for Virtq {}

const AVAIL_FLAGS: usize = 0;
const AVAIL_IDX: usize = azos_virtio_proto::VIRTQ_AVAIL_IDX_OFF as usize;
const AVAIL_RING: usize = azos_virtio_proto::VIRTQ_AVAIL_RING_OFF as usize;
const USED_FLAGS: usize = 0;
const USED_IDX: usize = azos_virtio_proto::VIRTQ_USED_IDX_OFF as usize;
const USED_RING: usize = azos_virtio_proto::VIRTQ_USED_RING_OFF as usize;
/// Host canaries that drop the check of a used id against the heads in flight.
const POSTED_UNCHECKED: bool = cfg!(all(test, any(feature = "virtio-chain-table-walk-canary", feature = "virtio-net-desc-walk-canary")));

#[derive(Clone, Copy)]
pub struct VirtioDev {
    pub base:      *mut u32,
    pub device_id: u32,
    pub version:   u32,
}

// SAFETY: `base` names a mapped register window, not memory any CPU owns; the driver that holds the handle orders its accesses.
unsafe impl Send for VirtioDev {}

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

    /// `io_wmb` orders the ring writes before the register write. [`Virtq::publish`]'s fence does not.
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

    /// [`sync_for_device`](Self::sync_for_device) for `cells`.
    #[cfg(feature = "iommu")]
    fn give(&self, cells: &[AtomicU8], dir: Direction) {
        // SAFETY: what a reference covers is mapped.
        unsafe { self.sync_for_device(cells.as_ptr().cast(), cells.len(), dir) }
    }

    /// [`sync_for_cpu`](Self::sync_for_cpu) for `cells`, which the device wrote.
    #[cfg(feature = "iommu")]
    fn take(&self, cells: &[AtomicU8]) {
        // SAFETY: as in `give`.
        unsafe { self.sync_for_cpu(cells.as_ptr().cast(), cells.len(), Direction::FromDevice) }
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

/// Descriptor-table bytes, used-ring offset and total bytes of a legacy queue. The used ring is page-aligned.
fn legacy_layout(num: u16) -> (usize, usize, usize) {
    let desc_size  = 16 * num as usize;
    let avail_size = 6 + 2 * num as usize;
    let page_sz    = PAGE_SIZE;
    let used_offset = ((desc_size + avail_size + page_sz - 1) / page_sz) * page_sz;
    let used_size  = 6 + 8 * num as usize;
    (desc_size, used_offset, used_offset + used_size)
}

/// What the device may do with the descriptor table, the driver area and the device area: it writes the last one only
/// (virtio 1.3 2.7.5, 2.7.6). A legacy queue is one block, which it writes.
pub(crate) const RING_DIRS: [Direction; 3] = [Direction::ToDevice, Direction::ToDevice, Direction::Bidirectional];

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

pub use azos_virtio_proto::RESET_WAIT_US;

/// Write status 0 and wait at most [`RESET_WAIT_US`] for it to read back 0. `false` means it never confirmed.
///
/// # Safety
/// `base` is a mapped virtio-mmio window.
pub unsafe fn reset_confirmed(base: *mut u32) -> bool {
    stopped(&VirtioDev { base, device_id: 0, version: 2 })
}

/// Where `rings` puts the three rings of a `num`-entry queue, the bytes each owns, and whether it is the legacy block.
fn ring_layout(rings: &Rings, num: u16) -> Result<([usize; 3], [usize; 3], bool), RingFault> {
    use azos_virtio_proto as p;
    let n = num as usize;
    if n == 0 || n > VIRTQ_CAPACITY || !n.is_power_of_two() {
        return Err(RingFault::Size);
    }
    let need = [n * core::mem::size_of::<VirtqDesc>(), p::virtq_avail_bytes(n as u64) as usize, p::virtq_used_bytes(n as u64) as usize];
    let (at, own, legacy) = match rings {
        Rings::Split(s) => {
            let at = [s[0].addr(), s[1].addr(), s[2].addr()];
            let own = [s[0].len, s[1].len, s[2].len];
            if (0..3).any(|i| own[i] < need[i]) {
                return Err(RingFault::Short);
            }
            let apart = |i: usize, j: usize| at[i].saturating_add(own[i]) <= at[j] || at[j].saturating_add(own[j]) <= at[i];
            if !(apart(0, 1) && apart(0, 2) && apart(1, 2)) {
                return Err(RingFault::Overlap);
            }
            (at, own, false)
        }
        Rings::Legacy(b) => {
            let (desc_bytes, used_at, total) = legacy_layout(num);
            if b.len < total {
                return Err(RingFault::Short);
            }
            if b.addr() % PAGE_SIZE != 0 {
                return Err(RingFault::Align);
            }
            ([b.addr(), b.addr() + desc_bytes, b.addr() + used_at], [b.len, 0, 0], true)
        }
    };
    let align = [p::VIRTQ_DESC_ALIGN, p::VIRTQ_AVAIL_ALIGN, p::VIRTQ_USED_ALIGN];
    if (0..3).any(|i| at[i] % align[i] as usize != 0) {
        return Err(RingFault::Align);
    }
    Ok((at, own, legacy))
}

impl Virtq {
    /// A queue with no rings: every method is a no-op on it, [`Virtq::poll`] finds nothing.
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
            head:          [Head::No; VIRTQ_CAPACITY],
            bad_completions: 0,
            event_idx:     false,
            avail_idx:     0,
            kick_idx:      0,
            nc:            None,
            bus:           [0; 3],
            own:           [0; 3],
            legacy:        false,
        }
    }

    /// A queue of `num` entries over `rings`: every ring inside its memory and aligned, the rings apart, all zeroed and every
    /// descriptor free. `nc` is the DMA domain of a device that is not cache-coherent. [`Virtq::bus`] is the caller's to fill.
    pub fn over(rings: Rings, num: u16, nc: Option<&'static dyn DmaDomain>) -> Result<Virtq, RingFault> {
        let (at, own, legacy) = ring_layout(&rings, num)?;
        let mut vq = Virtq {
            desc: at[0] as *mut VirtqDesc,
            avail: at[1] as *mut VirtqAvail,
            used: at[2] as *mut VirtqUsed,
            num,
            nc,
            own,
            legacy,
            ..Virtq::zeroed()
        };
        vq.reset_rings();
        Ok(vq)
    }

    /// Queue `queue_idx` of `dev` with [`VIRTIO_QUEUE_SIZE`] entries, or fewer if the device offers fewer. Legacy and modern.
    pub fn init(&mut self, dev: &impl Transport, queue_idx: u32, dma: &Dma) -> Result<(), ()> {
        self.init_sized(dev, queue_idx, VIRTIO_QUEUE_SIZE, dma)
    }

    /// [`Virtq::init`] for `want` entries (a power of two, at most [`VIRTQ_CAPACITY`]): fresh rings mapped into `dma`, then
    /// programmed. The device may grant fewer. On `Err` the queue is left as it was.
    pub fn init_sized(&mut self, dev: &impl Transport, queue_idx: u32, want: usize, dma: &Dma) -> Result<(), ()> {
        let num = azos_virtio_proto::queue_entries(want, VIRTQ_CAPACITY, dev.queue_max(queue_idx)).ok_or(())?;
        if dev.legacy() {
            // The device gets one PFN and finds the used ring at its page offset. Separate pages are not contiguous.
            let (_, _, total) = legacy_layout(num);
            let (block, pa) = RingSpan::pages(total).ok_or(())?;
            let len = block.len;
            let mut vq = Virtq::over(Rings::Legacy(block), num, dma.non_coherent()).map_err(|_| ())?;
            vq.bus = [dma.map_phys(pa, len, Direction::Bidirectional).map_err(|_| ())?, 0, 0];
            *self = vq;
        } else {
            self.alloc_rings(num, dma)?;
        }
        self.reprogram(dev, queue_idx)
    }

    /// Three zeroed ring pages for a transport that takes their addresses (virtio-pci common cfg), mapped into `dma`.
    /// Returns their bus addresses `(desc, avail, used)`, also in [`Virtq::bus`]. On `Err` the queue is left as it was.
    pub fn alloc_rings(&mut self, num: u16, dma: &Dma) -> Result<(u64, u64, u64), ()> {
        let (d, dp) = RingSpan::pages(PAGE_SIZE).ok_or(())?;
        let (a, ap) = RingSpan::pages(PAGE_SIZE).ok_or(())?;
        let (u, up) = RingSpan::pages(PAGE_SIZE).ok_or(())?;
        let mut vq = Virtq::over(Rings::Split([d, a, u]), num, dma.non_coherent()).map_err(|_| ())?;
        vq.bus = [
            dma.map_phys(dp, PAGE_SIZE, RING_DIRS[0]).map_err(|_| ())?,
            dma.map_phys(ap, PAGE_SIZE, RING_DIRS[1]).map_err(|_| ())?,
            dma.map_phys(up, PAGE_SIZE, RING_DIRS[2]).map_err(|_| ())?,
        ];
        *self = vq;
        Ok((self.bus[0], self.bus[1], self.bus[2]))
    }

    pub fn num(&self) -> u16 {
        self.num
    }

    pub fn free_count(&self) -> u16 {
        self.free_count
    }

    /// Descriptor `i` is allocated: the driver's or the device's, not on the free list.
    pub fn in_use(&self, i: usize) -> bool {
        i < self.num as usize && self.desc_used[i]
    }

    /// Used entries consumed, as a free-running index.
    pub fn last_used(&self) -> u16 {
        self.last_used_idx
    }

    /// Make `[p, p + len)` of this queue's rings visible to a non-coherent device.
    #[inline(always)]
    fn clean<T>(&self, p: *const T, len: usize) {
        if let Some(d) = self.nc {
            // SAFETY: every caller names bytes of this queue's own rings.
            unsafe { azos_dma::cache::sync_for_device(d, p as usize, len, Direction::ToDevice) };
        }
    }

    /// Drop the CPU's cached copy of `[p, p + len)` of the device area so the next read sees the device's write.
    #[inline(always)]
    fn refresh<T>(&self, p: *const T, len: usize) {
        if let Some(d) = self.nc {
            // SAFETY: as in `clean`.
            unsafe { azos_dma::cache::sync_for_cpu(d, p as usize, len, Direction::FromDevice) };
        }
    }

    /// The device-area word at byte `off`, `off + 2 <= virtq_used_bytes(num)`, as the device last wrote it.
    #[inline(always)]
    fn used_word(&self, off: usize) -> u16 {
        let p = (self.used as *const u8).wrapping_add(off) as *const u16;
        self.refresh(p, 2);
        // SAFETY: inside the device area `over` checked, at an even offset of a 4-aligned ring.
        unsafe { core::ptr::read_volatile(p) }
    }

    /// Write the driver-area word at byte `off`, `off + 2 <= virtq_avail_bytes(num)`, and hand it to the device.
    #[inline(always)]
    fn set_avail_word(&mut self, off: usize, v: u16) {
        let p = (self.avail as *mut u8).wrapping_add(off) as *mut u16;
        // SAFETY: inside the driver area `over` checked, at an even offset of a 2-aligned ring.
        unsafe { core::ptr::write_volatile(p, v) };
        self.clean(p, 2);
    }

    /// `(id, len)` of used entry `slot < num`.
    #[inline(always)]
    fn used_elem(&self, slot: usize) -> (u32, u32) {
        let p = (self.used as *const u8).wrapping_add(USED_RING + slot * core::mem::size_of::<VirtqUsedElem>()) as *const VirtqUsedElem;
        self.refresh(p, core::mem::size_of::<VirtqUsedElem>());
        // SAFETY: `slot < num`, inside the device area `over` checked.
        let e = unsafe { core::ptr::read_volatile(p) };
        (e.id, e.len)
    }

    /// `used_event`, the driver-area word after `ring[num]`.
    fn used_event_off(&self) -> usize {
        AVAIL_RING + 2 * self.num as usize
    }

    /// `avail_event`, the device-area word after `ring[num]`.
    fn avail_event_off(&self) -> usize {
        USED_RING + core::mem::size_of::<VirtqUsedElem>() * self.num as usize
    }

    fn thread(&mut self) {
        let n = self.num as usize;
        self.free_head = 0;
        self.free_count = self.num;
        self.last_used_idx = 0;
        for i in 0..VIRTQ_CAPACITY {
            self.link[i] = if i + 1 < n { (i + 1) as u16 } else { NO_LINK };
            self.desc_used[i] = false;
            self.head[i] = Head::No;
        }
    }

    /// Empty the rings in place: zeroed, every descriptor free, cursors at 0. Call after status reads back 0, before the queue is offered again.
    pub fn reset_rings(&mut self) {
        if self.num == 0 {
            return;
        }
        for (at, len) in [(self.desc as *mut u8, self.own[0]), (self.avail as *mut u8, self.own[1]), (self.used as *mut u8, self.own[2])] {
            // SAFETY: `len` bytes at `at` are a span `over` took (0 for the legacy driver and device areas, inside the block at `desc`).
            unsafe { core::ptr::write_bytes(at, 0, len) };
        }
        self.thread();
        // A non-coherent device reads the zeroed rings from RAM. Write them back, then drop the used ring's lines.
        if self.legacy {
            let used_at = self.used as usize - self.desc as usize;
            self.clean(self.desc, self.own[0]);
            self.refresh(self.used, self.own[0] - used_at);
        } else {
            self.clean(self.desc, self.own[0]);
            self.clean(self.avail, self.own[1]);
            self.refresh(self.used, self.own[2]);
        }
        self.avail_idx = 0;
        self.kick_idx = 0;
    }

    /// Program queue `queue_idx` over this queue's memory, rings emptied first. Does not allocate or map again.
    pub fn reprogram(&mut self, dev: &impl Transport, queue_idx: u32) -> Result<(), ()> {
        if self.num == 0 || dev.legacy() != self.legacy || dev.queue_max(queue_idx) < u32::from(self.num) {
            return Err(());
        }
        self.reset_rings();
        if dev.start_queue(queue_idx, self.num, self.bus) { Ok(()) } else { Err(()) }
    }

    /// The rings as mapped: one block when legacy, one span each otherwise.
    fn spans(&self) -> [(*const u8, usize, Direction); 3] {
        if self.legacy {
            let none = (core::ptr::null(), 0, Direction::Bidirectional);
            [(self.desc as *const u8, self.own[0], Direction::Bidirectional), none, none]
        } else {
            [
                (self.desc as *const u8, self.own[0], RING_DIRS[0]),
                (self.avail as *const u8, self.own[1], RING_DIRS[1]),
                (self.used as *const u8, self.own[2], RING_DIRS[2]),
            ]
        }
    }

    /// Take the rings out of `dma`. The device must already be reset. Memory stays. [`Virtq::remap`] may map a `Partial` range again.
    pub fn unmap(&mut self, dma: &Dma) -> Release {
        let spans = self.spans();
        let r = unmap_all((0..3).map(|i| (self.bus[i], spans[i].1)), |bus, len| dma.unmap(bus, len));
        self.bus = [0; 3];
        r
    }

    /// Map the rings into `dma` again after [`Virtq::unmap`].
    pub fn remap(&mut self, dma: &Dma) -> Result<(), ()> {
        if self.num == 0 {
            return Err(());
        }
        let mut bus = [0u64; 3];
        for (i, (ptr, len, dir)) in self.spans().into_iter().enumerate() {
            if len != 0 {
                bus[i] = dma.map(ptr, len, dir).map_err(|_| ())?;
            }
        }
        self.bus = bus;
        self.nc = dma.non_coherent();
        Ok(())
    }

    /// Use the first `num` entries only, the free list threaded again, for a device that took fewer than were set up.
    /// `false`, nothing changed: `num` is no power of two below the size the rings were checked for.
    pub fn resize(&mut self, num: u16) -> bool {
        if self.num == 0 || num == 0 || num > self.num || !num.is_power_of_two() {
            return false;
        }
        self.num = num;
        self.thread();
        self.clean(self.desc, self.own[0]);
        true
    }

    pub fn alloc_desc(&mut self) -> Option<usize> {
        if self.free_count == 0 {
            return None;
        }
        let idx = self.free_head as usize;
        // A corrupt free list can leave `free_head` at `NO_LINK` while `free_count` is nonzero. Fail the allocation.
        if idx >= self.num as usize || self.desc_used[idx] {
            return None;
        }
        self.free_head = self.link[idx];
        self.link[idx] = NO_LINK;
        self.free_count -= 1;
        self.desc_used[idx] = true;
        Some(idx)
    }

    /// Give descriptor `idx` back, scrubbed: a device that re-reads a freed descriptor sees an empty buffer with no successor.
    pub fn free_desc(&mut self, idx: usize) {
        if idx >= self.num as usize || !self.desc_used[idx] {
            return;
        }
        // SAFETY: `idx < num`, inside the table `over` checked.
        unsafe { self.desc.wrapping_add(idx).write(VirtqDesc { addr: 0, len: 0, flags: 0, next: 0 }) };
        self.link[idx] = self.free_head;
        self.free_head = idx as u16;
        self.free_count += 1;
        self.desc_used[idx] = false;
        self.head[idx] = Head::No;
    }

    /// Fill allocated descriptor `i` with no successor: `flags` without NEXT, which [`Virtq::link`] sets. Any other `i` is left alone.
    pub fn set_desc(&mut self, i: usize, addr: u64, len: u32, flags: u16) {
        if !self.in_use(i) {
            return;
        }
        // SAFETY: `i < num`, inside the table `over` checked.
        unsafe { self.desc.wrapping_add(i).write(VirtqDesc { addr, len, flags: flags & !VIRTQ_DESC_F_NEXT, next: 0 }) };
    }

    /// Descriptor `i` as the table holds it now.
    pub fn desc(&self, i: usize) -> Option<Desc> {
        if i >= self.num as usize {
            return None;
        }
        // SAFETY: `i < num`, inside the table `over` checked.
        let d = unsafe { self.desc.wrapping_add(i).read() };
        Some(Desc { addr: d.addr, len: d.len, flags: d.flags, next: d.next })
    }

    /// Chain `to` after `from`, both allocated: the table says so for the device and the driver's own record for itself.
    /// Fill `from` first ([`Virtq::set_desc`]).
    pub fn link(&mut self, from: usize, to: usize) {
        if from == to || !self.in_use(from) || !self.in_use(to) {
            return;
        }
        let d = self.desc.wrapping_add(from);
        // SAFETY: `from < num`, inside the table `over` checked.
        unsafe {
            (*d).flags |= VIRTQ_DESC_F_NEXT;
            (*d).next = to as u16;
        }
        self.link[from] = to as u16;
    }

    /// Free the chain `head` heads, by the driver's record of it: whatever the device wrote into the table is not followed.
    /// `false`, nothing freed: `head` is no published chain in flight (a mid-chain id, a repeat or a stale one).
    pub fn reclaim_chain(&mut self, head: usize) -> bool {
        const TABLE_WALK: bool = cfg!(all(test, feature = "virtio-chain-table-walk-canary"));
        if head >= self.num as usize || (!TABLE_WALK && self.head[head] == Head::No) {
            return false;
        }
        let mut idx = head;
        for _ in 0..self.num {
            let next = usize::from(if TABLE_WALK {
                self.desc(idx).map_or(NO_LINK, |d| if d.flags & VIRTQ_DESC_F_NEXT != 0 { d.next } else { NO_LINK })
            } else {
                self.link[idx]
            });
            self.free_desc(idx);
            if !self.in_use(next) {
                break;
            }
            idx = next;
        }
        true
    }

    /// [`Virtq::publish`], then the doorbell.
    pub fn submit(&mut self, dev: &impl Transport, queue_idx: u32, desc_head: usize) {
        if self.publish(desc_head) {
            dev.notify(queue_idx);
        }
    }

    /// Publish `desc_head` on the avail ring so the device sees the entry before the index. A queue without rings or an
    /// out-of-range head returns false.
    #[inline(always)]
    pub fn publish(&mut self, desc_head: usize) -> bool {
        if desc_head >= self.num as usize {
            return false;
        }
        let slot = self.avail_idx as usize % self.num as usize;
        self.set_avail_word(AVAIL_RING + 2 * slot, desc_head as u16);
        self.head[desc_head] = Head::Posted;
        // Descriptors and the ring entry are written back before the index. One clean of the whole ring could write the index line first.
        self.clean(self.desc, self.num as usize * core::mem::size_of::<VirtqDesc>());

        // The device reads the ring as another hart would (virtio weak barrier, Linux `virtio_wmb`).
        fence(Ordering::Release);

        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.set_avail_word(AVAIL_IDX, self.avail_idx);
        true
    }

    /// Write `avail.flags`. Only [`VIRTQ_AVAIL_F_NO_INTERRUPT`] is defined.
    #[inline(always)]
    pub fn set_avail_flags(&mut self, flags: u16) {
        if self.num != 0 {
            self.set_avail_word(AVAIL_FLAGS, flags);
        }
    }

    /// After new avail entries, does the device want a doorbell? False while [`VIRTQ_USED_F_NO_NOTIFY`] is set.
    /// A stale read can only add a doorbell, never lose one, if it follows the `avail.idx` store. The device clears the flag and then re-reads the index, so this is a full fence (virtio 1.x 2.7.13.3).
    #[inline(always)]
    pub fn device_wants_kick(&self) -> bool {
        if self.num == 0 {
            return false;
        }
        fence(Ordering::SeqCst);
        self.used_word(USED_FLAGS) & VIRTQ_USED_F_NO_NOTIFY == 0
    }

    /// Ring the doorbell? Without EVENT_IDX, [`Virtq::device_wants_kick`]. With it, only once `avail.idx` passes the device's `avail_event`. Same full fence.
    #[inline(always)]
    pub fn kick_decision(&mut self) -> bool {
        if !self.event_idx || self.num == 0 {
            return self.device_wants_kick();
        }
        fence(Ordering::SeqCst);
        let new = self.avail_idx;
        let old = self.kick_idx;
        self.kick_idx = new;
        vring_need_event(self.used_word(self.avail_event_off()), new, old)
    }

    /// Arm (`on`) or disarm interrupts. With EVENT_IDX, `used_event` is the next entry, or half the index space ahead (32,768) to disarm. Otherwise `avail.flags`.
    /// A hint either way. The caller re-checks the ring after arming.
    #[inline(always)]
    pub fn set_interrupts(&mut self, on: bool) {
        if self.num == 0 {
            return;
        }
        if self.event_idx {
            let ev = if on { self.last_used_idx } else { self.last_used_idx.wrapping_add(0x8000) };
            self.set_avail_word(self.used_event_off(), ev);
        } else {
            self.set_avail_flags(if on { 0 } else { VIRTQ_AVAIL_F_NO_INTERRUPT });
        }
    }

    /// Arm the next interrupt `events` completions from here, at most half the ring. `false`, the next one armed, where the device counts no
    /// events (EVENT_IDX was not negotiated). The caller re-checks the ring after arming, and polls: fewer completions raise nothing.
    #[inline]
    pub fn interrupt_after(&mut self, events: u16) -> bool {
        if !self.event_idx || self.num == 0 {
            self.set_interrupts(true);
            return false;
        }
        let ahead = events.clamp(1, (self.num / 2).max(1)) - 1;
        self.set_avail_word(self.used_event_off(), self.last_used_idx.wrapping_add(ahead));
        true
    }

    /// Whether `used.idx` has moved. Does not consume the entry.
    #[inline(always)]
    pub fn has_used(&self) -> bool {
        self.num != 0 && self.used_word(USED_IDX) != self.last_used_idx
    }

    /// Completed descriptor head, or none if the queue is empty. Drops the used-ring `len`. RX wants [`Virtq::poll_with_len`].
    pub fn poll(&mut self) -> Option<usize> {
        self.poll_with_len().map(|(id, _)| id)
    }

    /// [`Virtq::poll`] plus the device-reported byte count, which the caller caps against its own buffer. An entry whose `id`
    /// is out of range or no head the device holds (a mid-chain id, a repeat) is consumed, counted in
    /// [`Virtq::bad_completions`] and answered `None`, as an empty ring is.
    pub fn poll_with_len(&mut self) -> Option<(usize, usize)> {
        // The device writes `used.idx`. A plain load can be hoisted out of a busy-wait.
        if self.num == 0 || self.used_word(USED_IDX) == self.last_used_idx {
            return None;
        }

        // Acquire after the new index, before the ring entry and the caller's DMA read. RISC-V
        // can take the later loads early, so the entry is stale without this fence.
        fence(Ordering::Acquire);

        let (id, len) = self.used_elem(self.last_used_idx as usize % self.num as usize);
        self.last_used_idx = self.last_used_idx.wrapping_add(1);

        let id = id as usize;
        let held = POSTED_UNCHECKED || self.head.get(id) == Some(&Head::Posted);
        if id >= self.num as usize || !held {
            self.bad_completions = self.bad_completions.saturating_add(1);
            return None;
        }
        self.head[id] = Head::Returned;
        Some((id, len as usize))
    }
}

/// The device's side of a queue, for host tests that play the device.
#[cfg(test)]
impl Virtq {
    /// A queue of `num` entries over leaked host pages, one page a ring.
    pub fn leaked(num: u16) -> Virtq {
        Virtq::over(Rings::Split([RingSpan::leaked(1), RingSpan::leaked(1), RingSpan::leaked(1)]), num, None).unwrap()
    }

    /// The rings, for a test that writes them as a device would.
    pub fn rings(&self) -> (*mut VirtqDesc, *mut VirtqAvail, *mut VirtqUsed) {
        (self.desc, self.avail, self.used)
    }

    /// Put `(id, len)` on the used ring and move `used.idx`, as the device does.
    pub fn device_completes(&mut self, id: u32, len: u32) {
        let at = self.used_word(USED_IDX);
        let p = (self.used as *mut u8).wrapping_add(USED_RING + 8 * (at % self.num) as usize) as *mut VirtqUsedElem;
        // SAFETY: inside the device area `over` checked.
        unsafe {
            p.write(VirtqUsedElem { id, len });
            ((self.used as *mut u8).wrapping_add(USED_IDX) as *mut u16).write(at.wrapping_add(1));
        }
    }

    pub fn set_last_used(&mut self, v: u16) {
        self.last_used_idx = v;
    }

    pub fn set_free_head(&mut self, v: u16) {
        self.free_head = v;
    }

    pub fn kick_idx(&self) -> u16 {
        self.kick_idx
    }
}

/// Virtio-pci doorbell: queue index, 16 bits, at `notify` (virtio 1.x 4.1.5.2), ordered like [`Transport::notify`].
///
/// # Safety
/// `notify` is the mapped doorbell of the queue's function.
#[inline(always)]
pub unsafe fn virtq_notify_pci(notify: usize, queue: u16) {
    azos_dma::order::io_wmb();
    azos_drvkit::Window::new(notify).write16(0, queue);
}

pub unsafe fn read_config32(dev: &VirtioDev, offset: u32) -> u32 {
    mmio_read(dev.base, VIRTIO_MMIO_CONFIG + offset)
}
