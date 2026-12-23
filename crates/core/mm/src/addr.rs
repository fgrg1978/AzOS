// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A device PA (virtio, DMA, PSCI `entry_pa`, TTBR, `satp`) must stay a PA. [`virt_to_phys`] turns a symbol address into one.

use azos_arch::{ArchImpl, ArchPlatform, ARCH, PAGE_SIZE, PAGE_SHIFT};
pub const KERNEL_PHYS_TO_VIRT_OFFSET: usize = <ArchImpl as ArchPlatform>::KERNEL_PHYS_TO_VIRT_OFFSET;

/// Where the kernel dereferences RAM. Identity on riscv64 and host builds. An offset on an aarch64 or x86_64 kernel.
#[inline(always)]
pub const fn phys_to_virt(pa: usize) -> usize {
    pa + KERNEL_PHYS_TO_VIRT_OFFSET
}

/// The image is outside the RAM map, so an image address is not `phys_to_virt` of its frames.
#[inline(always)]
pub fn image_is_separate() -> bool {
    ARCH.image_is_separate()
}

/// `va` is in the image's own region, not the RAM map.
#[inline(always)]
pub fn is_image_va(va: usize) -> bool {
    ARCH.is_image_va(va)
}

/// A heap pointer carries its memory tag in bits 59:56 (Kconfig `KHEAP_MTE_*`, `kheap_tags.rs`). The address is the pointer with bits 63:60 copied over them, which is the pointer a kernel address has without a tag.
#[inline(always)]
pub const fn untag(va: usize) -> usize {
    (va & !(0xF << 56)) | (((va >> 60) & 0xF) << 56)
}

/// Physical address a device must be handed. An image address uses the recorded slide, not the RAM offset. A tagged heap pointer is accepted.
#[inline(always)]
pub fn virt_to_phys(va: usize) -> usize {
    let va = if azos_limits::KHEAP_MTE_SYNC || azos_limits::KHEAP_MTE_ASYNC { untag(va) } else { va };
    // A task stack is not in the linear map: no stack buffer has a physical
    // address to hand a device (Kconfig BUILD_TYPE_DEV checks every call).
    #[cfg(target_os = "none")]
    if azos_limits::BUILD_TYPE_DEV && crate::kstack::in_window(va) {
        panic!("virt_to_phys of a kernel stack address {:#x}", va);
    }
    if is_image_va(va) {
        image_to_phys(va)
    } else {
        va - KERNEL_PHYS_TO_VIRT_OFFSET
    }
}


#[inline(always)]
fn image_to_phys(va: usize) -> usize {
    ARCH.image_to_phys(va)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct PhysAddr(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct VirtAddr(pub usize);

impl PhysAddr {
    #[inline]
    pub const fn new(addr: usize) -> Self {
        Self(addr)
    }

    #[inline]
    pub const fn as_usize(self) -> usize {
        self.0
    }

    #[inline]
    pub fn as_ptr<T>(self) -> *const T {
        phys_to_virt(self.0) as *const T
    }

    #[inline]
    pub fn as_mut_ptr<T>(self) -> *mut T {
        phys_to_virt(self.0) as *mut T
    }

    #[inline]
    pub const fn page_number(self) -> usize {
        self.0 >> PAGE_SHIFT
    }

    #[inline]
    pub const fn page_offset(self) -> usize {
        self.0 & (PAGE_SIZE - 1)
    }

    #[inline]
    pub const fn is_page_aligned(self) -> bool {
        self.0 & (PAGE_SIZE - 1) == 0
    }

    #[inline]
    pub const fn page_align_up(self) -> Self {
        Self((self.0 + PAGE_SIZE - 1) & !(PAGE_SIZE - 1))
    }

    #[inline]
    pub const fn page_align_down(self) -> Self {
        Self(self.0 & !(PAGE_SIZE - 1))
    }

    #[inline]
    pub const fn offset(self, bytes: usize) -> Self {
        Self(self.0 + bytes)
    }
}

impl VirtAddr {
    #[inline]
    pub const fn new(addr: usize) -> Self {
        Self(addr)
    }

    #[inline]
    pub const fn as_usize(self) -> usize {
        self.0
    }

    #[inline]
    pub const fn is_page_aligned(self) -> bool {
        self.0 & (PAGE_SIZE - 1) == 0
    }

    #[inline]
    pub const fn page_align_up(self) -> Self {
        Self((self.0 + PAGE_SIZE - 1) & !(PAGE_SIZE - 1))
    }
}

impl core::fmt::LowerHex for PhysAddr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::LowerHex::fmt(&self.0, f)
    }
}

impl core::fmt::LowerHex for VirtAddr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::LowerHex::fmt(&self.0, f)
    }
}
