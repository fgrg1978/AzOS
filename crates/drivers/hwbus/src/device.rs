// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device an enumerator found, in a fixed-size record.

use crate::pattern::{Pattern, ANY};

pub const NAME_LEN: usize = 32;
/// Bytes kept of a device-tree `compatible` list (NUL-separated, most specific first). A string that does not fit whole is dropped.
pub const COMPAT_LEN: usize = 96;
/// I/O BARs kept of a PCI function (it has six).
pub const IO_BARS: usize = 6;
/// Ranges kept of a PCI function's interrupt messages: at worst each of its memory BARs.
pub const MESSAGE_RANGES: usize = 6;
/// Register windows kept of a device: the entries of a node's `reg`.
pub const WINDOWS: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BusKind {
    /// A PCI/PCIe function behind the ECAM window, or the legacy port pair.
    Pci,
    Dt,
    VirtioMmio,
}

/// Fixed-capacity UTF-8. A cut is always on a character boundary.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name {
    bytes: [u8; NAME_LEN],
    len: u8,
}

impl Name {
    pub const EMPTY: Name = Name { bytes: [0; NAME_LEN], len: 0 };

    pub fn new(s: &str) -> Self {
        let mut n = s.len().min(NAME_LEN);
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        let mut bytes = [0u8; NAME_LEN];
        bytes[..n].copy_from_slice(&s.as_bytes()[..n]);
        Name { bytes, len: n as u8 }
    }

    pub fn as_str(&self) -> &str {
        // `new` only stores a char-boundary prefix.
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("")
    }
}

impl core::fmt::Debug for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PciId {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vendor: u16,
    pub device_id: u16,
    /// Base class, subclass, programming interface (config offset 0x09..0x0b).
    pub class: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Device {
    pub kind: BusKind,
    pub name: Name,
    /// Valid when `kind == Pci`.
    pub pci: PciId,
    /// Valid when `kind == VirtioMmio`.
    pub virtio_id: u32,
    compat: [u8; COMPAT_LEN],
    compat_len: u8,
    /// A `compatible` string was cut or is not UTF-8, so the kept list is incomplete.
    compat_lossy: bool,
    /// Its register windows, `(base, size)`, by `reg` entry. Size 0 is none.
    windows: [(u64, u64); WINDOWS],
    /// It has windows that `windows` does not hold, so nothing can be checked against all of them.
    pub windows_cut: bool,
    /// First register window (DT `reg`, the virtio-mmio window, a published PCI BAR). 0 while unknown.
    pub base: u64,
    pub size: u64,
    /// Second device-tree `reg` window, `(base, size)`. `None` when the node has one (the SBSA watchdog's refresh frame).
    pub reg2: Option<(u64, u64)>,
    /// Inclusive port range of each I/O BAR (PCI, x86). Those ports are DMA authority, same as the memory window.
    pub io_bars: [Option<(u16, u16)>; IO_BARS],
    /// `(base, size)` of the memory that holds its interrupt messages (a PCI function's MSI-X table and pending bits), in any of
    /// its BARs; size 0 is none. Whoever writes there picks the address and data the device interrupts with.
    pub messages: [(u64, u64); MESSAGE_RANGES],
    /// First DT interrupt cell, or the line the transport uses. 0 when none is known.
    pub irq: u32,
    /// Inclusive top physical address DMA can reach (`dma-ranges`, or the PCI host). `u64::MAX` when nothing narrows it. Allocate at or below it.
    pub dma_mask: u64,
    /// Added to a CPU physical address to get the device DMA address (`dma-ranges`, 0xc000_0000 on a Pi VideoCore bus). 0 on an identity bus.
    pub dma_offset: u64,
    /// `dma-coherent` on this node or a parent. Otherwise Kconfig `DMA_NONCOHERENT` holds, and a non-coherent master maintains caches.
    pub dma_coherent: bool,
    /// `dma-coherent` on this node, not only a parent: firmware says this device does DMA.
    pub dma_coherent_own: bool,
    /// `dma-noncoherent` on this node or a parent: firmware says it does DMA.
    pub dma_noncoherent: bool,
    /// The node names an IOMMU (`iommus`).
    pub has_iommu: bool,
    /// Offset of the node's `FDT_BEGIN_NODE` in the structure block (`azos_soc::NodeId`). `None` if it did not come from the tree, or the enumerator does not report it.
    pub dt_node: Option<u32>,
}

const NO_PCI: PciId = PciId { bus: 0, device: 0, function: 0, vendor: 0, device_id: 0, class: 0 };

impl Device {
    pub const EMPTY: Device = Device::blank(BusKind::Dt);

    /// Whether writing its registers can point it at memory. PCI and virtio always. A DT node needs its own `dma-coherent`, `dma-noncoherent`, `iommus`, or a `dma-ranges` that moves or limits it, or a `compatible` that is not a known peripheral.
    /// `dma-coherent` only on a parent bus says how masters behind that bus are cached, not that this node is one.
    pub fn may_master_bus(&self) -> bool {
        match self.kind {
            BusKind::Pci | BusKind::VirtioMmio => true,
            BusKind::Dt => {
                (if cfg!(feature = "dt-inherited-coherent-canary") { self.dma_coherent } else { self.dma_coherent_own })
                    || self.dma_noncoherent
                    || self.has_iommu
                    || self.dma_offset != 0
                    || self.dma_mask != u64::MAX
                    || (self.compat_lossy && !cfg!(feature = "dt-lossy-compatible-canary"))
                    || crate::masters::dt_role(self.compatible()) != crate::masters::DtRole::Peripheral
            }
        }
    }

    /// Whether an I/O BAR overlaps `first..=last`.
    pub fn io_bar_over(&self, first: u16, last: u16) -> bool {
        self.io_bars.iter().flatten().any(|&(f, l)| f <= last && first <= l)
    }

    const fn blank(kind: BusKind) -> Self {
        Device {
            kind,
            name: Name::EMPTY,
            pci: NO_PCI,
            virtio_id: 0,
            compat: [0; COMPAT_LEN],
            compat_len: 0,
            compat_lossy: false,
            windows: [(0, 0); WINDOWS],
            windows_cut: false,
            base: 0,
            size: 0,
            reg2: None,
            io_bars: [None; IO_BARS],
            messages: [(0, 0); MESSAGE_RANGES],
            irq: 0,
            dma_mask: u64::MAX,
            dma_offset: 0,
            dma_coherent: false,
            dma_coherent_own: false,
            dma_noncoherent: false,
            has_iommu: false,
            dt_node: None,
        }
    }

    /// A PCI function named `bb:dd.f`.
    pub fn pci(pci: PciId) -> Self {
        let mut d = Self::blank(BusKind::Pci);
        d.pci = pci;
        let mut buf = [0u8; 8];
        let hex = |n: u8| b"0123456789abcdef"[(n & 15) as usize];
        buf[0] = hex(pci.bus >> 4);
        buf[1] = hex(pci.bus);
        buf[2] = b':';
        buf[3] = hex(pci.device >> 4);
        buf[4] = hex(pci.device);
        buf[5] = b'.';
        buf[6] = hex(pci.function);
        // ASCII by construction.
        d.name = Name::new(core::str::from_utf8(&buf[..7]).unwrap_or(""));
        d
    }

    /// A device-tree node. `compatible` is NUL-separated, most specific first.
    pub fn dt(name: &str, compatible: &[u8], base: u64, size: u64, irq: u32) -> Self {
        let mut d = Self::blank(BusKind::Dt);
        d.name = Name::new(name);
        d.set_compatible(compatible);
        d = d.with_window(base, size);
        d.irq = irq;
        d
    }

    /// A virtio-mmio window that reported `virtio_id`.
    pub fn virtio_mmio(base: u64, size: u64, irq: u32, virtio_id: u32) -> Self {
        let mut d = Self::blank(BusKind::VirtioMmio);
        let mut buf = [0u8; NAME_LEN];
        let prefix = b"virtio@";
        buf[..prefix.len()].copy_from_slice(prefix);
        let mut n = prefix.len();
        let mut started = false;
        for shift in (0..16).rev() {
            let nib = ((base >> (shift * 4)) & 15) as u8;
            if nib != 0 || started || shift == 0 {
                started = true;
                buf[n] = b"0123456789abcdef"[nib as usize];
                n += 1;
            }
        }
        d.name = Name::new(core::str::from_utf8(&buf[..n]).unwrap_or(""));
        d = d.with_window(base, size);
        d.irq = irq;
        d.virtio_id = virtio_id;
        d
    }

    pub fn with_window(mut self, base: u64, size: u64) -> Self {
        self.base = base;
        self.size = size;
        self.windows[0] = (base, size);
        self
    }

    /// Every entry of the node's `reg`, by number. `whole`: there are no more than these.
    pub fn with_regs(mut self, regs: &[(u64, u64)], whole: bool) -> Self {
        for (window, reg) in self.windows.iter_mut().zip(regs) {
            *window = *reg;
        }
        self.windows_cut = !whole || regs.len() > WINDOWS;
        self
    }

    /// Every register window it has.
    pub fn windows(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.windows.iter().copied().filter(|&(_, size)| size != 0)
    }

    pub fn with_dma_mask(mut self, mask: u64) -> Self {
        self.dma_mask = mask;
        self
    }

    pub fn with_dma_offset(mut self, offset: u64) -> Self {
        self.dma_offset = offset;
        self
    }

    /// Coherence as declared on the node itself.
    pub fn with_dma_coherent(self, coherent: bool) -> Self {
        self.with_dma_coherence(coherent, coherent)
    }

    /// `coherent` is the node or a parent. `own` is the node itself.
    pub fn with_dma_coherence(mut self, coherent: bool, own: bool) -> Self {
        self.dma_coherent = coherent || own;
        self.dma_coherent_own = own;
        self
    }

    pub fn with_dma_declared(mut self, noncoherent: bool, has_iommu: bool) -> Self {
        self.dma_noncoherent = noncoherent;
        self.has_iommu = has_iommu;
        self
    }

    /// Record an I/O BAR of `size` ports at `address`. Port 0, past 16-bit space, or a seventh BAR is dropped.
    pub fn with_io_bar(mut self, address: u64, size: u64) -> Self {
        let last = address.checked_add(size.saturating_sub(1)).filter(|&l| size != 0 && address != 0 && l <= u64::from(u16::MAX));
        if let (Some(last), Some(slot)) = (last, self.io_bars.iter_mut().find(|s| s.is_none())) {
            *slot = Some((address as u16, last as u16));
        }
        self
    }

    /// Record where its interrupt messages are, by CPU address.
    pub fn with_messages(mut self, ranges: impl Iterator<Item = (u64, u64)>) -> Self {
        for (to, range) in self.messages.iter_mut().zip(ranges) {
            *to = range;
        }
        self
    }

    /// Take the first of `windows` with a whole `page` clear of its own messages, else the first of all, which the bus refuses. The
    /// others are kept too ([`windows`](Self::windows)): no other device's window may lie over them.
    pub fn with_clear_window(self, windows: impl Iterator<Item = (u64, u64)> + Clone, page: u64) -> Self {
        let clear = windows.clone().find(|&(base, size)| self.clear_of_messages(base, size, page) != 0);
        let Some(taken) = clear.or_else(|| windows.clone().next()) else { return self };
        let mut d = self.with_window(taken.0, taken.1);
        let mut rest = windows.filter(|&w| w != taken);
        for (to, w) in d.windows[1..].iter_mut().zip(&mut rest) {
            *to = w;
        }
        d.windows_cut = rest.next().is_some();
        d
    }

    /// Bytes from `base` that a map in whole `page`s shows without a page that holds a message of this device.
    pub(crate) fn clear_of_messages(&self, base: u64, size: u64, page: u64) -> u64 {
        let end = base.saturating_add(size).div_ceil(page).saturating_mul(page);
        let first_page = self
            .messages
            .iter()
            .filter(|&&(at, len)| len != 0 && at < end && at.saturating_add(len) > base - base % page)
            .map(|&(at, _)| at - at % page)
            .min();
        first_page.map_or(size, |at| at.saturating_sub(base).min(size))
    }

    pub fn with_reg2(mut self, reg2: Option<(u64, u64)>) -> Self {
        self.reg2 = reg2;
        self.windows[1] = reg2.unwrap_or((0, 0));
        self
    }

    pub fn with_dt_node(mut self, node: u32) -> Self {
        self.dt_node = Some(node);
        self
    }

    fn set_compatible(&mut self, list: &[u8]) {
        let mut used = 0usize;
        for s in list.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            if core::str::from_utf8(s).is_err() {
                self.compat_lossy = true;
                continue;
            }
            if used + s.len() + 1 > COMPAT_LEN {
                self.compat_lossy = true;
                break;
            }
            self.compat[used..used + s.len()].copy_from_slice(s);
            used += s.len() + 1; // the NUL is already there
        }
        self.compat_len = used as u8;
    }

    /// `compatible` strings, most specific first.
    pub fn compatible(&self) -> impl Iterator<Item = &str> {
        self.compat[..self.compat_len as usize]
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .filter_map(|s| core::str::from_utf8(s).ok())
    }

    pub fn matches(&self, pattern: &Pattern<'_>) -> bool {
        match (self.kind, pattern) {
            (BusKind::Pci, Pattern::Pci { vendor, device, class, class_mask }) => {
                (*vendor == ANY || *vendor == self.pci.vendor as u32)
                    && (*device == ANY || *device == self.pci.device_id as u32)
                    && (self.pci.class ^ *class) & *class_mask == 0
            }
            (BusKind::Dt, Pattern::Dt(c)) => self.compatible().any(|s| s == *c),
            (BusKind::VirtioMmio, Pattern::Virtio(id)) => self.virtio_id == *id,
            _ => false,
        }
    }
}
