// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The one check every device window passes, the kernel's and a task's: whole pages, no wrap, a bounded size, and never over a
//! frame the allocator can hand out or has handed out, nor over memory the kernel keeps for itself.

use super::*;
use crate::frame::{F_ALLOCATED, F_CACHED, F_FREE, F_RESERVED};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DeviceWindowRefusal {
    Empty,
    /// The address plus the length, or its last page or block, passes the top of the address space.
    Wraps,
    /// More than Kconfig MM_DEVICE_WINDOW_MAX_MIB.
    TooLarge,
    /// [`SpanKind::Kernel`]: the image, or another reserved range the kernel uses.
    KernelImage,
    /// A frame that is free, cached or allocated, or (a task's window) any memory the firmware names.
    Memory,
    /// A task's window over registers the firmware keeps.
    Fixed,
    /// A task's window, while a range it must not show had no entry.
    Unchecked,
}

impl From<DeviceWindowRefusal> for KernelError {
    fn from(r: DeviceWindowRefusal) -> Self {
        match r {
            DeviceWindowRefusal::Empty | DeviceWindowRefusal::Wraps | DeviceWindowRefusal::TooLarge => KernelError::InvalidArg,
            DeviceWindowRefusal::KernelImage | DeviceWindowRefusal::Memory | DeviceWindowRefusal::Fixed
            | DeviceWindowRefusal::Unchecked => KernelError::PermissionDenied,
        }
    }
}

/// What a window shows, which decides the frames it may lie over.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WindowKind {
    /// A device's registers, or a scanout the firmware placed: reserved frames alone (a hole, a carve-out of the firmware).
    Registers,
    /// A scanout in the kernel's own buffer, in its image or allocated: never a frame the allocator can hand out.
    Pixels,
    /// The registers the hardware bus offers a task: no memory of any owner, and nothing the firmware keeps. `Some`: the ranges the
    /// kernel itself took this window from, to offer it.
    Task(Option<SpanKind>),
}

/// `[base, base + size)` widened to whole `unit`s, as `[lo, hi)`.
pub fn device_window_span(base: usize, size: usize, unit: usize) -> Result<(usize, usize), DeviceWindowRefusal> {
    if size == 0 {
        return Err(DeviceWindowRefusal::Empty);
    }
    let end = base.checked_add(size).ok_or(DeviceWindowRefusal::Wraps)?;
    let hi = end.checked_next_multiple_of(unit).ok_or(DeviceWindowRefusal::Wraps)?;
    Ok((base - base % unit, hi))
}

/// Is the frame in `state` one a window of `kind` may not show? `None`: not a frame of the allocator.
pub fn frame_refused(kind: WindowKind, state: Option<u32>) -> bool {
    let Some(s) = state else { return false };
    let free = s & (F_FREE | F_CACHED) != 0;
    match kind {
        WindowKind::Registers | WindowKind::Task(_) => free || s & F_ALLOCATED != 0 || s & F_RESERVED == 0,
        WindowKind::Pixels => free || s & (F_ALLOCATED | F_RESERVED) == 0,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpanKind {
    /// The kernel's own, in frames it reserved: their state is the one of a hole, so it does not keep a window off them.
    Kernel,
    /// Memory the firmware names, whoever has it.
    Memory,
    /// Registers the firmware keeps at a fixed place.
    Fixed,
}

/// The ranges no window, or no task's window, may show.
pub struct SpanTable<const N: usize> {
    spans: [Option<(usize, usize, SpanKind)>; N],
    /// A range had no entry: no task's window can be checked against it.
    cut: bool,
    /// The kernel's ranges that had no entry, as the one that spans them all.
    lost: Option<(usize, usize, SpanKind)>,
}

impl<const N: usize> SpanTable<N> {
    pub const fn new() -> Self {
        SpanTable { spans: [None; N], cut: false, lost: None }
    }

    /// Record `[start, end)`. Ranges of one kind that touch share an entry. `false` when the table is full: a range of the
    /// kernel's is kept clear of every register window all the same ([`Self::lost()`]).
    pub fn note(&mut self, kind: SpanKind, start: usize, end: usize) -> bool {
        if start >= end {
            return true;
        }
        let (mut lo, mut hi) = (start, end);
        // The union can touch an entry the range alone did not.
        while let Some(s) = self.spans.iter_mut().find(|s| s.is_some_and(|(a, b, k)| k == kind && a <= hi && lo <= b)) {
            let (a, b, _) = s.take().unwrap_or((lo, hi, kind));
            (lo, hi) = (lo.min(a), hi.max(b));
        }
        let free = self.spans.iter_mut().find(|s| s.is_none());
        let kept = free.is_some();
        if let Some(s) = free {
            *s = Some((lo, hi, kind));
        }
        self.cut |= !kept;
        if !kept && kind == SpanKind::Kernel {
            let (a, b, _) = self.lost.unwrap_or((lo, hi, kind));
            self.lost = Some((lo.min(a), hi.max(b), kind));
        }
        kept
    }

    /// What spans the kernel's ranges that had no entry.
    pub fn lost(&self) -> Option<(usize, usize)> {
        self.lost.map(|(a, b, _)| (a, b))
    }

    /// Why the ranges refuse a window of `kind` over `[lo, hi)`.
    pub fn refusal(&self, kind: WindowKind, lo: usize, hi: usize) -> Option<DeviceWindowRefusal> {
        let over = |want: SpanKind| self.spans.iter().chain([&self.lost]).flatten().any(|&(a, b, k)| k == want && a < hi && lo < b);
        match kind {
            WindowKind::Pixels => None,
            _ if over(SpanKind::Kernel) => Some(DeviceWindowRefusal::KernelImage),
            WindowKind::Registers => None,
            WindowKind::Task(_) if self.cut => Some(DeviceWindowRefusal::Unchecked),
            WindowKind::Task(own) if own != Some(SpanKind::Memory) && over(SpanKind::Memory) => Some(DeviceWindowRefusal::Memory),
            WindowKind::Task(own) => (own != Some(SpanKind::Fixed) && over(SpanKind::Fixed)).then_some(DeviceWindowRefusal::Fixed),
        }
    }
}

/// What a window is checked against.
pub struct MemoryView<S, F> {
    pub page: usize,
    /// The most bytes, in whole pages, of a window the kernel maps.
    pub max: usize,
    /// [`SpanTable::refusal`].
    pub spans: S,
    /// The frames the allocator describes, `[start, end)`.
    pub managed: (usize, usize),
    /// A frame's state, `None` for an address the allocator does not describe.
    pub state: F,
}

impl<S, F> MemoryView<S, F>
where
    S: Fn(WindowKind, usize, usize) -> Option<DeviceWindowRefusal>,
    F: Fn(usize) -> Option<u32>,
{
    /// The window's whole pages, as `[lo, hi)`, once the whole `block`s a table may map it in (a page or larger) clear the
    /// ranges and every frame `kind` refuses.
    pub fn refusal(&self, kind: WindowKind, base: usize, size: usize, block: usize) -> Result<(usize, usize), DeviceWindowRefusal> {
        let pages = device_window_span(base, size, self.page)?;
        let (lo, hi) = device_window_span(base, size, block.max(self.page))?;
        let task = matches!(kind, WindowKind::Task(_));
        // A task maps its window under a bound of its own (`DEVICE_MMIO_MAP`).
        if !task && pages.1 - pages.0 > self.max {
            return Err(DeviceWindowRefusal::TooLarge);
        }
        if let Some(r) = (self.spans)(kind, lo, hi) {
            return Err(r);
        }
        // The firmware's list names every frame the allocator has, and the bus asks with its lock held: no frame walk.
        if task {
            return Ok(pages);
        }
        let (from, to) = (lo.max(self.managed.0), hi.min(self.managed.1));
        let mut p = from - from % self.page;
        while p < to {
            if frame_refused(kind, (self.state)(p)) {
                return Err(DeviceWindowRefusal::Memory);
            }
            p += self.page;
        }
        Ok(pages)
    }
}

static SPANS: SpinLock<SpanTable<{ azos_limits::HWBUS_PROTECTED_RANGES }>> = SpinLock::new(SpanTable::new());

/// Record the physical range `[start, end)`. `false` when Kconfig HWBUS_PROTECTED_RANGES has no entry left: every task's window is refused from then on.
pub fn note_span(kind: SpanKind, start: usize, end: usize) -> bool {
    SPANS.lock().note(kind, start, end)
}

/// The memory the firmware names, `(base, bytes)`: all the machine has.
pub fn noted_memory() -> impl Iterator<Item = (u64, u64)> {
    let spans = SPANS.lock().spans;
    spans.into_iter().flatten().filter(|s| s.2 == SpanKind::Memory).map(|(a, b, _)| (a as u64, (b - a) as u64))
}

/// [`SpanTable::lost()`] of the recorded ranges.
pub fn lost_kernel_span() -> Option<(usize, usize)> {
    SPANS.lock().lost()
}

/// `[start, end)` is memory the kernel keeps for itself outside the allocator. The boot says which had no entry
/// ([`lost_kernel_span`]).
pub fn note_kernel_span(start: usize, end: usize) {
    note_span(SpanKind::Kernel, start, end);
}

/// [`MemoryView::refusal`] against the live allocator and the recorded ranges.
pub fn check_device_window(kind: WindowKind, base: usize, size: usize, block: usize) -> Result<(usize, usize), DeviceWindowRefusal> {
    let (start, len) = pmm::managed_range();
    let view = MemoryView {
        page: PAGE_SIZE,
        max: azos_limits::MM_DEVICE_WINDOW_MAX_MIB << 20,
        spans: |kind: WindowKind, lo: usize, hi: usize| SPANS.lock().refusal(kind, lo, hi),
        managed: (start, start.saturating_add(len)),
        state: pmm::frame_state,
    };
    view.refusal(kind, base, size, block)
}
