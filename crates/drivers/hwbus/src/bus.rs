// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Device capabilities carry a slot index. Unbinding releases the driver and leaves the device in its slot.

use crate::device::{BusKind, Device, Name, WINDOWS};
use crate::pattern::Pattern;
#[cfg(feature = "foreign")]
use crate::policy::natural;
use crate::policy::{decide, Choice, Policy, Refusal, Row, Verdict};
use crate::record::Held;
#[cfg(feature = "foreign")]
use crate::tables::ForeignEntry;
use crate::tables::NativeEntry;

pub const MAX_DEVICES: usize = azos_limits::HWBUS_MAX_DEVICES;

const _: () = assert!(MAX_DEVICES >= 4 && MAX_DEVICES <= 0xffff, "HWBUS_MAX_DEVICES out of range");

/// A device's name for capabilities: its slot index.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Handle(pub u32);

impl Handle {
    const fn new(index: usize) -> Self {
        Handle(index as u32)
    }
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Free,
    Detected,
    /// During a native probe, the bus excludes other binds and ring-3 mappings.
    Probing,
    /// A driver (native) or class server (foreign) owns it.
    Bound,
    ProbeFailed,
    Unbound,
    /// Detected; the policy or a row did not admit it.
    NotAdmitted,
    /// Detected; nothing names it.
    Unmatched,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Binding {
    None,
    Native(Name),
    /// `module` is the leaf the matched id came from: the set a class
    /// server may load is the leaves of its bound devices ([`Bus::foreign_modules_wanted`]).
    #[cfg(feature = "foreign")]
    Foreign { class: Name, module: Name },
}

impl Binding {
    pub const fn foreign(&self) -> bool {
        match self {
            #[cfg(feature = "foreign")]
            Binding::Foreign { .. } => true,
            _ => false,
        }
    }

    #[cfg(feature = "foreign")]
    fn foreign_class(&self) -> Option<&Name> {
        match self {
            Binding::Foreign { class, .. } => Some(class),
            _ => None,
        }
    }
}

/// The tasks (process ids) holding a slot's ring-3 claims of one kind.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Claimant {
    Nobody,
    Task(u32),
    Several,
}

impl Claimant {
    fn with(self, tid: u32) -> Self {
        match self {
            Claimant::Nobody => Claimant::Task(tid),
            Claimant::Task(t) if t == tid => self,
            _ => Claimant::Several,
        }
    }

    fn open_to(self, tid: u32) -> bool {
        matches!(self, Claimant::Nobody) || self == Claimant::Task(tid)
    }
}

/// Why a device sharing an isolation group with another is not open to one task.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PeerRefusal {
    /// A kernel driver owns it or may still take it, or its probe failed.
    Driver,
    /// Another task holds its registers or its DMA.
    OtherTask,
}

#[derive(Clone, Copy, Debug)]
pub struct Slot {
    pub dev: Device,
    pub state: State,
    pub binding: Binding,
    /// Successful ring-3 mappings outlive policy changes and exclude native drivers.
    user_maps: u32,
    /// Who mapped the registers (`claim_user_window_by`); an opened I/O port range is held by an unnamed task.
    regs: Claimant,
    /// Who holds a live DMA binding, and how many `claim_dma_window` bookings are open.
    dma: Claimant,
    dma_claims: u32,
    /// Suspend in reverse bind order and resume in bind order.
    seq: u32,
    /// Taken down by [`Access::quiesce`], not yet brought back.
    suspended: bool,
    generation: u32,
}

impl Slot {
    /// Pair with the handle to distinguish successive occupants of a slot.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Whether ownership permits ring-3 access. [`Bus::user_window`] also checks the window.
    pub fn user_settled(&self) -> bool {
        match self.state {
            State::Bound => self.binding.foreign(),
            State::Unbound | State::NotAdmitted | State::Unmatched => true,
            State::Free | State::Detected | State::Probing | State::ProbeFailed => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProbeError {
    /// No driver of that name is linked into this image.
    NoSuchDriver,
    /// The driver serves one device and has it already, or a task holds a
    /// mapping of the device's registers.
    Busy,
    Failed,
    /// The device's clocks, resets, power domains or pin state could not be
    /// given ([`Drivers::resources`]); the driver was not asked.
    Resources,
    /// The driver's record has no such op (`azos_hwbus::record`).
    Unsupported,
    /// Hardware the kernel drives outside the bus: it is not released.
    Pinned,
}

pub trait Drivers {
    /// Acquire the node's power, clocks, resets and default pin state before a native probe.
    /// An error skips the probe. Ring-3 drivers request resources through their device interface.
    fn resources(&mut self, _driver: &str, _h: Handle, _dev: &Device) -> Result<(), ProbeError> {
        Ok(())
    }
    /// Release resources after a failed probe or a successful unbind.
    fn release(&mut self, _driver: &str, _h: Handle, _dev: &Device) {}
    fn probe(&mut self, driver: &str, h: Handle, dev: &Device) -> Result<(), ProbeError>;
    /// A native driver may refuse removal, for example while a volume is mounted.
    /// On error the binding stays in place.
    fn remove(&mut self, driver: &str, h: Handle, dev: &Device) -> Result<(), ProbeError>;
    /// After successful removal, outstanding resources force the bus to attempt recovery.
    fn held(&mut self, _h: Handle, _dev: &Device) -> Held {
        Held::NONE
    }
    /// Take the device down for a system suspend; the default refuses.
    fn suspend(&mut self, _driver: &str, _h: Handle, _dev: &Device) -> Result<(), ProbeError> {
        Err(ProbeError::Unsupported)
    }
    fn resume(&mut self, _driver: &str, _h: Handle, _dev: &Device) -> Result<(), ProbeError> {
        Err(ProbeError::Unsupported)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Event<'a> {
    Added { h: Handle, dev: &'a Device },
    Bound { h: Handle, dev: &'a Device, choice: Choice<'a> },
    ProbeFailed { h: Handle, dev: &'a Device, driver: &'a str, err: ProbeError },
    /// Detected, a driver would have taken it, and it was not admitted.
    NotAdmitted { h: Handle, dev: &'a Device, natural: Option<Choice<'a>>, why: Refusal },
    Unmatched { h: Handle, dev: &'a Device },
    Unbound { h: Handle, dev: &'a Device, was: Binding },
    /// A request to release the device was refused by its driver: it stays bound.
    UnbindRefused { h: Handle, dev: &'a Device, driver: &'a str },
    /// Removal left resources outstanding. The bus will try to restore the driver.
    UnbindLeaked { h: Handle, dev: &'a Device, driver: &'a str, held: Held },
    SuspendRefused { h: Handle, dev: &'a Device, driver: &'a str, err: ProbeError },
    ResumeFailed { h: Handle, dev: &'a Device, driver: &'a str, err: ProbeError },
}

pub trait Sink {
    fn event(&mut self, ev: &Event<'_>);
}

#[derive(Clone, Copy)]
pub struct Rules<'a> {
    pub native: &'a [NativeEntry],
    pub rows: &'a [Row<'a>],
    pub policy: Policy,
    #[cfg(feature = "foreign")]
    pub foreign: &'a [ForeignEntry],
    /// Set when a class server can drive only one device. Additional matches get [`Refusal::ClassServed`].
    #[cfg(feature = "foreign")]
    pub foreign_per_device: bool,
}

impl<'a> Rules<'a> {
    pub const fn new(native: &'a [NativeEntry], rows: &'a [Row<'a>], policy: Policy) -> Self {
        Rules {
            native,
            rows,
            policy,
            #[cfg(feature = "foreign")]
            foreign: &[],
            #[cfg(feature = "foreign")]
            foreign_per_device: false,
        }
    }

    #[cfg(feature = "foreign")]
    pub const fn with_foreign(self, foreign: &'a [ForeignEntry], per_device: bool) -> Self {
        Rules { foreign, foreign_per_device: per_device, ..self }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnbindError {
    /// The handle is stale, or the device has no binding to release.
    NotBound,
    /// The driver cannot let go of it ([`Drivers::remove`]).
    Refused,
    /// The driver let go and the device still holds something
    /// ([`Drivers::held`]).
    Leaked(Held),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddError {
    Full,
}

/// What a register window that ring 3 may not map overlaps (or is). The number is in the decision record of a refused grant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum WindowRefusal {
    Ram = 1,
    KernelImage = 2,
    InterruptController = 3,
    Iommu = 4,
    /// A page ring 3 would map holds another device's registers.
    SharedPage = 5,
    /// Not every range it must not show could be recorded (the protected ranges, the frames of a core block, or the device's own
    /// windows), so it is not checked against them.
    Unchecked = 6,
    /// A PCI host bridge: its window is, or moves, the configuration space of every function behind it.
    PciHost = 7,
    /// Its first page holds interrupt messages (an MSI-X table or its pending bits), its own or another function's.
    Messages = 8,
    /// Registers another device has, or that the firmware keeps: the address comes from the device tree or from the function
    /// itself, which can name any.
    OtherDevice = 9,
}

/// Ranges the kernel marks with [`Bus::protect`], after merging.
pub const PROTECTED_RANGES: usize = azos_limits::HWBUS_PROTECTED_RANGES;

/// Register frames of core blocks the kernel marks with [`Bus::protect_block`].
pub const BLOCK_FRAMES: usize = 64;

/// The block a `compatible` string names, when it is an interrupt controller,
/// an IOMMU or a PCI host bridge: a window that is one, or overlaps one, is not
/// ring 3's.
fn block_of(c: &str) -> Option<WindowRefusal> {
    let mut found = None;
    for t in c.split(|ch| ch == ',' || ch == '-') {
        // A whole token, with a trailing revision number (`plic0`, `gic400`).
        let t = t.trim_end_matches(|ch: char| ch.is_ascii_digit());
        if ["gic", "plic", "aplic", "imsic", "imsics", "clint"].contains(&t) {
            return Some(WindowRefusal::InterruptController);
        }
        if ["iommu", "smmu"].contains(&t) {
            found = Some(WindowRefusal::Iommu);
        }
        if ["pci", "pcie"].contains(&t) && !cfg!(feature = "window-messages-canary") {
            found = found.or(Some(WindowRefusal::PciHost));
        }
    }
    found
}

fn block_role(d: &Device) -> Option<WindowRefusal> {
    d.compatible().find_map(block_of)
}

fn overlaps(a: u64, asz: u64, b: u64, bsz: u64) -> bool {
    asz != 0 && bsz != 0 && a < b.saturating_add(bsz) && b < a.saturating_add(asz)
}

pub struct Bus {
    slots: [Slot; MAX_DEVICES],
    protected: [Option<(u64, u64, WindowRefusal)>; PROTECTED_RANGES],
    /// Every frame of every core block of the machine, one that is disabled or in no slot too.
    frames: [Option<(u64, u64, WindowRefusal)>; BLOCK_FRAMES],
    /// Devices refused because every slot was taken.
    refused: u32,
    /// The next bind's [`Slot::seq`].
    next_seq: u32,
    /// The granule ring 3 maps registers in; 1 until the kernel sets it.
    page: u64,
    /// A bus master's window may share its pages: its ring-3 holder is kernel-trust already.
    shared_masters: bool,
    /// Whether an IOMMU confines a device: its ring-3 holder is then not kernel-trust.
    confined: fn(&Device) -> bool,
    /// Do two devices share an isolation group? Set by the kernel; it must not take the bus lock.
    grouped: fn(&Device, &Device) -> bool,
    /// Every window is refused: [`Bus::refuse_every_window`], or a core block whose frames are not all in `frames`.
    unchecked: bool,
}

const FREE: Slot = Slot {
    dev: Device::EMPTY,
    state: State::Free,
    binding: Binding::None,
    user_maps: 0,
    regs: Claimant::Nobody,
    dma: Claimant::Nobody,
    dma_claims: 0,
    seq: 0,
    suspended: false,
    generation: 0,
};

impl Bus {
    pub const fn new() -> Self {
        Bus {
            slots: [FREE; MAX_DEVICES],
            protected: [None; PROTECTED_RANGES],
            frames: [None; BLOCK_FRAMES],
            refused: 0,
            next_seq: 0,
            page: 1,
            shared_masters: false,
            confined: |_| false,
            grouped: |_, _| false,
            unchecked: false,
        }
    }

    /// How ring 3 maps a window: in whole `page`s, and whether a bus master's may share one.
    pub fn set_user_pages(&mut self, page: u64, shared_masters: bool) {
        self.page = page.max(1);
        self.shared_masters = shared_masters;
    }

    /// How the kernel tells a device an IOMMU confines; it must not take the bus lock.
    pub fn set_confinement(&mut self, confined: fn(&Device) -> bool) {
        self.confined = confined;
    }

    /// How the kernel tells two devices of one isolation group; it must not take the bus lock. One task at a time holds
    /// the registers or DMA of a group's members: [`Self::claim_user_window_by`], [`Self::claim_dma_window`] and
    /// [`Self::claim_user_ports`] refuse a device whose group peer is held by another task.
    pub fn set_group_peers(&mut self, same_group: fn(&Device, &Device) -> bool) {
        self.grouped = same_group;
    }

    fn has_group_peer(&self, h: Handle) -> bool {
        self.get(h).is_some_and(|me| self.iter().any(|(o, s)| o != h && (self.grouped)(&me.dev, &s.dev)))
    }

    /// Does a group peer of `h` have registers or DMA held by a task other than `tid`?
    fn group_held(&self, h: Handle, tid: u32) -> bool {
        let Some(me) = self.get(h) else { return false };
        self.iter().any(|(o, s)| o != h && (self.grouped)(&me.dev, &s.dev) && (!s.regs.open_to(tid) || !s.dma.open_to(tid)))
    }

    /// `base..base+size` widened to whole pages: what a map of it exposes.
    pub fn pages_of(&self, base: u64, size: u64) -> (u64, u64) {
        let lo = base - base % self.page;
        let hi = base.saturating_add(size).div_ceil(self.page).saturating_mul(self.page);
        (lo, hi - lo)
    }

    pub fn refused(&self) -> u32 {
        self.refused
    }

    /// Record a device in the first free slot. [`Access::add`] is the call
    /// that also reports it.
    pub fn insert(&mut self, dev: Device) -> Result<Handle, AddError> {
        let Some(i) = self.slots.iter().position(|s| s.state == State::Free) else {
            self.refused = self.refused.saturating_add(1);
            // No window can be checked against registers that are in no slot.
            self.unchecked |= dev.windows().next().is_some();
            return Err(AddError::Full);
        };
        let s = &mut self.slots[i];
        s.dev = dev;
        s.state = State::Detected;
        s.binding = Binding::None;
        s.user_maps = 0;
        s.regs = Claimant::Nobody;
        s.dma = Claimant::Nobody;
        s.dma_claims = 0;
        s.suspended = false;
        s.generation = s.generation.wrapping_add(1);
        Ok(Handle::new(i))
    }

    /// Take `dev` as what is now known of the device in `h`: its BARs were placed after it was added. `false`, and nothing changes,
    /// for one a task has.
    pub fn refresh(&mut self, h: Handle, dev: Device) -> bool {
        let open = |s: &&mut Slot| s.user_maps == 0 && s.dma_claims == 0;
        self.slot_mut(h).filter(open).map(|s| s.dev = dev).is_some()
    }

    /// The live slot `h` names, `None` for a free slot or a handle past the table.
    pub fn get(&self, h: Handle) -> Option<&Slot> {
        let s = self.slots.get(h.index())?;
        (s.state != State::Free).then_some(s)
    }

    /// Every live slot, in slot order.
    pub fn iter(&self) -> impl Iterator<Item = (Handle, &Slot)> {
        self.slots.iter().enumerate().filter(|(_, s)| s.state != State::Free)
            .map(|(i, s)| (Handle::new(i), s))
    }

    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// The `nth` live device `pattern` names, in slot order.
    pub fn find(&self, pattern: &Pattern<'_>, nth: usize) -> Option<Handle> {
        self.iter().filter(|(_, s)| s.dev.matches(pattern)).nth(nth).map(|(h, _)| h)
    }

    /// Only settled devices with an eligible window can be mapped. A failed probe may
    /// have programmed DMA queues, so its registers remain off limits to ring 3.
    /// The window ends before the first page that holds interrupt messages ([`Self::clear_window`]).
    pub fn user_window(&self, h: Handle) -> Option<(u64, u64)> {
        let s = self.get(h)?;
        if !s.user_settled() || s.dev.size == 0 || self.window_refusal(h).is_some() {
            return None;
        }
        Some((s.dev.base, self.clear_window(&s.dev)))
    }

    /// Bytes of the window of `dev` before the first page that holds interrupt messages of any device: a page is shown whole, so
    /// the registers beside a message in one are not shown either. 0 when that is its first page.
    pub fn clear_window(&self, dev: &Device) -> u64 {
        if cfg!(feature = "window-messages-canary") {
            return dev.size;
        }
        self.iter().map(|(_, s)| s.dev.clear_of_messages(dev.base, dev.size, self.page)).min().unwrap_or(dev.size)
    }

    /// Mark `base..base+size` as memory no register window of any device may overlap (RAM, the kernel image). Ranges of one kind
    /// that touch share an entry. `false` when the table is full: every window is then refused, since none can be checked
    /// against this range.
    pub fn protect(&mut self, base: u64, size: u64, why: WindowRefusal) -> bool {
        let (mut lo, mut hi) = (base, base.saturating_add(size));
        if lo == hi {
            return true;
        }
        // The union can touch an entry the range alone did not.
        while let Some(r) = self.protected.iter_mut().find(|r| {
            r.is_some_and(|(b, z, w)| w == why && b <= hi && lo <= b.saturating_add(z))
        }) {
            let (b, z, _) = r.take().unwrap_or((lo, 0, why));
            (lo, hi) = (lo.min(b), hi.max(b.saturating_add(z)));
        }
        let free = self.protected.iter_mut().find(|r| r.is_none());
        let kept = free.is_some();
        if let Some(r) = free {
            *r = Some((lo, hi - lo, why));
        }
        self.unchecked |= !kept;
        kept
    }

    /// Keep every window clear of `regs`, the registers of a node that is a core block by its properties (`marked`) or by its
    /// `compatible` list, whatever its status. Any other node is ignored. When a frame is missing (`whole` is `false`: the node
    /// has more) or has no room in the table, no window can be checked against it, so every one is refused.
    pub fn protect_block(&mut self, compatible: &[u8], marked: Option<WindowRefusal>, regs: &[(u64, u64)], whole: bool) {
        let mut names = compatible.split(|&b| b == 0).filter_map(|s| core::str::from_utf8(s).ok());
        let Some(role) = marked.or_else(|| names.find_map(block_of)).filter(|_| !cfg!(feature = "window-blocks-canary")) else { return };
        let mut kept = whole;
        for &(base, size) in regs.iter().filter(|r| r.1 != 0) {
            match self.frames.iter_mut().find(|f| f.is_none()) {
                Some(f) => *f = Some((base, size, role)),
                None => kept = false,
            }
        }
        self.unchecked |= !kept;
    }

    /// Refuse ring 3 every window ([`WindowRefusal::Unchecked`]): the machine's memory or its core blocks could not all be read.
    pub fn refuse_every_window(&mut self) {
        self.unchecked = true;
    }

    /// Why the window of `h` is not ring 3's regardless of its life: it
    /// lies over another device's registers; the pages
    /// it is mapped in are, or overlap, a protected range, an interrupt
    /// controller, an IOMMU or a PCI host bridge, or hold another device's
    /// registers; its first page holds interrupt messages; or every window is
    /// refused.
    pub fn window_refusal(&self, h: Handle) -> Option<WindowRefusal> {
        let s = self.get(h)?;
        let (base, size) = (s.dev.base, s.dev.size);
        if size == 0 {
            return None;
        }
        if (self.unchecked && !cfg!(feature = "window-unchecked-canary")) || s.dev.windows_cut {
            return Some(WindowRefusal::Unchecked);
        }
        let (lo, len) = self.pages_of(base, size);
        if let Some(&(_, _, why)) = self.frames.iter().flatten().find(|&&(b, z, _)| overlaps(lo, len, b, z)) {
            return Some(why);
        }
        if self.clear_window(&s.dev) == 0 {
            return Some(WindowRefusal::Messages);
        }
        let memory = s.dev.kind == BusKind::Dt || !cfg!(feature = "window-bus-canary");
        if memory && !cfg!(feature = "window-overlap-canary") {
            if let Some(&(_, _, why)) = self.protected.iter().flatten().find(|&&(b, z, _)| overlaps(lo, len, b, z)) {
                return Some(why);
            }
        }
        let slots = || self.iter().filter(move |&(o, _)| o != h).map(|(_, o)| o);
        let others = || slots().map(|o| &o.dev);
        fn windows(o: &Device) -> impl Iterator<Item = (u64, u64)> + '_ {
            o.windows().take(if cfg!(feature = "window-frames-canary") { 1 } else { WINDOWS })
        }
        if s.dev.kind == BusKind::Dt {
            if let Some(r) = block_role(&s.dev) {
                return Some(r);
            }
            if cfg!(feature = "window-overlap-canary") {
                return None;
            }
            if let Some(r) = others().find_map(|o| block_role(o).filter(|_| windows(o).any(|(b, z)| overlaps(lo, len, b, z)))) {
                return Some(r);
            }
        }
        // A device-tree node can hold its children's registers (a bus, a system controller): that is refused only when the kernel
        // drives the other one. Between any other two devices one of the addresses is wrong, whoever gave it.
        let driven = |o: &Slot| !o.user_settled() && (o.state != State::Detected || s.user_settled());
        let nested = |o: &Slot| s.dev.kind == BusKind::Dt && o.dev.kind == BusKind::Dt && !driven(o);
        let taken = |o: &Slot| !nested(o) && windows(&o.dev).any(|(b, z)| overlaps(base, size, b, z));
        if slots().any(taken) && !cfg!(feature = "window-other-canary") {
            return Some(WindowRefusal::OtherDevice);
        }
        let neighbour = |o: &Device| windows(o).any(|(b, z)| overlaps(lo, len, b, z) && !overlaps(base, size, b, z));
        let trusted = self.shared_masters && s.dev.may_master_bus() && !(self.confined)(&s.dev);
        let shared = others().any(|o| neighbour(o) && (block_role(o).is_some() || !trusted));
        shared.then_some(WindowRefusal::SharedPage)
    }

    /// Reserve the window against native binds. Undo the claim with
    /// [`Self::unclaim_user_window`] only if the mapping fails.
    fn claim_user_window(&mut self, h: Handle) -> Option<(u64, u64)> {
        let window = self.user_window(h)?;
        let s = self.slot_mut(h)?;
        s.user_maps = s.user_maps.saturating_add(1);
        Some(window)
    }

    /// Reserve every bus master with an I/O BAR overlapping `first..=last` against native binds, for task `tid`.
    /// If any device is ineligible (a kernel driver owns it, or another task holds it or a group peer), return its
    /// handle and reserve none.
    pub fn claim_user_ports(&mut self, first: u16, last: u16, tid: u32) -> Result<(), Handle> {
        let hit = |s: &Slot| s.dev.may_master_bus() && s.dev.io_bar_over(first, last);
        if let Some(i) = self.slots.iter().position(|s| s.state != State::Free && hit(s) && !s.user_settled()) {
            return Err(Handle::new(i));
        }
        let other_task = (0..self.slots.len()).find(|&i| {
            let s = &self.slots[i];
            s.state != State::Free
                && hit(s)
                && (!s.dma.open_to(tid) || self.group_held(Handle::new(i), tid))
        });
        if let Some(i) = other_task {
            return Err(Handle::new(i));
        }
        if !cfg!(feature = "ports-claim-canary") {
            for s in self.slots.iter_mut().filter(|s| s.state != State::Free && hit(s)) {
                s.user_maps = s.user_maps.saturating_add(1);
                s.regs = s.regs.with(tid);
            }
        }
        Ok(())
    }

    /// Give back the booking of [`claim_user_ports`](Self::claim_user_ports)
    /// for ports that were not opened.
    pub fn unclaim_user_ports(&mut self, first: u16, last: u16) {
        for s in self.slots.iter_mut().filter(|s| s.state != State::Free && s.dev.may_master_bus() && s.dev.io_bar_over(first, last)) {
            s.user_maps = s.user_maps.saturating_sub(1);
            if s.user_maps == 0 {
                s.regs = Claimant::Nobody;
            }
        }
    }

    /// Give back one booking of [`claim_user_window_by`](Self::claim_user_window_by)
    /// whose mapping failed.
    pub fn unclaim_user_window(&mut self, h: Handle) {
        if let Some(s) = self.slot_mut(h) {
            s.user_maps = s.user_maps.saturating_sub(1);
            if s.user_maps == 0 {
                s.regs = Claimant::Nobody;
            }
        }
    }

    /// Reserve the window as [`Self::claim_user_window`] does, and `tid` is noted as holding the registers.
    pub fn claim_user_window_by(&mut self, h: Handle, tid: u32) -> Option<(u64, u64)> {
        if self.get(h).is_some_and(|s| !s.dma.open_to(tid)) || self.group_held(h, tid) {
            return None;
        }
        let window = self.claim_user_window(h)?;
        let s = self.slot_mut(h)?;
        s.regs = s.regs.with(tid);
        Some(window)
    }

    /// Book the window for a DMA binding of task `tid`. One task holds a device's DMA at a time: another
    /// task's booking is refused while the first is open, and so is a grouped device whose registers another task
    /// mapped, or whose group peer another task holds. (A register mapping is never given back, so a lone device
    /// whose driver restarted still binds.) Give it back with [`Self::unclaim_dma_window`].
    pub fn claim_dma_window(&mut self, h: Handle, tid: u32) -> Option<(u64, u64)> {
        let window = self.user_window(h)?;
        if self.group_held(h, tid) {
            return None;
        }
        let grouped = self.has_group_peer(h);
        let s = self.slot_mut(h)?;
        if !s.dma.open_to(tid) || (grouped && !s.regs.open_to(tid)) {
            return None;
        }
        s.dma = Claimant::Task(tid);
        s.dma_claims = s.dma_claims.saturating_add(1);
        s.user_maps = s.user_maps.saturating_add(1);
        Some(window)
    }

    /// Give back one booking of [`Self::claim_dma_window`].
    pub fn unclaim_dma_window(&mut self, h: Handle) {
        if let Some(s) = self.slot_mut(h) {
            s.dma_claims = s.dma_claims.saturating_sub(1);
            if s.dma_claims == 0 {
                s.dma = Claimant::Nobody;
            }
        }
        self.unclaim_user_window(h);
    }

    /// The task holding `h`'s DMA bookings, if one does.
    pub fn dma_owner(&self, h: Handle) -> Option<u32> {
        match self.get(h)?.dma {
            Claimant::Task(t) => Some(t),
            _ => None,
        }
    }

    /// May `tid` bind DMA for the isolation group `member` names, besides `except` (the device it books)?
    /// Every other member must have no kernel driver and no other task's registers or DMA. `Ok` says
    /// whether a member holds a live DMA binding already.
    pub fn peers_open_to(&self, except: Handle, tid: u32, member: impl Fn(&Device) -> bool) -> Result<bool, PeerRefusal> {
        let mut held = false;
        for (h, s) in self.iter() {
            if h == except || !member(&s.dev) {
                continue;
            }
            if !s.user_settled() {
                return Err(PeerRefusal::Driver);
            }
            if !s.regs.open_to(tid) || !s.dma.open_to(tid) {
                return Err(PeerRefusal::OtherTask);
            }
            held |= s.dma_claims != 0;
        }
        Ok(held)
    }

    fn slot_mut(&mut self, h: Handle) -> Option<&mut Slot> {
        let s = self.slots.get_mut(h.index())?;
        (s.state != State::Free).then_some(s)
    }

    /// The launcher starts a class server only if a device is bound to the class.
    #[cfg(feature = "foreign")]
    pub fn foreign_class_bound(&self, class: &str) -> Option<Handle> {
        self.iter()
            .find(|(_, s)| s.state == State::Bound && s.binding.foreign_class().is_some_and(|c| c.as_str() == class))
            .map(|(h, _)| h)
    }

    /// Write distinct modules for devices bound to this class in slot order and return the count.
    /// Modules beyond the capacity of `out` are excluded from admission.
    #[cfg(feature = "foreign")]
    pub fn foreign_modules_wanted(&self, class: &str, out: &mut [Name]) -> usize {
        let mut n = 0;
        for (_, s) in self.iter() {
            let Binding::Foreign { class: c, module } = s.binding else { continue };
            // Gate canary: the set is every bound foreign module of the bus, not
            // the class's own.
            let class_ok = cfg!(feature = "module-set-canary") || c.as_str() == class;
            if s.state != State::Bound || !class_ok || out[..n].contains(&module) {
                continue;
            }
            if n == out.len() {
                break;
            }
            out[n] = module;
            n += 1;
        }
        n
    }

    /// The decision for the device in slot `h` under `rules`: [`decide`], then
    /// the one-device-per-foreign-class rule (`Rules::foreign_per_device`),
    /// which needs the rest of the bus. The device that holds its class keeps it.
    fn decide_slot<'t>(&self, h: Handle, dev: &Device, rules: &Rules<'t>) -> Verdict<'t> {
        let _ = h;
        match decide(dev, rules) {
            // Gate canary, never in a real build: every device of the class is bound.
            #[cfg(feature = "foreign")]
            Verdict::Bind(c @ Choice::Foreign { class, .. })
                if rules.foreign_per_device && !cfg!(feature = "linux-class-served-canary") && self.foreign_class_held_by_other(h, class) =>
            {
                Verdict::NotAdmitted { natural: Some(c), why: Refusal::ClassServed }
            }
            v => v,
        }
    }

    #[cfg(feature = "foreign")]
    fn foreign_class_held_by_other(&self, h: Handle, class: &str) -> bool {
        self.iter().any(|(o, s)| {
            o != h && s.state == State::Bound && s.binding.foreign_class().is_some_and(|c| c.as_str() == class)
        })
    }

    fn take_seq(&mut self) -> u32 {
        let seq = self.next_seq;
        self.next_seq = seq.wrapping_add(1);
        seq
    }

    fn native_newest_first(&self) -> ([Option<(Handle, u32)>; MAX_DEVICES], usize) {
        let mut out = [None; MAX_DEVICES];
        let mut n = 0;
        for (h, s) in self.iter() {
            if s.state == State::Bound && matches!(s.binding, Binding::Native(_)) {
                out[n] = Some((h, s.seq));
                n += 1;
            }
        }
        out[..n].sort_unstable_by(|a, b| b.map(|x| x.1).cmp(&a.map(|x| x.1)));
        (out, n)
    }

    pub fn suspended(&self, h: Handle) -> bool {
        self.get(h).is_some_and(|s| s.suspended)
    }

    fn settle(&mut self, h: Handle, state: State) {
        if let Some(s) = self.slot_mut(h) {
            s.state = state;
            s.binding = Binding::None;
        }
    }

    /// Reserve a native probe under the lock before calling its driver with the lock released.
    fn plan_verdict<'a>(&mut self, h: Handle, verdict: Verdict<'a>) -> Plan<'a> {
        let Some(slot) = self.get(h) else { return Plan::Skip };
        if matches!(slot.state, State::Probing | State::Bound) {
            return Plan::Skip;
        }
        let dev = slot.dev;
        match verdict {
            Verdict::Bind(choice) => self.plan_choice(h, choice),
            Verdict::NotAdmitted { natural, why } => {
                self.settle(h, State::NotAdmitted);
                Plan::Done(Outcome::NotAdmitted { dev, natural, why })
            }
            Verdict::Unmatched => {
                self.settle(h, State::Unmatched);
                Plan::Done(Outcome::Unmatched { dev })
            }
        }
    }

    fn plan_choice<'a>(&mut self, h: Handle, choice: Choice<'a>) -> Plan<'a> {
        let Some(slot) = self.get(h) else { return Plan::Skip };
        if matches!(slot.state, State::Probing | State::Bound) {
            return Plan::Skip;
        }
        let dev = slot.dev;
        let mapped = slot.user_maps != 0;
        match choice {
            Choice::Native(name) if mapped => {
                self.settle(h, State::ProbeFailed);
                Plan::Done(Outcome::ProbeFailed { dev, driver: name, err: ProbeError::Busy })
            }
            Choice::Native(name) => {
                self.settle(h, State::Probing);
                Plan::Probe { dev, name }
            }
            #[cfg(feature = "foreign")]
            Choice::Foreign { class, module } => {
                let seq = self.take_seq();
                if let Some(s) = self.slot_mut(h) {
                    s.state = State::Bound;
                    s.binding = Binding::Foreign { class: Name::new(class), module: Name::new(module) };
                    s.seq = seq;
                }
                Plan::Done(Outcome::Bound { dev, choice })
            }
        }
    }

    fn finish_probe<'a>(&mut self, h: Handle, name: &'a str, answer: Result<(), ProbeError>) -> Option<Outcome<'a>> {
        let dev = self.get(h)?.dev;
        Some(match answer {
            Ok(()) => {
                let seq = self.take_seq();
                if let Some(s) = self.slot_mut(h) {
                    s.state = State::Bound;
                    s.binding = Binding::Native(Name::new(name));
                    s.seq = seq;
                }
                Outcome::Bound { dev, choice: Choice::Native(name) }
            }
            Err(err) => {
                self.settle(h, State::ProbeFailed);
                Outcome::ProbeFailed { dev, driver: name, err }
            }
        })
    }
}

/// What a bind did, to be reported once the lock is released.
enum Outcome<'a> {
    Bound { dev: Device, choice: Choice<'a> },
    ProbeFailed { dev: Device, driver: &'a str, err: ProbeError },
    NotAdmitted { dev: Device, natural: Option<Choice<'a>>, why: Refusal },
    Unmatched { dev: Device },
}

impl Outcome<'_> {
    fn emit(&self, h: Handle, sink: &mut dyn Sink) {
        match self {
            Outcome::Bound { dev, choice } => sink.event(&Event::Bound { h, dev, choice: *choice }),
            Outcome::ProbeFailed { dev, driver, err } => {
                sink.event(&Event::ProbeFailed { h, dev, driver, err: *err })
            }
            Outcome::NotAdmitted { dev, natural, why } => {
                sink.event(&Event::NotAdmitted { h, dev, natural: *natural, why: *why })
            }
            Outcome::Unmatched { dev } => sink.event(&Event::Unmatched { h, dev }),
        }
    }
}

enum Plan<'a> {
    Skip,
    Done(Outcome<'a>),
    Probe { dev: Device, name: &'a str },
}

fn run_plan<A: Access + ?Sized>(
    bus: &mut A,
    h: Handle,
    plan: Plan<'_>,
    drivers: &mut dyn Drivers,
    sink: &mut dyn Sink,
) {
    match plan {
        Plan::Skip => {}
        Plan::Done(outcome) => outcome.emit(h, sink),
        Plan::Probe { dev, name } => {
            let answer = drivers.resources(name, h, &dev).and_then(|()| {
                drivers.probe(name, h, &dev).inspect_err(|_| drivers.release(name, h, &dev))
            });
            if let Some(outcome) = bus.with(|b| b.finish_probe(h, name, answer)) {
                outcome.emit(h, sink);
            }
        }
    }
}

enum Act<'a> {
    Keep,
    Rebind(&'a str),
    Replace,
}

/// Hold the bus lock for one device's state change at a time to bound spinlock latency.
/// Call drivers and report events after releasing the lock.
///
/// Callers must serialize lifecycle operations. In particular, two unbinds
/// of the same device could both enter the driver's remove callback.
pub trait Access {
    /// Run `f` on the bus, under its lock.
    fn with<R>(&mut self, f: impl FnOnce(&mut Bus) -> R) -> R;

    /// Record a device in the first free slot, and report it.
    fn add(&mut self, dev: Device, sink: &mut dyn Sink) -> Result<Handle, AddError> {
        let h = self.with(|b| b.insert(dev))?;
        sink.event(&Event::Added { h, dev: &dev });
        Ok(h)
    }

    fn bind(&mut self, h: Handle, rules: &Rules<'_>, drivers: &mut dyn Drivers, sink: &mut dyn Sink) {
        let plan = self.with(|b| {
            let Some(slot) = b.get(h) else { return Plan::Skip };
            let dev = slot.dev;
            let verdict = b.decide_slot(h, &dev, rules);
            b.plan_verdict(h, verdict)
        });
        run_plan(self, h, plan, drivers, sink);
    }

    /// Decide and apply for every device still `Detected`, in slot order.
    fn bind_all(&mut self, rules: &Rules<'_>, drivers: &mut dyn Drivers, sink: &mut dyn Sink) {
        self.bind_where(rules, drivers, sink, &|_, _| true);
    }

    /// Devices skipped by `accept` remain detected for later boot stages. The predicate
    /// runs under the bus lock and must be cheap and acquire no locks.
    fn bind_where(
        &mut self,
        rules: &Rules<'_>,
        drivers: &mut dyn Drivers,
        sink: &mut dyn Sink,
        accept: &dyn Fn(&Device, &Verdict<'_>) -> bool,
    ) {
        for i in 0..MAX_DEVICES {
            let h = Handle::new(i);
            let plan = self.with(|b| {
                let s = &b.slots[i];
                if s.state != State::Detected {
                    return Plan::Skip;
                }
                let dev = s.dev;
                let verdict = b.decide_slot(h, &dev, rules);
                if !accept(&s.dev, &verdict) {
                    return Plan::Skip;
                }
                b.plan_verdict(h, verdict)
            });
            run_plan(self, h, plan, drivers, sink);
        }
    }

    /// Apply the installed topology to devices already decided under the previous rules.
    /// Preserve unchanged bindings and respect drivers that refuse removal.
    fn reconcile(&mut self, rules: &Rules<'_>, drivers: &mut dyn Drivers, sink: &mut dyn Sink) {
        for i in 0..MAX_DEVICES {
            let h = Handle::new(i);
            let act = self.with(|b| {
                let s = b.slots[i];
                // Later boot stages will bind detected devices under the rules then in force.
                if matches!(s.state, State::Free | State::Detected | State::Probing) {
                    return Act::Keep;
                }
                let verdict = b.decide_slot(h, &s.dev, rules);
                let same = match (verdict, s.state, s.binding) {
                    (Verdict::Bind(Choice::Native(n)), State::Bound, Binding::Native(b)) => b.as_str() == n,
                    #[cfg(feature = "foreign")]
                    (Verdict::Bind(Choice::Foreign { class, module }), State::Bound, Binding::Foreign { class: b, module: m }) => {
                        b.as_str() == class && m.as_str() == module
                    }
                    (Verdict::NotAdmitted { .. }, State::NotAdmitted, _) => true,
                    (Verdict::Unmatched, State::Unmatched, _) => true,
                    // A topology update does not retry failed probes with a bind verdict.
                    (Verdict::Bind(_), State::ProbeFailed, _) => true,
                    _ => false,
                };
                if same {
                    return Act::Keep;
                }
                match (verdict, s.state, s.binding) {
                    (Verdict::Bind(Choice::Native(n)), State::Bound, Binding::Native(_)) => Act::Rebind(n),
                    _ => Act::Replace,
                }
            });
            match act {
                Act::Keep => {}
                Act::Rebind(n) => {
                    self.rebind(h, n, drivers, sink);
                }
                Act::Replace => {
                    if matches!(self.unbind(h, drivers, sink), Ok(()) | Err(UnbindError::NotBound)) {
                        self.bind(h, rules, drivers, sink);
                    }
                }
            }
        }
    }

    /// A rejected module list revokes every binding of the class. Report each refusal
    /// and return the number revoked. A later reconciliation can admit them again.
    #[cfg(feature = "foreign")]
    fn refuse_foreign_class(&mut self, class: &str, rules: &Rules<'_>, sink: &mut dyn Sink) -> usize {
        let mut n = 0;
        for i in 0..MAX_DEVICES {
            let h = Handle::new(i);
            let out = self.with(|b| {
                let s = b.get(h)?;
                // Gate canary, never in a real build: the devices stay shown bound.
                let ours = s.binding.foreign_class().is_some_and(|c| c.as_str() == class);
                if cfg!(feature = "module-list-refusal-canary") || s.state != State::Bound || !ours {
                    return None;
                }
                let dev = s.dev;
                b.settle(h, State::NotAdmitted);
                Some(Outcome::NotAdmitted { dev, natural: natural(&dev, rules), why: Refusal::ModuleList })
            });
            if let Some(o) = out {
                o.emit(h, sink);
                n += 1;
            }
        }
        n
    }

    /// Release a bound device. A native driver's `remove` runs first and may
    /// refuse. The device stays on the bus, `Unbound`. A driver that let go and
    /// still holds something ([`UnbindError::Leaked`]) is asked to bind the
    /// device again and keeps it (`ProbeFailed` when that probe refuses).
    fn unbind(&mut self, h: Handle, drivers: &mut dyn Drivers, sink: &mut dyn Sink) -> Result<(), UnbindError> {
        let held = self.with(|b| {
            let s = b.get(h)?;
            (s.state == State::Bound).then_some((s.dev, s.binding))
        });
        let Some((dev, binding)) = held else { return Err(UnbindError::NotBound) };
        match binding {
            Binding::None => return Err(UnbindError::NotBound),
            Binding::Native(n) => {
                if drivers.remove(n.as_str(), h, &dev).is_err() {
                    sink.event(&Event::UnbindRefused { h, dev: &dev, driver: n.as_str() });
                    return Err(UnbindError::Refused);
                }
                let held = drivers.held(h, &dev);
                if !cfg!(feature = "unbind-canary") && !held.is_empty() {
                    sink.event(&Event::UnbindLeaked { h, dev: &dev, driver: n.as_str(), held });
                    // Removal may have stopped the hardware even though the resources are still held.
                    if let Err(err) = drivers.probe(n.as_str(), h, &dev) {
                        self.with(|b| b.settle(h, State::ProbeFailed));
                        sink.event(&Event::ProbeFailed { h, dev: &dev, driver: n.as_str(), err });
                    }
                    return Err(UnbindError::Leaked(held));
                }
                drivers.release(n.as_str(), h, &dev);
            }
            // The class server is the launcher's: dropping the binding is
            // what tells it the device is gone.
            #[cfg(feature = "foreign")]
            Binding::Foreign { .. } => {}
        }
        self.with(|b| b.settle(h, State::Unbound));
        sink.event(&Event::Unbound { h, dev: &dev, was: binding });
        Ok(())
    }

    /// Unbind `h` if bound, then bind it to the native driver `driver`.
    /// `false` when the old driver would not let go, or the new one refused.
    fn rebind(&mut self, h: Handle, driver: &str, drivers: &mut dyn Drivers, sink: &mut dyn Sink) -> bool {
        if self.with(|b| b.get(h).is_none()) {
            return false;
        }
        if !matches!(self.unbind(h, drivers, sink), Ok(()) | Err(UnbindError::NotBound)) {
            return false;
        }
        let plan = self.with(|b| b.plan_choice(h, Choice::Native(driver)));
        run_plan(self, h, plan, drivers, sink);
        self.with(|b| matches!(b.get(h), Some(s) if s.state == State::Bound))
    }

    /// Suspend native drivers in reverse bind order. On the first refusal, attempt to
    /// resume suspended devices in bind order and return `Err(1)`. The ring-3 power
    /// service handles foreign drivers through `DevicePower`.
    fn quiesce(&mut self, drivers: &mut dyn Drivers, sink: &mut dyn Sink) -> Result<(), u32> {
        let (order, n) = self.with(|b| b.native_newest_first());
        for &(h, _) in order[..n].iter().flatten() {
            let Some((dev, Binding::Native(name))) = self.with(|b| b.get(h).map(|s| (s.dev, s.binding))) else {
                continue;
            };
            if let Err(err) = drivers.suspend(name.as_str(), h, &dev) {
                sink.event(&Event::SuspendRefused { h, dev: &dev, driver: name.as_str(), err });
                self.unquiesce(drivers, sink);
                return Err(1);
            }
            self.with(|b| {
                if let Some(s) = b.slot_mut(h) {
                    s.suspended = true;
                }
            });
        }
        Ok(())
    }

    /// Bring back what [`quiesce`](Self::quiesce) took down, oldest bind
    /// first. Returns how many did not come back (each reported).
    fn unquiesce(&mut self, drivers: &mut dyn Drivers, sink: &mut dyn Sink) -> u32 {
        let (order, n) = self.with(|b| b.native_newest_first());
        let mut failed = 0;
        for &(h, _) in order[..n].iter().rev().flatten() {
            let Some((dev, Binding::Native(name), true)) =
                self.with(|b| b.get(h).map(|s| (s.dev, s.binding, s.suspended)))
            else {
                continue;
            };
            let answer = drivers.resume(name.as_str(), h, &dev);
            self.with(|b| {
                if let Some(s) = b.slot_mut(h) {
                    s.suspended = false;
                }
            });
            if let Err(err) = answer {
                sink.event(&Event::ResumeFailed { h, dev: &dev, driver: name.as_str(), err });
                failed += 1;
            }
        }
        failed
    }
}

impl Access for Bus {
    fn with<R>(&mut self, f: impl FnOnce(&mut Bus) -> R) -> R {
        f(self)
    }
}
