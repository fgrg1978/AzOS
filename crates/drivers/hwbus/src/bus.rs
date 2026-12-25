// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Device capabilities carry a slot index. Unbinding releases the driver and leaves the device in its slot.

use crate::device::{BusKind, Device, Name, PciId, WINDOWS};
use crate::pattern::Pattern;
#[cfg(feature = "foreign")]
use crate::policy::natural;
use crate::policy::{decide, Choice, Policy, Refusal, Row, Verdict};
use crate::record::Held;
#[cfg(feature = "foreign")]
use crate::tables::ForeignEntry;
use crate::tables::NativeEntry;

pub const MAX_DEVICES: usize = azos_limits::HWBUS_MAX_DEVICES;

const _: () = assert!(MAX_DEVICES >= 4 && MAX_DEVICES <= 1 << Handle::INDEX_BITS, "HWBUS_MAX_DEVICES out of range");

/// A device's name for capabilities: its slot and which of the slot's devices it is, never one an earlier device had. A number
/// with generation 0 names no device.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Handle(pub u32);

impl Handle {
    /// The low bits are the slot, the rest the generation: the layout of every capability resource that names a slot.
    pub const INDEX_BITS: u32 = 12;
    const GEN_MAX: u32 = u32::MAX >> Self::INDEX_BITS;

    const fn new(index: usize, generation: u32) -> Self {
        Handle(generation << Self::INDEX_BITS | index as u32)
    }
    pub const fn index(self) -> usize {
        (self.0 & ((1 << Self::INDEX_BITS) - 1)) as usize
    }
    const fn generation(self) -> u32 {
        self.0 >> Self::INDEX_BITS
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
    /// It left the bus while a program still had its registers mapped, or memory it may reach: nobody gets it, and its slot and
    /// its windows are no other device's until that ends.
    Leaving,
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

/// Processes that can hold the registers of one device at once (Kconfig `HWBUS_HOLDERS`).
pub const HOLDERS: usize = azos_limits::HWBUS_HOLDERS;

/// A process that holds registers of a device, and in how many maps. Process 0 is nobody.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Holder {
    tid: u32,
    maps: u32,
}

const NOBODY: Holder = Holder { tid: 0, maps: 0 };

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
    /// Who maps the registers or has the ports open. A map outlives policy changes and excludes native drivers, until its process ends.
    holders: [Holder; HOLDERS],
    /// Who holds a live DMA binding, and how many `claim_dma_window` bookings are open.
    dma: Option<u32>,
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
            State::Free | State::Detected | State::Probing | State::ProbeFailed | State::Leaving => false,
        }
    }

    /// Has `tid` its registers mapped, or its ports open?
    fn held_by(&self, tid: u32) -> bool {
        self.holders.iter().any(|x| x.maps != 0 && x.tid == tid)
    }

    /// Does nobody but `tid` hold its registers?
    fn regs_open_to(&self, tid: u32) -> bool {
        self.holders.iter().all(|x| x.maps == 0 || x.tid == tid)
    }

    /// Does nobody but `tid` hold its DMA?
    fn dma_open_to(&self, tid: u32) -> bool {
        self.dma.is_none_or(|t| t == tid)
    }

    /// Has a program anything of it?
    fn claimed(&self) -> bool {
        self.dma_claims != 0 || self.holders.iter().any(|x| x.maps != 0)
    }

    /// One more map of `tid`. `false`: [`HOLDERS`] other processes hold it.
    fn hold(&mut self, tid: u32) -> bool {
        let at = self.holders.iter().position(|x| x.maps != 0 && x.tid == tid).or_else(|| self.holders.iter().position(|x| x.maps == 0));
        let Some(x) = at.and_then(|i| self.holders.get_mut(i)) else { return false };
        *x = Holder { tid, maps: x.maps.saturating_add(1) };
        true
    }

    fn unhold(&mut self, tid: u32) {
        if let Some(x) = self.holders.iter_mut().find(|x| x.maps != 0 && x.tid == tid) {
            x.maps -= 1;
        }
    }

    /// A device that left goes when the last thing a program had of it is back.
    fn free_if_left(&mut self) {
        let done = !self.claimed();
        if self.state == State::Leaving && (done || cfg!(feature = "slot-reused-while-held-canary")) {
            self.state = State::Free;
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
    /// It is not on the bus any more. `held`: a program still has something of it ([`State::Leaving`]).
    Removed { h: Handle, dev: &'a Device, held: bool },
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
    /// A program maps, or may still map, a page its registers lie in: the map lasts as long as the program, whoever is behind it.
    /// Its registers have to be placed elsewhere, or not answer at all.
    Held,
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

/// Which registers of a device a map asks for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Part {
    /// [`Device::window`]: a BAR number, or an entry of `reg`.
    pub window: usize,
    /// Bytes into the window; a page boundary unless 0.
    pub offset: u64,
    /// Bytes, or 0 for all there are up to the window's end or the first page that holds interrupt messages.
    pub len: u64,
}

impl Part {
    /// All of window 0.
    pub const FIRST: Part = Part { window: 0, offset: 0, len: 0 };
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PartRefusal {
    /// The device, that window or a page of the part is not ring 3's, or there is no such window.
    NotRing3,
    /// The part does not lie in the window, or starts inside a page.
    BadPart,
    /// [`HOLDERS`] other processes hold the device.
    Crowded,
}

/// Ranges the kernel marks with [`Bus::protect`], after merging.
pub const PROTECTED_RANGES: usize = azos_limits::HWBUS_PROTECTED_RANGES;

/// Links between devices ([`Bus::link`], Kconfig `HWBUS_LINKS`).
pub const LINKS: usize = azos_limits::HWBUS_LINKS;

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
    /// `(consumer, supplier)`: what a device needs of another, by the firmware's description of the machine.
    links: [Option<(Handle, Handle)>; LINKS],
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
    holders: [NOBODY; HOLDERS],
    dma: None,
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
            links: [None; LINKS],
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
        self.iter().any(|(o, s)| o != h && (self.grouped)(&me.dev, &s.dev) && (!s.regs_open_to(tid) || !s.dma_open_to(tid)))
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
        if self.under_a_map(None, &dev) {
            return Err(AddError::Held);
        }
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
        s.holders = [NOBODY; HOLDERS];
        s.dma = None;
        s.dma_claims = 0;
        s.suspended = false;
        // Past the last one it starts again: whoever freed the slot took back every capability that names it.
        s.generation = if s.generation >= Handle::GEN_MAX { 1 } else { s.generation + 1 };
        Ok(Handle::new(i, s.generation))
    }

    /// Does a page of the registers of `dev` belong to a device, other than `except`, that a program has? Which of its windows the
    /// program maps is not known, so all of them count.
    fn under_a_map(&self, except: Option<Handle>, dev: &Device) -> bool {
        let shown = |(b, z): (u64, u64)| {
            let (lo, len) = self.pages_of(b, z);
            dev.windows().any(|(base, size)| overlaps(lo, len, base, size))
        };
        let over = |o: &Device| o.windows_cut || dev.windows_cut || o.windows().any(shown);
        !cfg!(feature = "add-under-map-canary") && self.iter().any(|(h, s)| Some(h) != except && s.claimed() && over(&s.dev))
    }

    /// `consumer` works only once `supplier` does (its clock, its reset, its rail, the bus it hangs from): a stage that binds both
    /// binds the supplier first, and a suspend takes the consumer down first. A handle of no device links nothing. `false`: no room, and their order is the slots'.
    pub fn link(&mut self, consumer: Handle, supplier: Handle) -> bool {
        let link = Some((consumer, supplier));
        if consumer == supplier || self.get(consumer).is_none() || self.get(supplier).is_none() || self.links.contains(&link) {
            return true;
        }
        let free = self.links.iter_mut().find(|l| l.is_none());
        free.map(|l| *l = link).is_some()
    }

    fn suppliers(&self, h: Handle) -> impl Iterator<Item = Handle> + '_ {
        self.links.iter().flatten().filter(move |(c, _)| *c == h).map(|&(_, s)| s)
    }

    /// Does `from` need `to`, straight or through others?
    fn needs(&self, from: Handle, to: Handle) -> bool {
        let mut seen = [false; MAX_DEVICES];
        seen[from.index()] = true;
        // Each round reaches one link further, and no path without a loop is longer than the table.
        for _ in 0..LINKS {
            let mut grew = false;
            for &(c, s) in self.links.iter().flatten() {
                if seen[c.index()] && !seen[s.index()] {
                    seen[s.index()] = true;
                    grew = true;
                }
            }
            if seen[to.index()] || !grew {
                break;
            }
        }
        seen[to.index()]
    }

    /// Must `h` wait for a supplier that is `coming` in this stage? In a loop of links the lowest slot goes first.
    fn waits(&self, h: Handle, coming: impl Fn(Handle, &Slot) -> bool) -> bool {
        self.suppliers(h).any(|s| {
            self.get(s).is_some_and(|slot| coming(s, slot)) && !(h.index() < s.index() && self.needs(s, h))
        })
    }

    /// Take `dev` as what is now known of the device in `h`: its BARs were placed after it was added. `false`, and nothing changes,
    /// for one a task has, or whose registers lie where [`AddError::Held`] refuses them.
    pub fn refresh(&mut self, h: Handle, dev: Device) -> bool {
        !self.under_a_map(Some(h), &dev) && self.slot_mut(h).filter(|s| !s.claimed()).map(|s| s.dev = dev).is_some()
    }

    /// The live slot `h` names, `None` for a free slot or a handle past the table.
    pub fn get(&self, h: Handle) -> Option<&Slot> {
        let s = self.slots.get(h.index())?;
        (s.state != State::Free && (s.generation == h.generation() || cfg!(feature = "handle-no-generation-canary"))).then_some(s)
    }

    /// The device in slot `i`, whichever it is now.
    pub fn at(&self, i: usize) -> Option<Handle> {
        let s = self.slots.get(i).filter(|s| s.state != State::Free)?;
        Some(Handle::new(i, s.generation))
    }

    /// Every live slot, in slot order.
    pub fn iter(&self) -> impl Iterator<Item = (Handle, &Slot)> {
        self.slots.iter().enumerate().filter(|(_, s)| s.state != State::Free)
            .map(|(i, s)| (Handle::new(i, s.generation), s))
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

    /// Whether ring 3 may be granted `h`: it has a window to map, or it is the ACPI firmware's, which may have only ports and a line.
    pub fn offered(&self, h: Handle) -> bool {
        self.user_window(h).is_some() || self.get(h).is_some_and(|s| s.dev.kind == BusKind::Acpi && s.dev.size == 0 && s.user_settled())
    }

    /// The ports of an ACPI firmware device, `(first, last)`: the kernel listed them for ring 3, though it keeps them from any other grant.
    pub fn firmware_ports(&self, h: Handle) -> Option<(u16, u16)> {
        let s = self.get(h).filter(|s| s.dev.kind == BusKind::Acpi && s.user_settled())?;
        s.dev.io_bars[0]
    }

    /// The first port of `first..=last` that is the ACPI firmware's.
    pub fn firmware_port_in(&self, first: u16, last: u16) -> Option<u16> {
        let blocks = self.iter().filter(|(_, s)| s.dev.kind == BusKind::Acpi).flat_map(|(_, s)| s.dev.io_bars.into_iter().flatten());
        blocks.filter(|&(f, l)| f <= last && first <= l).map(|(f, _)| f.max(first)).min()
    }

    /// Bytes of the window of `dev` before the first page that holds interrupt messages of any device: a page is shown whole, so
    /// the registers beside a message in one are not shown either. 0 when that is its first page.
    pub fn clear_window(&self, dev: &Device) -> u64 {
        self.clear_run(dev.base, dev.size)
    }

    fn clear_run(&self, base: u64, size: u64) -> u64 {
        if cfg!(feature = "window-messages-canary") {
            return size;
        }
        self.iter().map(|(_, s)| s.dev.clear_of_messages(base, size, self.page)).min().unwrap_or(size)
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

    /// The ranges of memory a window is kept clear of, `(base, bytes)`: all the machine has.
    pub fn memory(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.protected.iter().flatten().filter(|r| r.2 == WindowRefusal::Ram).map(|r| (r.0, r.1))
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

    /// Why the window of `h` is not ring 3's regardless of its life: the pages
    /// it is mapped in are, or overlap, a protected range, an interrupt
    /// controller, an IOMMU or a PCI host bridge, or hold another device's
    /// registers; its first page holds interrupt messages; or every window is
    /// refused.
    pub fn window_refusal(&self, h: Handle) -> Option<WindowRefusal> {
        let dev = &self.get(h)?.dev;
        let window = (dev.base, dev.size);
        self.refusal_of(h, window).or_else(|| (dev.size != 0 && self.clear_window(dev) == 0).then_some(WindowRefusal::Messages))
    }

    /// [`Self::window_refusal`] of one window of `h`, whatever messages it holds.
    fn refusal_of(&self, h: Handle, (base, size): (u64, u64)) -> Option<WindowRefusal> {
        let s = self.get(h)?;
        if size == 0 {
            return None;
        }
        if (self.unchecked && !cfg!(feature = "window-unchecked-canary")) || s.dev.windows_cut {
            return Some(WindowRefusal::Unchecked);
        }
        let (lo, len) = self.pages_of(base, size);
        // The one page of configuration space the kernel offers, to be read: the firmware map lists it as kept.
        let config = |why| s.dev.kind == BusKind::Acpi && s.dev.read_only && matches!(why, WindowRefusal::PciHost | WindowRefusal::OtherDevice);
        if let Some(&(_, _, why)) = self.frames.iter().flatten().find(|&&(b, z, why)| overlaps(lo, len, b, z) && !config(why)) {
            return Some(why);
        }
        let memory = s.dev.kind == BusKind::Dt || !cfg!(feature = "window-bus-canary");
        if memory && !cfg!(feature = "window-overlap-canary") {
            // The firmware's memory is what the kernel itself offers of it, cut clear of all that anyone uses: no device names it.
            let its_own = |why: WindowRefusal| config(why) || (s.dev.kind == BusKind::Acpi && !s.dev.read_only && why == WindowRefusal::Ram);
            if let Some(&(_, _, why)) = self.protected.iter().flatten().find(|&&(b, z, why)| overlaps(lo, len, b, z) && !its_own(why)) {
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
        if s.dev.kind == BusKind::Acpi {
            // From a map nobody checked: not a page of any device, whole or in part.
            return others().any(|o| windows(o).any(|(b, z)| overlaps(lo, len, b, z))).then_some(WindowRefusal::SharedPage);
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

    /// The registers `part` of `h` names, `(physical base, bytes)`: every byte of it ring 3's, or a refusal.
    fn user_part(&self, h: Handle, part: Part) -> Result<(u64, u64), PartRefusal> {
        let s = self.get(h).filter(|s| s.user_settled()).ok_or(PartRefusal::NotRing3)?;
        let (base, size) = s.dev.window(part.window).ok_or(PartRefusal::NotRing3)?;
        if self.refusal_of(h, (base, size)).is_some() {
            return Err(PartRefusal::NotRing3);
        }
        let from = base.checked_add(part.offset).filter(|_| part.offset < size).ok_or(PartRefusal::BadPart)?;
        let rest = size - part.offset;
        if part.len > rest || (part.offset != 0 && from % self.page != 0) {
            return Err(PartRefusal::BadPart);
        }
        let clear = self.clear_run(from, rest);
        if clear == 0 || part.len > clear {
            return Err(PartRefusal::NotRing3);
        }
        Ok((from, if part.len == 0 { clear } else { part.len }))
    }

    /// `(number, bytes)` of each window of `h` ring 3 may map now, as a map of the whole of it would answer.
    pub fn user_windows(&self, h: Handle) -> impl Iterator<Item = (usize, u64)> + '_ {
        (0..WINDOWS).filter_map(move |n| self.user_part(h, Part { window: n, ..Part::FIRST }).ok().map(|(_, bytes)| (n, bytes)))
    }

    /// Reserve every bus master with an I/O BAR overlapping `first..=last` against native binds, for task `tid`.
    /// If any device is ineligible (a kernel driver owns it, or another task holds it or a group peer), return its
    /// handle and reserve none.
    pub fn claim_user_ports(&mut self, first: u16, last: u16, tid: u32) -> Result<(), Handle> {
        let hit = |s: &Slot| s.dev.may_master_bus() && s.dev.io_bar_over(first, last);
        if let Some((h, _)) = self.iter().find(|(_, s)| hit(s) && !s.user_settled()) {
            return Err(h);
        }
        if let Some((h, _)) = self.iter().find(|&(h, s)| hit(s) && (!s.dma_open_to(tid) || self.group_held(h, tid))) {
            return Err(h);
        }
        if !cfg!(feature = "ports-claim-canary") {
            for i in 0..MAX_DEVICES {
                if self.slots[i].state == State::Free || !hit(&self.slots[i]) || self.slots[i].hold(tid) {
                    continue;
                }
                for s in self.slots[..i].iter_mut().filter(|s| s.state != State::Free && hit(s)) {
                    s.unhold(tid);
                }
                return Err(Handle::new(i, self.slots[i].generation));
            }
        }
        Ok(())
    }

    /// Give back the booking of [`claim_user_ports`](Self::claim_user_ports)
    /// for ports that `tid` did not open.
    pub fn unclaim_user_ports(&mut self, first: u16, last: u16, tid: u32) {
        for s in self.slots.iter_mut().filter(|s| s.state != State::Free && s.dev.may_master_bus() && s.dev.io_bar_over(first, last)) {
            s.unhold(tid);
            s.free_if_left();
        }
    }

    /// The process `tid` ended, and its address space with every register it mapped: its claims end too, before its number can be
    /// another process's. Memory a device may still reach keeps its booking ([`Self::unclaim_dma_window`] ends that).
    pub fn release_task(&mut self, tid: u32) {
        if cfg!(feature = "claims-outlive-canary") {
            return;
        }
        for s in self.slots.iter_mut().filter(|s| s.held_by(tid)) {
            for x in s.holders.iter_mut().filter(|x| x.tid == tid) {
                *x = NOBODY;
            }
            s.free_if_left();
        }
    }

    /// Does another device of the bus raise the line of `h`?
    pub fn line_shared(&self, h: Handle) -> bool {
        self.line_mates(h).next().is_some()
    }

    fn line_mates(&self, h: Handle) -> impl Iterator<Item = &Slot> {
        let line = self.get(h).map_or(0, |s| s.dev.irq);
        self.iter().filter(move |&(o, s)| o != h && line != 0 && s.dev.irq == line && s.state != State::Leaving).map(|(_, s)| s)
    }

    /// The device `h` leaves: does the binding `tid` has of its line end with it? Not while the line is another device's too, unless
    /// `tid` had this one and has none of those.
    pub fn line_ends_with(&self, h: Handle, tid: u32) -> bool {
        let has = |s: &Slot| s.held_by(tid) || s.dma == Some(tid);
        !self.line_shared(h) || (self.get(h).is_some_and(has) && !self.line_mates(h).any(has))
    }

    /// The device `h`, which no kernel driver has, is not there any more: its slot is free, or [`State::Leaving`] while a program
    /// has something of it (the answer).
    fn leave(&mut self, h: Handle) -> bool {
        for l in self.links.iter_mut().filter(|l| l.is_some_and(|(c, s)| c == h || s == h)) {
            *l = None;
        }
        let Some(s) = self.slot_mut(h) else { return false };
        s.binding = Binding::None;
        s.state = State::Leaving;
        s.free_if_left();
        s.state == State::Leaving
    }

    /// Give back one booking of [`claim_user_window_by`](Self::claim_user_window_by)
    /// by `tid` whose mapping failed.
    pub fn unclaim_user_window(&mut self, h: Handle, tid: u32) {
        if let Some(s) = self.slot_mut(h) {
            s.unhold(tid);
            s.free_if_left();
        }
    }

    /// Reserve the device against native binds for a map of `part` of its registers, and note `tid` as holding them. Undo it with
    /// [`Self::unclaim_user_window`] only if the mapping fails.
    pub fn claim_user_window_by(&mut self, h: Handle, tid: u32, part: Part) -> Result<(u64, u64), PartRefusal> {
        if self.get(h).is_some_and(|s| !s.dma_open_to(tid)) || self.group_held(h, tid) {
            return Err(PartRefusal::NotRing3);
        }
        let registers = self.user_part(h, part)?;
        let s = self.slot_mut(h).ok_or(PartRefusal::NotRing3)?;
        s.hold(tid).then_some(registers).ok_or(PartRefusal::Crowded)
    }

    /// [`Self::claim_user_window_by`] of the page that shows the configuration space of the PCI function `h`: its address. Only a
    /// function whose registers ring 3 may have shows it.
    pub fn claim_user_config(&mut self, h: Handle, tid: u32) -> Option<u64> {
        let dev = &self.get(h).filter(|s| s.dma_open_to(tid))?.dev;
        let page = dev.config.filter(|_| dev.kind == BusKind::Pci && self.user_window(h).is_some() && !self.group_held(h, tid))?;
        self.slot_mut(h)?.hold(tid).then_some(page)
    }

    /// The requester id of the PCI function `h`, for its driver `tid`: ring 3 has its registers mapped, and no other task its DMA
    /// or its isolation group.
    pub fn message_source(&self, h: Handle, tid: u32) -> Option<u16> {
        let s = self.get(h).filter(|s| s.dev.kind == BusKind::Pci && s.held_by(tid) && s.dma_open_to(tid))?;
        let PciId { bus, device, function, .. } = s.dev.pci;
        (self.user_window(h).is_some() && !self.group_held(h, tid))
            .then_some((bus as u16) << 8 | (device as u16) << 3 | function as u16)
    }

    /// Window `number` of `h` when it is where the device says and nobody else's, whatever messages it holds: the kernel may write
    /// them there.
    pub fn sound_window(&self, h: Handle, number: usize) -> Option<(u64, u64)> {
        let window = self.get(h)?.dev.window(number)?;
        self.refusal_of(h, window).is_none().then_some(window)
    }

    /// Book the window for a DMA binding of task `tid`. One task holds a device's DMA at a time: another
    /// task's booking is refused while the first is open, and so is a grouped device whose registers another task
    /// mapped, or whose group peer another task holds. Give it back with [`Self::unclaim_dma_window`].
    pub fn claim_dma_window(&mut self, h: Handle, tid: u32) -> Option<(u64, u64)> {
        let window = self.user_window(h)?;
        if self.group_held(h, tid) {
            return None;
        }
        let grouped = self.has_group_peer(h);
        let s = self.slot_mut(h)?;
        if !s.dma_open_to(tid) || (grouped && !s.regs_open_to(tid)) {
            return None;
        }
        s.dma = Some(tid);
        s.dma_claims = s.dma_claims.saturating_add(1);
        Some(window)
    }

    /// Give back one booking of [`Self::claim_dma_window`].
    pub fn unclaim_dma_window(&mut self, h: Handle) {
        if let Some(s) = self.slot_mut(h) {
            s.dma_claims = s.dma_claims.saturating_sub(1);
            if s.dma_claims == 0 {
                s.dma = None;
            }
            s.free_if_left();
        }
    }

    /// The task holding `h`'s DMA bookings, if one does.
    pub fn dma_owner(&self, h: Handle) -> Option<u32> {
        self.get(h)?.dma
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
            if !s.regs_open_to(tid) || !s.dma_open_to(tid) {
                return Err(PeerRefusal::OtherTask);
            }
            held |= s.dma_claims != 0;
        }
        Ok(held)
    }

    fn slot_mut(&mut self, h: Handle) -> Option<&mut Slot> {
        self.get(h)?;
        self.slots.get_mut(h.index())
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
        // A supplier that was bound again is newer than its consumers: it goes behind them. A loop of links ends with the rounds.
        let at = |out: &[Option<(Handle, u32)>], h| out.iter().flatten().position(|x| x.0 == h);
        for _ in 0..n {
            let mut moved = false;
            for &(c, s) in self.links.iter().flatten() {
                if let (Some(c), Some(s)) = (at(&out[..n], c), at(&out[..n], s)) {
                    if s < c {
                        out[s..=c].rotate_left(1);
                        moved = true;
                    }
                }
            }
            if !moved {
                break;
            }
        }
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
        if matches!(slot.state, State::Probing | State::Bound | State::Leaving) {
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
        if matches!(slot.state, State::Probing | State::Bound | State::Leaving) {
            return Plan::Skip;
        }
        let dev = slot.dev;
        let mapped = slot.claimed();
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
    /// In slot order, but a device follows the suppliers this stage binds too ([`Bus::link`]). One that a later stage binds, or
    /// that has no driver, holds nobody: a safety stage does not wait for the rest of the machine.
    fn bind_where(
        &mut self,
        rules: &Rules<'_>,
        drivers: &mut dyn Drivers,
        sink: &mut dyn Sink,
        accept: &dyn Fn(&Device, &Verdict<'_>) -> bool,
    ) {
        // Every round binds a device at least, or nobody waits.
        for _ in 0..MAX_DEVICES {
            let mut waiting = false;
            for i in 0..MAX_DEVICES {
                let Some(h) = self.with(|b| b.at(i)) else { continue };
                let plan = self.with(|b| {
                    let ours = |h: Handle, s: &Slot| {
                        let verdict = (s.state == State::Detected).then(|| b.decide_slot(h, &s.dev, rules))?;
                        accept(&s.dev, &verdict).then_some(verdict)
                    };
                    let Some(verdict) = b.get(h).and_then(|s| ours(h, s)) else { return Plan::Skip };
                    let coming = |h: Handle, s: &Slot| matches!(ours(h, s), Some(Verdict::Bind(_)));
                    if !cfg!(feature = "links-ignored-canary") && b.waits(h, coming) {
                        waiting = true;
                        return Plan::Skip;
                    }
                    b.plan_verdict(h, verdict)
                });
                run_plan(self, h, plan, drivers, sink);
            }
            if !waiting {
                break;
            }
        }
    }

    /// Apply the installed topology to devices already decided under the previous rules.
    /// Preserve unchanged bindings and respect drivers that refuse removal.
    fn reconcile(&mut self, rules: &Rules<'_>, drivers: &mut dyn Drivers, sink: &mut dyn Sink) {
        for i in 0..MAX_DEVICES {
            let Some(h) = self.with(|b| b.at(i)) else { continue };
            let act = self.with(|b| {
                let s = b.slots[i];
                // Later boot stages will bind detected devices under the rules then in force.
                if matches!(s.state, State::Free | State::Detected | State::Probing | State::Leaving) {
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
            let Some(h) = self.with(|b| b.at(i)) else { continue };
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

    /// The device `h` left the bus: its kernel driver lets go first, and `Err` when it will not, which keeps the device. The caller
    /// takes back the capabilities that name it before, and tells who holds it after.
    fn remove(&mut self, h: Handle, drivers: &mut dyn Drivers, sink: &mut dyn Sink) -> Result<(), UnbindError> {
        let Some((dev, state)) = self.with(|b| b.get(h).map(|s| (s.dev, s.state))) else { return Err(UnbindError::NotBound) };
        match state {
            State::Bound => self.unbind(h, drivers, sink)?,
            State::Probing => return Err(UnbindError::Refused),
            State::Leaving => return Ok(()),
            _ => {}
        }
        let held = self.with(|b| b.leave(h));
        sink.event(&Event::Removed { h, dev: &dev, held });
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
