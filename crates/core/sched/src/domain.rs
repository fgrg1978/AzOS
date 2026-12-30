// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A slot's generation moves on when it is taken again, so a stale key does not name the next domain. Before a slot's
//! generation wraps, every `Cap<Domain>` at that slot is revoked ([`SWEEP_HOOK`]), so a kept handle never names a later domain.
//! Nesting stops at [`WALK_MAX`]: the ancestor walk then sees every ancestor.
//! [`pledge_narrow`] only clears bits. Charge kernel memory before taking a spinlock: a durable refusal record can block. A discharge is two atomic subtracts and may run under any lock.

use core::sync::atomic::{fence, AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};

use azos_abi::invoke::{PLEDGE_ALL, PLEDGE_ALWAYS};
use azos_abi::syscall_nr::CASES;
use azos_common::slot_ref::{take_slot_gen, Layout, SlotGen, MIN_GEN_BITS};
use azos_decision::{Rule, Verdict};
pub use azos_mm::budget::KmemClass;
use azos_mm::budget::{Borrowed, KmemBudget, PageBudget};
use azos_sync::spinlock::SpinLock;

use crate::task::MAX_TASKS;

#[path = "cpu_share.rs"]
pub mod cpu_share;
#[path = "domain_cbs.rs"]
pub mod domain_cbs;

/// A task that got a slot always finds a domain: one domain slot per task slot.
pub const DOMAINS_MAX: usize = MAX_TASKS;

/// Slot index and generation packed by [`LAYOUT`]. `0` is no domain.
pub type Key = u32;

pub const NONE: Key = 0;

/// A live scratch buffer's charge stays with the Domain that acquired it.
pub struct BounceCharge(Key, u64);

impl BounceCharge {
    pub fn new(owner: Key, bytes: usize) -> Option<Self> {
        let bytes = bytes as u64;
        kmem_charge(owner, KmemClass::Bounce, bytes).then(|| Self(owner, bytes))
    }

    /// [`Self::new`] from a context that may hold a spinlock ([`kmem_charge_atomic`]).
    pub fn atomic(owner: Key, bytes: usize) -> Option<Self> {
        let bytes = bytes as u64;
        kmem_charge_atomic(owner, KmemClass::Bounce, bytes).then(|| Self(owner, bytes))
    }
}

impl Drop for BounceCharge {
    fn drop(&mut self) {
        kmem_discharge(self.0, KmemClass::Bounce, self.1);
    }
}

/// A buffer of a fixed kernel pool, on the ledger of the Domain that holds it and outside its limit ([`KmemBudget::lend`]).
pub struct PoolLoan(Key, u64);

impl PoolLoan {
    pub fn new(owner: Key, bytes: usize) -> Self {
        if let Some(d) = get(owner) {
            d.kmem.lend(KmemClass::Bounce, bytes as u64);
        }
        Self(owner, bytes as u64)
    }
}

impl Drop for PoolLoan {
    fn drop(&mut self) {
        if let Some(d) = get(self.0) {
            d.kmem.lend_end(KmemClass::Bounce, self.1);
        }
    }
}

/// The index takes the fewest bits that hold every slot; the generation takes the rest.
pub const LAYOUT: Layout = Layout::for_slots(DOMAINS_MAX);
const _: () = assert!(LAYOUT.gen_bits() >= MIN_GEN_BITS);

/// The generation of a free slot whose old handles are being revoked: no key carries it.
const SWEEPING: u32 = u32::MAX;
const _: () = assert!(LAYOUT.gen_max() < SWEEPING);

/// `mem = "locked"`. Refuses `SYS_FOREIGN_FORK` and the demand reservation.
pub const MEM_LOCKED: u8 = 1;

/// Slot 0 counts calls with no case. Slots `1..=CASES` are the cases.
pub const ENTRY_SLOTS: usize = CASES + 1;

/// A read that keeps meeting a fold gives up after this many tries and answers with the last pass: a folder descheduled mid-fold must not hang a fault report. Host tests wait for it.
const READ_TRIES: usize = if cfg!(test) { usize::MAX } else { 64 };

const ENTRY_LINES_LEN: usize = if azos_limits::DOMAIN_ENTRY_COUNTERS { MAX_TASKS } else { 0 };

/// The entries of the task that runs in one slot, on a line of their own. Only that task writes `count` (plain load and store, no read-modify-write), and `owner` is the Domain they are charged to; a fold ([`fold_line`]) moves them into it.
#[repr(C, align(64))]
struct EntryLine {
    owner: AtomicU32,
    count: [AtomicU32; ENTRY_SLOTS],
    /// Every entry of the task in this slot since it started: never folded, 0 for the slot's next task.
    calls: AtomicU64,
}

impl EntryLine {
    const fn new() -> Self {
        Self { owner: AtomicU32::new(NONE), count: [const { AtomicU32::new(0) }; ENTRY_SLOTS], calls: AtomicU64::new(0) }
    }
}

static ENTRY_LINES: [EntryLine; ENTRY_LINES_LEN] = [const { EntryLine::new() }; ENTRY_LINES_LEN];

pub const WALK_MAX: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub create_endpoints: bool,
    pub create_ports: bool,
    /// Largest MemObj in 4 KiB pages. 0 means no ceiling.
    pub memobj_max_pages: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Create {
    Endpoint,
    Port,
    /// Page count. A clone that does not state a size is passed as `u32::MAX`, so a ceiling refuses it.
    MemObj(u32),
}

/// Bit 8 of a `pledge` record's `action` word. The low byte is what the mask did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Door {
    Trap = 0,
    Ring = 1,
}

impl Door {
    pub const fn refused(self) -> u64 {
        (self as u64) << 8
    }
}

impl Create {
    /// Low byte: 1 endpoint, 2 port, 3 MemObj. Pages sit above that.
    pub const fn action(self) -> u64 {
        match self {
            Create::Endpoint => 1,
            Create::Port => 2,
            Create::MemObj(pages) => 3 | (pages as u64) << 8,
        }
    }
}

impl Limits {
    pub const NONE: Self = Self { create_endpoints: true, create_ports: true, memobj_max_pages: 0 };

    /// A ceiling of 0 means none, so the smaller nonzero ceiling holds.
    pub const fn narrow(self, o: Self) -> Self {
        let pages = match (self.memobj_max_pages, o.memobj_max_pages) {
            (0, b) => b,
            (a, 0) => a,
            (a, b) => if a < b { a } else { b },
        };
        Self {
            create_endpoints: self.create_endpoints && o.create_endpoints,
            create_ports: self.create_ports && o.create_ports,
            memobj_max_pages: pages,
        }
    }

    pub const fn refuses(self, what: Create) -> bool {
        match what {
            Create::Endpoint => !self.create_endpoints,
            Create::Port => !self.create_ports,
            Create::MemObj(pages) => self.memobj_max_pages != 0 && pages > self.memobj_max_pages,
        }
    }

    /// Bit 0: no endpoints. Bit 1: no ports. Bits 32..: the ceiling. Zero is [`Limits::NONE`].
    const fn pack(self) -> u64 {
        (!self.create_endpoints as u64) | (!self.create_ports as u64) << 1 | (self.memobj_max_pages as u64) << 32
    }

    const fn unpack(w: u64) -> Self {
        Self { create_endpoints: w & 1 == 0, create_ports: w & 2 == 0, memobj_max_pages: (w >> 32) as u32 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub policy: Key,
    /// 0 means the actor's own limits.
    pub depth: u8,
    pub action: u64,
}

/// `epoch` separates two incarnations of a wrapped port slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PressureBind {
    pub port: u32,
    pub epoch: u32,
    pub key: u64,
}

#[path = "domain_withdrawal.rs"]
mod orders;
#[path = "domain_line.rs"]
mod line;
pub use line::{beneath, beneath_at, Beneath, LINE_KEPT};
pub use orders::{close_out, keeps_table, left_loans, order_on, order_withdrawal, stop_reaches, withdrawal, Withdrawal};

struct Domain {
    gen: AtomicU32,
    live: AtomicU32,
    departing: AtomicU32,
    /// Stored pages still name the slot ([`leave_adopted`]): no Domain gets it yet.
    pays: AtomicBool,
    budget: PageBudget,
    kmem: KmemBudget,
    /// Memory of other Domains it uses.
    borrowed: Borrowed,
    parent: AtomicU32,
    /// The number of the share of memory objects this one counts in ([`objects_of`]).
    objects: AtomicU64,
    depth: AtomicU8,
    kids: AtomicU32,
    own: AtomicU64,
    down: AtomicU64,
    /// Limits of [`narrow`] and of ended ancestors ([`detach`]). [`set_policy`] does not clear it.
    floor: AtomicU64,
    /// What exited tasks and Domain changes folded in; the live tasks' lines hold the rest ([`entries`]).
    entries: [AtomicU64; ENTRY_SLOTS],
    /// A fold is `fold_begin` raised, the moves, then `fold_end` raised: equal and unchanged around a read means no fold overlapped it.
    fold_begin: AtomicU32,
    fold_end: AtomicU32,
    written: AtomicU64,
    /// Ticks of interrupt work done for its tasks' lines ([`add_irq_ticks`]).
    irq_ticks: AtomicU64,
    pledge: AtomicU32,
    refused: AtomicU32,
    receipts: AtomicU64,
    /// Three words move together. Leaf lock, never taken around another.
    pressure_port: SpinLock<Option<PressureBind>>,
    /// The Port of the one holder of the Domain's capability that is told its pressure (`PORT_SRC_PRESSURE` on a `Cap<Domain>`). A leaf lock like `pressure_port`.
    pressure_observer: SpinLock<Option<PressureBind>>,
    /// One-shot. A reused slot starts without one.
    login_grant: SpinLock<Option<LoginGrant>>,
    /// Any hart's switch path reads this.
    partition: AtomicU16,
    tp_noted: AtomicU16,
    flags: AtomicU32,
    /// The CPU share it runs in, [`cpu_share`] slot plus one. 0: none.
    share: AtomicU8,
    /// 0 means no page cap. An exec's own limit is held to it.
    page_cap: AtomicU32,
    /// The generation that last ended here and its exit code ([`end_word`]), one word so neither is read without the other. The
    /// slot's next Domain does not clear it: a binder of the one that ended still reads its own end.
    end: AtomicU64,
    mem_policy: AtomicU8,
    /// Times the slot's generation wrapped: the high half of [`label`].
    wraps: AtomicU32,
    /// User root warrant id. 0 is the system.
    owner_root: AtomicU64,
    /// The order it ends under, named by the Domain that got it ([`withdrawal`]). Kept until the slot is taken again, as the two below.
    order: AtomicU32,
    /// Its table is closed.
    closed: AtomicBool,
    loans_left: AtomicBool,
    /// Written at exec while other members may read it, so a reader never sees half of it.
    measurement: SpinLock<[u8; 32]>,
}

impl Domain {
    /// The address spaces are gone, their page tables with them. `keep` pages, and the other classes of kernel memory, belong to the
    /// Domain's objects: their own release gives them back.
    fn start_over(&self, keep: u32) {
        self.budget.reset_keeping(keep);
        self.kmem.discharge_all(KmemClass::PageTable);
    }

    const fn new() -> Self {
        Self {
            gen: AtomicU32::new(0),
            live: AtomicU32::new(0),
            departing: AtomicU32::new(0),
            pays: AtomicBool::new(false),
            budget: PageBudget::new(),
            kmem: KmemBudget::new(),
            borrowed: Borrowed::new(),
            parent: AtomicU32::new(NONE),
            objects: AtomicU64::new(0),
            depth: AtomicU8::new(0),
            kids: AtomicU32::new(0),
            own: AtomicU64::new(0),
            down: AtomicU64::new(0),
            floor: AtomicU64::new(0),
            entries: [const { AtomicU64::new(0) }; ENTRY_SLOTS],
            fold_begin: AtomicU32::new(0),
            fold_end: AtomicU32::new(0),
            written: AtomicU64::new(0),
            irq_ticks: AtomicU64::new(0),
            pledge: AtomicU32::new(PLEDGE_ALL),
            refused: AtomicU32::new(0),
            receipts: AtomicU64::new(0),
            pressure_port: SpinLock::new(None),
            pressure_observer: SpinLock::new(None),
            login_grant: SpinLock::new(None),
            partition: AtomicU16::new(0),
            tp_noted: AtomicU16::new(0),
            flags: AtomicU32::new(0),
            share: AtomicU8::new(0),
            page_cap: AtomicU32::new(0),
            end: AtomicU64::new(0),
            mem_policy: AtomicU8::new(0),
            wraps: AtomicU32::new(0),
            owner_root: AtomicU64::new(0),
            order: AtomicU32::new(NONE),
            closed: AtomicBool::new(false),
            loans_left: AtomicBool::new(false),
            measurement: SpinLock::new([0; 32]),
        }
    }

    /// `pages` held to the page limit a parent narrowed this Domain to: the
    /// smaller of the two, and the cap itself for "no limit" (0).
    fn capped(&self, pages: u32) -> u32 {
        match self.page_cap.load(Ordering::Relaxed) {
            0 => pages,
            cap if pages == 0 || pages > cap => cap,
            _ => pages,
        }
    }

    /// [`capped`](Self::capped) for a ceiling, where 0 is "never grows" and
    /// stays so: a cap never lets a row that declared none grow.
    fn capped_ceiling(&self, ceiling: u32) -> u32 {
        if ceiling == 0 { 0 } else { self.capped(ceiling) }
    }

    /// What this Domain's subtree is bound by: its `subtree` row and its floor.
    fn reach(&self) -> Limits {
        Limits::unpack(self.down.load(Ordering::Acquire)).narrow(Limits::unpack(self.floor.load(Ordering::Acquire)))
    }
}

static DOMAINS: [Domain; DOMAINS_MAX] = [const { Domain::new() }; DOMAINS_MAX];

/// Bytes written for the kernel itself, or for a Domain that had ended when
/// the device completed the write, plus what the Domains that ended had
/// written when their slots were taken again ([`create_child`]). With the
/// slots' own counters it makes the device total ([`written_totals`]).
static WRITTEN_UNOWNED: AtomicU64 = AtomicU64::new(0);

/// Wakes of the tasks of each Domain, by table slot ([`count_wake`]): a table of
/// their own, a power of two long, so the hand-off's count is a mask, an address
/// and an atomic add. Reset when the slot is taken again ([`create_child`]).
const WAKES_LEN: usize = DOMAINS_MAX.next_power_of_two();
const _: () = assert!(WAKES_LEN - 1 == LAYOUT.idx_mask() as usize);
static WAKES: [AtomicU64; WAKES_LEN] = [const { AtomicU64::new(0) }; WAKES_LEN];

/// Kernel wakes, plus the counters of domains whose slots were reused.
static WAKES_UNOWNED: AtomicU64 = AtomicU64::new(0);
static WAKES_ENDED: AtomicU64 = AtomicU64::new(0);

static LIFECYCLE: SpinLock<()> = SpinLock::new(());

/// Stored and reported. Nothing in the kernel branches on it yet.
const FLAG_SECURITY_BOUNDARY: u32 = 1;
/// A relationship already minted a handle. [`claim_handle`] will not mint another.
const FLAG_HANDLE_MINTED: u32 = 2;
const FLAG_ISOLATED: u32 = 4;
const FLAG_TIME_PROTECT: u32 = 8;
const FLAG_EXPORT_DECISIONS: u32 = 16;
/// The share is this Domain's own, not its parent's.
const FLAG_OWN_SHARE: u32 = 32;
const FLAG_NO_DUMP: u32 = 64;
const FLAG_SEES_ORIGIN: u32 = 128;
/// It runs in the session of a person whose credential was typed at the console ([`begin_login`]).
const FLAG_CONSOLE_LOGIN: u32 = 1 << 16;
const TRUST_SHIFT: u32 = 8;
const TRUST_MASK: u32 = 0xFF << TRUST_SHIFT;
/// The label of no Domain. No set label equals it.
pub const TRUST_NONE: u8 = u8::MAX;

#[inline(always)]
pub const fn index(key: Key) -> usize {
    LAYOUT.idx(key) as usize
}

#[inline(always)]
const fn gen_of(key: Key) -> u32 {
    LAYOUT.gen(key)
}

fn key_of(slot: usize, d: &Domain) -> Key {
    LAYOUT.pack(slot as u32, d.gen.load(Ordering::Acquire))
}

#[inline(always)]
fn get(key: Key) -> Option<&'static Domain> {
    get_in(key, || {})
}

/// The member count before the generation: the other way round, a slot taken again between the two loads answers for its next
/// Domain through the ended one's key. `window` runs between them (host tests).
#[inline(always)]
fn get_in(key: Key, window: impl FnOnce()) -> Option<&'static Domain> {
    let d = DOMAINS.get(index(key))?;
    let live = d.live.load(Ordering::Acquire) != 0;
    window();
    (live && key != NONE && d.gen.load(Ordering::Acquire) == gen_of(key)).then_some(d)
}

pub fn root_of(key: Key) -> Key {
    let mut k = key;
    for _ in 0..=WALK_MAX {
        let Some(d) = get(k) else { return NONE };
        let p = d.parent.load(Ordering::Acquire);
        if p == NONE {
            return k;
        }
        k = p;
    }
    k
}

/// Where the number of the boot starts in a launch id, above the key and the wraps of its slot.
const BOOT_SHIFT: u32 = 40;
/// Times a slot's generation may start again: more would not fit the id, and the slot is then used no more.
const WRAPS_MAX: u32 = (1 << (BOOT_SHIFT - 32)) - 1;
static BOOT: AtomicU32 = AtomicU32::new(0);

/// Tell the launches of this boot from those of every other: 24 bits of the count of boots the device keeps, or drawn when it keeps
/// none. Boot, once, before the first user task.
pub fn set_boot(number: u32) {
    BOOT.store(number, Ordering::Release);
}

/// The launch id of the Domain `key`: the one number that says whose work something is, in a record, in a message's `origin` and to
/// ring 3 (`VTP_DOMAIN_LABEL`, `DOMAIN_LABEL`). Opaque, compared for equality only; no call takes it and it grants nothing. Never
/// given to another Domain, nor in a later boot while the device keeps its count ([`set_boot`]). It is the same after the Domain
/// ended. 0 for [`NONE`]. The key must be one a held handle or a live task names: the wrap sweeps those first.
///
/// Its low half is the key, the 8 bits above count the wraps of the slot, and the boot has the rest.
pub fn launch_id(key: Key) -> u64 {
    match DOMAINS.get(index(key)) {
        Some(d) if key != NONE => {
            u64::from(BOOT.load(Ordering::Acquire)) << BOOT_SHIFT | u64::from(d.wraps.load(Ordering::Acquire)) << 32 | u64::from(key)
        }
        _ => 0,
    }
}

/// [`launch_id`] of a key that nothing holds, as a record's subject: 0 once its slot was taken again, when the wraps may already be those
/// of a later Domain with the same key.
pub fn recorded_launch(key: Key) -> u64 {
    // The wraps first: they move before the slot has a generation again.
    let id = launch_id(key);
    if DOMAINS.get(index(key)).is_some_and(|d| d.gen.load(Ordering::Acquire) == gen_of(key)) { id } else { 0 }
}

/// `None` when every slot is in use. CPU pressure keeps what the slot's former Domain left: `scheduler::new_domain` clears it.
pub fn create() -> Option<Key> {
    create_child(NONE)
}

azos_common::ro_hook! {
    /// Revokes every `Cap<Domain>` at a slot, in every table. Set once at boot; called with no lock of this module held.
    pub static SWEEP_HOOK: fn(u32);
}

/// Register the [`SWEEP_HOOK`]. Call once, during boot.
pub fn set_sweep_hook(f: fn(u32)) {
    SWEEP_HOOK.set(f);
}

/// `None` when every slot is in use, `parent` is dead, or `parent` is already [`WALK_MAX`] deep.
/// With no [`SWEEP_HOOK`] a wrapping slot is retired, never reused unswept, and so is one that wrapped [`WRAPS_MAX`] times.
pub fn create_child(parent: Key) -> Option<Key> {
    create_child_with(parent, |_| {})
}

/// [`create_child`]. `fresh` clears what another table keeps for the slot: it runs under this module's lock, before anyone can find the
/// new Domain there, and must not come back here.
pub fn create_child_with(parent: Key, fresh: impl Fn(usize)) -> Option<Key> {
    loop {
        let slot = match take_slot(parent, &fresh)? {
            Ok(key) => return Some(key),
            Err(slot) => slot,
        };
        let Some(sweep) = SWEEP_HOOK.get() else { continue };
        if !cfg!(feature = "domain-wrap-no-sweep-canary") {
            sweep(slot as u32);
        }
        line::forget(slot);
        let _g = LIFECYCLE.lock();
        if DOMAINS[slot].wraps.load(Ordering::Relaxed) >= WRAPS_MAX {
            continue;
        }
        DOMAINS[slot].wraps.fetch_add(1, Ordering::Release);
        // The generations start over: an end kept from before the wrap would be a live Domain's.
        DOMAINS[slot].end.store(0, Ordering::Relaxed);
        DOMAINS[slot].gen.store(0, Ordering::Relaxed);
    }
}

/// `Err(slot)`: the first free slot's generation would wrap; it is marked [`SWEEPING`] for the caller to sweep.
fn take_slot(parent: Key, fresh: &impl Fn(usize)) -> Option<Result<Key, usize>> {
    let _g = LIFECYCLE.lock();
    let p = get(parent);
    if parent != NONE && p.is_none() && !cfg!(feature = "domain-orphan-root-canary") {
        return None;
    }
    let depth = p.map_or(0, |p| p.depth.load(Ordering::Relaxed) + 1);
    if usize::from(depth) > WALK_MAX && !cfg!(feature = "domain-nest-past-walk-canary") {
        return None;
    }
    // The place of one whose order somebody may still ask about is the last to go.
    let asked = |&(i, d): &(usize, &Domain)| orders::was_ordered(key_of(i, d), d);
    let all = || DOMAINS.iter().enumerate();
    for (i, d) in all().filter(|e| !asked(e)).chain(all().filter(asked)) {
        let old = d.gen.load(Ordering::Relaxed);
        if d.live.load(Ordering::Relaxed) != 0 || old == SWEEPING || d.pays.load(Ordering::Acquire) {
            continue;
        }
        let gen = match take_slot_gen(old + 1, LAYOUT) {
            SlotGen::Gen(g) => g,
            SlotGen::Wrap => {
                d.gen.store(SWEEPING, Ordering::Relaxed);
                return Some(Err(i));
            }
        };
        // No key names the slot while it is filled ([`objects_of`]).
        d.gen.store(SWEEPING, Ordering::Relaxed);
        fence(Ordering::Release);
        d.mem_policy.store(0, Ordering::Relaxed);
        // Only login writes a non-zero root.
        d.owner_root.store(p.map_or(0, |p| p.owner_root.load(Ordering::Relaxed)), Ordering::Relaxed);
        *d.measurement.lock() = [0; 32];
        d.budget.reset();
        d.budget.set_limit(0);
        d.kmem.reset();
        d.borrowed.reset();
        d.kids.store(0, Ordering::Relaxed);
        d.own.store(0, Ordering::Relaxed);
        // Release, and the parent below: a walk that still looks here for the Domain that ended then sees that it did, and what it
        // left in its children's floors.
        d.down.store(0, Ordering::Release);
        d.floor.store(0, Ordering::Release);
        for e in &d.entries {
            e.store(0, Ordering::Relaxed);
        }
        // The previous occupant's bytes stay in the machine total.
        WRITTEN_UNOWNED.fetch_add(d.written.swap(0, Ordering::Relaxed), Ordering::Relaxed);
        d.irq_ticks.store(0, Ordering::Relaxed);
        WAKES_ENDED.fetch_add(WAKES[i].swap(0, Ordering::Relaxed), Ordering::Relaxed);
        d.pledge.store(p.map_or(PLEDGE_ALL, |p| p.pledge.load(Ordering::Acquire)), Ordering::Relaxed);
        d.refused.store(0, Ordering::Relaxed);
        d.receipts.store(0, Ordering::Relaxed);
        d.partition.store(p.map_or(0, |p| p.partition.load(Ordering::Relaxed)), Ordering::Relaxed);
        *d.pressure_port.lock() = None;
        *d.pressure_observer.lock() = None;
        *d.login_grant.lock() = None;
        let kept = if cfg!(feature = "tp-group-not-inherited-canary") { FLAG_ISOLATED } else { FLAG_ISOLATED | FLAG_TIME_PROTECT } | TRUST_MASK | FLAG_NO_DUMP | FLAG_CONSOLE_LOGIN;
        d.flags.store(p.map_or(0, |p| p.flags.load(Ordering::Relaxed) & kept), Ordering::Relaxed);
        d.tp_noted.store(0, Ordering::Relaxed);
        inherit_share(d, p);
        // Each child gets the cap itself, not a share of it. Canary `narrow-cap-not-inherited-canary`: a child starts without it.
        let cap = if cfg!(feature = "narrow-cap-not-inherited-canary") {
            0
        } else {
            p.map_or(0, |p| p.page_cap.load(Ordering::Relaxed))
        };
        d.page_cap.store(cap, Ordering::Relaxed);
        // Release: a reader that sees it sees the generation above gone.
        d.objects.store(new_share(), Ordering::Release);
        d.departing.store(0, Ordering::Relaxed);
        d.order.store(p.map_or(NONE, |p| p.order.load(Ordering::Relaxed)), Ordering::Release);
        d.closed.store(false, Ordering::Relaxed);
        d.loans_left.store(false, Ordering::Release);
        d.parent.store(if p.is_some() { parent } else { NONE }, Ordering::Release);
        d.depth.store(depth, Ordering::Relaxed);
        let gone = line::start(i, gen, if p.is_some() { parent } else { NONE });
        if let Some(p) = p {
            p.kids.fetch_add(1, Ordering::Relaxed);
        }
        fresh(i);
        d.gen.store(gen, Ordering::Release);
        d.live.store(1, Ordering::Release);
        line::born(i, gone);
        return Some(Ok(LAYOUT.pack(i as u32, gen)));
    }
    None
}

/// Test aid: the free `slot` was last taken under generation `gen`. False when the slot is in use.
#[cfg(any(test, feature = "ktest"))]
pub fn seed_gen(slot: usize, gen: u32) -> bool {
    let _g = LIFECYCLE.lock();
    let d = &DOMAINS[slot];
    let free = d.live.load(Ordering::Relaxed) == 0;
    if free {
        // A kept end of a generation still to come would be a live Domain's.
        if (d.end.load(Ordering::Relaxed) >> 32) as u32 > gen {
            d.end.store(0, Ordering::Relaxed);
        }
        d.gen.store(gen, Ordering::Relaxed);
    }
    free
}

/// Test aid: the free `slot` wrapped `wraps` times. False when the slot is in use.
#[cfg(any(test, feature = "ktest"))]
pub fn seed_wraps(slot: usize, wraps: u32) -> bool {
    let _g = LIFECYCLE.lock();
    DOMAINS[slot].wraps.store(wraps, Ordering::Relaxed);
    DOMAINS[slot].live.load(Ordering::Relaxed) == 0
}

/// False when the key is dead, or every member is already exiting.
pub fn join(key: Key) -> bool {
    let _g = LIFECYCLE.lock();
    count_in(key).is_some()
}

/// [`join`] under [`LIFECYCLE`].
fn count_in(key: Key) -> Option<&'static Domain> {
    let d = get(key).filter(|d| d.departing.load(Ordering::Relaxed) < d.live.load(Ordering::Relaxed))?;
    d.live.fetch_add(1, Ordering::AcqRel);
    Some(d)
}

/// A [`join`] that may still be refused: the Domain lives on, and an exit meanwhile is told what it would be told without this one. A
/// member told that another remains leaves everything to it, and a join given up would take nothing down. [`stay`] makes it a join,
/// [`leave_departed`] gives it up.
///
/// Mutant `visitor-counts-as-member`.
pub fn visit(key: Key) -> bool {
    let _g = LIFECYCLE.lock();
    let Some(d) = count_in(key) else { return false };
    d.departing.fetch_add(1, Ordering::Relaxed);
    true
}

/// The visitor of `key` ([`visit`]) is a member from here on. `false`, and it still visits: every member is exiting, and the last was
/// told so.
///
/// Mutant `visitor-stays-alone`.
pub fn stay(key: Key) -> bool {
    let _g = LIFECYCLE.lock();
    let Some(d) = get(key) else { return false };
    let out = d.departing.load(Ordering::Relaxed);
    if out >= d.live.load(Ordering::Relaxed) {
        return false;
    }
    d.departing.store(out - 1, Ordering::Relaxed);
    true
}

/// True when this was the last member and the domain is now free.
pub fn leave(key: Key) -> bool {
    leave_as(key, false)
}

pub fn leave_departed(key: Key) -> bool {
    leave_as(key, true)
}

fn leave_as(key: Key, departed: bool) -> bool {
    let _g = LIFECYCLE.lock();
    match get(key) {
        Some(d) => {
            if departed {
                let n = d.departing.load(Ordering::Relaxed);
                d.departing.store(n.saturating_sub(1), Ordering::Relaxed);
            }
            if d.live.load(Ordering::Relaxed) == 1 {
                // Before the Domain is marked free, so a walk never sees a
                // child whose limits are not yet its own.
                detach(key, d);
                d.budget.release_growth();
            }
            let last = d.live.fetch_sub(1, Ordering::AcqRel) == 1;
            if last {
                drop_share(d);
            }
            last
        }
        None => false,
    }
}

/// The last member of `d` (named `key`) is going: its children become its
/// parent's, carrying the limits of its subtree, and it stops being a child.
/// Under [`LIFECYCLE`].
fn detach(key: Key, d: &Domain) {
    let up = d.parent.load(Ordering::Relaxed);
    let kids = d.kids.load(Ordering::Relaxed);
    if kids != 0 {
        let reach = d.reach();
        let top = d.depth.load(Ordering::Relaxed);
        for c in DOMAINS.iter() {
            if c.live.load(Ordering::Relaxed) != 0 && c.depth.load(Ordering::Relaxed) > top && descends(c, key) {
                c.depth.fetch_sub(1, Ordering::Relaxed);
            }
        }
        narrow_children(key, reach);
        for c in children(key) {
            c.parent.store(up, Ordering::Release);
        }
    }
    if let Some(u) = get(up) {
        // One less child (this one), `kids` more.
        u.kids.fetch_add(kids, Ordering::Relaxed);
        u.kids.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Under [`LIFECYCLE`].
fn children(key: Key) -> impl Iterator<Item = &'static Domain> {
    DOMAINS.iter().filter(move |c| c.live.load(Ordering::Relaxed) != 0 && c.parent.load(Ordering::Relaxed) == key)
}

/// Under [`LIFECYCLE`]: `limits` go into the floor of every child of `key`.
fn narrow_children(key: Key, limits: Limits) {
    for c in children(key) {
        let floor = Limits::unpack(c.floor.load(Ordering::Relaxed)).narrow(limits);
        c.floor.store(floor.pack(), Ordering::Release);
    }
}

/// Under [`LIFECYCLE`]: `d` runs in the share of `parent`, or in none.
fn inherit_share(d: &Domain, parent: Option<&Domain>) {
    let share = parent.map_or(0, |p| p.share.load(Ordering::Relaxed));
    if share != 0 {
        cpu_share::hold(usize::from(share) - 1);
    }
    d.share.store(share, Ordering::Release);
}

/// Under [`LIFECYCLE`].
fn drop_share(d: &Domain) {
    let share = d.share.swap(0, Ordering::AcqRel);
    if share != 0 {
        cpu_share::release(usize::from(share) - 1);
    }
}

/// `cpu_weight` of the row the Domain runs: against the other Domains and tasks of each CPU, [`cpu_share::DEFAULT_WEIGHT`] is one task of
/// the default priority, however many tasks the Domain has. Its children that declare none run in the same share. 0: the row declares
/// none, and the Domain keeps its parent's. `false`: every slot is held, and nothing changed.
pub fn set_cpu_weight(key: Key, weight: u32) -> bool {
    let _g = LIFECYCLE.lock();
    let Some(d) = get(key) else { return false };
    let own = d.flags.load(Ordering::Relaxed) & FLAG_OWN_SHARE != 0;
    if weight == 0 {
        if own {
            d.flags.fetch_and(!FLAG_OWN_SHARE, Ordering::Relaxed);
            drop_share(d);
            inherit_share(d, get(d.parent.load(Ordering::Relaxed)));
        }
        return true;
    }
    if own {
        cpu_share::set_weight(usize::from(d.share.load(Ordering::Relaxed)) - 1, weight);
        return true;
    }
    let Some(slot) = cpu_share::take(weight) else { return false };
    drop_share(d);
    d.share.store(slot as u8 + 1, Ordering::Release);
    d.flags.fetch_or(FLAG_OWN_SHARE, Ordering::Relaxed);
    true
}

/// `cpu_max_us` and `cpu_period_us` of the row: the fair tasks of the Domain, and of those beneath it in the same share, run for at most
/// `max_us` in each `period_us`, over all CPUs. 0: no ceiling. Only a Domain with a share of its own has one ([`set_cpu_weight`]).
pub fn set_cpu_max(key: Key, max_us: u32, period_us: u32) -> bool {
    let _g = LIFECYCLE.lock();
    let Some(d) = get(key) else { return false };
    if d.flags.load(Ordering::Relaxed) & FLAG_OWN_SHARE == 0 {
        return max_us == 0;
    }
    cpu_share::set_max(usize::from(d.share.load(Ordering::Relaxed)) - 1, max_us, period_us);
    true
}

/// The CPU share of a Domain whose image is replaced in place by one of a row with this `weight` and ceiling (0: not declared). It
/// never gets more CPU than the image before it had: it stays in the share it runs in, whose weight and ceiling only go down when the
/// share is its own. For a ceiling below that of a share it inherited, it leaves for one of its own. `false`: every slot is held, and
/// nothing changed.
pub fn narrow_share(key: Key, weight: u32, max_us: u32, period_us: u32) -> bool {
    let _g = LIFECYCLE.lock();
    let Some(d) = get(key) else { return false };
    let held = match d.share.load(Ordering::Relaxed) {
        0 => None,
        s => Some(usize::from(s) - 1),
    };
    let had = held.map_or(cpu_share::DEFAULT_WEIGHT, cpu_share::weight_of);
    let weight = if weight == 0 { had } else { weight.min(had) };
    let lower = cpu_share::is_lower(held, max_us, period_us);
    let slot = match held.filter(|_| d.flags.load(Ordering::Relaxed) & FLAG_OWN_SHARE != 0) {
        Some(own) => {
            cpu_share::set_weight(own, weight);
            own
        }
        None if lower || (held.is_none() && weight < had) => {
            let Some(slot) = cpu_share::take(weight) else { return false };
            drop_share(d);
            d.share.store(slot as u8 + 1, Ordering::Release);
            d.flags.fetch_or(FLAG_OWN_SHARE, Ordering::Relaxed);
            slot
        }
        None => return true,
    };
    if lower {
        cpu_share::set_max(slot, max_us, period_us);
    }
    true
}

/// Does `key` run under a CPU ceiling?
#[inline]
pub fn cpu_capped(key: Key) -> bool {
    cpu_share::any_capped() && share_of(key).is_some_and(|s| cpu_share::pool(s).capped())
}

/// The [`cpu_share`] slot the tasks of `key` run in. A live task's Domain is live, so the key's generation is not looked at.
#[inline(always)]
pub fn share_of(key: Key) -> Option<usize> {
    if cpu_share::SLOTS == 0 || key == NONE {
        return None;
    }
    match DOMAINS.get(index(key)).map_or(0, |d| d.share.load(Ordering::Acquire)) {
        0 => None,
        s => Some(usize::from(s) - 1),
    }
}

fn descends(c: &Domain, key: Key) -> bool {
    let mut up = c.parent.load(Ordering::Relaxed);
    for _ in 0..WALK_MAX {
        if up == key {
            return true;
        }
        let Some(a) = get(up) else { return false };
        up = a.parent.load(Ordering::Relaxed);
    }
    false
}

azos_common::ro_hook! {
    /// The Domain `key` is ending with exit code `code`: its last member is
    /// exiting ([`end_member`]). Set once at boot by `azos_ipc` (Kconfig
    /// `DOMAIN_DEATH_NOTICE`), which tells the ports bound to the Domain. Called
    /// in the exiting member's own context, with no lock of this module held;
    /// unset, nobody is told.
    pub static DEATH_HOOK: fn(Key, i32);
}

/// Register the [`DEATH_HOOK`]. Call once, during boot.
pub fn set_death_hook(f: fn(Key, i32)) {
    DEATH_HOOK.set(f);
}

/// A member of the Domain `key` names begins its exit, before anything of it
/// is released: it is counted out, and the answer is whether every member now
/// is. Taken under [`LIFECYCLE`] with the count, so of members exiting at once
/// on several harts exactly one is told it is the last, and whatever goes with
/// the last member (the capability table, the MemObj references, the death
/// notice) goes once. Its [`leave`] says it departed. A key that names no live
/// Domain answers `true`: nobody shares it.
///
/// Canary `domain-last-member-snapshot-canary`: the answer is the member count
/// as read (`live == 1`), so two members exiting together are both told
/// another remains.
pub fn depart(key: Key) -> bool {
    let _g = LIFECYCLE.lock();
    count_out(key)
}

/// [`depart`] under [`LIFECYCLE`].
fn count_out(key: Key) -> bool {
    let Some(d) = get(key) else { return true };
    let live = d.live.load(Ordering::Relaxed);
    let out = d.departing.load(Ordering::Relaxed) + 1;
    d.departing.store(out, Ordering::Relaxed);
    if cfg!(feature = "domain-last-member-snapshot-canary") {
        return live == 1;
    }
    out >= live
}

/// [`depart`] for the exit of a task that a live update may be moving; `now` reads the task's Domain. A move that began first
/// ([`close_alone`]) is waited for, so the answer is of the Domain the task ends in: told it was the last of the one it left, it
/// would take the capability table of the other with it.
///
/// Mutant `exit-departs-moving`.
pub fn depart_from(now: impl Fn() -> Key) -> bool {
    loop {
        {
            let _g = LIFECYCLE.lock();
            let key = now();
            // The caller has not departed: all have only while the Domain is closed.
            if get(key).is_none_or(|d| d.departing.load(Ordering::Relaxed) < d.live.load(Ordering::Relaxed)) {
                return count_out(key);
            }
        }
        core::hint::spin_loop();
    }
}

/// What [`depart_once`] keeps: not departed, others remained, it was the last.
pub const DEPART_NONE: u8 = 0;
pub const DEPART_SHARED: u8 = 1;
pub const DEPART_LAST: u8 = 2;

/// The one departure of an exiting task, its answer kept in `told`. A kernel task that panics in its exit hook exits again: counted
/// out twice, it would pass for another member, or wait in [`depart_from`] for a move nobody makes.
///
/// Mutant `second-exit-departs-again`.
pub fn depart_once(told: &AtomicU8, depart: impl FnOnce() -> bool) -> bool {
    let before = told.load(Ordering::Relaxed);
    if before != DEPART_NONE {
        return before == DEPART_LAST;
    }
    let last = depart();
    told.store(if last { DEPART_LAST } else { DEPART_SHARED }, Ordering::Release);
    last
}

/// The one member of the Domain `key` is about to join another: it is counted out here, and until [`leave_adopted`] or [`reopen`]
/// nobody joins this one ([`join`]) and its member's exit waits ([`depart_from`]). `false`, and nothing changed: the Domain has
/// another member, or its one is exiting.
///
/// Mutants `exiting-successor-moved`, `left-domain-joinable`.
pub fn close_alone(key: Key) -> bool {
    let _g = LIFECYCLE.lock();
    let Some(d) = get(key) else { return false };
    if d.live.load(Ordering::Relaxed) != 1 || d.departing.load(Ordering::Relaxed) != 0 {
        return false;
    }
    d.departing.store(1, Ordering::Relaxed);
    true
}

/// The move [`close_alone`] began was refused: the member stays.
pub fn reopen(key: Key) {
    let _g = LIFECYCLE.lock();
    if let Some(d) = get(key) {
        d.departing.store(0, Ordering::Relaxed);
    }
}

/// A member of the Domain `key` names is exiting with exit code `code`, in its
/// own context (the exit path, before its slot is reaped); `last` is what its
/// [`depart`] answered. For the last member the Domain's end is told to the
/// [`DEATH_HOOK`], once, and the code is kept for [`exit_code`]; a member that
/// exits while others remain tells nobody. Canary
/// `death-notice-on-thread-exit-canary`: every member's exit tells.
pub fn end_member(key: Key, last: bool, code: i32) {
    if record_end(key, last, code) {
        tell_end(key, code);
    }
}

/// The code kept and the end marked, nobody told yet: whether this call is the one that tells.
pub(crate) fn record_end(key: Key, last: bool, code: i32) -> bool {
    let Some(d) = get(key) else { return false };
    let every_exit = cfg!(feature = "death-notice-on-thread-exit-canary");
    if !every_exit && (!last || code_of(d, key).is_some()) {
        return false;
    }
    d.end.store(end_word(key, code), Ordering::Release);
    // The count of bindings a bind raises is read after this store, and the
    // binder reads `end` after its raise: one of them sees the other.
    fence(Ordering::SeqCst);
    true
}

pub(crate) fn tell_end(key: Key, code: i32) {
    if let Some(f) = DEATH_HOOK.get() {
        f(key, code);
    }
}

/// The exit code of a Domain whose last member joined another Domain (a live update's successor joins the old server's).
pub const ADOPTED_CODE: i32 = 0;

/// The end of a Domain left by adoption, kept and not told yet ([`leave_adopted`]).
#[must_use = "the Domain's end is told only by `tell`"]
pub struct Ended(Key);

impl Ended {
    /// Tell the [`DEATH_HOOK`]. With no lock held: the hook takes the ports' locks and the path reserve's.
    pub fn tell(self) {
        tell_end(self.0, ADOPTED_CODE);
    }
}

/// The one member of `key` ([`close_alone`]) joined another Domain and leaves this one, which ends as by an exit: the end is kept
/// for [`exit_code`] with [`ADOPTED_CODE`], a bind from then on is refused (`held`), and the end goes to the [`DEATH_HOOK`] by the
/// returned [`Ended`]. The slot stays empty until [`slot_unpaid`].
///
/// Mutant `adoption-ends-untold`: the Domain is left as a refused creation leaves it, and nobody is told.
pub fn leave_adopted(key: Key) -> Option<Ended> {
    let told = record_end(key, true, ADOPTED_CODE);
    if let Some(d) = get(key) {
        d.pays.store(true, Ordering::Release);
    }
    leave_departed(key);
    told.then_some(Ended(key))
}

/// No stored page names the slot of `key` any more, which [`leave_adopted`] left: the next Domain may have it.
pub fn slot_unpaid(key: Key) {
    if let Some(d) = DOMAINS.get(index(key)) {
        d.pays.store(false, Ordering::Release);
    }
}

const fn end_word(key: Key, code: i32) -> u64 {
    (gen_of(key) as u64) << 32 | code as u32 as u64
}

/// The exit code `d` keeps, when it is that of the Domain `key` names. No key has generation 0, which an empty word reads as.
fn code_of(d: &Domain, key: Key) -> Option<i32> {
    let end = d.end.load(Ordering::Acquire);
    (key != NONE && (end >> 32) as u32 == gen_of(key)).then_some(end as u32 as i32)
}

/// The exit code of the Domain `key` names once its end was told ([`end_member`]). Kept past its last `leave`, until a later Domain of
/// the slot ends: a binder that passed its handle's check before the end reports it itself. `None` for a key that is not [`held`]
/// either: the Domain has ended and its code is gone.
///
/// Canary `domain-exit-code-through-get-canary`: the code is read only while
/// the Domain has a member.
pub fn exit_code(key: Key) -> Option<i32> {
    if cfg!(feature = "domain-exit-code-through-get-canary") {
        return code_of(get(key)?, key);
    }
    code_of(DOMAINS.get(index(key))?, key)
}

/// Live members of the domain `key` names (0 for none).
#[inline]
pub fn live(key: Key) -> u32 {
    get(key).map_or(0, |d| d.live.load(Ordering::Acquire))
}

/// Does the domain `key` names have a member besides the caller's? What
/// decides whether an exiting task takes the capability table with it.
#[inline]
pub fn shared(key: Key) -> bool {
    live(key) > 1
}


/// Charge `pages` to the budget of the domain `key` names, all or nothing
/// (`PageBudget::charge`, a compare-and-swap loop). `Some(used)` when charged,
/// `None` when refused or when the key names no domain.
pub fn charge(key: Key, pages: u32) -> Option<u32> {
    let d = get(key)?;
    d.budget.charge(pages).then(|| d.budget.used())
}

/// Charge the `pages` one request reserves to the domain `key` names
/// (`PageBudget::charge_request`): `used` after it, and how it was granted.
/// `None` when the key names no domain. A growth past the base, and a refusal
/// at the ceiling, for want of growth pool or while memory is short, leave a record
/// (`Rule::BudgetGrow`: the pages asked for, the limit after, the ceiling),
/// paced per Domain (`Rule::caller_paced`).
pub fn charge_request(
    key: Key,
    pages: u32,
    may_grow: bool,
) -> Option<Result<(azos_mm::budget::Granted, u32), azos_mm::budget::RequestRefused>> {
    use azos_mm::budget::{Granted, RequestRefused};
    let d = get(key)?;
    let r = d.budget.charge_request(pages, may_grow);
    let verdict = match r {
        Ok(Granted::Grew(_)) => Some(Verdict::Admit),
        Err(RequestRefused::Ceiling | RequestRefused::Pool | RequestRefused::Short) => Some(Verdict::Refuse),
        _ => None,
    };
    if let Some(v) = verdict {
        let n = [pages as u64, d.budget.limit() as u64, d.budget.ceiling() as u64];
        azos_decision::record(Rule::BudgetGrow, v, key, n);
    }
    Some(r.map(|g| (g, d.budget.used())))
}

/// A request of `pages` was granted within the limit and left the charge at `used`. If it took the Domain past its base with its
/// `stored` pages counted (in the pool or on swap: each may come back), it leaves a record: the pages asked for, with the stored
/// ones in the high half, the limit and the ceiling.
pub fn note_grant(key: Key, pages: u32, used: u32, stored: u32) {
    let Some(d) = get(key) else { return };
    if d.budget.crossed_base(used, pages, stored) {
        let n = [u64::from(stored) << 32 | u64::from(pages), d.budget.limit() as u64, d.budget.ceiling() as u64];
        azos_decision::record(Rule::BudgetGrow, Verdict::Admit, key, n);
    }
}

/// Charge `pages` to the domain `key` names whatever its limit says
/// (`PageBudget::charge_restore`): for a frame the kernel took for memory the
/// domain was promised. `Some(used)`, or `None` when the key names no domain.
pub fn charge_unrefused(key: Key, pages: u32) -> Option<u32> {
    let d = get(key)?;
    d.budget.charge_restore(pages);
    Some(d.budget.used())
}

/// Give `pages` back to the budget of the domain `key names`, from any
/// context and any Domain.
pub fn discharge(key: Key, pages: u32) {
    if let Some(d) = get(key) {
        d.budget.discharge(pages);
    }
}

/// Charge one page to the Domain `key` names for a page restored from the pool,
/// never refused (`PageBudget::charge_restore`).
pub fn charge_restore(key: Key) {
    if let Some(d) = get(key) {
        d.budget.charge_restore(1);
    }
}

/// The most a Domain with a frame limit of `pages` may borrow (Kconfig `MM_BORROW_PCT`, `MM_BORROW_MIN_KIB`).
const fn borrow_ceiling(pages: u32) -> u32 {
    azos_mm::budget::borrow_limit_for(pages, azos_limits::MM_BORROW_PCT as u32, azos_limits::MM_BORROW_MIN_KIB as u32)
}

/// Count `pages` of other Domains' memory in the account of the Domain `key` names, all or none
/// (`azos_mm::budget::Borrowed`). `false` past its ceiling, or for a key that names no Domain.
pub fn borrow(key: Key, pages: u32) -> bool {
    get(key).is_some_and(|d| d.borrowed.charge(pages))
}

/// Give back what [`borrow`] counted. A key that names no live Domain needs nothing.
pub fn borrow_end(key: Key, pages: u32) {
    if let Some(d) = get(key) {
        d.borrowed.discharge(pages);
    }
}

/// Pages the Domain borrows and the most it may; zeroes for a key that names none.
pub fn borrowed_limit(key: Key) -> (u32, u32) {
    get(key).map_or((0, 0), |d| (d.borrowed.used(), d.borrowed.limit()))
}

/// What the retained hook is given to report into: it calls this with the pages
/// the Domain holds in objects, while it holds whatever lock orders those
/// objects' own charges and releases, so the count and what is done with it are
/// one step.
pub type RetainedSink<'a> = &'a mut dyn FnMut(u32);

azos_common::ro_hook! {
    /// Pages the Domain `key` holds in objects that outlive its address space
    /// (MemObj frames, io_ring pages), reported to the sink under the objects'
    /// lock: what an exec's [`reset_budget`] keeps. Set once at boot by
    /// `azos_ipc`, which owns those tables; unset, nothing is kept.
    pub static RETAINED_HOOK: for<'a> fn(Key, RetainedSink<'a>);
}

/// Register the [`RETAINED_HOOK`]. Call once, during boot.
pub fn set_retained_hook(f: for<'a> fn(Key, RetainedSink<'a>)) {
    RETAINED_HOOK.set(f);
}

/// Pages the Domain `key` holds in objects that outlive an exec, as the hook
/// counts them now (for an admission check; a count, not a reservation).
pub fn retained_pages(key: Key) -> u32 {
    let mut n = 0;
    if let Some(f) = RETAINED_HOOK.get() {
        f(key, &mut |p| n = p);
    }
    n
}

/// Does an exec's image of `frames` pages fit the limit `limit` beside what the
/// Domain's objects keep in the count (`0`: no limit)? The exec's reset keeps
/// those pages, so the image is admitted against `retained + frames`, never
/// `frames` alone: an image that fits alone and not with them would be refused
/// by the charge after the exec was certain, and run uncharged.
/// Canary `exec-admit-ignores-objects-canary`: only the image is counted.
pub fn exec_fits(key: Key, limit: u32, frames: u32) -> bool {
    if limit == 0 {
        return true;
    }
    let held = if cfg!(feature = "exec-admit-ignores-objects-canary") { 0 } else { retained_pages(key) };
    held.saturating_add(frames) <= limit
}

/// An exec forgets the address space's part of the used count and the peak and
/// keeps what objects of the Domain hold ([`RETAINED_HOOK`]); the count and the
/// store are made under the objects' lock, so a charge or a release of theirs
/// from another hart is never lost between them. The limit stays.
pub fn reset_budget(key: Key) {
    if let Some(d) = get(key) {
        with_retained(key, &mut |keep| d.start_over(keep));
    }
}

/// An exec in the Domain `key` left a space that held `pages` and `table_bytes`. Alone there, the count starts over
/// ([`reset_budget`]). Beside another process, whose pages are in the same count, only that space's part goes. Which of the two is
/// asked under the objects' lock, the one a live update joins its successor under (`memobj_rekey`).
pub fn leave_image(key: Key, pages: u32, table_bytes: u64) {
    let Some(d) = get(key) else { return };
    with_retained(key, &mut |keep| {
        if d.live.load(Ordering::Acquire) > 1 {
            d.budget.discharge(pages);
            d.kmem.discharge(KmemClass::PageTable, table_bytes);
        } else {
            d.start_over(keep);
        }
    });
}

/// Give `sink` what the objects of the Domain `key` hold, under their lock.
fn with_retained(key: Key, sink: RetainedSink<'_>) {
    match RETAINED_HOOK.get() {
        Some(f) => f(key, sink),
        None => sink(0),
    }
}

/// [`reset_budget`] for a task that starts with an address space of its own (a
/// fork's or a spawn's child, in a Domain of its own): nothing outlives it, so no
/// hook walk and a plain reset.
pub fn reset_budget_fresh(key: Key) {
    // Canary `fresh-reset-walks-hook-canary`: a fresh task's reset walks the
    // object tables like an exec's (a hook walk on every fork).
    if cfg!(feature = "fresh-reset-walks-hook-canary") {
        return reset_budget(key);
    }
    if let Some(d) = get(key) {
        d.budget.reset();
        d.kmem.discharge_all(KmemClass::PageTable);
    }
}

/// Declare the budget limit, in 4 KiB pages (0 = none). Under [`LIFECYCLE`],
/// so a [`narrow`] lands before or after it, never between the cap's read and
/// the store.
pub fn set_limit(key: Key, limit: u32) {
    let _g = LIFECYCLE.lock();
    if let Some(d) = get(key) {
        let limit = d.capped(limit);
        // The row's limit is also where reclaim starts and stops: the high and
        // low watermarks follow from it (none for no limit, or with reclaim off).
        d.budget.set_limit_marked(limit, RECLAIM_HIGH_PCT, RECLAIM_LOW_PCT);
        d.borrowed.set_limit(borrow_ceiling(limit));
    }
}

/// Let requests grow the domain's limit up to `ceiling` pages (the row's
/// `mem_pages_max`; at or below the limit: never). After [`set_limit`], which
/// drops it.
pub fn set_ceiling(key: Key, ceiling: u32) {
    let _g = LIFECYCLE.lock();
    if let Some(d) = get(key) {
        d.budget.set_ceiling(d.capped_ceiling(ceiling));
    }
}

/// The domain's limit as declared, before any growth; 0 for a key that names
/// none.
pub fn base(key: Key) -> u32 {
    get(key).map_or(0, |d| d.budget.base())
}

/// How far requests may grow the domain's limit; 0 for a key that names none.
pub fn ceiling(key: Key) -> u32 {
    get(key).map_or(0, |d| d.budget.ceiling())
}

/// Where a Domain's reclaim starts and stops, in percent of its frame limit
/// (Kconfig `MM_RECLAIM_HIGH_PCT` / `MM_RECLAIM_LOW_PCT`); 0 with reclaim off.
const RECLAIM_HIGH_PCT: u32 = if azos_limits::MM_RECLAIM_COMPRESS { azos_limits::MM_RECLAIM_HIGH_PCT as u32 } else { 0 };
const RECLAIM_LOW_PCT: u32 = if azos_limits::MM_RECLAIM_COMPRESS { azos_limits::MM_RECLAIM_LOW_PCT as u32 } else { 0 };

/// The frame budget of the domain `key` names, for the reclaimer: it opens
/// the Domain's storms on it and reads its pressure. `None` for a key that
/// names no live domain.
pub fn budget(key: Key) -> Option<&'static PageBudget> {
    get(key).map(|d| &d.budget)
}

/// The frame budget of the live Domain in table slot `slot`. For a holder of a
/// slot rather than a key, as [`slot_mem_locked`]: the compressed-page pool's
/// entries name the Domain they were charged to by [`index`], and a restore
/// charges that one.
pub fn slot_budget(slot: usize) -> Option<&'static PageBudget> {
    DOMAINS.get(slot).filter(|d| d.live.load(Ordering::Acquire) != 0).map(|d| &d.budget)
}

/// Make `bind` the Port the domain `key` names is told its pressure on; one
/// Port per Domain, a second bind replaces the first. `false` for a key that
/// names no live domain.
pub fn set_pressure_port(key: Key, bind: PressureBind) -> bool {
    match get(key) {
        Some(d) => {
            *d.pressure_port.lock() = Some(bind);
            true
        }
        None => false,
    }
}

/// Stop telling the Port about the domain `key` names, if one is bound and
/// `is` says it is the one meant: the unbind of a program names its Port and
/// key, the reclaim task names the binding it found stale, and neither may
/// take away a binding made since. `true` when one was cleared.
pub fn clear_pressure_port(key: Key, is: impl FnOnce(&PressureBind) -> bool) -> bool {
    let Some(d) = get(key) else { return false };
    let mut slot = d.pressure_port.lock();
    if slot.as_ref().is_some_and(is) {
        *slot = None;
        true
    } else {
        false
    }
}

/// Make `bind` the Port that observes the pressure of the domain `key` names, when the observer now
/// is `expected` (none, or the one the caller found stale or its own): one observer per Domain, and a
/// bind that finds another live one is refused by the caller, which read it first. `Err(true)` when
/// the slot holds something else (read again), `Err(false)` for a key that names no live domain.
pub fn set_pressure_observer(key: Key, bind: PressureBind, expected: Option<PressureBind>) -> Result<(), bool> {
    set_pressure_observer_in(key, bind, expected, || {})
}

/// [`set_pressure_observer`] with `window` run before the slot's lock (host tests). The key is checked under the lock, which the
/// slot's next Domain takes to clear the binding: the caller is no member of the Domain, so it can end at any point.
#[doc(hidden)]
pub fn set_pressure_observer_in(
    key: Key, bind: PressureBind, expected: Option<PressureBind>, window: impl FnOnce(),
) -> Result<(), bool> {
    let d = DOMAINS.get(index(key)).ok_or(false)?;
    window();
    let mut slot = d.pressure_observer.lock();
    if get(key).is_none() {
        return Err(false);
    }
    if *slot != expected {
        return Err(true);
    }
    *slot = Some(bind);
    Ok(())
}

/// Stop telling the observer of the domain `key` names, if `is` says it is the one meant.
pub fn clear_pressure_observer(key: Key, is: impl FnOnce(&PressureBind) -> bool) -> bool {
    let Some(d) = DOMAINS.get(index(key)) else { return false };
    let mut slot = d.pressure_observer.lock();
    if get(key).is_some() && slot.as_ref().is_some_and(is) {
        *slot = None;
        true
    } else {
        false
    }
}

/// The Port that observes the pressure of the domain `key` names, if one is bound.
pub fn pressure_observer(key: Key) -> Option<PressureBind> {
    bound_in(key, |d| &d.pressure_observer, || {})
}

/// The Port the domain `key` names is told its pressure on, if one is bound.
pub fn pressure_port(key: Key) -> Option<PressureBind> {
    bound_in(key, |d| &d.pressure_port, || {})
}

/// The binding in `slot` of the domain `key` names. The key is checked under the slot's lock, as in [`set_pressure_observer_in`]: the
/// readers are kernel tasks, and the Domain can end under them. `window` runs before the lock (host tests).
fn bound_in(key: Key, slot: impl Fn(&Domain) -> &SpinLock<Option<PressureBind>>, window: impl FnOnce()) -> Option<PressureBind> {
    let d = DOMAINS.get(index(key))?;
    window();
    let bind = slot(d).lock();
    get(key)?;
    *bind
}

/// Test aid: [`pressure_observer`] and [`pressure_port`] with `window` run before the slot's lock.
#[cfg(test)]
pub fn pressure_bound_in(key: Key, observer: bool, window: impl FnOnce()) -> Option<PressureBind> {
    if observer { bound_in(key, |d| &d.pressure_observer, window) } else { bound_in(key, |d| &d.pressure_port, window) }
}

/// `(used, limit)`; zeroes for a key that names no domain.
pub fn used_limit(key: Key) -> (u32, u32) {
    get(key).map_or((0, 0), |d| (d.budget.used(), d.budget.limit()))
}

/// The high-water mark of the budget.
pub fn peak(key: Key) -> u32 {
    get(key).map_or(0, |d| d.budget.peak())
}


/// Charge `bytes` of `class` to the kernel-memory ledger of the domain `key`
/// names, all or nothing. `false`, nothing charged, and a `kmem-charge`
/// `Refuse` record (subject: the key; `bytes`, `used`, `limit`: a receipt, durable
/// where refusals are) when it would take the ledger past a nonzero limit. A
/// key that names no live domain (the kernel's own objects, a domain whose
/// last member just went) has nothing to bill: `true`, and the matching
/// [`kmem_discharge`] is a no-op as well.
///
/// Call it with no spinlock held (see the module doc): the durable record can
/// flush. From a context that may hold one, use [`kmem_charge_atomic`].
pub fn kmem_charge(key: Key, class: KmemClass, bytes: u64) -> bool {
    charge_with(key, class, bytes, Verdict::Refuse)
}

/// [`kmem_charge`] for a context that may hold a spinlock or run with
/// interrupts off (the page-table hook of the mapping paths): the refusal is
/// recorded as `Deny`, which stays in the lock-free ring and never reaches the
/// durable sink.
pub fn kmem_charge_atomic(key: Key, class: KmemClass, bytes: u64) -> bool {
    charge_with(key, class, bytes, Verdict::Deny)
}

/// [`kmem_charge`] for memory the caller can do without: it is served anyway, so a refusal is no decision to record.
pub fn kmem_try_charge(key: Key, class: KmemClass, bytes: u64) -> bool {
    get(key).is_none_or(|d| d.kmem.charge(class, bytes).is_ok())
}

fn charge_with(key: Key, class: KmemClass, bytes: u64, verdict: Verdict) -> bool {
    let Some(d) = get(key) else { return true };
    d.kmem.charge(class, bytes).map_err(|r| record_kmem_refusal(key, r, verdict)).is_ok()
}

fn record_kmem_refusal(key: Key, r: azos_mm::budget::KmemRefusal, verdict: Verdict) {
    azos_decision::record_slack(
        Rule::KmemCharge,
        verdict,
        key,
        key,
        [r.bytes, r.used, r.limit],
        azos_decision::Slack::of(
            azos_decision::slack::unit::BYTES,
            azos_decision::rederive::kmem_over_by(r.used, r.bytes, r.limit),
        ),
    );
}

/// Charge `bytes` of `class` to the domain `key` names whatever its limit says
/// (`KmemBudget::charge_unrefused`): for kernel memory the domain was promised,
/// the page table a first touch of a reserved page builds. Never refuses, never
/// takes a lock; a key that names no live domain has nothing to bill.
pub fn kmem_charge_unrefused(key: Key, class: KmemClass, bytes: u64) {
    if let Some(d) = get(key) {
        d.kmem.charge_unrefused(class, bytes);
    }
}

/// Give `bytes` of `class` back to the domain `key` names, from any context
/// and any Domain. At most what the class holds; a key that names no live
/// domain needs nothing.
pub fn kmem_discharge(key: Key, class: KmemClass, bytes: u64) {
    if let Some(d) = get(key) {
        d.kmem.discharge(class, bytes);
    }
}

/// The kernel-memory limit, in KiB, of a row that declares none: Kconfig
/// `KMEM_DEFAULT_KIB` plus one KiB per `KMEM_DEFAULT_PAGES_DIV` pages of its
/// frame base (its page tables). `0` with the default off.
/// Canary `kmem-default-off-canary`: a row that declares none is unbounded.
pub fn default_kmem_kib(base_pages: u32) -> u32 {
    if azos_limits::KMEM_DEFAULT_KIB == 0 || cfg!(feature = "kmem-default-off-canary") {
        return 0;
    }
    (azos_limits::KMEM_DEFAULT_KIB as u32).saturating_add(base_pages / azos_limits::KMEM_DEFAULT_PAGES_DIV as u32)
}

/// Declare the kernel-memory limit, in KiB. `0`: the row declared none, so the
/// default ([`default_kmem_kib`]) applies, from the frame base the row declared
/// just before.
pub fn set_kmem_limit_kib(key: Key, kib: u32) {
    if let Some(d) = get(key) {
        let kib = if kib != 0 { kib } else { default_kmem_kib(d.budget.base()) };
        d.kmem.set_limit_kib(kib);
    }
}

/// The kernel-memory limit in KiB (0 = none), saturated to `u32::MAX`.
pub fn kmem_limit_kib(key: Key) -> u32 {
    get(key).map_or(0, |d| (d.kmem.limit() / 1024).min(u64::from(u32::MAX)) as u32)
}

/// `(used, limit)` in bytes of the kernel-memory ledger, and the bytes held by
/// `class`; zeroes for a key that names no domain.
pub fn kmem_used_limit(key: Key, class: KmemClass) -> (u64, u64, u64) {
    get(key).map_or((0, 0, 0), |d| (d.kmem.used(), d.kmem.limit(), d.kmem.used_of(class)))
}

/// Set or clear [`MEM_LOCKED`].
pub fn set_mem_locked(key: Key, locked: bool) {
    if let Some(d) = get(key) {
        if locked {
            d.mem_policy.fetch_or(MEM_LOCKED, Ordering::AcqRel);
        } else {
            d.mem_policy.fetch_and(!MEM_LOCKED, Ordering::AcqRel);
        }
    }
}

/// Is the domain `mem = "locked"`?
pub fn mem_locked(key: Key) -> bool {
    get(key).is_some_and(|d| d.mem_policy.load(Ordering::Acquire) & MEM_LOCKED != 0)
}

/// Is the domain in table slot `slot` alive and `mem = "locked"`? For a holder
/// of a slot rather than a key: the compressed-page pool's ledgers are indexed
/// by [`index`], and swap asks whether the Domain a page was charged to is
/// pinned. Reads the flag the way [`mem_locked`] does.
pub fn slot_mem_locked(slot: usize) -> bool {
    DOMAINS.get(slot).is_some_and(|d| {
        d.live.load(Ordering::Acquire) != 0 && d.mem_policy.load(Ordering::Acquire) & MEM_LOCKED != 0
    })
}


/// Bind the limits of the Domain `key` names: `self_row` from its `scope =
/// "self"` row, `subtree_row` from its `scope = "subtree"` row ([`Limits::NONE`]
/// for a row it has not). Replaces what an earlier image bound, so a new image
/// is bound by its own rows only; what an ancestor imposes (its subtree row
/// and the floor) is not here and stays. The children the earlier image left
/// alive keep its subtree row in their floor, as they do when it ends.
pub fn set_policy(key: Key, self_row: Limits, subtree_row: Limits) {
    let _g = LIFECYCLE.lock();
    if let Some(d) = get(key) {
        let old = Limits::unpack(d.down.load(Ordering::Relaxed));
        if old != subtree_row && d.kids.load(Ordering::Relaxed) != 0 {
            narrow_children(key, old);
        }
        d.own.store(self_row.narrow(subtree_row).pack(), Ordering::Release);
        d.down.store(subtree_row.pack(), Ordering::Release);
    }
}

/// What a parent narrows in a child Domain ([`narrow`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Narrow {
    /// Forbid creating endpoints.
    pub no_endpoints: bool,
    /// Forbid creating ports.
    pub no_ports: bool,
    /// The largest MemObj, in 4 KiB pages (0: leave the ceiling as it is).
    pub memobj_max_pages: u32,
    /// The frame page limit (0: leave it as it is).
    pub pages: u32,
}

/// Why [`narrow`] changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NarrowError {
    /// The key names no live Domain.
    NoDomain,
    /// A ceiling or a page limit above the one in force: limits only lose.
    Widen,
}

/// Narrow the Domain `key` names, one way. The creation limits go into its
/// `floor` word, the one a [`set_policy`] (the next exec's rows) leaves alone
/// and every Domain beneath it is held to; the page limit becomes the Domain's
/// cap, so a row's limit set afterwards is held to it ([`set_limit`]), and each
/// Domain created beneath it afterwards starts with the same cap. A
/// ceiling, or a page limit, above what is in force is refused with nothing
/// changed. Canary `narrow-widens-canary`: nothing is refused.
pub fn narrow(key: Key, n: Narrow) -> Result<(), NarrowError> {
    let _g = LIFECYCLE.lock();
    let d = get(key).ok_or(NarrowError::NoDomain)?;
    let floor = Limits::unpack(d.floor.load(Ordering::Acquire));
    let in_force = Limits::unpack(d.own.load(Ordering::Acquire)).narrow(floor);
    // The limit in force, growth included: a page limit between the declared
    // base and a grown limit still narrows.
    let limit = d.capped(d.budget.limit());
    let widens = (n.memobj_max_pages != 0
        && in_force.memobj_max_pages != 0
        && n.memobj_max_pages > in_force.memobj_max_pages)
        || (n.pages != 0 && limit != 0 && n.pages > limit);
    if widens && !cfg!(feature = "narrow-widens-canary") {
        return Err(NarrowError::Widen);
    }
    let asked = Limits { create_endpoints: !n.no_endpoints, create_ports: !n.no_ports, memobj_max_pages: n.memobj_max_pages };
    d.floor.store(floor.narrow(asked).pack(), Ordering::Release);
    if n.pages != 0 {
        d.page_cap.store(n.pages, Ordering::Relaxed);
        let ceiling = d.budget.ceiling();
        d.budget.set_limit_marked(n.pages, RECLAIM_HIGH_PCT, RECLAIM_LOW_PCT);
        d.borrowed.set_limit(borrow_ceiling(n.pages));
        d.budget.set_ceiling(d.capped_ceiling(ceiling));
    }
    Ok(())
}

/// The first limit that refuses `what` for the Domain `key` names: its own
/// words (its `self` and `subtree` rows and its floor), then the `subtree`
/// rows and floors of its ancestors, nearest first, at most [`WALK_MAX`] of
/// them. `None` allows it, and for a key that names no domain (the kernel's own
/// objects).
pub fn refusal(key: Key, what: Create) -> Option<Refusal> {
    refusal_in(key, what, || {})
}

/// [`refusal`], calling `window` before each step another CPU can come before.
///
/// A limit only moves down, from a Domain into its children's floors ([`narrow_children`]), and the floors are written first. So the
/// walk climbs, then reads from the top down: whoever finds a limit gone finds it in the floor it reads after.
#[doc(hidden)]
pub fn refusal_in(key: Key, what: Create, mut window: impl FnMut()) -> Option<Refusal> {
    let d = get(key)?;
    let mut line = [NONE; WALK_MAX + 1];
    line[0] = key;
    let hops = climb(&mut line, &mut window).or_else(|_| {
        let _g = LIFECYCLE.lock();
        climb(&mut line, &mut || {})
    });
    let mut nearest = None;
    let mut ask = |limits: Limits, policy: Key, depth: u8| {
        if limits.refuses(what) {
            nearest = Some(Refusal { policy, depth, action: what.action() });
        }
    };
    for hop in (1..=hops.unwrap_or_else(|n| n)).rev() {
        window();
        // One that ended meanwhile speaks through the floor below it.
        if let Some(reach) = get(line[hop]).map(Domain::reach).filter(|_| get(line[hop]).is_some()) {
            ask(reach, line[hop], hop as u8);
        }
    }
    window();
    ask(Limits::unpack(d.own.load(Ordering::Acquire)).narrow(Limits::unpack(d.floor.load(Ordering::Acquire))), key, 0);
    nearest
}

/// The ancestors of `line[0]` after it, the nearest first, and how many. `Err`, with those before it: one ended meanwhile, and its
/// children have moved up. Under [`LIFECYCLE`] none does.
fn climb(line: &mut [Key; WALK_MAX + 1], window: &mut impl FnMut()) -> Result<usize, usize> {
    for n in 0..WALK_MAX {
        window();
        let Some(up) = get(line[n]).map(|d| d.parent.load(Ordering::Acquire)) else { return Err(n.saturating_sub(1)) };
        window();
        // The slot may have been taken again before its parent was read.
        if get(line[n]).is_none() {
            return Err(n.saturating_sub(1));
        }
        if up == NONE {
            return Ok(n);
        }
        line[n + 1] = up;
    }
    Ok(WALK_MAX)
}

/// May the Domain `key` names create `what`? A refusal leaves a
/// `subtree-policy` `Refuse` record (subject: the actor's Domain; `policy`:
/// the Domain whose limit refused, `depth`: how far above the actor it is,
/// `action`: [`Create::action`]), durable where refusals are, so call it
/// holding no spinlock.
pub fn check_create(key: Key, what: Create) -> Result<(), Refusal> {
    match refusal(key, what) {
        None => Ok(()),
        Some(r) => {
            azos_decision::record(Rule::SubtreePolicy, Verdict::Refuse, key, [u64::from(r.policy), u64::from(r.depth), r.action]);
            Err(r)
        }
    }
}


/// The syscall prologue's call: count one entry of `case` (`0`: no case) for
/// the Domain `key` names, in the line of the task in slot `idx`. A key that
/// names no domain (a kernel task) counts nothing.
///
/// `idx` is the running task's slot and `key` its own Domain, which cannot end
/// under it: the line has one writer and no shared word is written.
#[inline(always)]
pub fn count_entry(idx: usize, key: Key, case: u8) {
    if key != NONE && azos_limits::DOMAIN_ENTRY_COUNTERS {
        bump(idx, key, case);
    }
}

#[inline(always)]
fn bump(idx: usize, key: Key, case: u8) {
    let Some(line) = ENTRY_LINES.get(idx) else { return };
    if line.owner.load(Ordering::Relaxed) != key {
        rebind(line, key);
    }
    line.calls.store(line.calls.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    let c = &line.count[(case as usize).min(CASES)];
    let mut n = c.load(Ordering::Relaxed);
    if n == u32::MAX {
        fold_line(line);
        n = 0;
    }
    c.store(n + 1, Ordering::Relaxed);
}

/// The task took another Domain: what it counted so far stays with the one it
/// had.
#[cold]
#[inline(never)]
fn rebind(line: &EntryLine, key: Key) {
    fold_line(line);
    line.owner.store(key, Ordering::Relaxed);
}

/// Move the line's counts into the Domain they are charged to (dropped when it
/// has ended). Only the task of the slot calls it, or the one that frees the
/// slot after it ran its last instruction.
fn fold_line(line: &EntryLine) {
    let n: [u32; ENTRY_SLOTS] = core::array::from_fn(|i| line.count[i].load(Ordering::Relaxed));
    if n == [0; ENTRY_SLOTS] {
        return;
    }
    let Some(d) = get(line.owner.load(Ordering::Relaxed)) else {
        line.count.iter().for_each(|c| c.store(0, Ordering::Relaxed));
        return;
    };
    d.fold_begin.fetch_add(1, Ordering::Relaxed);
    fence(Ordering::Release);
    for ((e, c), n) in d.entries.iter().zip(&line.count).zip(n) {
        e.fetch_add(u64::from(n), Ordering::Relaxed);
        c.store(0, Ordering::Relaxed);
    }
    d.fold_end.fetch_add(1, Ordering::Release);
}

/// The task in slot `idx` is gone: its counts join its Domain, which still
/// counts it as a member, before the slot can serve another task.
pub fn fold_exit(idx: usize) {
    let Some(line) = ENTRY_LINES.get(idx) else { return };
    if !cfg!(feature = "entry-fold-lost-canary") {
        fold_line(line);
    }
    line.owner.store(NONE, Ordering::Relaxed);
    if !cfg!(feature = "calls-kept-canary") {
        line.calls.store(0, Ordering::Relaxed);
    }
}

/// The entries the task in slot `idx` has made since it started, whatever their case: the published `VTP_SYSCALLS`. 0
/// without entry counters ([`azos_limits::DOMAIN_ENTRY_COUNTERS`]).
pub fn calls(idx: usize) -> u64 {
    ENTRY_LINES.get(idx).map_or(0, |l| l.calls.load(Ordering::Relaxed))
}

/// The whole prologue entry of one syscall of the task in slot `idx`, running
/// in its Domain `key`: count it ([`count_entry`], `case`) and judge it by the
/// pledge mask. `bit` is the mask bit that judges the call
/// (`azos_abi::invoke::pledge_bit`), `nr` its number, `tid` the calling task
/// (the receipt's subject). `true`: run it. `false`: the mask refuses it and
/// the receipt is written (see the module doc); the caller answers `Denied`. A
/// refused call is counted too: it entered the kernel.
///
/// The common case is a Domain nobody narrowed: one relaxed load and a
/// compare. Like [`count_entry`] it trusts `idx` and `key` to be the running
/// task's.
#[inline(always)]
pub fn enter(idx: usize, key: Key, tid: u32, nr: u64, case: u8, bit: u8) -> bool {
    let Some(d) = DOMAINS.get(index(key)).filter(|_| key != NONE) else { return true };
    count_entry(idx, key, case);
    judge(d, key, tid, Door::Trap, nr, bit)
}

/// The pledge mask's judgment of one operation that is not a trap of its own: a
/// `io_ring` entry (its twin is a typed call the mask judges the same way, see
/// [`enter`]). `key` the Domain of the ring's owner and `tid` the owner (never
/// the SQ poller), `nr` the syscall number the entry stands for and `bit` the mask bit of it (`azos_abi::invoke::pledge_bit`).
/// Nothing is counted: the ring's one `SYS_RING_ENTER` already was. `false`: the
/// mask refuses it, the receipt is written, the entry completes refused. A key
/// that names no Domain refuses nothing.
pub fn admit(key: Key, tid: u32, nr: u64, bit: u8) -> bool {
    match DOMAINS.get(index(key)).filter(|_| key != NONE) {
        Some(d) => judge(d, key, tid, Door::Ring, nr, bit),
        None => true,
    }
}

/// The mask against one bit: the common case (a Domain nobody narrowed) is one
/// relaxed load and a compare.
#[inline(always)]
fn judge(d: &Domain, key: Key, tid: u32, door: Door, nr: u64, bit: u8) -> bool {
    let mask = d.pledge.load(Ordering::Relaxed);
    if mask == PLEDGE_ALL || mask >> bit & 1 != 0 {
        return true;
    }
    refuse(d, key, mask, tid, door, nr, bit);
    false
}

/// A call the mask refused: the `pledge` record (subject the calling task,
/// `mask` the mask in force, the action word the `door`). The first refusal of
/// each mask bit is a `Refuse` (durable where refusals are: it is the one that
/// says a program stepped outside what it promised); the rest are `Deny`, in the
/// ring and, under the per-task bucket every caller-paced rule passes
/// (`Rule::caller_paced`), durable up to its burst with the count held back in a
/// `refusal-limited` report. Called from the prologue and from a ring entry's dispatch
/// ([`admit`]), neither of which holds a spinlock.
#[cold]
#[inline(never)]
fn refuse(d: &Domain, key: Key, mask: u32, tid: u32, door: Door, nr: u64, bit: u8) {
    let first = d.refused.fetch_or(1 << bit, Ordering::Relaxed) >> bit & 1 == 0;
    let verdict = if first { Verdict::Refuse } else { Verdict::Deny };
    // The durable bucket is the Domain's, as `handlers::durable_bucket`: N threads
    // of one program share one burst. Canary `pledge-per-tid-canary`: the task's.
    let bucket = if cfg!(feature = "pledge-per-tid-canary") { tid } else { key };
    let seq = azos_decision::record_keyed(Rule::Pledge, verdict, tid, bucket, [u64::from(mask), door.refused(), nr]);
    hand_out(key, tid, seq);
}

/// The receipt of record `seq`, a refusal of task `tid` of the Domain `key`, as
/// ring 3 gets it: the Domain's next id (from 1), kept with the record for a
/// reader of the records (`azos_decision::owned`) and published in `tid`'s
/// per-task vDSO page ([`RECEIPT_PAGE_HOOK`]). 0 when the record was stored
/// nowhere, `key` names no live Domain, or Kconfig `DECISION_OWN_IDS` is off.
/// The record's own id counts every Domain's decisions and is never the
/// answer (canary `receipt-global-id-canary`: it is).
pub fn hand_out(key: Key, tid: u32, seq: u64) -> u64 {
    if cfg!(feature = "receipt-global-id-canary") || GLOBAL_ID_CANARY.load(Ordering::Relaxed) {
        return seq;
    }
    if !azos_decision::OWN_IDS || seq == 0 {
        return 0;
    }
    let Some(d) = get(key) else { return 0 };
    let id = d.receipts.fetch_add(1, Ordering::Relaxed) + 1;
    azos_decision::owned::own(azos_decision::Owned { seq, tid, domain: key, id });
    if let Some(f) = RECEIPT_PAGE_HOOK.get() {
        f(tid, id);
    }
    id
}

/// Runtime canary `canary=receipt-global-id`: [`hand_out`] answers the
/// record's id.
static GLOBAL_ID_CANARY: AtomicBool = AtomicBool::new(false);

/// Arm `canary=receipt-global-id` (boot only).
pub fn canary_receipt_global_id() {
    GLOBAL_ID_CANARY.store(true, Ordering::Relaxed);
}

azos_common::ro_hook! {
    /// Write a receipt [`hand_out`] gave task `tid` into its per-task vDSO
    /// page (`azos_mm::vdso::task_page_set_last_decision`, reached through the
    /// task's slot, which this module does not know). Set once at boot;
    /// unset, the page keeps 0.
    pub static RECEIPT_PAGE_HOOK: fn(u32, u64);
}

/// Register the [`RECEIPT_PAGE_HOOK`]. Call once, during boot.
pub fn set_receipt_page_hook(f: fn(u32, u64)) {
    RECEIPT_PAGE_HOOK.set(f);
}

/// Why [`pledge_narrow`] changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PledgeError {
    /// The key names no live Domain.
    NoDomain,
    /// The request holds a bit no mask has.
    Unknown,
    /// The request holds a bit the Domain's mask has already lost.
    Widen,
}

/// Narrow the pledge mask of the Domain `key` names to `req` (plus
/// [`PLEDGE_ALWAYS`], which no mask loses). All or nothing: a request that
/// holds one bit the mask no longer has changes none. Returns the mask now in
/// force. Atomic against another member narrowing at the same time.
pub fn pledge_narrow(key: Key, req: u32) -> Result<u32, PledgeError> {
    let d = get(key).ok_or(PledgeError::NoDomain)?;
    if req & !PLEDGE_ALL != 0 {
        return Err(PledgeError::Unknown);
    }
    let req = req | PLEDGE_ALWAYS;
    let mut cur = d.pledge.load(Ordering::Acquire);
    loop {
        if req & !cur != 0 {
            return Err(PledgeError::Widen);
        }
        match d.pledge.compare_exchange_weak(cur, req, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(req),
            Err(now) => cur = now,
        }
    }
}

/// Entries counted for the Domain `key` names, by slot ([`ENTRY_SLOTS`]);
/// zeroes for a key that names no domain. The folded part and the lines of the
/// tasks charged to it, read between two equal fold counts; a read that keeps
/// meeting folds answers with its last pass.
pub fn entries(key: Key) -> [u64; ENTRY_SLOTS] {
    get(key).map_or([0; ENTRY_SLOTS], |d| read_entries(d, key))
}

fn read_entries(d: &Domain, key: Key) -> [u64; ENTRY_SLOTS] {
    let mut sum = [0; ENTRY_SLOTS];
    for t in 0..READ_TRIES {
        let seen = d.fold_end.load(Ordering::Acquire);
        // The last try reads all the same: a fold that never ends must not answer zeros.
        if d.fold_begin.load(Ordering::Relaxed) != seen && t + 1 < READ_TRIES {
            core::hint::spin_loop();
            continue;
        }
        sum = core::array::from_fn(|i| d.entries[i].load(Ordering::Relaxed));
        #[cfg(test)]
        mid_read();
        for line in ENTRY_LINES.iter().filter(|l| l.owner.load(Ordering::Relaxed) == key) {
            for (s, c) in sum.iter_mut().zip(&line.count) {
                *s += u64::from(c.load(Ordering::Relaxed));
            }
        }
        fence(Ordering::Acquire);
        if cfg!(feature = "entry-fold-no-seq-canary") || d.fold_begin.load(Ordering::Relaxed) == seen {
            break;
        }
    }
    sum
}

#[cfg(test)]
static MID_READ: SpinLock<Option<fn()>> = SpinLock::new(None);

/// Test seam: what another hart does between a read of the folded part and of the lines. Tests are serialized.
#[cfg(test)]
pub fn set_mid_read(f: Option<fn()>) {
    *MID_READ.lock() = f;
}

#[cfg(test)]
fn mid_read() {
    let f = *MID_READ.lock();
    if let Some(f) = f {
        f();
    }
}

/// Test seam: the task in slot `idx` has counted `n` of slot `case` already.
#[cfg(test)]
pub fn preset_entries(idx: usize, case: u8, n: u32) {
    ENTRY_LINES[idx].count[case as usize].store(n, Ordering::Relaxed);
}

/// What `read` finds of the live Domain in table slot `slot`, with its key: `None` when the slot is another's by the end of the read.
/// For a walk of the table rather than a holder of a key (the introspection tree).
fn at_slot<T>(slot: usize, read: impl FnOnce(&Domain, Key) -> T) -> Option<(Key, T)> {
    let d = DOMAINS.get(slot).filter(|d| d.live.load(Ordering::Acquire) != 0)?;
    let key = key_of(slot, d);
    let found = read(d, key);
    // Pairs with the fence of [`take_slot`]: who read a cleared count reads that the generation is gone.
    fence(Ordering::Acquire);
    (d.gen.load(Ordering::Relaxed) == gen_of(key)).then_some((key, found))
}

/// The Domain in table slot `slot` and its entries, if it is alive.
pub fn slot_entries(slot: usize) -> Option<(Key, [u64; ENTRY_SLOTS])> {
    at_slot(slot, read_entries)
}

/// A task of the Domain `key` names was woken (`scheduler::wake`, Kconfig
/// `WAKE_RING_ENTRIES`): the wakes counted before this one, 0 for the first, in
/// the Domain, or among the wakes of tasks that have none (a kernel task's: a
/// key that names no domain). Like [`count_entry`] it trusts the key to be the
/// woken task's own, which keeps its Domain alive for as long as the wake is
/// being made.
#[inline(always)]
pub fn count_wake(key: Key) -> u64 {
    if key == NONE {
        return WAKES_UNOWNED.fetch_add(1, Ordering::Relaxed);
    }
    // One mask is the index and the bound (`WAKES` is a power of two long).
    WAKES[key as usize & (WAKES_LEN - 1)].fetch_add(1, Ordering::Relaxed)
}

/// Wakes since boot, all of them: the Domains' (live, and ended and not yet
/// taken again), the kernel tasks', and those of the Domains that ended
/// (counted in when their slots were taken again, [`create_child`]). A walk of
/// the table: one that meets a slot being taken again can count what its
/// occupant woke twice or not at all, so the reader that publishes a counter
/// keeps the larger of two readings.
pub fn wakes_total() -> u64 {
    let slots: u64 = WAKES.iter().map(|w| w.load(Ordering::Relaxed)).sum();
    slots + WAKES_UNOWNED.load(Ordering::Relaxed) + WAKES_ENDED.load(Ordering::Relaxed)
}

/// The wakes of the tasks of the Domain `key` names since it was made (counted
/// only with wake attribution, Kconfig `WAKE_RING_ENTRIES`); `None` for a key
/// that names none. For a reader that watches one component, as the ring-3
/// driver smoke watches its driver idle.
pub fn wakes(key: Key) -> Option<u64> {
    get(key).map(|_| WAKES[key as usize & (WAKES_LEN - 1)].load(Ordering::Relaxed))
}

/// The Domain in table slot `slot` and the wakes of its tasks, if it is alive.
/// For a walk of the table (the introspection tree), like [`slot_entries`].
pub fn slot_wakes(slot: usize) -> Option<(Key, [u64; 1])> {
    at_slot(slot, |_, _| [WAKES[slot].load(Ordering::Relaxed)])
}

/// The device completed a write of `bytes` for the Domain `key` names. A key
/// that names no live Domain (`OWNER_KERNEL`, a kernel task's, or a Domain that
/// ended while its request was queued) goes to the unowned total, never to the
/// Domain that took the slot after it: the completion is asynchronous, so the
/// generation is checked, unlike [`count_entry`] whose key is the running
/// task's. Atomics only, callable under any lock.
pub fn add_written(key: Key, bytes: u64) {
    match get(key) {
        Some(d) => d.written.fetch_add(bytes, Ordering::Relaxed),
        None => WRITTEN_UNOWNED.fetch_add(bytes, Ordering::Relaxed),
    };
}

/// `(total, unowned)` bytes of completed block writes since boot: all of them,
/// and those that belong to no live Domain (the kernel's, and those of the
/// Domains that ended). The difference is what the live Domains wrote. Whoever
/// ends, the sum is the same; but a walk that meets a slot being taken again
/// can count what its occupant wrote twice or not at all, so the reader that
/// publishes a counter keeps the larger of two readings. A walk of the table.
pub fn written_totals() -> (u64, u64) {
    let (mut live, mut dead) = (0u64, 0u64);
    for d in DOMAINS.iter() {
        let n = d.written.load(Ordering::Relaxed);
        if d.live.load(Ordering::Acquire) != 0 {
            live += n;
        } else {
            dead += n;
        }
    }
    let unowned = WRITTEN_UNOWNED.load(Ordering::Relaxed) + dead;
    (live + unowned, unowned)
}

/// The Domain in table slot `slot` and the bytes written for it, if it is
/// alive. For a walk of the table (the introspection tree), like
/// [`slot_entries`].
pub fn slot_written(slot: usize) -> Option<(Key, [u64; 1])> {
    at_slot(slot, |d, _| [d.written.load(Ordering::Relaxed)])
}

/// `ticks` of interrupt work were done for a line a task of the Domain `key` names bound. `false`, nothing counted, when it has ended.
/// Atomics only, callable in the interrupt path.
pub fn add_irq_ticks(key: Key, ticks: u64) -> bool {
    get(key).map(|d| d.irq_ticks.fetch_add(ticks, Ordering::Relaxed)).is_some()
}

/// The Domain in table slot `slot` and its interrupt ticks, if it is alive, as [`slot_written`].
pub fn slot_irq_ticks(slot: usize) -> Option<(Key, [u64; 1])> {
    at_slot(slot, |d, _| [d.irq_ticks.load(Ordering::Relaxed)])
}

/// A copy of a domain's hook fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub live: u32,
    /// The Domain that created this one ([`NONE`]: a root).
    pub parent: Key,
    /// Levels below its root, at most [`WALK_MAX`].
    pub depth: u8,
    pub owner_root: u64,
    /// The login its session began with was typed at the console, not a key over SSH nor a console that asked nobody.
    pub console_login: bool,
    pub partition_id: u16,
    pub security_boundary: bool,
    pub measurement: [u8; 32],
}

/// The hook fields of the domain `key` names.
pub fn info(key: Key) -> Option<Info> {
    get(key).map(|d| Info {
        live: d.live.load(Ordering::Acquire),
        parent: d.parent.load(Ordering::Acquire),
        depth: d.depth.load(Ordering::Acquire),
        owner_root: d.owner_root.load(Ordering::Acquire),
        console_login: d.flags.load(Ordering::Acquire) & FLAG_CONSOLE_LOGIN != 0,
        partition_id: d.partition.load(Ordering::Relaxed),
        security_boundary: d.flags.load(Ordering::Relaxed) & FLAG_SECURITY_BOUNDARY != 0,
        measurement: *d.measurement.lock(),
    })
}

/// Make the domain `key` names the session of the user whose root is
/// `owner_root` (D10): its keystore scope, and the root every Domain created
/// beneath it inherits ([`create_child`]), as it does how the user was known
/// (`origin`). Called by the spawn that a login grant admits (`SPAWN_F_USER`),
/// on the child before it runs. `false`, nothing changed, when `key` names no
/// live domain.
pub fn begin_login(key: Key, owner_root: u64, origin: LoginOrigin) -> bool {
    let Some(d) = get(key) else { return false };
    d.owner_root.store(owner_root, Ordering::Release);
    if origin == LoginOrigin::Console {
        d.flags.fetch_or(FLAG_CONSOLE_LOGIN, Ordering::Release);
    } else {
        d.flags.fetch_and(!FLAG_CONSOLE_LOGIN, Ordering::Release);
    }
    true
}

/// How the person a [`LoginGrant`] admits was known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginOrigin {
    /// Their credential, typed at the console.
    Console,
    /// Their key, over an SSH connection.
    Ssh,
    /// The same, and their credential for the one order these words name.
    SshConfirmed([u64; 2]),
    /// Nobody asked: a console with no user.
    Unproven,
}

/// One session that task `task` may start with `SPAWN_F_USER`, until second `until_s`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoginGrant {
    pub task: u32,
    /// The user's root. 0: the system's own session, when nobody is enrolled.
    pub root: u64,
    pub origin: LoginOrigin,
    pub until_s: u64,
}

/// Arm `grant` in the domain `key` names, at second `now_s`. The task's own earlier grant is replaced, never stacked: one
/// credential, one session. `false`, nothing armed, when `key` names no live domain or another task's grant still stands.
pub fn arm_login_grant(key: Key, grant: LoginGrant, now_s: u64) -> bool {
    let Some(d) = get(key) else { return false };
    let mut slot = d.login_grant.lock();
    if slot.is_some_and(|held| held.task != grant.task && now_s <= held.until_s) {
        return false;
    }
    *slot = Some(grant);
    true
}

/// Spend the login grant `task` armed in the domain `key` names, at second `now_s`; `None` when it has none or it has lapsed.
/// It is gone either way. Another task's is left alone.
pub fn take_login_grant(key: Key, task: u32, now_s: u64) -> Option<LoginGrant> {
    let grant = get(key)?.login_grant.lock().take_if(|held| held.task == task)?;
    (now_s <= grant.until_s).then_some(grant)
}

/// Put the domain `key` names in resource partition `partition` (0: the
/// default partition). The value is stored as given: what the hardware can
/// tag is [`crate::qos::effective`]'s question, asked by the callers that
/// hold the machine (`scheduler::set_task_partition`), so this table stays
/// free of any arch dependency.
pub fn set_partition(key: Key, partition: u16) {
    if let Some(d) = get(key) {
        d.partition.store(partition, Ordering::Relaxed);
    }
}

/// Mark whether the partition of the domain `key` names is isolated.
pub fn set_isolated(key: Key, on: bool) {
    if let Some(d) = get(key) {
        if on {
            d.flags.fetch_or(FLAG_ISOLATED, Ordering::Relaxed);
        } else {
            d.flags.fetch_and(!FLAG_ISOLATED, Ordering::Relaxed);
        }
    }
}

/// Is the partition of the Domain `key` names isolated? The switch path's
/// read, like [`partition_of`].
#[inline(always)]
pub fn isolated(key: Key) -> bool {
    key != NONE && DOMAINS.get(index(key)).is_some_and(|d| d.flags.load(Ordering::Relaxed) & FLAG_ISOLATED != 0)
}

/// Time-protect the domain `key` names from every other time-protected
/// Domain (its row opted in), or stop. A Domain created beneath it is
/// time-protected too, as a Domain of its own.
pub fn set_time_protection(key: Key, on: bool) {
    if let Some(d) = get(key) {
        if on {
            d.flags.fetch_or(FLAG_TIME_PROTECT, Ordering::Relaxed);
            TP_ANY.store(true, Ordering::Relaxed);
        } else {
            d.flags.fetch_and(!FLAG_TIME_PROTECT, Ordering::Relaxed);
        }
        d.tp_noted.store(0, Ordering::Relaxed);
    }
}

/// Label the Domain `key` names with a trust class (below [`TRUST_NONE`]); a Domain created beneath it keeps it. `false` for a stale key or the reserved class.
pub fn set_trust(key: Key, class: u8) -> bool {
    let Some(d) = get(key).filter(|_| class != TRUST_NONE) else { return false };
    let _ = d.flags.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |f| Some(f & !TRUST_MASK | (class as u32) << TRUST_SHIFT));
    true
}

/// The trust class of the Domain `key` names; [`TRUST_NONE`] for none. The switch path's read, like [`partition_of`].
#[inline(always)]
pub fn trust_of(key: Key) -> u8 {
    if key == NONE {
        return TRUST_NONE;
    }
    DOMAINS.get(index(key)).map_or(TRUST_NONE, |d| (d.flags.load(Ordering::Relaxed) >> TRUST_SHIFT) as u8)
}

/// Some Domain was put in a time-protection group since boot.
static TP_ANY: AtomicBool = AtomicBool::new(false);

/// Has any Domain opted into time protection? Until one does, the switch
/// path's time protection is one load ([`crate::timeprot::armed`]).
#[inline(always)]
pub fn tp_any() -> bool {
    TP_ANY.load(Ordering::Relaxed)
}

/// The time-protection group of the Domain `key` names: itself when it is
/// time-protected, [`NONE`] when not. The switch path's read, like
/// [`partition_of`].
#[inline(always)]
pub fn tp_group(key: Key) -> Key {
    let on = key != NONE && DOMAINS.get(index(key)).is_some_and(|d| d.flags.load(Ordering::Relaxed) & FLAG_TIME_PROTECT != 0);
    if on { key } else { NONE }
}

/// Note that a protected switch into the Domain `key` names ran the
/// mechanism set `mech`: `true` the first time for that set (write the
/// record), `false` after.
pub fn note_time_protection(key: Key, mech: u8) -> bool {
    let bit = 1u16 << (mech & 0xF);
    DOMAINS.get(index(key)).is_some_and(|d| d.tp_noted.fetch_or(bit, Ordering::Relaxed) & bit == 0)
}

/// The partition of the Domain `key` names; 0 for none. The context-switch
/// path of [`count_entry`]'s kind: read straight from the key's slot with no
/// generation check, since the key is the incoming task's own and its Domain
/// cannot end before the task runs.
#[inline(always)]
pub fn partition_of(key: Key) -> u16 {
    if key == NONE {
        return 0;
    }
    DOMAINS.get(index(key)).map_or(0, |d| d.partition.load(Ordering::Relaxed))
}

/// Is the Domain `key` names `top` itself or beneath it (its `parent` chain,
/// at most [`WALK_MAX`] steps)? `false` for a key that names no live Domain.
pub fn within(key: Key, top: Key) -> bool {
    let mut k = key;
    for _ in 0..=WALK_MAX {
        if k == top {
            return get(k).is_some();
        }
        let Some(d) = get(k) else { return false };
        k = d.parent.load(Ordering::Acquire);
    }
    false
}

/// The next share of memory objects. A number is never used again, so a share outlives every Domain that counted in it.
static NEXT_SHARE: AtomicU64 = AtomicU64::new(1);

fn new_share() -> u64 {
    NEXT_SHARE.fetch_add(1, Ordering::Relaxed)
}

/// The share of memory objects `key` counts in: a number of its own, or for a copy a fork made the one its program has. A key
/// that names no Domain any more has one nobody else is in.
pub fn objects_of(key: Key) -> u64 {
    objects_of_in(key, || ())
}

/// [`objects_of`], with `window` between the look at the slot and the read of its share: the Domain may end there, and another
/// take the slot.
pub fn objects_of_in(key: Key, window: impl FnOnce()) -> u64 {
    let named = |d: &&'static Domain| key != NONE && d.gen.load(Ordering::Acquire) == gen_of(key);
    DOMAINS.get(index(key)).filter(named).and_then(|d| {
        window();
        let share = d.objects.load(Ordering::Acquire);
        named(&d).then_some(share)
    }).unwrap_or(1 << 63 | u64::from(key))
}

/// `child` is a copy of the program of `parent`: one share for both. An exec of another program gives it its own
/// ([`count_objects_alone`]).
#[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
pub fn count_objects_with(child: Key, parent: Key) {
    if let Some(d) = get(child) {
        d.objects.store(objects_of(parent), Ordering::Release);
    }
}

/// `key` runs another program from here, in a new share: the copies of the one before stay together in the old one.
/// `memobj_share_moved` takes the objects it owns along.
pub fn count_objects_alone(key: Key) {
    if let Some(d) = get(key) {
        d.objects.store(new_share(), Ordering::Release);
    }
}

/// Mark the domain `key` names as a security boundary (or not), from its row.
pub fn set_security_boundary(key: Key, on: bool) {
    if let Some(d) = get(key) {
        if on {
            d.flags.fetch_or(FLAG_SECURITY_BOUNDARY, Ordering::Relaxed);
        } else {
            d.flags.fetch_and(!FLAG_SECURITY_BOUNDARY, Ordering::Relaxed);
        }
    }
}

/// Let the decision records of the Domain `key` names leave the machine (or
/// not), from its row.
pub fn set_export_decisions(key: Key, on: bool) {
    if let Some(d) = get(key) {
        if on {
            d.flags.fetch_or(FLAG_EXPORT_DECISIONS, Ordering::Relaxed);
        } else {
            d.flags.fetch_and(!FLAG_EXPORT_DECISIONS, Ordering::Relaxed);
        }
    }
}

/// May the decision records of the Domain `key` names leave the machine? One
/// load, no lock (the record view asks it where a record is written). `false`
/// for a key that names no live Domain.
pub fn exports_decisions(key: Key) -> bool {
    get(key).is_some_and(|d| d.flags.load(Ordering::Relaxed) & FLAG_EXPORT_DECISIONS != 0)
}

/// Tell the servers of the Domain `key` names whose work a message is (or not), from its row.
pub fn set_sees_origin(key: Key, on: bool) {
    if let Some(d) = get(key) {
        if on {
            d.flags.fetch_or(FLAG_SEES_ORIGIN, Ordering::Relaxed);
        } else {
            d.flags.fetch_and(!FLAG_SEES_ORIGIN, Ordering::Relaxed);
        }
    }
}

/// Is a server of the Domain `key` names told whose work a message is? One load, at each accept of a descriptor.
pub fn sees_origin(key: Key) -> bool {
    get(key).is_some_and(|d| d.flags.load(Ordering::Relaxed) & FLAG_SEES_ORIGIN != 0)
}

/// One way: a Domain that may hold private input never loses it, and the
/// Domains it creates are born with it.
pub fn mark_no_dump(key: Key) {
    if let Some(d) = get(key) {
        d.flags.fetch_or(FLAG_NO_DUMP, Ordering::Relaxed);
    }
}

pub fn no_dump(key: Key) -> bool {
    get(key).is_some_and(|d| d.flags.load(Ordering::Relaxed) & FLAG_NO_DUMP != 0)
}

/// Take the one handle a relationship may mint for the Domain `key` names:
/// `true` the first time, `false` once a handle was minted (whoever holds it
/// now, and whether it was closed since) or for a key that names no Domain.
pub fn claim_handle(key: Key) -> bool {
    claim_handle_in(key, || {})
}

/// [`claim_handle`] with `window` run between the unlocked look-up and the lock.
/// The flag is set under [`LIFECYCLE`] on the key checked again there, so a
/// Domain that ended in the window never marks the slot's next occupant.
/// Canary `domain-claim-unlocked-canary`: the look-up before the window is used.
#[doc(hidden)]
pub fn claim_handle_in(key: Key, window: impl FnOnce()) -> bool {
    let Some(early) = get(key) else { return false };
    window();
    let _g = LIFECYCLE.lock();
    let Some(d) = rechecked(key, early) else { return false };
    let was = d.flags.fetch_or(FLAG_HANDLE_MINTED, Ordering::AcqRel);
    was & FLAG_HANDLE_MINTED == 0
}

/// Give back a claim whose mint failed (a full table), so it can be asked again.
pub fn unclaim_handle(key: Key) {
    unclaim_handle_in(key, || {});
}

/// [`unclaim_handle`] with `window` run as in [`claim_handle_in`]: a stale key
/// never clears the claim of the Domain that took its slot.
#[doc(hidden)]
pub fn unclaim_handle_in(key: Key, window: impl FnOnce()) {
    let Some(early) = get(key) else { return };
    window();
    let _g = LIFECYCLE.lock();
    if let Some(d) = rechecked(key, early) {
        d.flags.fetch_and(!FLAG_HANDLE_MINTED, Ordering::AcqRel);
    }
}

/// Under [`LIFECYCLE`]: `key` looked up again, `early` with the canary.
fn rechecked(key: Key, early: &'static Domain) -> Option<&'static Domain> {
    if cfg!(feature = "domain-claim-unlocked-canary") {
        Some(early)
    } else {
        get(key)
    }
}

/// Is `key` a Domain a `Cap<Domain>` may still name? The key's generation
/// is compared, so a handle to a Domain that ended answers `false`, and so
/// does one whose slot another Domain has taken since.
pub fn held(key: Key) -> bool {
    held_in(key, || {})
}

/// [`held`] with `window` run between the two loads that decide it (host tests).
#[doc(hidden)]
pub fn held_in(key: Key, window: impl FnOnce()) -> bool {
    get_in(key, window).is_some()
}

/// The key of the live Domain in table slot `index`, [`NONE`] for a free one.
/// This names whoever holds the slot now, without checking a generation. No authority may be derived from it.
pub fn key_at(index: usize) -> Key {
    DOMAINS.get(index).filter(|d| d.live.load(Ordering::Acquire) != 0).map_or(NONE, |d| {
        key_of(index, d)
    })
}

/// Record the DICE measurement of the image a domain started from.
pub fn set_measurement(key: Key, measurement: [u8; 32]) {
    if let Some(d) = get(key) {
        *d.measurement.lock() = measurement;
    }
}

/// The DICE measurement of the image the domain `key` names started from;
/// `None` for a key that names no domain. All zeros: none was recorded.
pub fn measurement(key: Key) -> Option<[u8; 32]> {
    get(key).map(|d| *d.measurement.lock())
}

/// Domains alive right now.
pub fn count() -> usize {
    DOMAINS.iter().filter(|d| d.live.load(Ordering::Relaxed) != 0).count()
}
