// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bindings expose only object pages and flush translations before releasing frames.

use crate::common::TestMem;
use crate::domain::{walk, FakeUnit};
use azos_dma::bind::{self, Binding, BindError, Table};
use azos_dma::owned::MapLog;
use azos_dma::IdentityDomain;
use azos_dma::{Direction, DmaAddr, DmaDomain, DmaError, DomainKind, DomainOps};
use azos_iommu::domain::IoDomain;
use azos_iommu::pgtable::PtKind;
use azos_iommu::{DomainMode, Flavour, Invalidation};
use std::sync::Mutex;

const PAGE: u64 = 0x1000;

/// The kernel's `&self` face of a domain: the `&mut self` logic behind a lock.
struct Locked(Mutex<IoDomain<8>>);

impl DmaDomain for Locked {
    fn map(&self, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError> {
        self.0.lock().unwrap().map(pa, len, dir)
    }
    fn unmap(&self, bus: DmaAddr, len: usize) -> Result<(), DmaError> {
        self.0.lock().unwrap().unmap(bus, len)
    }
    fn settle(&self) -> Result<(), DmaError> {
        self.0.lock().unwrap().settle()
    }
    fn coherent(&self) -> bool {
        true
    }
    fn kind(&self) -> DomainKind {
        DomainOps::kind(&*self.0.lock().unwrap())
    }
    fn enable(&self) -> Result<(), DmaError> {
        self.0.lock().unwrap().enable()
    }
    fn allow_msi(&self, doorbell: u64) -> Result<(), DmaError> {
        self.0.lock().unwrap().allow_msi(doorbell)
    }
}

/// A translating domain with an empty table.
fn ring3_domain() -> (&'static TestMem, &'static FakeUnit, &'static Locked) {
    ring3_domain_of(Invalidation::Strict)
}

fn ring3_domain_of(inv: Invalidation) -> (&'static TestMem, &'static FakeUnit, &'static Locked) {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let io = IoDomain::new(0x20, Flavour::Riscv, unit.fmt, unit, mem, true).unwrap().with_invalidation(inv);
    let d: &'static Locked = Box::leak(Box::new(Locked(Mutex::new(io))));
    d.enable().unwrap();
    assert_eq!(unit.attached.lock().unwrap()[0], (0x20, DomainMode::Translate { root_pa: mem.page(0) }));
    (mem, unit, d)
}

static NO_IOMMU: IdentityDomain = IdentityDomain::new(true);

/// A two-page object at `pa`, of thread 7 of process 7.
fn object(pa: u64) -> Binding {
    Binding { owner: 7, group: 7, dev: 3, obj: 0x101, pa, len: 2 * PAGE as usize, bus: DmaAddr(0), domain: &NO_IOMMU }
}

/// Only a mapped object's pages become readable and writable. Neighboring and unrelated pages stay unreachable.
/// Canary: `dma-bind-skip-map-canary` skips domain insertion and makes even the bound pages unreachable.
#[test]
fn a_device_reaches_its_object_and_no_other_page() {
    let (mem, unit, d) = ring3_domain();
    let mut b = object(0x8010_0000);
    assert_eq!(walk(mem, unit.fmt, b.pa), None, "an empty domain reaches nothing");
    b.bus = bind::map(d, b.pa, b.len, Direction::Bidirectional).unwrap();
    assert_eq!(b.bus, DmaAddr(b.pa));
    for page in [b.bus.0, b.bus.0 + PAGE] {
        let (pa, perm) = walk(mem, unit.fmt, page).expect("a page of the object is not reachable: the device read faults");
        assert_eq!(pa, page);
        assert!(perm.read && perm.write, "bidirectional");
    }
    for outside in [b.bus.0 - PAGE, b.bus.0 + 2 * PAGE, 0x8000_0000, 0x9000_0000] {
        assert_eq!(walk(mem, unit.fmt, outside), None, "{outside:#x} outside the object is reachable");
    }
}

/// Unmap and flush before releasing the reference, which can free the frames.
/// **Canary.** Calling `drop_ref` before unmap releases frames while still mapped.
#[test]
fn a_binding_ends_unmapped_and_flushed_before_its_frames_go() {
    let (mem, unit, d) = ring3_domain();
    let mut b = Binding { domain: d, ..object(0x8020_0000) };
    b.bus = bind::map(d, b.pa, b.len, Direction::FromDevice).unwrap();
    let flushes = unit.flushed();
    let mut seen = None;
    bind::release(&b, |obj| {
        let reachable = [b.bus.0, b.bus.0 + PAGE].iter().any(|&p| walk(mem, unit.fmt, p).is_some());
        seen = Some((obj, reachable, unit.flushed()));
    })
    .unwrap();
    let (obj, reachable, flushed) = seen.expect("the reference was not given back");
    assert_eq!(obj, b.obj);
    assert!(!reachable, "the frames' reference went while the device could still reach them");
    assert!(flushed > flushes, "the reference went before the unit dropped its cached translations");
}

/// A lazy domain owes the flush of an unmap; `release` pays it before the frames' reference goes.
/// **Mutation.** Dropping the `settle` call in `bind::release` frees the frames with the flush still owed.
#[test]
fn lazy_binding_flushed_before_free() {
    let (_mem, unit, d) = ring3_domain_of(crate::invalidation::LAZY);
    let mut b = Binding { domain: d, ..object(0x8040_0000) };
    b.bus = bind::map(d, b.pa, b.len, Direction::FromDevice).unwrap();
    let before = unit.flushed();
    let mut at_drop = None;
    bind::release(&b, |_| at_drop = Some(unit.flushed())).unwrap();
    assert!(at_drop.expect("the reference was not given back") > before, "the frames went with the unit's flush still owed");
    assert!(d.0.lock().unwrap().is_empty());
}

/// **Mutation.** Dropping the `settle` in `MapLog::unmap_all` gives the pages back with the flush owed, or ignores a refused one.
#[test]
fn map_log_pays_the_flush() {
    let (_mem, unit, d) = ring3_domain_of(crate::invalidation::LAZY);
    let mut log: MapLog<2> = MapLog::new();
    for pa in [0x8050_0000, 0x8051_0000] {
        log.map(d, pa, PAGE as usize, Direction::ToDevice).unwrap();
    }
    let before = unit.flushed();
    assert_eq!(log.unmap_all(d), 0);
    assert!(unit.flushed() > before && d.0.lock().unwrap().is_empty(), "the pages may go with the flush owed");
    log.map(d, 0x8052_0000, PAGE as usize, Direction::ToDevice).unwrap();
    *unit.fail_flush.lock().unwrap() = true;
    assert_eq!(log.unmap_all(d), 1, "a refused flush must keep the pages");
}

/// After a failed flush, retain the reference and account its bytes as leaked because the unit may cache a translation.
/// Canary: `azos_dma::canary_free_anyway(true)` releases the reference prematurely.
#[test]
fn a_failed_flush_keeps_the_frames() {
    let (_mem, unit, d) = ring3_domain();
    let mut b = Binding { domain: d, ..object(0x8030_0000) };
    b.bus = bind::map(d, b.pa, b.len, Direction::ToDevice).unwrap();
    *unit.fail_flush.lock().unwrap() = true;
    let kept = azos_dma::leaked_bytes();
    let mut dropped = false;
    assert_eq!(bind::release(&b, |_| dropped = true), Err(DmaError::Iommu));
    assert!(!dropped, "the frames' reference went though the unit may still translate them");
    assert!(azos_dma::leaked_bytes() >= kept + b.len as u64, "the kept bytes were not counted");
}

/// Confirmed rollback lets the caller free frames. An unconfirmed rollback returns `MaybeMapped` and leaves the domain nonempty.
/// Canary: `map-keeps-frames-canary` returns a plain refusal even though the mapping may survive.
#[test]
fn a_map_whose_flush_fails_twice_may_still_be_mapped() {
    let (mem, unit, d) = ring3_domain();
    *unit.fail_flushes.lock().unwrap() = 1;
    assert_eq!(d.map(0x8070_0000, PAGE as usize, Direction::ToDevice), Err(DmaError::Iommu), "taken back");
    assert_eq!(walk(mem, unit.fmt, 0x8070_0000), None, "a map taken back left a translation");
    assert!(d.0.lock().unwrap().is_empty(), "the second flush confirmed the table: the domain is as it was");
    *unit.fail_flush.lock().unwrap() = true;
    assert_eq!(
        d.map(0x8078_0000, PAGE as usize, Direction::ToDevice),
        Err(DmaError::MaybeMapped),
        "the unit confirmed nothing: the frames must stay"
    );
}

/// Only blocked or translating functions may receive a writable register window.
/// **Canary.** `attach-assumed-canary` treats pass-through and unknown as confined.
#[test]
fn a_function_the_unit_did_not_block_is_not_confined() {
    use azos_iommu::{AttachLog, Attached};
    let mut log: AttachLog<2> = AttachLog::new();
    assert!(!log.confines(0x10), "never noted");
    assert!(log.note(0x10, Attached::Bypass));
    assert!(!log.confines(0x10), "pass-through (a Block the unit refused)");
    assert!(log.note(0x10, Attached::Block));
    assert!(log.confines(0x10), "blocked");
    assert!(log.note(0x18, Attached::from(DomainMode::Translate { root_pa: 0x1000 })));
    assert!(log.confines(0x18), "translating");
    assert!(!log.note(0x20, Attached::Block), "a full log");
    assert!(!log.confines(0x20), "a function the log could not hold is unknown");
}

/// Report the original partial-map error only after confirming the rollback flush. Otherwise return `MaybeMapped` and retain frames.
/// Canary: `map-keeps-frames-canary` reports the original error without confirmed rollback.
#[test]
fn a_map_that_failed_in_the_page_table_is_flushed_back_or_keeps_its_frames() {
    // Two pages either side of a 2 MiB boundary: the second needs a new leaf table.
    let (len, base) = (2 * PAGE as usize, 0x8020_0000 - PAGE);
    let (mem, unit, d) = ring3_domain();
    mem.set_limit(mem.count() + 2);
    let flushes = unit.flushed();
    assert_eq!(d.map(base, len, Direction::ToDevice), Err(DmaError::NoMemory));
    assert_eq!(walk(mem, unit.fmt, base), None, "the first page stayed mapped");
    assert!(unit.flushed() > flushes, "the rollback was not flushed");
    let (mem, unit, d) = ring3_domain();
    mem.set_limit(mem.count() + 2);
    *unit.fail_flush.lock().unwrap() = true;
    assert_eq!(d.map(base, len, Direction::ToDevice), Err(DmaError::MaybeMapped), "the unit confirmed nothing");
    assert!(!d.0.lock().unwrap().is_empty());
}

/// Use the boot attach and settle log to check that a refused Block adds no record and preserves pass-through.
/// Canary: `attach-assumed-canary` logs an attach the unit refused.
#[test]
fn settle_notes_a_refused_block_as_nothing_and_a_translating_function_as_translate() {
    use azos_iommu::{attach_noting, settle, settle_function, AttachLog, Attached, Settled};
    let unit = FakeUnit::leak(PtKind::RiscvSv, 3);
    let mut log: AttachLog<4> = AttachLog::new();
    unit.refuse_attach.lock().unwrap().push(0x28);
    for rid in [0x10, 0x18, 0x20, 0x28] {
        let r = attach_noting(unit, rid, DomainMode::Bypass, &mut |how| {
            log.note(rid, how);
        });
        assert_eq!(r.is_ok(), rid != 0x28);
    }
    assert_eq!(log.get(0x28), None, "a refused attach is not noted");
    unit.refuse_attach.lock().unwrap().push(0x10);
    let blocked = settle(false, false, false);
    assert_eq!(blocked, Settled::Blocked);
    assert!(settle_function(unit, 0x10, blocked, &mut |how| {
        log.note(0x10, how);
    })
    .is_err());
    assert_eq!(log.get(0x10), Some(Attached::Bypass), "the function keeps what it had");
    assert!(!log.confines(0x10), "a function whose Block was refused reads confined");
    settle_function(unit, 0x18, settle(false, false, false), &mut |how| {
        log.note(0x18, how);
    })
    .unwrap();
    assert!(log.confines(0x18));
    assert!(unit.attached.lock().unwrap().contains(&(0x18, DomainMode::Block)), "the unit was asked");
    settle_function(unit, 0x20, settle(true, true, false), &mut |how| {
        log.note(0x20, how);
    })
    .unwrap();
    assert_eq!(log.get(0x20), Some(Attached::Translate));
    // Pass-through retains the init record without asking the unit.
    let asked = unit.attached.lock().unwrap().len();
    settle_function(unit, 0x20, settle(true, false, false), &mut |_| panic!("pass-through notes nothing")).unwrap();
    assert_eq!(unit.attached.lock().unwrap().len(), asked);
}

/// Failing closed, a bound function that does not translate is blocked by the unit, and a function no domain
/// confines starts blocked; failing open, both pass through. Canary: `fail-closed-ignored-canary`.
#[test]
fn unconfined_is_blocked_failing_closed() {
    use azos_iommu::{settle, settle_function, unconfined, Settled};
    let unit = FakeUnit::leak(PtKind::RiscvSv, 3);
    assert_eq!(unconfined(true), DomainMode::Block);
    assert_eq!(unconfined(false), DomainMode::Bypass);
    assert_eq!(settle(true, false, false), Settled::PassThrough);
    for fail_closed in [false, true] {
        assert_eq!(settle(true, true, fail_closed), Settled::Translating);
        assert_eq!(settle(false, true, fail_closed), Settled::Blocked);
        assert_eq!(settle(false, false, fail_closed), Settled::Blocked);
    }
    let s = settle(true, false, true);
    assert_eq!(s, Settled::Blocked, "bound but not translating");
    settle_function(unit, 0x40, s, &mut |_| {}).unwrap();
    assert!(unit.attached.lock().unwrap().contains(&(0x40, DomainMode::Block)), "the unit was told to block it");
}

/// A ring-3 domain is recorded as translating only after the unit accepts it.
/// **Canary.** `translate-assumed-canary` records it before it is enabled.
#[test]
fn a_domain_is_noted_translating_only_once_the_unit_took_it() {
    use azos_iommu::{enable_noting, AttachLog, Attached};
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut log: AttachLog<2> = AttachLog::new();
    let mut d = IoDomain::<8>::new(0x30, Flavour::Riscv, unit.fmt, unit, mem, true).unwrap();
    unit.refuse_attach.lock().unwrap().push(0x30);
    assert!(enable_noting(&mut d, &mut |how| {
        log.note(0x30, how);
    })
    .is_err());
    assert_eq!(log.get(0x30), None, "the unit refused the domain");
    unit.refuse_attach.lock().unwrap().clear();
    enable_noting(&mut d, &mut |how| {
        log.note(0x30, how);
    })
    .unwrap();
    assert_eq!(log.get(0x30), Some(Attached::Translate));
}

/// Allow one binding per object. Only the owner's process may end it, by any thread, and exit drains that
/// owner's bindings alone. Canary: remove the process match from `Table::take` to let another one end it.
#[test]
fn the_table_keeps_one_binding_per_object_and_its_owner() {
    let mut t: Table<8> = Table::new();
    let a = object(0x8040_0000);
    let b = Binding { owner: 9, group: 8, obj: 0x102, ..object(0x8050_0000) };
    t.insert(a).unwrap();
    assert_eq!(t.insert(Binding { dev: 4, ..a }), Err(BindError::Busy), "an object bound to a second device");
    assert_eq!(t.can_insert(a.group, 4, a.obj), Err(BindError::Busy));
    t.insert(b).unwrap();
    t.insert(Binding { obj: 0x103, ..b }).unwrap();
    for (owner, obj) in [(20u32, 0x110u32), (21, 0x111), (22, 0x112), (23, 0x113), (24, 0x114)] {
        t.insert(Binding { owner, group: owner, obj, ..a }).unwrap();
    }
    assert_eq!(t.insert(Binding { owner: 25, group: 25, obj: 0x115, ..a }), Err(BindError::Full));
    assert_eq!(t.take(b.group, a.dev, a.obj), None, "another process ended the binding");
    assert_eq!(t.take(b.owner, b.dev, b.obj), None, "a thread is no process");
    let ta = t.take(a.group, a.dev, a.obj).expect("the owner's take");
    assert_eq!(ta.binding, a);
    t.finish(ta, false);
    assert_eq!(t.begin_exit(b.owner), Some(b.dev));
    assert_eq!(t.begin_exit(b.owner), None, "all its bindings of the device leave together");
    let mut drained = 0;
    while let Some(tb) = t.take_exiting(b.owner, b.dev) {
        assert_eq!(t.can_insert(30, b.dev, 0x130), Err(BindError::Busy), "a map between the stop and the last end");
        t.finish(tb, false);
        drained += 1;
    }
    assert_eq!(drained, 2);
    assert_eq!(t.can_insert(30, b.dev, 0x130), Ok(()));
    assert_eq!(t.len(), 5, "the others' bindings stay");
}

/// Reusing a domain with mappings would expose them to the ring-3 device.
/// **Canary.** `domain-empty-canary` reports a domain with a mapping as empty.
#[test]
fn a_domain_with_a_mapping_left_is_not_handed_to_ring_3() {
    let (_mem, _unit, d) = ring3_domain();
    assert!(d.0.lock().unwrap().is_empty(), "a fresh domain");
    let bus = d.map(0x8060_0000, PAGE as usize, Direction::ToDevice).unwrap();
    assert!(!d.0.lock().unwrap().is_empty(), "a domain with a mapping left reads as empty");
    d.unmap(bus, PAGE as usize).unwrap();
    assert!(d.0.lock().unwrap().is_empty(), "and empty again once it is taken back");
}

/// After a failed unmap flush, cached translations may survive and the domain must stay unavailable for reuse.
/// Canary: `domain-stale-canary` incorrectly reports an empty domain.
#[test]
fn a_failed_flush_leaves_the_domain_not_empty() {
    let (_mem, unit, d) = ring3_domain();
    let bus = d.map(0x8068_0000, PAGE as usize, Direction::ToDevice).unwrap();
    *unit.fail_flush.lock().unwrap() = true;
    assert_eq!(d.unmap(bus, PAGE as usize), Err(DmaError::Iommu));
    assert!(!d.0.lock().unwrap().is_empty(), "a domain whose flush failed reads as empty");
}

/// Reuse a domain with live ring-3 bindings, or one that is translating and empty.
/// **Canary.** `ring3-reuse-canary` refuses a second map of a live device.
#[test]
fn ring_3_gets_its_own_live_domain_again_and_another_only_empty() {
    use azos_dma::bind::reuse_for_ring3;
    assert!(reuse_for_ring3(true, false, true), "ring 3's own domain, its bindings live");
    assert!(reuse_for_ring3(true, true, false), "an empty translating domain");
    assert!(!reuse_for_ring3(true, false, false), "a kernel driver's with a mapping left");
    assert!(!reuse_for_ring3(false, true, true), "one that does not translate");
}

fn take_exit(t: &mut Table<8>, owner: u32) -> Option<bind::Taken> {
    let dev = t.begin_exit(owner)?;
    t.take_exiting(owner, dev)
}

/// Even a full table must park a failed end and block rebinding, limiting crashes to one retained object. Quota spans threads.
/// **Canaries.** Drop the `Parked` test in `Table::can_insert`, or
/// `park-drop-canary` (the end frees the record): the restarted driver binds again.
#[test]
fn a_parked_device_takes_no_new_binding_and_a_process_has_a_share() {
    let mut t: Table<8> = Table::new();
    let a = object(0x8070_0000);
    t.insert(a).unwrap();
    let ending = take_exit(&mut t, a.owner).unwrap();
    // Others fill the table while the end runs outside its lock.
    for g in 0..7u32 {
        t.insert(Binding { owner: 100 + g, group: 100 + g, dev: 50 + g, obj: 0x400 + g, ..a }).unwrap();
    }
    t.finish(ending, true);
    assert!(take_exit(&mut t, a.owner).is_none(), "a parked binding ends for nobody");
    let mut t2: Table<8> = Table::new();
    let restarted = Binding { owner: 8, group: 8, obj: 0x200, ..a };
    t2.insert(a).unwrap();
    let e = take_exit(&mut t2, a.owner).unwrap();
    t2.finish(e, true);
    assert_eq!(t2.insert(restarted), Err(BindError::Parked), "the device of a parked binding took a new one");
    assert_eq!(t.can_insert(8, a.dev, 0x201), Err(BindError::Parked), "the park was lost when the table filled");
    assert_eq!(Table::<8>::PER_PROCESS, 2);
    for (i, owner) in [9u32, 10].into_iter().enumerate() {
        t2.insert(Binding { owner, group: 9, dev: 10 + i as u32, obj: 0x300 + i as u32, ..a }).unwrap();
    }
    assert_eq!(
        t2.insert(Binding { owner: 11, group: 9, dev: 20, obj: 0x302, ..a }),
        Err(BindError::Quota),
        "a third thread of the process past its share"
    );
}

/// Canary `kept-any-function`: a function nobody drives goes on mastering the bus because the firmware names memory for it.
#[test]
fn only_displays_go_on() {
    let on = [0x03_0000, 0x03_8000].map(azos_iommu::is_display);
    let off = [0x02_0000, 0x0C_0330, 0x04_0300, 0, 0x103_0000].map(azos_iommu::is_display);
    assert_eq!((on, off), ([true; 2], [false; 5]));
}

/// Canary `kept-function-cut`: the firmware's screen, confined to its own memory, loses the bus and goes dark. A driver ends that.
#[test]
fn firmware_function_left_running() {
    use azos_iommu::{AttachLog, Attached};
    let mut log = AttachLog::<2>::new();
    log.note(0x10, Attached::Kept);
    log.note(0x18, Attached::Translate);
    assert!(log.confines(0x10), "it reaches the firmware's memory only");
    assert_eq!([0x10, 0x18, 0x20].map(|r| log.left_running(r)), [true, false, false]);
    log.note(0x10, Attached::Translate);
    assert!(log.confines(0x10) && !log.left_running(0x10));
}
