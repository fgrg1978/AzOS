// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The addresses a task unmaps come back to it after a quarantine (`handlers::mmap_unmapped`, `azos_mm::va_reuse`), through the real
// `sys_mmap`, `sys_munmap` and `sys_mprotect`. Included into `mod handlers` (see `lib.rs`).
// Mutants in tools/test/mutants.tsv (`va-*`).

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_mm::vmm::{handle_demand_fault, table_frames};

const ANON: u64 = u64::MAX;
const RW: u64 = 3;
/// Above every module window, whose addresses a native task does not get back.
const BRK: u64 = 0x0600_0000;
const LIMIT: usize = (azos_limits::MM_VA_QUARANTINE_MIB as usize) << 20;
const MAX: usize = azos_mm::pager::MAX_MAP_BYTES;
const ENOMEM: i64 = -(azos_abi::error::Status::NoMemory as i64);
const EINVAL: i64 = -(azos_abi::error::Status::Invalid as i64);

fn new_space(linux: bool) -> usize {
    let old = azos_sched::current_user_pt();
    if old != 0 {
        azos_sched::shim_forget_space(old);
    }
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    azos_sched::shim_set_page_limit(0);
    azos_sched::shim_set_mem_locked(false);
    azos_sched::shim_set_sched_class(3);
    azos_sched::shim_set_brk(BRK);
    // A new space has handed out nothing: without this the cursor is the last space's, whose lists are gone.
    azos_sched::update_user_mmap_low(azos_sched::user_mmap_area().1 as u64);
    azos_sched::shim_set_linux(linux);
    pt
}

fn map(len: usize) -> usize {
    let r = sys_mmap(0, len as u64, RW, 0, ANON, 0);
    assert!(r > 0, "mmap of {len:#x}: {r}");
    r as usize
}

fn unmap(at: usize, len: usize) {
    assert_eq!(sys_munmap(at as u64, len as u64), 0);
}

fn faults(pt: usize, va: usize) -> bool {
    handle_demand_fault(azos_sched::shim_space(pt), va).is_err()
}

/// **A loop of maps and unmaps never runs out**, of addresses or of page tables: each size is mapped, touched and unmapped until it
/// has passed the whole address space eight times. Two hours of it are more rounds of the same.
#[test]
fn map_loop_never_runs_out() {
    let _g = serial();
    let (_, ceiling) = azos_sched::user_mmap_area();
    for linux in [false, true] {
        for len in [MAX, 1 << 20] {
            let pt = new_space(linux);
            let (mut lowest, mut highest) = (usize::MAX, 0);
            for _ in 0..8 * ceiling / len {
                let at = map(len);
                assert!(handle_demand_fault(azos_sched::shim_space(pt), at).is_ok());
                (lowest, highest) = (lowest.min(at), highest.max(at + len));
                unmap(at, len);
            }
            // What waits, the range just unmapped, the one just mapped, and an eighth that shares a slot.
            let most = LIMIT + LIMIT / 8 + 3 * len;
            assert!(highest - lowest <= most, "linux {linux}, {len:#x}: {lowest:#x} to {highest:#x}");
            assert!(table_frames(pt) <= most / (512 * PAGE_SIZE) + 6, "linux {linux}, {len:#x}: {} page tables", table_frames(pt));
        }
    }
}

/// **Once as many ranges wait as can, a round of maps needs no new page table**: it takes addresses an earlier round left, or
/// a range given back before the rounds, however far from them. `NTEST.ELF`'s soak compares its charge after such rounds.
/// Mutant `va-full-list-loses-ranges`.
#[test]
fn warm_rounds_need_no_table() {
    let _g = serial();
    const APART: usize = 2 << 20;
    let table = PAGE_SIZE / 8 * PAGE_SIZE;
    for older in [0, 1, 3, 8] {
        let pt = new_space(false);
        let shared = |len: usize| {
            let at = mmap_place_shared(pt, len).expect("room in the mmap area");
            mmap_area_placed(at, at + len);
            at
        };
        let mut left = Vec::new();
        for _ in 0..older {
            left.extend([map(PAGE_SIZE), shared(PAGE_SIZE)]);
            map(APART);
            shared(APART);
        }
        left.iter().for_each(|&at| unmap(at, PAGE_SIZE));
        let mut tables: std::collections::BTreeSet<usize> = left.iter().map(|at| at / table).collect();
        let round = || {
            let anon = map(2 * PAGE_SIZE);
            unmap(anon, 2 * PAGE_SIZE);
            let region = shared(PAGE_SIZE);
            unmap(region, PAGE_SIZE);
            [anon / table, (anon + PAGE_SIZE) / table, region / table]
        };
        for _ in 0..azos_limits::MM_VA_QUARANTINE_RANGES {
            tables.extend(round());
        }
        for i in 0..600 {
            let used = round();
            assert!(used.iter().all(|t| tables.contains(t)), "{older} older pairs, round {i}: {used:x?} beyond {tables:x?}");
        }
    }
}

/// **A stale pointer faults while its range waits**, and the range is handed out again only once the quarantine was given back behind it.
#[test]
fn freed_address_waits_its_turn() {
    let _g = serial();
    host_needs!(LIMIT > 0, "CONFIG_MM_VA_QUARANTINE_MIB=4");
    for linux in [false, true] {
        let pt = new_space(linux);
        let len = 16 * PAGE_SIZE;
        let stale = map(len);
        assert!(!faults(pt, stale));
        unmap(stale, len);
        let mut behind = 0;
        loop {
            assert!(faults(pt, stale) && faults(pt, stale + len - PAGE_SIZE), "a stale pointer reads memory again");
            let at = map(len);
            if at < stale + len && stale < at + len {
                break;
            }
            unmap(at, len);
            behind += len;
            assert!(behind <= 2 * LIMIT, "never handed out again");
        }
        assert!(behind + len > LIMIT, "linux {linux}: out after {behind:#x} bytes");
    }
}

/// The quarantine holds back what the kernel picks, not what the program names: a hint and an exact placement land in a waiting range.
#[test]
fn named_address_does_not_wait() {
    let _g = serial();
    new_space(true);
    let (len, other) = (4 * PAGE_SIZE, map(4 * PAGE_SIZE));
    let at = map(len);
    for flags in [0, MMAP_MAP_EXACT] {
        unmap(at, len);
        assert_eq!(sys_mmap(at as u64, len as u64, RW, flags, ANON, 0), at as i64);
    }
    let over = sys_mmap(at as u64, len as u64, RW, MMAP_MAP_EXACT, ANON, 0);
    assert_eq!(over, -(azos_abi::error::Status::Exists as i64), "it is a mapping again");
    unmap(at, len);
    let across = sys_mmap(at as u64, 2 * len as u64, RW, MMAP_MAP_EXACT, ANON, 0);
    assert_eq!(across, -(azos_abi::error::Status::Exists as i64), "half of it is still mapped, at {other:#x}");
}

/// The break and the mmap area of a native task are one range of addresses with nothing between: a map that no longer fits above the
/// break is refused, not placed over what the task reserved below it and has not touched.
#[test]
fn area_never_covers_the_break() {
    let _g = serial();
    new_space(false);
    let mut held = Vec::new();
    loop {
        let at = sys_mmap(0, MAX as u64, RW, 0, ANON, 0);
        if at < 0 {
            break;
        }
        assert!(held.iter().all(|&h: &i64| at + MAX as i64 <= h || h + MAX as i64 <= at), "{at:#x} lies over {held:x?}");
        held.push(at);
    }
    assert_eq!(held.len(), (azos_sched::user_mmap_area().1 - BRK as usize) / MAX);
}

/// The `address-reuse` records since `after`: the verdict and the numbers.
fn reuse_records(after: u64) -> Vec<(u8, [u64; 3])> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq > after && r.rule == azos_decision::Rule::AddressReuse as u8 && r.subject == 1 {
            v.push((r.verdict, r.n));
        }
    });
    v
}

/// With no other address left, a range that waits is handed out early or kept, as the build says, and the record tells which.
/// Mutants `va-early-ignores-level` (in the cell that refuses), `va-early-untold`.
#[test]
fn full_space_ends_the_wait() {
    let _g = serial();
    let start = azos_decision::total();
    new_space(false);
    let hold = |len: usize| sys_mmap(0, len as u64, 0, 0, ANON, 0);
    let first = hold(1 << 20);
    assert!(first > 0);
    for len in [MAX, 1 << 20, PAGE_SIZE] {
        while hold(len) > 0 {}
    }
    assert!(reuse_records(start).is_empty(), "nothing waited while the space filled");
    unmap(first as usize, 1 << 20);
    let early = azos_limits::MM_VA_EARLY_REUSE;
    let pages = (1u64 << 20) / PAGE_SIZE as u64;
    assert_eq!(hold(1 << 20), if early { first } else { azos_abi::error::Status::NoMemory.to_syscall_ret() });
    let verdict = if early { azos_decision::Verdict::Admit } else { azos_decision::Verdict::Refuse } as u8;
    assert_eq!(reuse_records(start), [(verdict, [pages, pages, 1])]);
    assert_eq!(hold(PAGE_SIZE), azos_abi::error::Status::NoMemory.to_syscall_ret());
    assert_eq!(reuse_records(start).len(), if early { 1 } else { 2 }, "with nothing waiting there is nothing to tell");
}

/// An unmapped address is not opened again by a change of permission: the range that holds it would be handed out under the page.
#[test]
fn mprotect_opens_no_freed_page() {
    let _g = serial();
    for linux in [false, true] {
        new_space(linux);
        let (len, keep) = (4 * PAGE_SIZE, map(PAGE_SIZE));
        let at = map(len);
        map(PAGE_SIZE);
        unmap(at, len);
        assert_eq!(sys_mprotect(at as u64, PAGE_SIZE as u64, RW), ENOMEM, "linux {linux}");
        assert_eq!(sys_mprotect(keep as u64, PAGE_SIZE as u64, 1), 0);
    }
}

/// A child has its parent's break and cursor, so also what the parent gave back below and above them.
#[test]
fn child_reuses_parents_addresses() {
    let _g = serial();
    let parent = new_space(false);
    let at = map(1 << 20);
    map(PAGE_SIZE);
    unmap(at, 1 << 20);
    let child = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::shim_forget_space(child);
    let (p, c) = (azos_sched::shim_space(parent), azos_sched::shim_space(child));
    c.inherit_returned(p);
    assert_eq!(c.returned(|r| r.holds(at, at + (1 << 20))), Some(true));
    azos_sched::shim_end_space(child);
    let again = azos_sched::shim_space(child);
    assert_eq!(again.returned(|r| r.holds(at, at + PAGE_SIZE)), Some(false), "a space made anew starts with none");
    azos_sched::shim_forget_space(child);
}

/// The guards of a mapping are part of it: they fault, cost nothing, no later map lands in them, and they go back with it.
#[test]
fn guards_belong_to_the_map() {
    let _g = serial();
    let pt = new_space(false);
    let (len, pages) = (6 * PAGE_SIZE, azos_sched::shim_user_pages());
    let at = sys_mmap(0, len as u64, RW, MMAP_MAP_GUARDS, ANON, 0);
    assert!(at > 0, "{at}");
    let at = at as usize;
    assert_eq!(azos_sched::shim_user_pages() - pages, 4, "the guards are not charged");
    assert!(faults(pt, at) && faults(pt, at + len - PAGE_SIZE));
    assert!((1..5).all(|i| !faults(pt, at + i * PAGE_SIZE)));
    let later = map(PAGE_SIZE);
    assert!(later >= at + len || later + PAGE_SIZE <= at, "{later:#x} is a guard");
    unmap(at, len);
    assert_eq!(azos_sched::shim_user_pages() - pages, 1);
    assert!(LIMIT == 0 || azos_sched::shim_space(pt).returned(|r| r.holds(at, at + len)) == Some(true), "the guards stayed out");

    let made = sys_mmap(0, len as u64, RW, MMAP_MAP_GUARDS | MMAP_MAP_POPULATE, ANON, 0) as usize;
    assert!(azos_mm::vmm::translate(pt, made).is_none() && azos_mm::vmm::translate(pt, made + len - PAGE_SIZE).is_none());
    assert!(azos_mm::vmm::translate(pt, made + PAGE_SIZE).is_some());
    for (len, flags) in [(2 * PAGE_SIZE, MMAP_MAP_GUARDS), (len, MMAP_MAP_GUARDS | MMAP_MAP_EXACT)] {
        assert_eq!(sys_mmap(at as u64, len as u64, RW, flags, ANON, 0), EINVAL);
    }
}

/// The ring-3 Linux runtime grows its break by mapping where its run ends: the hint that names the break goes there, whatever
/// range is ready to be handed out again.
#[test]
fn break_hint_grows_the_run() {
    let _g = serial();
    new_space(false);
    let hole = map(1 << 20);
    let run = map(PAGE_SIZE);
    unmap(hole, 1 << 20);
    azos_sched::shim_space(azos_sched::current_user_pt()).returned(|r| while r.release_one() {});
    let end = (run + PAGE_SIZE) as u64;
    assert_eq!(sys_mmap(end, PAGE_SIZE as u64, RW, 0, ANON, 0), end as i64);
    assert_eq!(map(PAGE_SIZE), hole, "without the hint the ready range is first");
    assert_eq!(map(PAGE_SIZE), hole + PAGE_SIZE, "its first page is taken");
}

/// Every address of a native task from its first break on, or of a Linux task's mmap area, in units of `UNIT`: what the test says is
/// mapped, against what the handlers say was given back, the break and the cursor.
struct Book {
    linux: bool,
    live: Vec<bool>,
    maps: Vec<(usize, usize)>,
    draw: u64,
}

const UNIT: usize = if LIMIT / 4 > 1 << 20 { LIMIT / 4 } else { 1 << 20 };
/// Few enough maps that the ready list holds every hole between them, with what waits.
const MAPS: usize = azos_mm::pager::MAPPINGS_PER_SPACE.saturating_sub(8);
const NO_ROOM_LEFT: i64 = azos_abi::error::Status::NoMemory.to_syscall_ret();

impl Book {
    fn new(linux: bool, seed: u64) -> Book {
        new_space(linux);
        assert!(!crate::module_window::contains(BRK as usize, BRK as usize + UNIT));
        Book { linux, live: vec![false; azos_sched::user_mmap_area().1 / UNIT], maps: Vec::new(), draw: 2 * seed + 1 }
    }

    fn next(&mut self) -> usize {
        self.draw = self.draw.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.draw >> 33) as usize
    }

    fn first(&self) -> usize {
        if self.linux { azos_sched::user_mmap_area().0 / UNIT } else { BRK as usize / UNIT }
    }

    /// The break and the cursor.
    fn edges() -> (usize, usize) {
        let ceiling = azos_sched::user_mmap_area().1;
        let low = match azos_sched::update_user_mmap_low(0) as usize { 0 => ceiling, low => low };
        (azos_sched::update_user_brk(0) as usize / UNIT, low / UNIT)
    }

    /// Is there a run of `n` units with nothing mapped from `from` on?
    fn room(&self, from: usize, n: usize) -> bool {
        self.live[from..].split(|&l| l).any(|free| free.len() >= n)
    }

    fn note(&mut self, at: i64, n: usize, why: &str) {
        let p = at as usize / UNIT;
        assert_eq!(at as usize % UNIT, 0, "{why}: {at:#x}");
        assert!(p >= self.first() && p + n <= self.live.len(), "{why}: {at:#x} is outside");
        assert!(!self.live[p..p + n].contains(&true), "{why}: {at:#x} lies over a live map");
        self.live[p..p + n].fill(true);
        self.maps.push((p, n));
    }

    /// `n` units where the kernel picks, `hint` passed on. `false`: refused, which is only right when no run of `n` is free.
    fn map(&mut self, n: usize, hint: usize) -> bool {
        let at = sys_mmap(hint as u64, (n * UNIT) as u64, 0, 0, ANON, 0);
        if at == NO_ROOM_LEFT {
            assert!(!self.room(self.first(), n), "refused {n} units with room for them: {:x?}, {:?}", Self::edges(), self.maps);
            return false;
        }
        self.note(at, n, "map");
        true
    }

    /// As a shared object or a device window is placed, in the mmap area.
    fn map_shared(&mut self, n: usize) {
        match mmap_place_shared(azos_sched::current_user_pt(), n * UNIT) {
            Ok(at) => {
                mmap_area_placed(at, at + n * UNIT);
                self.note(at as i64, n, "shared map");
            }
            Err(_) => {
                let from = if self.linux { self.first() } else { Self::edges().0 };
                assert!(!self.room(from, n), "refused a shared map of {n} units: {:x?}, {:?}", Self::edges(), self.maps);
            }
        }
    }

    fn map_exact(&mut self, p: usize, n: usize) {
        let at = sys_mmap((p * UNIT) as u64, (n * UNIT) as u64, 0, MMAP_MAP_EXACT, ANON, 0);
        if at > 0 {
            assert_eq!(at as usize, p * UNIT);
            return self.note(at, n, "exact map");
        }
        assert!(p + n > self.live.len() || self.live[p..p + n].contains(&true), "refused {n} free units at {p}: {at}");
    }

    fn unmap(&mut self, p: usize, n: usize) {
        unmap(p * UNIT, n * UNIT);
        self.live[p..p + n].fill(false);
        let cut = |&(q, m): &(usize, usize)| [(q, p.min(q + m).saturating_sub(q)), (q.max(p + n), (q + m).saturating_sub(q.max(p + n)))];
        self.maps = self.maps.iter().flat_map(cut).filter(|&(_, m)| m != 0).collect();
    }

    /// Every address handed out and not mapped was given back, once; none beyond them was.
    fn check(&self, why: usize) {
        let (brk, low) = Self::edges();
        let space = azos_sched::shim_space(azos_sched::current_user_pt());
        for u in self.first()..self.live.len() {
            let ours = u >= low || (!self.linux && u < brk);
            let listed = space.returned(|r| r.holds(u * UNIT, (u + 1) * UNIT)) == Some(true);
            assert!(ours || !self.live[u], "step kind {why}: unit {u} is mapped and never handed out");
            assert_eq!(listed, ours && !self.live[u], "step kind {why}: unit {u}, break {brk}, cursor {low}, {:?}", self.maps);
        }
    }
}

/// **No address is lost, handed out twice or refused with room**, over seven kinds of step in random order: a map, a map in the area,
/// an unmap, an unmap of part, an unmap of any range (holes, ranges given back before, several maps), a map at a named address, and a
/// space filled until it refuses and given back on both sides of where the break met the area.
#[test]
fn no_address_is_lost() {
    let _g = serial();
    assert!(MAPS >= 8, "a space with so few records keeps too few ranges to look at");
    for (linux, seed) in [(false, 0), (true, 0), (false, 1), (true, 1), (false, 2), (true, 2)] {
        let mut b = Book::new(linux, seed);
        let mut met = 0;
        for _ in 0..1500 {
            let (draw, units) = (b.next(), b.live.len());
            let (mut kind, x) = (draw % 7, (draw >> 3) / 7);
            let n = 1 + x % 3;
            if b.maps.len() >= MAPS && matches!(kind, 0 | 1 | 3 | 5) {
                kind = 2;
            }
            if b.maps.is_empty() && matches!(kind, 2 | 3) {
                kind = 0;
            }
            match kind {
                0 => { b.map(n, 0); }
                1 => b.map_shared(n),
                2 => { let (p, m) = b.maps[x % b.maps.len()]; b.unmap(p, m); }
                3 => { let (p, m) = b.maps[x % b.maps.len()]; b.unmap(p + (x >> 8) % m, 1); }
                4 => { let p = b.first() + x % (units - b.first()); b.unmap(p, (1 + (x >> 10) % 8).min(units - p).min(MAX / UNIT)); }
                5 if linux => { let p = b.first() + x % (units - b.first()); b.map_exact(p, n); }
                5 => { b.map(n, azos_sched::update_user_brk(0) as usize); }
                _ if (x >> 4) % 16 == 0 => {
                    for big in [MAX / UNIT, 3, 1] {
                        while b.maps.len() < MAPS && b.map(big, 0) {}
                    }
                    let (brk, low) = Book::edges();
                    if !linux && brk == low && low + 2 <= units {
                        met += 1;
                        b.unmap(brk - 2, 2);
                        b.unmap(low, 2);
                        assert!(b.map(4, 0), "the two sides of the boundary are one range");
                    }
                    while b.maps.len() > MAPS / 2 {
                        let (p, m) = b.maps[0];
                        b.unmap(p, m);
                    }
                }
                _ => {}
            }
            b.check(kind);
        }
        assert!(linux || met > 0, "the break never met the area");
    }
}

/// The break of a native task meets the cursor of its mmap area. A map given back on each side of that point makes one range, and
/// both sides of it serve again, alone and as one.
#[test]
fn boundary_range_serves_again() {
    let _g = serial();
    let mut b = Book::new(false, 0);
    b.map_shared(2);
    while b.map(1, 0) {}
    let (brk, low) = Book::edges();
    assert_eq!(brk, low, "the space is full");
    b.unmap(brk - 1, 1);
    b.unmap(low, 1);
    b.check(0);
    assert!(b.map(2, 0), "{:x?}", Book::edges());
    assert!(!b.map(1, 0));
}

/// A program unmaps every second page, as many as the ready list holds, then all of them in one call: every page is given back once,
/// and the whole range can be mapped again.
#[test]
fn one_unmap_over_many_ranges() {
    let _g = serial();
    new_space(false);
    let pages = 2 * azos_mm::pager::MAPPINGS_PER_SPACE;
    let hold = |n: usize| sys_mmap(0, (n * PAGE_SIZE) as u64, 0, 0, ANON, 0);
    let at = hold(pages) as usize;
    assert!(hold(1) > 0);
    for i in (0..pages).step_by(2) {
        unmap(at + i * PAGE_SIZE, PAGE_SIZE);
    }
    unmap(at, pages * PAGE_SIZE);
    let space = azos_sched::shim_space(azos_sched::current_user_pt());
    space.returned(|r| while r.release_one() {});
    assert_eq!(space.returned(|r| r.holds(at, at + pages * PAGE_SIZE)), Some(true));
    assert_eq!(hold(pages), at as i64);
}

/// An exact placement far below the cursor leaves the addresses between the two to the next maps.
#[test]
fn skipped_addresses_serve_next() {
    let _g = serial();
    new_space(true);
    let (floor, ceiling) = azos_sched::user_mmap_area();
    assert_eq!(sys_mmap(floor as u64, PAGE_SIZE as u64, 0, MMAP_MAP_EXACT, ANON, 0), floor as i64);
    let at = sys_mmap(0, MAX as u64, 0, 0, ANON, 0);
    assert!(at as usize > floor && at as usize + MAX <= ceiling, "{at:#x}");
}
