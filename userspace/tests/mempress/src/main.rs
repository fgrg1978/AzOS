// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Domain's frame budget is under the machine's RAM. Touched pages pass the starting free count only if reclaim takes them.
//! This program holds back from `warning` until `normal`. A refused mmap is an answer.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use core::sync::atomic::{AtomicU64, Ordering};

use azos_abi::syscall_nr::{SHM_ATTR_SWAPPABLE, SHM_ATTR_VOLATILE, SHM_CREATE_ATTR_SHIFT};
use azos_idl::Cap;
use azos_inspect_lib::Inspector;
use azos_libsys as sys;
use sys::dev::{MemCtlCall, MemCtlClient};

const RW: sys::Prot = sys::Prot::READ_WRITE;

/// How long a step waits on the kernel before it says the kernel did not act.
const PATIENCE_MS: u64 = 60_000;
const TICK_MS: u64 = 20;
/// A memory object every kernel makes, whatever its `MM_MEMOBJ_MAX_PAGES`.
const OBJECT_PAGES: usize = 64;

fn page_words() -> usize {
    sys::page_size() / 8
}

fn say(s: &[u8], nums: &[(&[u8], u64)]) {
    let mut buf = [0u8; 160];
    let mut n = 0;
    let mut put = |b: &[u8]| {
        for &c in b {
            if n < buf.len() {
                buf[n] = c;
                n += 1;
            }
        }
    };
    put(b"[MEMPRESS] ");
    put(s);
    for (k, v) in nums {
        put(b" ");
        put(k);
        put(b"=");
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut x = *v;
        loop {
            i -= 1;
            d[i] = b'0' + (x % 10) as u8;
            x /= 10;
            if x == 0 {
                break;
            }
        }
        put(&d[i..]);
    }
    sys::println(&buf[..n]);
}

fn fail(s: &[u8], nums: &[(&[u8], u64)]) -> ! {
    say(s, nums);
    sys::exit(1);
}

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x
}

/// A page WKdm stores at a tenth of its size or less: one word in sixty-four is
/// unique and the others are zero, so it is never a same-filled page (those
/// cost no bytes and reach no medium), and the medium the fill needs stays
/// within a gate volume.
fn compressible(page: u64, i: usize) -> u64 {
    if i % 64 == 0 {
        mix(page << 16 | i as u64) | 1
    } else {
        0
    }
}

fn incompressible(page: u64, i: usize) -> u64 {
    mix(page << 16 | i as u64) ^ mix(i as u64 + 1)
}

/// The words of the page at `base`, which is in a mapping this program made and still has.
fn page_at(base: usize) -> &'static [AtomicU64] {
    // SAFETY: a mapped page (above), aligned, reached only through these atomic words.
    unsafe { core::slice::from_raw_parts(base as *const AtomicU64, page_words()) }
}

/// The store is the fault.
fn write_page(base: usize, page: u64, f: fn(u64, usize) -> u64) {
    for (i, w) in page_at(base).iter().enumerate() {
        w.store(f(page, i), Ordering::Relaxed);
    }
}

/// The first word of the page that is not what [`write_page`] wrote.
fn check_page(base: usize, page: u64, f: fn(u64, usize) -> u64) -> Option<usize> {
    page_at(base).iter().enumerate().position(|(i, w)| w.load(Ordering::Relaxed) != f(page, i))
}

/// The Domain's pressure, as its Port tells it.
struct Pressure {
    port: sys::Cap<sys::targets::Port>,
    level: u8,
    told: u64,
}

impl Pressure {
    fn bind() -> Self {
        let port = sys::port::create().and_then(|p| sys::port::bind(p.as_ref(), sys::port::Source::Pressure, 0).map(|()| p));
        match port {
            Ok(port) => Pressure { port, level: 0, told: 0 },
            Err(e) => fail(b"FAIL no pressure port", &[(b"rc", e.code() as u64)]),
        }
    }

    fn drain(&mut self) {
        while let Ok(Some(ev)) = sys::port::poll(self.port.as_ref()) {
            if let Some(l) = sys::port::pressure_level(&ev) {
                self.level = l;
                self.told += 1;
                say(b"event", &[(b"level", l as u64), (b"told", self.told)]);
            }
        }
    }

    /// Hold back until the Domain is told `normal` again, or the patience runs
    /// out (a storm that may not take this Domain's pages never answers). The
    /// answer: it was told.
    fn wait_normal(&mut self) -> bool {
        let mut waited = 0;
        self.drain();
        while self.level != 0 && waited < PATIENCE_MS {
            sys::sleep(TICK_MS);
            waited += TICK_MS;
            self.drain();
        }
        self.level == 0
    }

    fn wait_level(&mut self, level: u8) -> bool {
        let mut waited = 0;
        self.drain();
        while self.level != level && waited < PATIENCE_MS {
            sys::sleep(TICK_MS);
            waited += TICK_MS;
            self.drain();
        }
        self.level == level
    }
}

fn map(pages: usize) -> Option<usize> {
    let r = map_word((pages * sys::page_size()) as u64, RW);
    (r > 0).then_some(r as usize)
}

/// One mapped run of pages and the number of its first page.
#[derive(Clone, Copy)]
struct Run {
    base: usize,
    first: u64,
}

const MAX_RUNS: usize = 512;
static mut RUNS: [Run; MAX_RUNS] = [Run { base: 0, first: 0 }; MAX_RUNS];

fn runs() -> &'static mut [Run; MAX_RUNS] {
    // SAFETY: one thread, and the reference is not kept across calls.
    unsafe { &mut *(&raw mut RUNS) }
}

/// Map and write `target` pages of `chunk`, paced by the pressure events. The
/// runs it made and the pages they hold, which is less than `target` when the
/// kernel stopped giving room.
fn fill(p: &mut Pressure, target: usize, chunk: usize) -> (usize, usize) {
    let (mut n, mut pages, mut refused, mut untold) = (0usize, 0usize, 0u64, 0u64);
    let mut waited = 0;
    while pages < target && n < MAX_RUNS {
        if !p.wait_normal() {
            untold += 1;
            if untold == 2 {
                break;
            }
        }
        let Some(base) = map(chunk) else {
            refused += 1;
            if waited >= PATIENCE_MS {
                break;
            }
            sys::sleep(TICK_MS);
            waited += TICK_MS;
            continue;
        };
        waited = 0;
        for i in 0..chunk {
            write_page(base + i * sys::page_size(), (pages + i) as u64, compressible);
        }
        runs()[n] = Run { base, first: pages as u64 };
        n += 1;
        pages += chunk;
        sys::sleep(TICK_MS);
    }
    say(b"filled", &[(b"pages", pages as u64), (b"target", target as u64), (b"refused", refused), (b"untold", untold)]);
    (n, pages)
}

/// Read every page back: the runs in the order given by `rev`.
fn verify(n: usize, chunk: usize, rev: bool) {
    for k in 0..n {
        if k % 16 == 0 {
            say(b"verifying", &[(b"run", k as u64), (b"ms", sys::vdso_uptime_ms())]);
        }
        let r = runs()[if rev { n - 1 - k } else { k }];
        for i in 0..chunk {
            if let Some(w) = check_page(r.base + i * sys::page_size(), r.first + i as u64, compressible) {
                fail(b"contents FAIL", &[(b"page", r.first + i as u64), (b"word", w as u64)]);
            }
        }
    }
}

fn release(n: usize, chunk: usize) {
    for r in &runs()[..n] {
        unmap_word(r.base as u64, (chunk * sys::page_size()) as u64);
    }
}

fn volatile_object(pages: usize) -> (azos_abi::cap::HandleWord, usize) {
    let cap = sys::call_error::word_of(sys::mem::create(pages as u64, sys::SHM_RW | (SHM_ATTR_VOLATILE << SHM_CREATE_ATTR_SHIFT)));
    if cap < 0 {
        fail(b"purge FAIL create", &[(b"pages", pages as u64)]);
    }
    let va = sys::call_error::word_of(sys::mem::map(cap as azos_abi::cap::HandleWord));
    if va <= 0 {
        fail(b"purge FAIL map", &[]);
    }
    for i in 0..pages {
        write_page(va as usize + i * sys::page_size(), i as u64, compressible);
    }
    (cap as azos_abi::cap::HandleWord, va as usize)
}

/// The first page number of the shared object's pages, apart from the runs'.
const SHARED_FIRST: u64 = 1 << 32;

/// A swappable shared object the program writes once and then leaves alone, so
/// its pages are the coldest the Domain has when the pressure comes. Its
/// mapping.
fn swappable_object(pages: usize) -> usize {
    let cap = sys::call_error::word_of(sys::mem::create(pages as u64, sys::SHM_RW | (SHM_ATTR_SWAPPABLE << SHM_CREATE_ATTR_SHIFT)));
    if cap < 0 {
        fail(b"shared FAIL create", &[(b"pages", pages as u64)]);
    }
    let va = sys::call_error::word_of(sys::mem::map(cap as azos_abi::cap::HandleWord));
    if va <= 0 {
        fail(b"shared FAIL map", &[]);
    }
    for i in 0..pages {
        write_page(va as usize + i * sys::page_size(), SHARED_FIRST + i as u64, compressible);
    }
    va as usize
}

/// Every page of the shared object is what was written, whether it stayed or
/// went to the pool and came back through the object.
fn verify_object(va: usize, pages: usize) {
    for i in 0..pages {
        if let Some(w) = check_page(va + i * sys::page_size(), SHARED_FIRST + i as u64, compressible) {
            fail(b"contents FAIL shared", &[(b"page", i as u64), (b"word", w as u64)]);
        }
    }
    say(b"shared PASS", &[(b"pages", pages as u64)]);
}

/// The superpage blocks this step breaks up and the compactor puts back together.
const BLOCK: usize = 2 * 1024 * 1024;
/// The first page number of the pages left in the blocks, apart from the others'.
const BLOCK_FIRST: u64 = 1 << 33;

/// A mapping of one block at a block's boundary: cut out of one of two blocks.
fn map_block() -> Option<usize> {
    let whole = map(2 * BLOCK / sys::page_size())?;
    let at = whole.next_multiple_of(BLOCK);
    if at != whole {
        unmap_word(whole as u64, (at - whole) as u64);
    }
    unmap_word((at + BLOCK) as u64, (whole + BLOCK - at) as u64);
    Some(at)
}

/// Leave one page in every free block of the machine, so that none is whole while most of RAM is free: the first touch of
/// a block's mapping takes a whole run of frames for it, and all but one page go back. The compactor must then clear a
/// block, and every page left must hold what was written. Nothing to do on a kernel that does not compact.
fn scatter(tree: &mut Inspector<'_>, free: usize) {
    let Ok(Some(before)) = tree.read_u64("memory/blocks_cleared") else { return };
    let most = (free / (BLOCK / sys::page_size()) + 8).min(MAX_RUNS);
    let mut n = 0;
    while n < most {
        let Some(at) = map_block() else {
            fail(b"compaction FAIL no block mapped", &[(b"held", n as u64)]);
        };
        write_page(at, BLOCK_FIRST + n as u64, compressible);
        unmap_word((at + sys::page_size()) as u64, (BLOCK - sys::page_size()) as u64);
        runs()[n] = Run { base: at, first: BLOCK_FIRST + n as u64 };
        n += 1;
    }
    let (mut waited, mut cleared) = (0, before);
    while cleared == before && waited < PATIENCE_MS {
        sys::sleep(TICK_MS);
        waited += TICK_MS;
        cleared = tree.read_u64("memory/blocks_cleared").ok().flatten().unwrap_or(before);
    }
    let whole = tree.read_u64("memory/blocks_free").ok().flatten().unwrap_or(0);
    let told: [(&[u8], u64); 4] = [(b"held", n as u64), (b"whole", whole), (b"cleared", cleared - before), (b"free", free_pages(tree))];
    if cleared == before {
        fail(b"compaction FAIL no block cleared", &told);
    }
    verify(n, 1, false);
    release(n, 1);
    say(b"compaction PASS", &told);
}

struct MemCtl {
    ep: azos_abi::cap::HandleWord,
}

impl MemCtl {
    /// `true`: the object has been purged.
    fn say(&self, cap: azos_abi::cap::HandleWord, volatile: bool) -> bool {
        let mem = Cap::<sys::dev::memctl::VolatileMem>::from_raw(cap);
        let mut c = MemCtlClient::new(sys::dev::Ep(self.ep));
        match sys::dev::value(if volatile { c.set_volatile(mem) } else { c.set_nonvolatile(mem) }) {
            Ok(purged) => purged,
            Err(code) => fail(b"purge FAIL memctl", &[(b"code", code as u64)]),
        }
    }
}

/// Reclaim does not touch an object nobody marked, and one marked and unmarked
/// with no pressure keeps its bytes: the half of the round trip a purge that
/// fires on anything would fail.
fn purge_control(ctl: &MemCtl) {
    let (cap, va) = volatile_object(8);
    if ctl.say(cap, true) || ctl.say(cap, false) {
        fail(b"purge FAIL purged with no pressure", &[]);
    }
    for i in 0..8 {
        if check_page(va + i * sys::page_size(), i as u64, compressible).is_some() {
            fail(b"purge FAIL contents of a held object", &[(b"page", i as u64)]);
        }
    }
    if let Some(shm) = sys::Cap::from_raw(cap) {
        let _ = sys::mem::release(shm);
    }
    say(b"purge control PASS", &[]);
}

/// Hold pages that do not compress until the budget refuses more: the charge
/// stays at the limit, and that is what takes the system past its own
/// watermark. The runs it made.
fn hold_incompressible(p: &mut Pressure, chunk: usize) -> usize {
    let (mut n, mut held, mut refused) = (0usize, 0u64, 0);
    while refused < 8 && n < MAX_RUNS {
        let Some(base) = map(chunk) else {
            refused += 1;
            sys::sleep(TICK_MS);
            continue;
        };
        for i in 0..chunk {
            write_page(base + i * sys::page_size(), held + i as u64, incompressible);
        }
        runs()[n] = Run { base, first: held };
        n += 1;
        held += chunk as u64;
        p.drain();
    }
    say(b"incompressible held", &[(b"pages", held)]);
    n
}

fn purge_round_trip(ctl: &MemCtl, p: &mut Pressure, cap: azos_abi::cap::HandleWord, chunk: usize) {
    let held = hold_incompressible(p, chunk);
    let mut waited = 0;
    while !ctl.say(cap, true) {
        if waited >= PATIENCE_MS {
            fail(b"purge FAIL never purged", &[(b"level", p.level as u64)]);
        }
        sys::sleep(TICK_MS);
        waited += TICK_MS;
    }
    if !ctl.say(cap, false) {
        fail(b"purge FAIL set_nonvolatile says kept", &[]);
    }
    let again = sys::call_error::word_of(sys::mem::map(cap));
    if again >= 0 {
        fail(b"purge FAIL a purged object mapped", &[]);
    }
    if let Some(shm) = sys::Cap::from_raw(cap) {
        let _ = sys::mem::release(shm);
    }
    // The budget is all held: a rebuild is what a program gives room for.
    release(held, chunk);
    let (fresh, va) = volatile_object(8);
    for i in 0..8 {
        if check_page(va + i * sys::page_size(), i as u64, compressible).is_some() {
            fail(b"purge FAIL rebuilt object", &[(b"page", i as u64)]);
        }
    }
    if let Some(shm) = sys::Cap::from_raw(fresh) {
        let _ = sys::mem::release(shm);
    }
    say(b"purge PASS", &[(b"rc", again.unsigned_abs() as u64), (b"waited_ms", waited)]);
}

/// A range of this many bytes crosses a boundary of the 2 MiB blocks a page
/// table covers wherever it is placed, so touching it builds a table.
const RANGE_BYTES: usize = 4 * 1024 * 1024;

/// Take the charge to the limit with a range nothing has touched yet and wait
/// to be told. The budget has answered by refusing the mappings; a range it
/// charged is the program's, and touching it must work: the charge was taken
/// when it was mapped, and the page tables the touch builds are the kernel's
/// to take at the limit.
fn run_into_the_limit(p: &mut Pressure, chunk: usize) {
    let chunk = chunk.max(RANGE_BYTES / sys::page_size());
    let Some(far) = map(chunk) else {
        fail(b"limit FAIL the range was refused", &[]);
    };
    let mut refused = 0u64;
    let mut small = 0u64;
    while map(chunk).is_some() {}
    let why = loop {
        let r = map_word(sys::page_size() as u64, RW);
        if r <= 0 {
            break r;
        }
        small += 1;
    };
    while map(1).is_none() && refused < 4 {
        refused += 1;
    }
    // Its own limit is what refused it, not the machine: the charge is a mapping short of the limit at most.
    let own = sys::domain::own().ok();
    let (used, limit) = own.map_or((0, 0), |o| (o.pages_used as usize, o.page_limit.unwrap_or(0) as usize));
    if limit == 0 || used > limit || used + chunk < limit {
        fail(b"limit FAIL refused away from its own limit", &[(b"used", used as u64), (b"limit", limit as u64)]);
    }
    if !p.wait_level(2) {
        fail(
            b"pressure FAIL never told critical",
            &[(b"level", p.level as u64), (b"used", used as u64), (b"limit", limit as u64), (b"small", small), (b"error", why.unsigned_abs() as u64)],
        );
    }
    say(b"pressure told at the limit", &[(b"told", p.told)]);
    if cfg!(feature = "pressure-freeze-test") {
        say(b"holding critical pressure", &[]);
        let until = sys::uptime_ecall().saturating_add(PATIENCE_MS * 1_000_000);
        while sys::uptime_ecall() < until {
            sys::sleep(TICK_MS);
            p.drain();
            if p.level != 2 {
                fail(b"pressure FAIL no longer critical", &[(b"level", p.level as u64)]);
            }
        }
        say(b"survived critical pressure", &[]);
        return;
    }
    for i in 0..chunk {
        write_page(far + i * sys::page_size(), i as u64, compressible);
    }
    for i in 0..chunk {
        if check_page(far + i * sys::page_size(), i as u64, compressible).is_some() {
            fail(b"limit FAIL contents", &[(b"page", i as u64)]);
        }
    }
    say(b"limit PASS", &[(b"refused", refused), (b"used", used as u64), (b"limit", limit as u64)]);
}

/// The public introspection region: the machine's free pages are nowhere else.
fn tree() -> Inspector<'static> {
    let Ok(map) = sys::inspect_map(azos_abi::cap::SHM_INSPECT_PUBLIC) else {
        fail(b"FAIL no introspection region", &[]);
    };
    match Inspector::from_words(map, None) {
        Ok(tree) => tree,
        Err(_) => fail(b"FAIL the introspection region does not open", &[]),
    }
}

fn free_pages(tree: &mut Inspector<'_>) -> u64 {
    tree.read_u64("memory/pages_free").ok().flatten().unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut tree = tree();
    let free = free_pages(&mut tree) as usize;
    let target = free + free / 2;
    let chunk = (free / 64).max(16);
    say(b"start", &[(b"free", free as u64), (b"target", target as u64), (b"chunk", chunk as u64), (b"page", sys::page_size() as u64)]);
    let mut p = Pressure::bind();
    if cfg!(feature = "pressure-freeze-test") {
        run_into_the_limit(&mut p, chunk);
        sys::exit(0);
    }
    let Some(ep) = sys::dev::lookup(sys::dev::key::MEMCTL, 0) else {
        fail(b"FAIL no memctl endpoint", &[]);
    };
    let ctl = MemCtl { ep };
    scatter(&mut tree, free);
    purge_control(&ctl);
    let (victim, _) = volatile_object(OBJECT_PAGES);
    if ctl.say(victim, true) {
        fail(b"purge FAIL marked after a purge nobody asked for", &[]);
    }
    let shared = swappable_object(OBJECT_PAGES);

    let (n, pages) = fill(&mut p, target, chunk);
    if pages < target {
        // Rows that stop reclaim on purpose end here, with what they got back.
        verify(n, chunk, false);
        verify_object(shared, OBJECT_PAGES);
        say(b"contents of the partial fill PASS", &[(b"pages", pages as u64)]);
        sys::exit(0);
    }
    say(b"past RAM PASS", &[(b"pages", pages as u64), (b"free_at_start", free as u64)]);
    verify(n, chunk, false);
    verify(n, chunk, true);
    verify_object(shared, OBJECT_PAGES);
    say(b"contents PASS", &[(b"pages", pages as u64), (b"free_now", free_pages(&mut tree))]);
    release(n, chunk);

    purge_round_trip(&ctl, &mut p, victim, chunk);
    run_into_the_limit(&mut p, chunk);
    sys::exit(0);
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(1);
}

/// `sys::mem::map_anon` as the word these checks compare: the address, or the
/// negative status.
fn map_word(len: u64, prot: sys::Prot) -> isize {
    sys::mem::map_anon(len as usize, prot).map_or_else(|e| e.word(), |p| p.as_ptr() as isize)
}

/// `sys::mem::unmap_anon` as the word these checks compare: 0, or the
/// negative status (`Invalid` for address 0, without the call).
fn unmap_word(addr: u64, len: u64) -> isize {
    match core::ptr::NonNull::new(addr as usize as *mut u8) {
        // SAFETY: the test returns its own unused mappings.
        Some(at) => unsafe { sys::mem::unmap_anon(at, len as usize) }.map_or_else(|e| e.word(), |()| 0),
        None => sys::E_INVAL,
    }
}
