// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `stress [PHASE[,PHASE..]|all] [SECONDS] [SEED]`: races on every CPU, and what must hold checked after each phase.
//!
//! | phase | what races | what must hold |
//! |---|---|---|
//! | `map`   | map, protect, cut and unmap in several threads, the kernel reading the same pages; one file mapped and unmapped by two threads | new pages are zero, bytes read back, no store through an unmapped page, no file mapping after its revoke |
//! | `lent`  | one region mapped by several processes, revoked, released or left | no access after the revoke answered, no store lost |
//! | `life`  | spawns of an image larger than one read buffer, exits and stops, from several parents | arguments, image and exit code of each child; a reaped one is off the task list |
//! | `ring`  | a restriction against passes, waits for children against their end and their cancel | a refusal is for good, each entry and each child completes once |
//! | `calls` | servers that end with a call in service, futex ping-pong | a caller always gets an answer, no wake is lost |
//!
//! With no argument the image's configuration says what to run. The first line prints the seed: the same three arguments
//! make the same choices again. The interleaving is the machine's.
//! Each phase works in child processes, so a hang or a fault ends as that child's exit code. A child prints why it failed.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_inspect_lib::{str_in, u64_in, Inspector, Source, Value};
use azos_libsys as sys;
use core::sync::atomic::{AtomicU32, Ordering};
use sys::targets::{Domain, Shm};
use sys::{Cap, CapRef, Role, RoleEntry};

mod calls;
mod filed;
mod lent;
mod life;
mod map;
mod plan;
mod ring;

use plan::{number, Books as Outcome, Ledger, Look, Others, Plan, Quiet, Rng};

const IMAGE: &[u8] = b"/fat/STRESS.ELF\0";
/// This program in the task list.
const LISTED: &[u8] = b"STRESS.ELF";
/// A child's exit when all it checked held, and when something did not (it has printed what).
const GOOD: i32 = 0;
const BAD: i32 = 1;
/// How long a child waits for anything before it calls it a hang, and how long its parent waits for the child to say so.
const HANG_MS: u64 = 20_000;
const PATIENCE_MS: u64 = 2 * HANG_MS;

// ── Output: one line, one write ─────────────────────────────────────────────

fn say(what: &[u8], nums: &[(&[u8], u64)]) {
    let mut buf = [0u8; 240];
    let mut n = 0;
    let mut put = |b: &[u8]| {
        let k = b.len().min(buf.len() - n);
        buf[n..n + k].copy_from_slice(&b[..k]);
        n += k;
    };
    put(b"[STRESS] ");
    put(what);
    for (k, v) in nums {
        put(b" ");
        put(k);
        put(b"=");
        put(decimal(*v, &mut [0; 20]));
    }
    sys::println(&buf[..n]);
}

fn decimal(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buf[i..];
        }
    }
}

/// A child's end when a check failed.
fn bad(what: &[u8], nums: &[(&[u8], u64)]) -> ! {
    say(what, nums);
    sys::exit(BAD)
}

fn now_ms() -> u64 {
    sys::vdso_uptime_ms()
}

/// `done` within `ms`, asked once a millisecond.
fn until(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let end = now_ms() + ms;
    while !done() {
        if now_ms() >= end {
            return false;
        }
        sys::sleep(1);
    }
    true
}

// ── Threads ─────────────────────────────────────────────────────────────────

const THREADS: usize = 3;

#[repr(C, align(16))]
struct Stack([u8; 16 * 1024]);
static mut STACKS: [Stack; THREADS] = [const { Stack([0; 16 * 1024]) }; THREADS];
/// The kernel clears a thread's word as it ends.
static ALIVE: [AtomicU32; THREADS] = [const { AtomicU32::new(0) }; THREADS];

/// Start `entry(_, _, arg)` as thread `i`, which is not running.
fn thread(i: usize, entry: sys::ThreadEntry, arg: u64) {
    ALIVE[i].store(1, Ordering::Release);
    let top = (&raw mut STACKS) as usize + (i + 1) * core::mem::size_of::<Stack>();
    // SAFETY: stack `i` is free while thread `i` does not run, and its word is a static.
    if let Err(e) = unsafe { sys::thread::create_with_tls(entry, top, arg, ALIVE[i].as_ptr(), 0) } {
        bad(b"FAIL no thread", &[(b"i", i as u64), (b"rc", e.code() as u64)]);
    }
}

fn joined(i: usize, ms: u64) -> bool {
    until(ms, || ALIVE[i].load(Ordering::Acquire) == 0)
}

// ── Children: this image again, its mode in argv[1] ─────────────────────────

/// A child: its handle, and the number the task list shows it under.
struct Kid {
    task: Cap<Domain>,
    id: u32,
}

type Started = Result<Kid, sys::call_error::SpawnError>;

/// A child in `mode`, with `shm` lent to it.
fn start(mode: &[u8], args: &[&[u8]], shm: Option<&Cap<Shm>>) -> Started {
    use sys::call_error::SpawnError;
    use sys::Move;
    let mut argv = [0u8; 512];
    let mut n = 0;
    for a in [b"stress".as_slice(), mode].iter().chain(args) {
        argv.get_mut(n..n + a.len()).ok_or(SpawnError::Invalid)?.copy_from_slice(a);
        // The byte after it stays 0.
        n += a.len() + 1;
    }
    let argv = argv.get(..n).ok_or(SpawnError::Invalid)?;
    let moves = [Move::console(), Move::handle(Role::Grant(0), shm.map_or(0, |s| s.raw() as u64))];
    let moves = &moves[..1 + usize::from(shm.is_some())];
    let mut room = [0u8; azos_abi::ushell::SPAWN_REQ_SIZE + 2 * core::mem::size_of::<Move>() + 512];
    let req = sys::spawn::encode(&mut room, sys::SPAWN_F_DOMAIN_CAP | sys::SPAWN_F_DIE_WITH_PARENT, moves, argv, &[]);
    let launch = sys::domain::launch_for(IMAGE)?;
    let child = sys::domain::spawn(launch, IMAGE, Some(req.ok_or(SpawnError::Invalid)?))?;
    Ok(Kid { task: child.task.ok_or(SpawnError::Invalid)?, id: child.id })
}

/// [`start`] of a mode that takes a seed and a time.
fn start_timed(mode: &[u8], seed: u64, ms: u64, shm: Option<&Cap<Shm>>) -> Started {
    start(mode, &[decimal(seed, &mut [0; 20]), decimal(ms, &mut [0; 20])], shm)
}

/// The exit code of `child`, within `ms`. One that does not end is stopped, and has no code.
fn reap(child: &Kid, ms: u64) -> Option<i32> {
    match sys::domain::wait(child.task.as_ref(), ms * 1_000_000) {
        Ok(note) => Some(note.code()),
        Err(_) => {
            let _ = sys::domain::stop(&child.task, sys::domain::Stop::force(sys::StopReason::TEST).subtree());
            let _ = sys::domain::wait(child.task.as_ref(), HANG_MS * 1_000_000);
            None
        }
    }
}

/// Run `modes` at once, each with a seed of its own, for `ms`. Did each end well?
fn crowd<const N: usize>(modes: [&[u8]; N], seeds: &mut Rng, ms: u64) -> bool {
    let kids = modes.map(|m| start_timed(m, seeds.draw() >> 1, ms, None));
    let mut good = true;
    for (kid, mode) in kids.iter().zip(modes) {
        let end = match kid {
            Ok(k) => reap(k, ms + PATIENCE_MS),
            Err(e) => {
                say(b"FAIL no child", &[(b"rc", e.code() as u64)]);
                good = false;
                continue;
            }
        };
        if end != Some(GOOD) {
            say(mode, &[(b"FAIL exit", end.map_or(u64::MAX, |c| c as u32 as u64))]);
            good = false;
        }
    }
    good
}

// ── What must hold after a phase ────────────────────────────────────────────

/// Free pages the machine may keep out of sight between two looks: per-CPU caches of pages and kernel stacks. A leak grows
/// with the rounds and passes it.
const CACHED_PAGES: u64 = 256;
/// Pages two looks in a row may differ by and still agree.
const AGREE_PAGES: u64 = 32;
/// Between two looks of a phase. What a phase loses after its last look before another program begins or ends is that program's.
const LOOK_MS: u64 = 1_000;
/// Pages this program's own stack and data may add after its first look.
const OWN_PAGES: u64 = 8;
/// Between two looks at the programs while a phase waits for them to stand still (`plan::QUIET_MS`).
const QUIET_POLL_MS: u64 = 100;

struct Books {
    tree: Inspector<'static>,
}

#[derive(Clone, Copy)]
struct Count {
    look: Look,
    bad_frees: u64,
    reuse: u64,
    early: u64,
    dropped: u64,
    own: u64,
}

impl Books {
    fn open() -> Self {
        let map = |key| sys::inspect_map(key).ok();
        let Some(public) = map(azos_abi::cap::SHM_INSPECT_PUBLIC) else { bad(b"FAIL no introspection region", &[]) };
        match Inspector::from_words(public, map(azos_abi::cap::SHM_INSPECT_ADMIN)) {
            Ok(tree) if tree.has_admin() => Books { tree },
            _ => bad(b"FAIL the introspection region does not open", &[]),
        }
    }

    fn read(&mut self, path: &str) -> u64 {
        match self.tree.read_u64(path) {
            Ok(Some(n)) => n,
            _ => bad(b"FAIL a counter is not in the tree", &[(b"name", path.len() as u64)]),
        }
    }

    /// The programs running now that are not this one.
    fn others(&mut self) -> Others {
        self.tree
            .with(Source::Admin, |r| {
                let Some(dir) = r.lookup("sched/tasks")? else { return Ok(None) };
                let mut others = Others::default();
                r.children(dir, &mut |info, v| {
                    if !matches!(v, Value::Dir) {
                        return;
                    }
                    if let (Ok(Some(tid)), Ok(Some(name))) = (u64_in(r, info.id, "tid"), str_in(r, info.id, "name")) {
                        if tid != 0 {
                            others.add(name.as_bytes(), tid, LISTED);
                        }
                    }
                })?;
                Ok(Some(others))
            })
            .ok()
            .flatten()
            .unwrap_or_else(|| bad(b"FAIL the task list does not read", &[]))
    }

    /// The books with the same other programs before and after them.
    fn count(&mut self) -> Count {
        let end = now_ms() + PATIENCE_MS;
        loop {
            let others = self.others();
            let count = self.counters(others);
            if self.others() == others {
                return count;
            }
            if now_ms() >= end {
                bad(b"FAIL other programs begin and end all the time", &[]);
            }
        }
    }

    /// The counters of a refresh that began after this call.
    fn counters(&mut self, others: Others) -> Count {
        let begun = self.read("inspect/refreshes");
        let period = self.read("inspect/refresh_ms");
        // The admin region is stamped last.
        if !until(2 * period + PATIENCE_MS, || self.tree.reader(Source::Admin).is_some_and(|r| r.stamp() > begun)) {
            bad(b"FAIL the counters stand still", &[]);
        }
        Count {
            look: Look { free: self.read("memory/pages_free"), domains: self.read("memory/domains"), others },
            bad_frees: self.read("memory/bad_frees"),
            reuse: self.read("metrics/exits/reuse_teardowns"),
            early: self.read("metrics/exits/early_notices"),
            dropped: self.read("metrics/exits/notice_drops"),
            own: sys::domain::own().map_or(0, |o| u64::from(o.pages_used)),
        }
    }

    /// Does the task list show `id` now? The kernel writes a row as its task changes.
    fn lists(&mut self, id: u32) -> bool {
        self.tree
            .with(Source::Admin, |r| {
                let Some(dir) = r.lookup("sched/tasks")? else { return Ok(false) };
                let mut found = false;
                r.children(dir, &mut |info, v| {
                    found |= matches!(v, Value::Dir) && u64_in(r, info.id, "tid").ok().flatten() == Some(u64::from(id));
                })?;
                Ok(found)
            })
            .unwrap_or(false)
    }

    /// The books once two looks in a row agree. `known`: a look before, which one that agrees with it settles at once.
    fn settled(&mut self, mut known: Option<Look>) -> Count {
        let end = now_ms() + PATIENCE_MS;
        loop {
            let count = self.count();
            if known.is_some_and(|k| count.look.agrees(&k, AGREE_PAGES)) {
                return count;
            }
            if now_ms() >= end {
                bad(b"FAIL the books never settle", &[(b"free", count.look.free), (b"domains", count.look.domains)]);
            }
            known = Some(count.look);
        }
    }

    /// A settled look into the ledger, and whether another program began or ended since the one before. Each change is
    /// printed: one that ended may have ended because of this run.
    fn enter(&mut self, ledger: &mut Ledger) -> (Count, bool) {
        let was = *ledger.last();
        let now = self.settled(Some(was));
        let changed = ledger.enter(now.look);
        if changed {
            say(b"another program began or ended", &[
                (b"programs", was.others.count), (b"to", now.look.others.count), (b"free", was.free), (b"to", now.look.free),
                (b"domains", was.domains), (b"to", now.look.domains), (b"missing", ledger.missing()),
            ]);
        }
        (now, changed)
    }

    /// Did everything the phase took come back?
    fn balance(&mut self, before: &Count, ledger: &mut Ledger) -> Outcome {
        // An exited child's last pages can wait for a grace period.
        let end = now_ms() + PATIENCE_MS;
        let mut after = self.enter(ledger).0;
        while ledger.balance(CACHED_PAGES) == Outcome::Short && !ledger.restless() && now_ms() < end {
            after = self.enter(ledger).0;
        }
        let exact = after.own <= before.own + OWN_PAGES
            && (after.bad_frees, after.reuse, after.early, after.dropped) == (before.bad_frees, before.reuse, before.early, before.dropped);
        let found = if exact { ledger.balance(CACHED_PAGES) } else { Outcome::Short };
        if ledger.restless() {
            say(b"FAIL balance: other programs begin and end all the time", &[(b"most", u64::from(plan::CHANGES_MAX))]);
        }
        let first = ledger.first();
        say(if found == Outcome::Even { b"balance".as_slice() } else { b"FAIL balance" }, &[
            (b"free", first.free), (b"to", after.look.free), (b"missing", ledger.missing()),
            (b"domains", first.domains), (b"to", after.look.domains), (b"programs", first.others.count), (b"to", after.look.others.count),
            (b"own", before.own), (b"to", after.own), (b"bad_frees", after.bad_frees - before.bad_frees),
            (b"reuse", after.reuse - before.reuse), (b"early", after.early - before.early), (b"dropped", after.dropped - before.dropped),
        ]);
        found
    }
}

fn run(p: Plan) -> ! {
    let mut books = Books::open();
    let mut quiet = Quiet::new();
    say(b"start", &[(b"seed", p.seed), (b"seconds", p.seconds), (b"phases", u64::from(p.phases)), (b"cpus", sys::cpu_count() as u64)]);
    let mut failed = 0;
    for (i, name) in plan::PHASES.iter().enumerate().filter(|(i, _)| p.has(*i)) {
        let round: fn(&mut Rng, u64) -> bool = match *name {
            b"map" => map::round,
            b"lent" => lent::round,
            b"life" => life::round,
            b"ring" => ring::round,
            _ => calls::round,
        };
        let mut seeds = Rng::new(p.seed, i as u64);
        // The first round fills what stays afterwards: this program's pages, the image's, the caches.
        let end = now_ms() + p.share_ms();
        let mut good = round(&mut seeds, 200);
        let calm = now_ms() + PATIENCE_MS;
        while !quiet.see(books.others(), now_ms()) && now_ms() < calm {
            sys::sleep(QUIET_POLL_MS);
        }
        let before = books.settled(None);
        let mut ledger = Ledger::open(before.look);
        // `since`: rounds with the programs that run now, at least one of them at the end.
        let (mut rounds, mut since) = (1u64, 0u64);
        let mut look_at = now_ms() + LOOK_MS;
        while good && !ledger.restless() && (now_ms() < end || (since == 0 && now_ms() < end + PATIENCE_MS)) {
            good = round(&mut seeds, end.saturating_sub(now_ms()).clamp(200, LOOK_MS));
            rounds += 1;
            since += 1;
            let others = books.others();
            quiet.see(others, now_ms());
            if good && (now_ms() >= look_at || others != ledger.last().others) {
                if books.enter(&mut ledger).1 {
                    since = 0;
                }
                look_at = now_ms() + LOOK_MS;
            }
        }
        good &= books.balance(&before, &mut ledger) == Outcome::Even;
        failed += u64::from(!good);
        say(name, &[(if good { b"PASS rounds".as_slice() } else { b"FAIL rounds" }, rounds), (b"seed", p.seed)]);
    }
    say(b"done", &[(b"failures", failed), (b"seed", p.seed)]);
    sys::exit(i32::from(failed != 0))
}

// ── Entry ───────────────────────────────────────────────────────────────────

/// What the parent lent as `Grant(0)`. libsys takes every lent region for a pipe and gives back one that is not, so the
/// startup block is read here, before it is.
fn startup(a1: usize) -> Option<CapRef<'static, Shm>> {
    use azos_rt_core::startup;
    let mut roles = [RoleEntry::EMPTY; sys::STARTUP_ROLES];
    // SAFETY: `startup_at` reads only the region the block's header states, which stays mapped.
    let block = startup::startup_at(a1, &mut roles, |at, len| unsafe { core::slice::from_raw_parts(at as *const u8, len) });
    // SAFETY: `a1` is the entry register, and no other thread exists yet.
    if block.is_err() || unsafe { startup::init(a1, |_, _| None) }.is_err() {
        sys::exit(i32::from(azos_abi::exit_note::EXIT_STARTUP_REFUSED));
    }
    let grant = roles.iter().find(|e| e.role == Role::Grant(0).word())?;
    CapRef::from_raw(grant.handle as azos_abi::cap::HandleWord)
}

fn arg(i: usize) -> &'static [u8] {
    sys::arg(i).unwrap_or(b"")
}

fn num(i: usize) -> u64 {
    number(arg(i)).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn _start(_a0: usize, a1: usize) -> ! {
    let shm = startup(a1);
    let (seed, ms) = (num(2), num(3));
    match arg(1) {
        b"churn" => map::churn(seed, ms),
        b"late" => map::late(seed, ms),
        b"file" => filed::file(seed, ms),
        b"share" => lent::share(shm, seed),
        b"nest" => life::nest(seed, ms),
        b"leaf" => life::leaf(),
        b"spin" => life::spin(seed),
        b"stay" => life::stay(),
        b"rings" => ring::rings(seed, ms),
        b"serve" => calls::serve(seed, ms),
        b"words" => calls::words(ms),
        _ => {}
    }
    let image = Plan {
        phases: azos_limits::STRESS_PHASES as u32 & plan::ALL,
        seconds: azos_limits::STRESS_SECONDS as u64,
        seed: azos_limits::STRESS_SEED as u64,
    };
    match Plan::parse((1..sys::argc()).map(arg), image) {
        Some(p) => run(p),
        None => bad(b"FAIL usage: stress [PHASE[,PHASE..]|all] [SECONDS] [SEED]", &[]),
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    sys::println(b"[STRESS] FAIL panic");
    sys::exit(2)
}
