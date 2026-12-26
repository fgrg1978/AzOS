// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a CPU reads of another's real-time state: words copied whole (`whole.rs`), and the booked terms from which each CPU makes the
//! budgets it alone touches (`rt/terms.rs`), with the places of `rt.rs` and `energy.rs` that keep it so.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use azos_sched_core::rt_core::{self, Budget, Cbs};

#[path = "../../../../crates/core/sched/src/rt/terms.rs"]
mod terms;
#[path = "../../../../crates/core/sched/src/whole.rs"]
mod whole;

use terms::{published, Booked, Decl, Mine, Resv, FREE, WORDS};
use whole::Whole;

const SLOTS: usize = 4;

/// One CPU's slots of one kind, as admission writes them.
struct Set {
    task: [AtomicUsize; SLOTS],
    booked: Booked<SLOTS>,
}

impl Set {
    fn new() -> Self {
        Self { task: [const { AtomicUsize::new(FREE) }; SLOTS], booked: [const { Whole::new() }; SLOTS] }
    }

    fn book(&self, k: usize, idx: usize, words: [u64; WORDS]) {
        self.booked[k].write(words);
        self.task[k].store(idx, Ordering::Release);
    }

    fn free(&self, k: usize) {
        self.task[k].store(FREE, Ordering::Release);
    }
}

/// A budget that is the first word of its terms.
fn first(w: [u64; WORDS]) -> u64 {
    w[0]
}

#[test]
fn written_words_come_back() {
    let w = Whole::<3>::new();
    assert_eq!(w.read(), [0; 3]);
    w.write([1, 2, 3]);
    let (one, v) = w.try_read().unwrap();
    assert_eq!((v, w.own(), w.read()), ([1, 2, 3], [1, 2, 3], [1, 2, 3]));
    w.write([1, 2, 3]);
    assert_ne!(w.try_read().unwrap().0, one, "two writes of the same words look like one");
}

/// Mutant `whole-odd-stamp-read`.
#[test]
fn half_written_is_refused() {
    let w = Whole::<3>::new();
    let mut seen = 0;
    w.write_by(|k| {
        assert_eq!(w.try_read(), None, "a copy taken before word {k} was written");
        seen += 1;
        7
    });
    assert_eq!((seen, w.read()), (3, [7; 3]));
}

/// Mutant `whole-copy-unchecked`.
#[test]
fn overtaken_copy_is_refused() {
    let w = Whole::<3>::new();
    w.write([1; 3]);
    let torn = w.try_read_by(|k| {
        if k == 1 {
            w.write([2; 3]);
        }
    });
    assert_eq!(torn, None);
    assert_eq!(w.read(), [2; 3]);
}

#[test]
fn copies_are_never_mixed() {
    let (w, stop) = (Whole::<5>::new(), AtomicBool::new(false));
    std::thread::scope(|s| {
        s.spawn(|| {
            for n in 1..200_000u64 {
                w.write([n; 5]);
            }
            stop.store(true, Ordering::Release);
        });
        let mut last = 0;
        while !stop.load(Ordering::Acquire) {
            let v = w.read();
            assert!(v.iter().all(|&x| x == v[0]) && v[0] >= last, "{v:?} after {last}");
            last = v[0];
        }
    });
}

/// Two writers at once, which the user's rule forbids: the first ends while the second is half way. Mutant `whole-overlap-sticks`.
#[test]
fn overlapped_writes_free_readers() {
    let (w, meet) = (Whole::<2>::new(), std::sync::Barrier::new(2));
    std::thread::scope(|s| {
        s.spawn(|| {
            w.write_by(|k| {
                if k == 0 {
                    meet.wait();
                    meet.wait();
                }
                1
            });
            meet.wait();
        });
        meet.wait();
        w.write_by(|k| {
            if k == 0 {
                meet.wait();
                meet.wait();
            }
            2
        });
    });
    assert!(w.try_read().is_some(), "the stamp stays odd and `read` never ends");
}

#[test]
fn terms_survive_their_words() {
    for band in [false, true] {
        let r = Resv { q: 1 << 40, t: 3 << 40, d: 2 << 40, density_ppm: u32::MAX, level: u16::MAX, band };
        assert_eq!(Resv::of(r.words()), r);
    }
    let d = Decl { c: 5, t: u64::MAX, level: 3, back: u32::MAX, density_ppm: 999_999 };
    assert_eq!(Decl::of(d.words()), d);
}

#[test]
fn only_changed_slots_answer() {
    let (set, mut mine) = (Set::new(), Mine::<u64, SLOTS>::new(0));
    assert_eq!(mine.follow(&set.task, &set.booked, first).count(), 0);
    set.book(1, 10, [100, 0, 0, 0]);
    set.book(3, 30, [300, 0, 0, 0]);
    let changed = mine.follow(&set.task, &set.booked, first);
    assert!(changed.has(1) && changed.has(3) && !changed.has(0) && !changed.has(64));
    assert_eq!(mine.live().collect::<Vec<_>>(), [1, 3]);
    assert_eq!((mine.task(1), mine[1], mine.slot_of(30), mine.slot_of(11)), (10, 100, Some(3), None));
    mine[1] = 40;
    set.free(3);
    assert_eq!(mine.follow(&set.task, &set.booked, first).collect::<Vec<_>>(), [3]);
    assert_eq!((mine[1], mine.slot_of(30), mine.live().count()), (40, None, 1), "a booking that stays lost what it spent");
}

/// The slot is freed and booked again before its CPU looks: the run on the old booking is not the new one's. Mutant `terms-rebooked-kept`.
#[test]
fn rebooked_slot_starts_over() {
    let (set, mut mine) = (Set::new(), Mine::<u64, SLOTS>::new(0));
    set.book(0, 10, [100, 0, 0, 0]);
    mine.follow(&set.task, &set.booked, first);
    mine[0] = 1;
    set.free(0);
    set.book(0, 10, [100, 0, 0, 0]);
    assert!(mine.follow(&set.task, &set.booked, first).has(0));
    assert_eq!(mine[0], 100, "the new booking has the old one's spent budget");
    set.free(0);
    set.book(0, 11, [70, 0, 0, 0]);
    assert!(mine.follow(&set.task, &set.booked, first).has(0));
    assert_eq!((mine.task(0), mine[0]), (11, 70));
}

#[test]
fn slot_being_booked_waits() {
    let (set, mut mine) = (Set::new(), Mine::<u64, SLOTS>::new(0));
    set.task[2].store(20, Ordering::Release);
    set.booked[2].write_by(|_| {
        assert_eq!(mine.follow(&set.task, &set.booked, first).count(), 0);
        9
    });
    assert!(mine.follow(&set.task, &set.booked, first).has(2));
    assert_eq!(mine[2], 9);
}

/// While a CPU looks at the slot of task 10, the slot is freed, booked for 11, freed and booked for 10 again: 10 is never paired with the
/// terms of 11. Mutant `terms-task-outside-copy`.
#[test]
fn returning_task_keeps_its_terms() {
    let set = Set::new();
    set.book(0, 10, [100; WORDS]);
    let seen = published(&set.task[0], &set.booked[0], |word| match word {
        0 => {
            set.free(0);
            set.book(0, 11, [70; WORDS]);
        }
        1 => {
            set.free(0);
            set.book(0, 10, [100; WORDS]);
        }
        _ => {}
    });
    assert!(seen.is_none(), "{seen:?} is of no booking");
    let (idx, _, terms) = published(&set.task[0], &set.booked[0], |_| {}).unwrap();
    assert_eq!((idx, terms), (10, [100; WORDS]));
}

/// Task `i` is always booked with the terms `[i; 4]`, by one thread, while another looks.
#[test]
fn terms_match_their_task() {
    let (set, stop) = (Set::new(), AtomicBool::new(false));
    std::thread::scope(|s| {
        s.spawn(|| {
            for i in 1..200_000usize {
                set.book(0, i, [i as u64; WORDS]);
                set.free(0);
            }
            stop.store(true, Ordering::Release);
        });
        let mut mine = Mine::<[u64; WORDS], SLOTS>::new([0; WORDS]);
        while !stop.load(Ordering::Acquire) {
            mine.follow(&set.task, &set.booked, |w| w);
            for k in mine.live() {
                assert_eq!(mine[k], [mine.task(k) as u64; WORDS], "a task has another's terms");
            }
        }
    });
}

fn server(w: [u64; WORDS]) -> Cbs {
    let r = Resv::of(w);
    Cbs::admitted(r.q, r.t, r.d, 0, r.density_ppm)
}

fn six_of_ten() -> [u64; WORDS] {
    Resv { q: 60, t: 100, d: 100, density_ppm: 600_000, level: 0, band: true }.words()
}

/// Another CPU books the running task just after its switch: it runs free up to the next tick and no longer, by the steps of
/// `rt::charge_late`. Mutant `terms-late-booking-missed`.
#[test]
fn late_booking_waits_one_tick() {
    const TICK: u64 = 10;
    let (set, mut mine) = (Set::new(), Mine::<Cbs, SLOTS>::new(Cbs::NONE));
    mine.follow(&set.task, &set.booked, server);
    set.book(2, 7, six_of_ten());
    let (mut on, mut since, mut first) = (None, 0, None);
    let throttled = (1..=20u64).find(|n| {
        let now = n * TICK;
        mine.follow(&set.task, &set.booked, server);
        if let Some(k) = mine.uncharged(7, on) {
            mine[k].release(now);
            (on, since) = (Some(k), now);
            first.get_or_insert(*n);
        }
        let Some(k) = on else { return false };
        mine[k].charge_running(now - since, now);
        since = now;
        mine[k].throttled
    });
    assert_eq!((first, throttled), (Some(1), Some(7)), "one tick free, then six of budget");
    assert_eq!((mine.uncharged(7, None), mine.uncharged(7, Some(1)), mine.uncharged(8, None)), (Some(2), Some(2), None));
}

/// Mutants `rt-tick-learns-nothing`, `rt-late-booking-tickless`, `rt-late-booking-rings-self`.
#[test]
fn tick_charges_late_bookings() {
    let rt = rt();
    ordered(item(&rt, "pub(super) unsafe fn tick("), &["Held::take(cpu)", "charge_late(&mut h, cur_idx, now);", "h.o.cur == cur_idx", "arm(&h, now, u64::MAX);"]);
    let late = item(&rt, "fn charge_late(");
    ordered(late, &["h.res.uncharged(idx,", "charge_cur(h, now, true);", "h.run_on(k, idx, now);"]);
    ordered(late, &["h.fp.uncharged(idx,", "armed[k].load(", "h.fp[k].start(now);", "h.o.fp_cur = idx;"]);
    ordered(item(&rt, "fn move_ready_task("), &["running_elsewhere(idx, cpu)", "if !here && super::tickless(cpu)", "super::kick_hart(cpu);", "Ok(())"]);
    let sched = code(include_str!("../../../../crates/core/sched/src/scheduler/mod.rs"));
    assert!(item(&sched, "pub fn drain_remote_wakes()").contains("azos_time::tick_restart();"), "the doorbell leaves the tick stopped");
}

/// A server with no reservation of its own runs on its caller's and uses it up: the caller's lines stop, and the same ones go again with
/// the budget. Mutants `rt-proxy-lines-stop`, `terms-refill-unnamed`.
#[test]
fn holder_lines_stop_and_go() {
    const HOLDER: usize = 7;
    let (set, mut mine) = (Set::new(), Mine::<Cbs, SLOTS>::new(Cbs::NONE));
    set.book(1, HOLDER, six_of_ten());
    mine.follow(&set.task, &set.booked, server);
    let mut masked = [false; 10];
    mine[1].release(0);
    assert_eq!((mine.stopped(1), mine.refill(1, 50)), (None, None), "a line stops with budget left");
    mine[1].charge_running(60, 60);
    masked[mine.stopped(1).expect("used up")] = true;
    assert!(masked[HOLDER]);
    assert_eq!(mine.refill(1, 99), None);
    masked[mine.refill(1, 100).expect("due")] = false;
    assert_eq!((masked, mine.stopped(1), mine.refill(1, 100)), ([false; 10], None, None), "a line stays masked, or goes twice");

    let rt = rt();
    ordered(item(&rt, "fn ran_out("), &["if let Some(holder) = h.res.stopped(k)", "irq_sc_changed(holder, true);"]);
    ordered(item(&rt, "fn refresh_set("), &["let refilled = h.res.refill(k, now);", "if let Some(holder) = refilled", "irq_sc_changed(holder, false);"]);
    assert_eq!(rt.matches("irq_sc_changed(").count(), 3, "a third edge names the task another way");
    for f in ["fn charge_cur(", "fn charge_interrupt("] {
        assert!(item(&rt, f).contains("ran_out("), "{f} uses a reservation up without its edge");
    }
}

/// The real-time state of one CPU sits in its per-CPU area, and its size does not follow `MAX_TASKS`.
#[test]
fn rt_state_fits_a_page() {
    use core::mem::size_of;
    const CAP: usize = 16;
    let shared = 2 * CAP * size_of::<AtomicUsize>() + 2 * size_of::<Booked<CAP>>() + CAP * (16 + 1) + 8;
    let own = size_of::<Mine<Cbs, CAP>>() + size_of::<Mine<Budget, CAP>>() + (CAP + 1) * 8 + 10 * 8;
    println!("[AREA] any CPU reads {shared} B, the CPU's own {own} B");
    assert!(shared + own <= 4096, "one CPU's real-time state grew past a page");
}

fn code(src: &str) -> String {
    src.lines().map(|l| l.split("//").next().unwrap()).collect::<Vec<_>>().join("\n")
}

/// The text of the item that starts with `name`, up to the brace that closes it.
fn item<'a>(src: &'a str, name: &str) -> &'a str {
    let at = src.find(name).unwrap_or_else(|| panic!("`{name}` is gone"));
    let mut depth = 0;
    for (i, c) in src[at..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' if depth == 1 => return &src[at..=at + i],
            '}' => depth -= 1,
            _ => {}
        }
    }
    panic!("`{name}` does not end");
}

fn ordered(b: &str, steps: &[&str]) {
    let at: Vec<_> = steps.iter().map(|s| b.find(s).unwrap_or_else(|| panic!("`{s}` is gone"))).collect();
    assert!(at.is_sorted(), "{steps:?} at {at:?}");
}

fn rt() -> String {
    code(include_str!("../../../../crates/core/sched/src/rt.rs"))
}

fn admission() -> [String; 2] {
    [
        code(include_str!("../../../../crates/core/sched/src/rt/admit.rs")),
        code(include_str!("../../../../crates/core/sched/src/rt/declare.rs")),
    ]
}

/// The budgets are reached in one place, on the CPU they are of, and admission writes words.
#[test]
fn budgets_have_one_door() {
    let rt = rt();
    assert_eq!(rt.matches(".own.get()").count(), 1);
    assert!(item(&rt, "unsafe fn take(cpu: usize)").contains(".own.get()"));
    let shared = item(&rt, "pub(crate) struct RtCpu {");
    assert_eq!(shared.matches("UnsafeCell").count(), 1, "another CPU's reader shares a cell with a writer");
    for src in admission() {
        assert!(!src.contains("Held::take") && !src.contains("unsafe"), "admission reaches a budget");
    }
    for f in ["fn reserve_asked(", "fn unbook(", "fn unbook_fp(", "pub fn task_reservation(", "pub fn irq_attach(", "fn dl_deadline("] {
        assert!(!item(&rt, f).contains("Held::take"), "{f} reaches a budget from any CPU");
    }
}

/// Mutants `rt-booking-untold`, `rt-old-run-kept`.
#[test]
fn owner_hears_every_change() {
    let (rt, [admit, declare]) = (rt(), admission());
    assert!(item(&admit, "fn admit_changed(cpu: usize)").contains("rt_cpu(cpu).changes.fetch_add(1, Ordering::Release);"));
    ordered(item(&rt, "unsafe fn take(cpu: usize)"), &["changes.load(Ordering::Acquire)", "h.o.seen != changes", "h.follow(changes)"]);
    for (src, f, store) in [
        (&rt, "fn reserve_asked(", "set_of(cpu)[k].store(idx"),
        (&declare, "fn declare_booked(", "fp_set[k].store(idx"),
        (&rt, "fn unbook(", "set_of(cpu)[k].store(usize::MAX"),
        (&rt, "fn unbook_fp(", "fp_set[k].store(usize::MAX"),
        (&rt, "fn ktest_mark_reserved(", "set_of(cpu)[k].store(to"),
    ] {
        ordered(item(src, f), &[store, "admit_changed(cpu);"]);
    }
    let follow = item(&rt, "fn follow(&mut self, changes: u32)");
    ordered(follow, &["res.has(self.o.cur_slot)", "self.o.cur = usize::MAX;"]);
    ordered(follow, &["fp.has(self.o.fp_slot)", "self.o.fp_cur = usize::MAX;"]);
}

/// A slot freed and booked again between the search and the lock, or after the lock, is another task's. Mutants `rt-charge-any-slot`,
/// `rt-start-any-slot`, `rt-reserve-any-slot`.
#[test]
fn charging_checks_the_slot() {
    let rt = rt();
    ordered(item(&rt, "fn begin_charging("), &["ADMIT.lock_irqsave()", "fp_set[k].load(Ordering::Relaxed) != idx", "return;", "armed[k].store(true"]);
    ordered(item(&rt, "fn start_running("), &["Held::take(cpu)", "if h.fp.task(k) == idx {", "h.fp[k].start(at);", "restore(irqs)"]);
    ordered(item(&rt, "fn start_reserved("), &["Held::take(cpu)", "if h.res.task(k) == idx {", "h.run_on(k, idx, at);", "restore(irqs)"]);
}

/// A thread that leaves its booking is charged up to that instant, and its Domain and its CPU keep the share in the step that frees it, so
/// the next thread finds one or the other. A booking taken back before it was run on owes nothing. Mutants `rt-leaver-uncharged`,
/// `rt-fp-leaves-free`, `rt-resv-leaves-free`, `rt-demoted-leaves-free`, `rt-relay-unasked`, `rt-relay-run-unseen`.
#[test]
fn leavers_keep_their_share() {
    let rt = rt();
    let [admit, declare] = admission();
    ordered(item(&rt, "fn lead_here("), &["charge_cur(h, now, false);", "h.fp[h.o.fp_slot].charge(", "h.res[k].lead()", "h.fp[k].lead(now)"]);
    ordered(item(&rt, "fn unbook_fp("), &["if used { lead_here(idx) }", "ADMIT.lock_irqsave()", "owe(&mut load, cpu, idx, Debt::new(lead"]);
    ordered(item(&rt, "fn unbook("), &["if used { lead_here(idx) }", "ADMIT.lock_irqsave()", "owe(&mut load, cpu, idx, Debt::new(lead"]);
    assert!(item(&rt, "fn flush_demote(").contains("unbook_fp(cpu, k, idx, true)"));
    assert!(item(&rt, "fn move_ready_task(").contains("unbook(idx, false)"));
    let row = code(include_str!("../../../../crates/core/sched/src/rt/row.rs"));
    ordered(item(&row, "fn new("), &["SHARES.claim(", "ADMIT.lock_irqsave().owes(key, now())", "claim.beside(), owes)"]);
    for f in [item(&rt, "fn reserve_asked("), item(&declare, "fn declare_booked(")] {
        ordered(f, &["if let Some(why) = asked.held {\n            return Err(why);", "admit_fit("]);
    }
    ordered(item(&admit, "fn admit_fit("), &["first_fit_by(&load.booked(at)[..online]", "load.ran(h, at)", "let fits = meets(&a.after(ran));"]);
}

/// The demotion and the notices run other parts of the scheduler, which look at the budgets. Mutant `rt-demote-holding`.
#[test]
fn hooks_run_unheld() {
    let rt = rt();
    ordered(item(&rt, "unsafe fn pick_begin("),
        &["flush_demote(cpu, h.o.due.take());", "        h = unsafe { Held::take(cpu) };", "sync_flags(cpu, h.o);", "h.o.notices().tell();"]);
    for f in ["fn flush_demote(", "fn tell(self)"] {
        let head = item(&rt, f);
        assert!(!head.contains("Held") && !head.contains("Owner"), "{f} runs with the budgets in hand");
    }
}

/// Mutant `energy-installs-twice`.
#[test]
fn signals_are_whole_words() {
    let e = code(include_str!("../../../../crates/core/sched/src/energy.rs"));
    for signals in ["static TASK_SIGNALS: [Whole<", "static CPU_SIGNALS: [Whole<"] {
        assert!(e.contains(signals), "`{signals}` is gone");
    }
    assert!(!e.contains("read_volatile") && !e.contains("unsafe fn"));
    let install = item(&e, "pub fn install(");
    ordered(install, &["if INSTALLING.swap(true", "return false;", "MODEL.0.get()", "INSTALLED.store(true, Ordering::Release)"]);
    let probe = item(&e, "fn probe(");
    ordered(probe, &["disable_all()", "hook();", "restore(s)"]);
}
