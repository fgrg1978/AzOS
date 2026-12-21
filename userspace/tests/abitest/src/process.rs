// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Process life: wait, faults, exit, orphans, spawn and the foreign ABI.

use crate::*;

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("abitest: no syscall instruction for this ISA (riscv64, aarch64, x86_64)");

pub(crate) fn check_process() {
    expect_pos(b"getpid() > 0", self_tid());

    // Free pages, not bytes.
    expect_pos(b"meminfo() > 0 (free PAGES, not bytes)", free_pages());

    // Raw CLINT mtime, not milliseconds.
    let t0 = sys::uptime();
    sys::yield_now();
    let t1 = sys::uptime();
    expect_true(b"uptime() monotonic (raw CLINT ticks)", t1 >= t0 && t0 > 0);

    expect_eq(b"yield_now() returns", { sys::yield_now(); 0 }, 0);

    // No children to reap: -1 is the answer.
    expect_err(b"wait() with no children -> -1 (correct, not a stub)", domain_wait(0, core::ptr::null_mut()));
}

/// `wait()` reaps a child that has finished.
///
/// **This could not be checked at first**: `sys_wait` was
/// `pub fn sys_wait() -> i64 { -1 }` and `sys_exit(_code)` discarded the exit
/// code. A parent had no way to learn whether its child finished, or how.
///
/// The `vsbench` harness exposed it while trying to measure a process's full
/// life cycle: it failed with `-2001`, i.e. the start fine and `wait` broken.
///
/// The semantics are `WNOHANG`: it does not block, so this polls with yield.
/// That is deliberate — blocking would require waking the parent from the exit
/// path and touching the scheduler.
pub(crate) fn check_wait_reaps_child() {
    let pid = spawn_child(&[b"exit", b"0"]);
    expect_true(b"spawn a child to exercise wait()", pid > 0);
    if pid <= 0 { return; }

    let mut reaped = -1isize;
    let mut deadline = Deadline::in_ms(20_000);
    while !deadline.expired() {
        reaped = domain_wait(0, core::ptr::null_mut());
        if reaped > 0 { break; }
        sys::sleep(1);
    }
    expect_eq(b"wait() returns the exited child TID", reaped, pid);

    // And a second reap must not invent a child.
    expect_err(b"wait() does not repeat an already-reaped child", domain_wait(0, core::ptr::null_mut()));
}

/// A child that faults is killed ALONE, and its parent's wait says how it
/// died: the exit note `Faulted(kind)` (`crates/core/abi/src/exit_note.rs`).
///
/// Two defects this pins:
/// * aarch64 HALTED THE MACHINE, motors included, on any EL0 synchronous
///   exception without an arm of its own — an undefined instruction in one
///   user program was a power-off. On that kernel this check never reports:
///   the row sees no summary line at all.
/// * Both ISAs exited fault-killed tasks with status 0, so a parent was told
///   a child that dereferenced NULL had succeeded.
pub(crate) fn check_fault_kills_only_the_child() {
    fn reap(pid: isize) -> (isize, i32) {
        let mut status: i32 = -12345;
        let mut reaped = -1isize;
        let mut deadline = Deadline::in_ms(20_000);
        while !deadline.expired() {
            reaped = domain_wait(0, &mut status as *mut i32);
            if reaped > 0 { break; }
            sys::sleep(1);
        }
        let _ = pid;
        (reaped, status)
    }

    let pid = spawn_child(&[b"fault-udf"]);
    expect_true(b"fault: spawn a child that runs an undefined instruction", pid > 0);
    if pid > 0 {
        let (reaped, status) = reap(pid);
        expect_eq(b"fault: undefined-instruction child reaped, machine alive", reaped, pid);
        expect_eq(b"fault: undefined-instruction status is fault ill", status as isize, azos_abi::exit_note::code::FAULT_ILL as isize);
    }

    let pid = spawn_child(&[b"fault-null"]);
    expect_true(b"fault: spawn a child that writes through NULL", pid > 0);
    if pid > 0 {
        let (reaped, status) = reap(pid);
        expect_eq(b"fault: NULL-write child reaped", reaped, pid);
        expect_eq(b"fault: NULL-write status is fault segv", status as isize, azos_abi::exit_note::code::FAULT_SEGV as isize);
    }

    // Known registers and a known stack word at the fault: what the core file row reads back.
    let pid = spawn_child(&[b"fault-regs"]);
    expect_true(b"fault: spawn a child that faults with known registers", pid > 0);
    if pid > 0 {
        let (reaped, status) = reap(pid);
        expect_eq(b"fault: known-register child reaped", reaped, pid);
        expect_eq(b"fault: known-register status is fault segv", status as isize, azos_abi::exit_note::code::FAULT_SEGV as isize);
    }
}

/// Pages the larger measured child grows its break by.
const EXIT_FOOTPRINT_PAGES: usize = 8;

/// Start a child that grows its OWN break by `pages` pages, writes one byte in
/// each, and exits; reap it with `waitpid`. Returns (reaped TID, free pages
/// after - before). The child's pages exist only in its address space and go
/// with it. A break, not a `static`: a bss array would be mapped at load and
/// charged to the row's budget, which the `mem-quota-canary` row measures.
fn touch_exit_reap(pages: usize) -> (isize, isize) {
    let before = free_pages();
    let mut digits = [0u8; 20];
    let pid = spawn_child(&[b"touch", dec(pages as u64, &mut digits), b"0"]);
    if pid <= 0 {
        return (pid, 0);
    }
    let mut status: i32 = -12345;
    let mut got = -1isize;
    let mut deadline = Deadline::in_ms(20_000);
    while !deadline.expired() {
        got = domain_wait(pid as u32, &mut status as *mut i32);
        if got > 0 { break; }
        sys::sleep(1);
    }
    // The exit notice follows the child's teardown (`note_exit` runs
    // after `release_address_space_at_exit` in `task_exit_with_code`), so the
    // pages are back when `waitpid` returns; `check_exit_storm` asserts that
    // at the instant of the reap. The settle loop stays for what this check
    // measures, the slot-reuse question: 50 x 2 ms is far shorter than "until
    // some later task creation reuses the slot", which never happens inside
    // this loop.
    let mut delta = free_pages() - before;
    let mut looks = 0;
    while delta != 0 && looks < 50 {
        sys::sleep(2);
        delta = free_pages() - before;
        looks += 1;
    }
    (got, delta)
}

/// **A dead child's memory comes back on its own exit** (K-C22(C)): shortly
/// after `waitpid` returns, and with no other task created in between, the
/// free-page count is what it was before the spawn. The address space used
/// to be freed only when a LATER task creation reused the dead child's slot,
/// so the count stayed short by the child's whole address space (tables, its
/// written pages) until then.
///
/// Two measured children with different footprints (8 break pages, then 3), after
/// an unmeasured warm-up that settles the parent's own stack and code pages
/// and what a first spawn of the image keeps for the next: on a kernel that
/// frees at slot reuse, the second spawn's reclaim of the first child (8
/// pages) cannot cancel the second child's hold (3 pages), so at least one
/// delta is non-zero whatever earlier checks left behind.
///
/// **Canary.** Skip the destroy in `release_address_space_at_exit`
/// (`crates/core/sched/src/scheduler.rs`), which leaves every address space to the
/// slot-reuse reclaim: the deltas read -6 and +5 on both ISAs (the second
/// spawn reclaims the first measured child).
pub(crate) fn check_exit_gives_memory_back() {
    let (w, _) = touch_exit_reap(1);
    expect_true(b"exit: warm-up child reaped", w > 0);
    let (a, da) = touch_exit_reap(EXIT_FOOTPRINT_PAGES);
    let (b, db) = touch_exit_reap(3);
    expect_true(b"exit: both measured children reaped", a > 0 && b > 0);
    expect_eq(b"exit: free pages back after reaping an 8-page child (delta)", da, 0);
    expect_eq(b"exit: free pages back after reaping a 3-page child (delta)", db, 0);
}

/// Children the exit storm starts, one at a time, each reaped before the next.
const EXIT_STORM_SPAWNS: usize = 64;

/// One `touch` child that exits with `code`, waited for: `(its TID or the
/// spawn's negative code, what `waitpid` answered, the exit status)`.
fn storm_child(code: i32) -> (isize, isize, i32) {
    let mut digits = [0u8; 20];
    let pid = spawn_child(&[b"touch", b"2", dec(code as u64, &mut digits)]);
    let mut status: i32 = -12345;
    let mut got = -1isize;
    if pid > 0 {
        let mut deadline = Deadline::in_ms(20_000);
        while !deadline.expired() {
            got = domain_wait(pid as u32, &mut status as *mut i32);
            if got != STILL_RUNNING { break; }
            sys::sleep(1);
        }
    }
    (pid, got, status)
}

/// **A parent's `waitpid` returns only after its child's teardown** (
/// Linux's order: `exit_mm` before `exit_notify`), seen from both ends.
///
/// `EXIT_STORM_SPAWNS` times: start a child that writes two break pages and
/// exits with a code of its own, reap it with `waitpid` (sleeping between
/// looks), and read the free-page count AT ONCE — no settle loop. Around the
/// storm, the kernel's exit-path counters (`DOMAIN_EXIT_STATS`):
///
/// * `exit_teardowns` grows by at least one per child: each released its own
///   address space on its exit path.
/// * `reuse` stays 0: no slot claim found a previous tenant's address space
///   still allocated (the K-C22(B) fallback).
/// * `early` stays 0: no exit notice was published while its task still held
///   its address space.
/// * `short` (reaps after which free pages were still below the pre-spawn
///   count) stays 0: the memory was back when `waitpid` said the child was.
///
/// One line carries all of it, in one write, for the gate row; the same
/// numbers are also checks, so `ALL PASSED` covers them.
///
/// **Canaries** (run by hand): move `note_exit` back above the
/// exit hook in `task_exit_with_code` and `early` counts every child; skip
/// the destroy in `release_address_space_at_exit` and `reuse` (and `short`)
/// are non-zero.
pub(crate) fn check_exit_storm() {
    use sys::{EXIT_STAT_EARLY_NOTICES, EXIT_STAT_EXIT_TEARDOWNS, EXIT_STAT_REUSE_TEARDOWNS};
    let exits0 = exit_stat(EXIT_STAT_EXIT_TEARDOWNS);
    let reuse0 = exit_stat(EXIT_STAT_REUSE_TEARDOWNS);
    let early0 = exit_stat(EXIT_STAT_EARLY_NOTICES);
    expect_true(b"exit storm: DOMAIN_EXIT_STATS answers its three selectors",
                exits0 >= 0 && reuse0 >= 0 && early0 >= 0);
    expect_eq(b"exit storm: DOMAIN_EXIT_STATS(99) -> EINVAL", exit_stat(99), -(sys::Status::Invalid as isize));

    // The first child of the image fills what stays resident after it (the
    // image's cached pages): that is not a leak, and it would show as a
    // shortfall on the first sample. One unmeasured child first.
    let _ = storm_child(0);

    let mut spawned = 0usize;
    let mut reaped = 0usize;
    let mut short = 0usize;
    let mut first_short = -1isize;
    for i in 0..EXIT_STORM_SPAWNS {
        let code = (i % 100) as i32;
        let before = free_pages();
        let (pid, got, status) = storm_child(code);
        if pid <= 0 {
            break;
        }
        spawned += 1;
        if free_pages() < before {
            short += 1;
            if first_short < 0 { first_short = i as isize; }
        }
        if got != pid || status != code {
            break;
        }
        reaped += 1;
    }

    let exits = exit_stat(EXIT_STAT_EXIT_TEARDOWNS) - exits0;
    let reuse = exit_stat(EXIT_STAT_REUSE_TEARDOWNS) - reuse0;
    let early = exit_stat(EXIT_STAT_EARLY_NOTICES) - early0;
    out(b"[ABITEST] exit storm: spawns=");
    print_i(spawned as isize);
    out(b" reaped=");
    print_i(reaped as isize);
    out(b" exit_teardowns=+");
    print_i(exits);
    out(b" reuse=");
    print_i(reuse);
    out(b" early=");
    print_i(early);
    out(b" short=");
    print_i(short as isize);
    out(b" first_short=");
    print_i(first_short);
    out(b"\n");
    expect_eq(b"exit storm: every child spawned", spawned as isize, EXIT_STORM_SPAWNS as isize);
    expect_eq(b"exit storm: every child reaped with its own code", reaped as isize,
              EXIT_STORM_SPAWNS as isize);
    expect_true(b"exit storm: each child tore down its own address space",
                exits >= EXIT_STORM_SPAWNS as isize);
    expect_eq(b"exit storm: no slot reused before its teardown (reuse)", reuse, 0);
    expect_eq(b"exit storm: no exit notice ahead of its teardown (early)", early, 0);
    expect_eq(b"exit storm: free pages back when waitpid returns (short)", short as isize, 0);
}

/// Upper bound on the children `check_unreaped_children_are_kept` starts: far
/// above any profile's `MAX_TASKS` it boots under (64 on `qemu`), so a kernel
/// without the admission runs into it instead of a refusal.
const ZOMBIE_SPAWNS_MAX: usize = 512;

/// **An unreaped child's exit notice is kept until the parent reaps it, as a
/// Linux zombie is** (EXIT2).
///
/// Start children that exit at once (code `1 + i % 100`) and reap none of
/// them until a spawn is refused. Every notice queued meanwhile holds the
/// place of a task slot, so the refusal comes once the free slots are spoken
/// for; then each child is reaped by name with its own code — none was lost
/// — and a spawn after the reaping works again. `DOMAIN_EXIT_STATS` around
/// it: `drops` (notices that found no room) stays 0, `refusals` grows.
///
/// **Canary** (by hand): make `exit_note::admits` answer `true` — spawns never
/// stop until `ZOMBIE_SPAWNS_MAX`, the table (one entry per task slot) fills
/// with live notices, `drops` counts the overflow, and children that exited
/// are not reaped. The table used to hold 32 notices and evicted the
/// oldest beyond that.
pub(crate) fn check_unreaped_children_are_kept() {
    use sys::{EXIT_STAT_NOTICE_DROPS, EXIT_STAT_NOTICE_REFUSALS};
    let drops0 = exit_stat(EXIT_STAT_NOTICE_DROPS);
    let refusals0 = exit_stat(EXIT_STAT_NOTICE_REFUSALS);
    let mut kids = [0u32; ZOMBIE_SPAWNS_MAX];
    let mut n = 0usize;
    let mut refused = false;
    while n < ZOMBIE_SPAWNS_MAX {
        let mut code = [0u8; 20];
        let pid = shared::spawn_child_unheld(&[b"exit", dec((1 + n % 100) as u64, &mut code)]);
        if pid < 0 {
            refused = true;
            break;
        }
        kids[n] = pid as u32;
        n += 1;
        // Let it exit before the next spawn: the table must fill with
        // notices, not with live children (the task list shows it as `Z`).
        let mut deadline = Deadline::in_ms(5_000);
        while !shared::task_exited(pid as u32) && !deadline.expired() {
            sys::sleep(1);
        }
    }
    // No handle names these children (handles would fill the table before the
    // notices do): each is reaped by the wait for any child, which names it.
    let mut reaped = 0usize;
    let mut deadline = Deadline::in_ms(5_000 + 20 * n as u64);
    let mut left = n;
    while left > 0 && !deadline.expired() {
        let mut status: i32 = -12345;
        let got = domain_wait(0, &mut status as *mut i32);
        if got == STILL_RUNNING {
            sys::sleep(1);
            continue;
        }
        if got <= 0 {
            break;
        }
        left -= 1;
        if let Some(i) = kids[..n].iter().position(|&k| k as isize == got) {
            if status == 1 + (i % 100) as i32 {
                reaped += 1;
            }
        }
    }
    let again = spawn_child(&[b"exit", b"0"]);
    let mut again_reaped = false;
    if again > 0 {
        let mut status: i32 = -1;
        let mut deadline = Deadline::in_ms(5_000);
        while !deadline.expired() {
            if domain_wait(again as u32, &mut status as *mut i32) == again {
                again_reaped = status == 0;
                break;
            }
            sys::sleep(1);
        }
    }
    let drops = exit_stat(EXIT_STAT_NOTICE_DROPS) - drops0;
    let refusals = exit_stat(EXIT_STAT_NOTICE_REFUSALS) - refusals0;
    out(b"[ABITEST] zombies: spawned=");
    print_i(n as isize);
    out(b" refused=");
    out(if refused { b"yes" } else { b"no" });
    out(b" reaped=");
    print_i(reaped as isize);
    out(b" drops=");
    print_i(drops);
    out(b" refusals=+");
    print_i(refusals);
    out(b"\n");
    expect_true(b"zombies: a spawn is refused while unreaped notices hold the free slots", refused);
    expect_true(b"zombies: the refusal is the notice admission (refusals grew)", refusals >= 1);
    expect_eq(b"zombies: every unreaped child reaped with its own code", reaped as isize, n as isize);
    expect_eq(b"zombies: no exit notice dropped (drops)", drops, 0);
    expect_true(b"zombies: a spawn works again once they are reaped", again_reaped);
}

/// Code an orphan exits with when it saw itself adopted (`abichild`).
const ORPHAN_ADOPTED: i32 = 0x5A;

/// When a task exits, its children go to
/// the nearest live ancestor marked a child subreaper, else to init — this
/// image, the autorun row's task — and they are listed under the adopter in
/// the task list and reaped by its `waitpid`.
///
/// 1. Init: a child starts a grandchild and exits. The grandchild sees itself
///    adopted by this task; this task lists it as its child, asks it to
///    stop waiting (`task_kill`, a request: its wait ends with `Interrupted`) and reaps it with the code it chose.
/// 2. Subreaper: a child marks itself (`DOMAIN_SUBREAPER`), starts a child
///    that starts a grandchild and exits; the grandchild goes to the marked
///    child, not to init. The marked child exits with a bit per failed step.
///
/// Canary: the kernel feature `orphan-reparent-canary` keeps the old
/// behaviour (no re-link, notices dropped); every adoption line goes red.
pub(crate) fn check_orphans() {
    let me = self_tid() as u32;
    expect_eq(b"orphans: the subreaper mark starts clear",
              sys::domain::subreaper(sys::domain::Subreaper::Get).map_or_else(|e| -(e.code() as isize), |on| on as isize), 0);
    expect_eq(b"orphans: an unknown subreaper op is EINVAL", task_subreaper(9), -(sys::Status::Invalid as isize));

    // 1. Init adopts.
    // The orphan stays alive once it saw itself adopted, until this task has
    // listed it and asked it to stop (`abichild`): the release is an event of
    // this task's, not a pause.
    let mut me_dec = [0u8; 20];
    let mid = spawn_child(&[b"orphan-mid", dec(me as u64, &mut me_dec)]);
    expect_true(b"orphans: start the intermediate child", mid > 0);
    if mid <= 0 { return; }
    let (got, st) = reap_by_tid(mid);
    expect_true(b"orphans: the intermediate child exits 0", got == mid && st == 0);
    let (children, last) = children_of(me);
    let orphan = if children == 1 { last } else { 0 };
    out(b"[ABITEST] orphans: init=");
    print_i(me as isize);
    out(b" children=");
    print_i(children as isize);
    out(b" orphan=");
    print_i(orphan as isize);
    outln(b"");
    expect_true(b"orphans: the task list shows the orphan as init's child", orphan != 0);
    if orphan != 0 {
        let sentinel = release_orphan(orphan);
        expect_true(b"orphans: init releases the listed orphan (a sentinel child)", sentinel > 0);
        let (got, st) = reap_by_tid(orphan as isize);
        expect_eq(b"orphans: init reaps the orphan", got, orphan as isize);
        expect_eq(b"orphans: the orphan saw itself adopted by init", st as isize, ORPHAN_ADOPTED as isize);
        if sentinel > 0 {
            expect_eq(b"orphans: init reaps the sentinel", reap_by_tid(sentinel).0, sentinel);
        }
    }

    // 2. A subreaper adopts, init does not.
    let s = spawn_child(&[b"subreaper"]);
    expect_true(b"orphans: start the subreaper child", s > 0);
    if s <= 0 { return; }
    let (got, st) = reap_by_tid(s);
    expect_eq(b"orphans: the subreaper child is reaped", got, s);
    out(b"[ABITEST] orphans: subreaper failures=");
    print_i(st as isize);
    outln(b"");
    expect_eq(b"orphans: a subreaper adopts and reaps its orphan (failure bits 0)", st as isize, 0);
    expect_eq(b"orphans: init was left no child", children_of(me).0 as isize, 0);
    outln(b"[ABITEST] orphans: done");
}

/// `Status::NotChild` — not a child of this task, or already reaped.
const E_CHILD: isize = -(sys::Status::NotChild as isize);

/// A wait on a child's `Cap<Domain>` reaps ONE child, and says so three
/// different ways.
///
/// The wait on `DOMAIN_SELF` returns the first finished child, so a parent
/// with several learns that *a* child died and never which. The three answers
/// of the wait on a handle are the point:
///
///   * the child's id — reaped, with its note;
///   * `TimedOut` — that child is alive, poll again;
///   * `NotChild` — the handle's Domain holds no child of ours any more.
///
/// **Two children, and the second is reaped FIRST.** A single-child test
/// passes against an implementation that ignores the handle and returns
/// whatever finished. Reaping out of creation order is what proves the handle
/// is read. A task id is no handle: neither the child's nor a stranger's
/// reaches a child, and a closed handle is refused.
pub(crate) fn check_waitpid_targets_one_child() {
    const CODE_A: i32 = 0x11;
    const CODE_B: i32 = 0x22;

    let a = spawn_child(&[b"exit", b"17"]);
    let b = spawn_child(&[b"exit", b"34"]);
    expect_true(b"spawn two children for wait(handle)", a > 0 && b > 0);
    if a <= 0 || b <= 0 { return; }
    let (ha, hb) = (shared::handle_of(a as u32), shared::handle_of(b as u32));
    expect_true(b"each child's spawn gave a Domain handle", ha != 0 && hb != 0);
    if ha == 0 || hb == 0 { return; }

    // A task id is no handle: B's own id and a stranger's are refused (not
    // `STILL_RUNNING`, which would say "poll again"), and B is not reaped by them.
    let mut status: i32 = -12345;
    for (name, word) in [(&b"wait(B's task id as the handle) refused"[..], b as u32), (&b"wait(a stranger's id) refused"[..], 0xFFFF)] {
        let r = shared::wait_handle(word, &mut status);
        report(name, r < 0 && r != STILL_RUNNING, r);
    }

    // B first, though A was created first.
    let mut got = -1isize;
    let mut deadline = Deadline::in_ms(20_000);
    while !deadline.expired() {
        got = shared::wait_handle(hb, &mut status);
        if got > 0 { break; }
        sys::sleep(1);
    }
    expect_eq(b"wait(B's handle) returns B, not A", got, b);
    expect_eq(b"wait(B's handle) reports B's exit code", status as isize, CODE_B as isize);

    // A is still reapable and carries ITS code — proving B's reap did not
    // consume A's notice.
    let mut status_a: i32 = -12345;
    let mut got_a = -1isize;
    let mut deadline = Deadline::in_ms(20_000);
    while !deadline.expired() {
        got_a = shared::wait_handle(ha, &mut status_a);
        if got_a > 0 { break; }
        sys::sleep(1);
    }
    expect_eq(b"wait(A's handle) still returns A afterwards", got_a, a);
    expect_eq(b"wait(A's handle) reports A's own exit code", status_a as isize, CODE_A as isize);

    // Reaped once: the handle still names B's Domain, which holds no child
    // of ours now; closed, it names nothing.
    expect_eq(b"wait(B's handle) after reaping -> ECHILD", shared::wait_handle(hb, &mut status), E_CHILD);
    shared::forget(a as u32);
    shared::forget(b as u32);
    let r = shared::wait_handle(hb, &mut status);
    report(b"wait(a closed handle) refused as a capability", r == -(sys::Status::CapStale as isize), r);
}

/// `wait_status()` reports HOW the child died, not only which one.
///
/// `wait()` returns the TID and discards the exit code the kernel already
/// recorded, so a parent could not tell a clean exit from an abort. On a tree
/// built with `panic = "abort"` that is the difference between "the task
/// finished" and "the task panicked", which is the one thing a supervisor
/// cannot afford to lose.
///
/// **A non-zero code on purpose.** Asserting `0` would pass against a handler
/// that never writes through the pointer at all, since the sentinel would
/// still be whatever the caller initialised it to. 0x5A is written by the
/// child and must come back through the kernel.
pub(crate) fn check_wait_status_reports_the_exit_code() {
    const CODE: i32 = 0x5A;
    let pid = spawn_child(&[b"exit", b"90"]);
    expect_true(b"spawn a child to exercise wait_status()", pid > 0);
    if pid <= 0 { return; }

    // Deliberately NOT the value under test, and not zero: if the kernel
    // never writes, this is what comes back, and it matches neither the
    // expected code nor a plausible default.
    let mut status: i32 = -12345;
    let mut reaped = -1isize;
    let mut deadline = Deadline::in_ms(20_000);
    while !deadline.expired() {
        reaped = domain_wait(0, &mut status as *mut i32);
        if reaped > 0 { break; }
        sys::sleep(1);
    }
    expect_eq(b"wait_status() returns the exited child TID", reaped, pid);
    expect_eq(b"wait_status() reports the child's exit code", status as isize, CODE as isize);

    // A null pointer is the documented way to get `wait()`'s behaviour from
    // this number, and must not fault.
    expect_err(b"wait_status(null) with no children -> -1",
               domain_wait(0, core::ptr::null_mut()));
}

/// Issue live syscall `nr` raw, for arms whose libsys wrapper cannot pass the
/// argument under test (a null or unmapped pointer, a zero length) or that
/// have no wrapper: four arguments (`a0`..`a3`).
fn issue_nr4(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("a7") nr,
            inlateout("a0") a0 as isize => ret,
            in("a1") a1,
            in("a2") a2,
            in("a3") a3,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("x8") nr,
            inlateout("x0") a0 as isize => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        // x86_64: rax = number, a0..a3 in rdi rsi rdx r10; `syscall` writes
        // rcx and r11.
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            inlateout("rax") nr as isize => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    ret
}

/// `spawn_ex()` starts a process from an image path, under the seccomp profile
/// bound to THAT image's bytes, when the caller holds a launch
/// grant for the image.
///
/// **The child is uhello, for its profile.** UHELLO.ELF's row refuses its
/// probe, the fast IPC call (582); ABITEST.ELF's, which this process runs
/// under, allows it. The filter kills uhello at the probe (a `Breach` note); when the
/// probe is answered, uhello prints `FAILED:` and exits 1. A child that ran
/// under this process's filter, or under none, is therefore reported twice:
/// by its own line and by the exit code reaped here. The probe goes through
/// the native entries' IPC branch (Chain E cut 7), so this is that branch's
/// filter check on every ISA.
///
/// `spawn_ex` of `path` under this row's launch grant on image `grant` (the
/// grant the bytes are checked against, whatever the path names).
pub(crate) fn spawn_under(grant: &[u8], path: &[u8]) -> isize {
    match sys::caps::launch(grant) {
        Ok(l) => sys::spawn_ex(l, path, None),
        Err(e) => e.word(),
    }
}

/// CONFIG.INI is a file the image carries that no profile is bound to, so
/// spawning it is refused with `Denied` rather than loaded and rejected as a
/// bad ELF. A missing path fails on the read, with something other than
/// `Denied`.
pub(crate) fn check_spawn() {
    let child = spawn_under(b"UHELLO.ELF", sys::cstr!(b"/fat/UHELLO.ELF"));
    expect_pos(b"spawn_ex(/fat/UHELLO.ELF) returns the child TID", child);
    if child > 0 {
        let mut status: i32 = -12345;
        let mut got = -1isize;
        let mut deadline = Deadline::in_ms(20_000);
        while !deadline.expired() {
            got = domain_wait(child as u32, &mut status as *mut i32);
            // `STILL_RUNNING` is not final; anything else is.
            if got != STILL_RUNNING { break; }
            sys::sleep(1);
        }
        expect_eq(b"waitpid(spawned child) returns its TID", got, child);
        // A seccomp denial KILLS the task, with a breach note naming the
        // refused syscall, instead of answering -1.
        expect_true(
            b"spawned uhello is killed by seccomp (a breach): its profile refused the fast IPC call",
            matches!(
                azos_abi::exit_note::ExitNote::from_code(status),
                azos_abi::exit_note::ExitNote::Breach { kind: azos_abi::exit_note::BreachKind::Syscall, .. }
            ),
        );
    }

    expect_eq(
        b"spawn_ex(/fat/CONFIG.INI, no image profile) -> EACCES",
        spawn_under(b"ABICHILD.ELF", sys::cstr!(b"/fat/CONFIG.INI")),
        E_ACCES,
    );
    // HELLO.ELF IS bound to an image profile, and
    // the topology has no row named after it, so the kernel refuses it before
    // loading anything (console: `[SPAWN] REFUSED: HELLO.ELF has no topology
    // row`). A bound image is refused with Denied on no other path.
    expect_eq(
        b"spawn_ex(/fat/HELLO.ELF, bound but no topology row) -> EACCES",
        spawn_under(b"ABICHILD.ELF", sys::cstr!(b"/fat/HELLO.ELF")),
        E_ACCES,
    );
    let rc = spawn_under(b"ABICHILD.ELF", sys::cstr!(b"/no/such/binary"));
    report(b"spawn_ex(missing path) -> negative, not EACCES", rc < 0 && rc != E_ACCES, rc);
    expect_eq(
        b"spawn_ex(unterminated) -> E_INVAL from libsys",
        spawn_under(b"UHELLO.ELF", b"/fat/UHELLO.ELF"),
        sys::E_INVAL,
    );
}

/// The user shell's calls answer wrong arguments as
/// `crates/core/abi/src/syscall_nr.rs` documents. This image's profile lists
/// none of them (only `SH.ELF`'s does): its audit mode lets each through to
/// the dispatcher and records it (`AUDITED_PROBES` in seccomp-tests), so these
/// are the error paths of the real arms, reached from ring 3.
pub(crate) fn check_user_shell_calls_refuse() {
    const INVALID: isize = -(sys::Status::Invalid as isize);
    const NO_TASK: isize = -(sys::Status::NoTask as isize);
    let me = self_tid() as u64;
    // The console's `WAIT` op: `w3` must be 0, refused before any input claim
    // is taken.
    let console = sys::cap_lookup(sys::ty::CONSOLE.raw(), 0);
    expect_true(b"the console handle is held", console > 0);
    // The handle family's query: what the console handle is, without using it.
    match sys::cap_info(console as u32) {
        Ok(i) => {
            expect_eq(b"cap_info(console): the type", i.ty as isize, sys::ty::CONSOLE.raw() as isize);
            expect_eq(b"cap_info(console): READ|WRITE", i.rights as isize, 0b11);
            expect_eq(b"cap_info(console): no expiry", i.expiry_ns as isize, 0);
        }
        Err(e) => expect_eq(b"cap_info(console) answers", e, 0),
    }
    expect_eq(b"cap_info(forged handle) -> ECAPSTALE", sys::cap_info(0).err().unwrap_or(0), -(sys::Status::CapStale as isize));
    expect_eq(
        b"console wait(w3=1) -> EINVAL",
        sys::invoke(console as u32, sys::invoke_abi::LOG_CONSOLE_WAIT, [0, 0, 0, 1]).0,
        INVALID,
    );
    // 611: a task id is no Domain handle, a task that is not a descendant (TID
    // 1, a kernel task) is given none, and an unknown `how`.
    expect_true(b"stop(a TID) -> refused: it is no handle", issue_nr4(9, me, 1, 2, 0) < 0);
    // The op is the Linux personality's: NO_TASK with it, INVALID without.
    let child_cap = sys::domain_child_cap(1);
    expect_true(b"domain_child_cap(tid 1, not a descendant) -> ESRCH, or EINVAL without the personality",
                child_cap == NO_TASK || child_cap == INVALID);
    expect_eq(b"stop(how=3) -> EINVAL", issue_nr4(9, 1, 3, 2, 0), INVALID);
    expect_eq(b"stop(reason=0) -> EINVAL", issue_nr4(9, 1, 1, 0, 0), INVALID);
    expect_eq(b"stop(a reason above the table) -> EINVAL",
              issue_nr4(9, 1, 1, u64::from(sys::StopReason::LAST) + 1, 0), INVALID);
    // 608: the launch grant comes first, as a handle (`a0`): none, or the
    // grant of another image, is refused; with the grant of its own image a
    // request block of an unknown major is refused next.
    let mut req = [0u8; core::mem::size_of::<sys::SpawnReq>()];
    let mut other = sys::SPAWN_REQ_VERSION;
    other.major += 1;
    req[..8].copy_from_slice(&other.to_word().to_le_bytes());
    let path = sys::cstr!(b"/fat/REFLEX.ELF");
    let child = sys::cstr!(b"/fat/ABICHILD.ELF");
    let own = sys::caps::launch(b"ABICHILD.ELF").map_or(0, |l| u64::from(l.raw()));
    expect_true(b"launch(ABICHILD.ELF) -> this row's grant", own != 0);
    expect_eq(
        b"launch(REFLEX.ELF) -> NotFound: the row grants none",
        sys::caps::launch(b"REFLEX.ELF").map_or_else(|e| e.word(), |l| l.raw() as isize),
        -(sys::Status::NotFound as isize),
    );
    expect_eq(
        b"spawn_ex(no handle) -> CapStale",
        issue_nr4(5, 0, 0, child.as_ptr() as u64, 0),
        -(sys::Status::CapStale as isize),
    );
    expect_eq(
        b"spawn_ex(an unknown request major) -> EINVAL",
        issue_nr4(5, own, req.as_ptr() as u64, child.as_ptr() as u64, 0),
        INVALID,
    );
    expect_eq(
        b"spawn_ex(REFLEX.ELF under the ABICHILD.ELF grant) -> EACCES",
        issue_nr4(5, own, 0, path.as_ptr() as u64, 0),
        E_ACCES,
    );
}

// A child process (`abichild`'s `foreign` mode) registers a trap entry and
// resumes into a tiny "foreign program" (assembly, on a stack of its own)
// that makes three traps. Each trap must be reflected to the entry, with the
// program's registers in the frame; the entry answers and resumes. The
// program keeps a value in one register the whole time and uses the first
// answer in the second trap, so a register lost by the reflect or by the
// resume shows. The child exits 0 when the whole conversation held, else with
// the number of the step that did not.

pub(crate) fn check_foreign_abi() {
    let pid = spawn_child(&[b"foreign"]);
    expect_true(b"foreign: spawn the probe child", pid > 0);
    if pid <= 0 {
        return;
    }
    let (reaped, status) = reap_by_tid(pid);
    expect_eq(b"foreign: the probe child is reaped", reaped, pid);
    // 10 is the registration refused: a kernel without the personality
    // machinery answers Unsupported, and there is nothing to check then.
    if status == 10 {
        return;
    }
    expect_eq(b"foreign: three traps reflected, answered and resumed", status as isize, 0);
}
