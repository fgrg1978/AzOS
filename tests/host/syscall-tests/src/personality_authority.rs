// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// What a Linux task may not widen through `clone` and `execve`: `process.rs`
// and `linux.rs` are not compiled here, so the wiring is read from their
// source (the behaviour of the count is `tests/host/sched-policy-tests`
// `row_gate_tests`).
//
// * `the_fork_claims_its_row_before_the_child_exists_and_gives_it_back`:
//   a fork child counts against its row's `instances`.
// * `an_exec_into_another_row_takes_that_rows_scheduling`: the new image runs
//   with the target row's class and priority, and a row with a reservation is
//   refused before anything is built.
// * `every_exec_installs_its_image`: a spawn, the Linux `execve` and the
//   autorun loader each call the one function that binds the image's row, and
//   the one that seeds it. What those do is run, not read: `subtree_policy`,
//   `exec_grant_tests`, `keys_guards`, and `row_seed_tests` of topology-tests.
// * `streamed_image_is_hashed_again`: the bytes
//   copied into memory are hashed again, and a mismatch is recorded and refused.
//
// **Canaries (by hand).** Delete the `row_claim_for_fork` call, the child's
// `set_task_mem_row`, or either release: the first row is red. Delete the
// `apply_exec_row` call or the `exec_may_enter` check: the second is red. Drop
// the digest comparison of `with_elf`, or its `false`: the third is red. The
// compiled canary of the first is `fork-row-instance-canary` (its gate row).

/// `path`'s source with comments dropped and whitespace removed.
fn code(src: &str) -> String {
    src.lines().map(|l| l.split("//").next().unwrap()).collect::<Vec<_>>().join("\n").split_whitespace().collect()
}

/// The text of `f`'s body: from its signature to the next top-level `}`.
fn body(src: &str, f: &str) -> String {
    let at = src.find(f).unwrap_or_else(|| panic!("{f} moved"));
    let end = src[at..].find("\n}\n").map_or(src.len(), |e| at + e);
    src[at..end].to_string()
}

#[test]
fn the_fork_claims_its_row_before_the_child_exists_and_gives_it_back() {
    let raw = include_str!("../../../../crates/core/sched/src/process.rs");
    let fork = code(&body(raw, "fn fork_hooked_inner("));
    let claim = fork.find("row_claim_for_fork(parent_row)").expect("the fork claims its row");
    let create = fork.find("try_task_create_init(").expect("the child is created");
    assert!(claim < create, "the claim comes before the child exists");
    let refused = &fork[claim..create];
    assert!(refused.contains("note_fork_refusal(ForkRefusalSite::Instances)"), "a refusal is recorded");
    assert!(refused.contains("aspace::destroy(child_space)"), "a refusal gives the space back");
    let after = &fork[create..];
    let pool = after.find("ForkRefusalSite::PoolExhausted").expect("pool exit");
    assert!(after[..pool].contains("row_release(parent_row)"), "a full pool gives the count back");
    let miss = after.find("ForkRefusalSite::TidLookupMiss").expect("tid exit");
    assert!(after[pool..miss].contains("row_release(parent_row)"), "a lost slot gives the count back");
    assert!(after[miss..].contains("set_task_mem_row(child_idx,parent_row)"), "the child's exit gives it back");
    // The exit that returns the count is the one that returns a spawn's.
    let life = code(include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs"));
    assert!(life.contains("row_end(TASKS[idx].mem.row.swap(0,Ordering::Relaxed),code==0);"), "the exit releases the task's row once");
}

#[test]
fn an_exec_into_another_row_takes_that_rows_scheduling() {
    let linux = include_str!("../../../../crates/core/syscall/src/linux.rs");
    let exec = code(&body(linux, "fn exec_image("));
    let asks = exec.find("crate::topo_sched::exec_asks(me,own,m,profile,&Kept{pipes:&pipes[..n]}).refusal()").expect("the row is asked");
    let may = exec.find("ifletErr(refused)=exec_grant::admit_execve(me,profile.image,&digest,into){").expect("the exec is admitted");
    assert!(asks < may && may < exec.find("with_elf(").expect("the image is built"), "refused before anything is built");
    let enter = code(&body(linux, "fn enter_row("));
    assert!(enter.contains("apply_exec_row(me,profile.image)"), "the row's scheduling is applied with its caps and filter");
    let topo = include_str!("../../../../crates/core/syscall/src/topo_sched.rs");
    // What each answer refuses is `each_row_ask_refuses`'s.
    let asks = code(&body(topo, "pub(crate) fn exec_asks("));
    for want in [
        "reserved:!exec_may_enter(profile.image),", "other_trust:!crate::families::exec_keeps_trust(key,profile.image),",
        "crate::row_seed::any_shadow(t,&[own,profile.image])", "locked_forks:!mem_row_admissible(mem,profile),",
        "partition:!partition_admissible(mem),", "no_room:!crate::spawn::caps_fit(tid,profile.image,kept),",
    ] {
        assert!(asks.contains(want), "exec_asks misses {want}");
    }
    let topo = code(&body(topo, "pub fn apply_exec_row("));
    for want in ["rt::withdraw(", "set_current_sched_params(", "set_timer_slack_row(slack)", "set_call_budget(budget)"] {
        assert!(topo.contains(want), "apply_exec_row misses {want}");
    }
}

/// The three paths that start an image, none of which builds here, find its row by its bytes, bind it to the Domain and seed its
/// capabilities before its first instruction.
#[test]
fn every_exec_installs_its_image() {
    let spawn = code(include_str!("../../../../crates/core/syscall/src/spawn.rs"));
    let at = spawn.find("crate::families::install_image(tid,plan.topology_key,&digest);").expect("the spawn");
    assert!(at < spawn.find("spawn_release(child)").expect("the release"));

    let linux = include_str!("../../../../crates/core/syscall/src/linux.rs");
    let enter = code(&body(linux, "fn enter_image("));
    assert!(
        enter.contains("crate::families::install_exec(azos_sched::current_task_tid(),profile.image,&digest);"),
        "the Linux execve, into its own row too",
    );
    let short = "=seeded.whole().map_err(|short|{exec_grant::refuse_row(me,digest);";
    assert!(code(&body(linux, "fn enter_row(")).contains(short), "an image short of capabilities ends, and the refusal is recorded");
    assert!(code(&body(linux, "fn exec_image(")).contains("Image{prepared,profile,digest,left:"), "the digest the checks were made on");
    let (other, own) = (enter.find("matchleft{Some((row,len))=>enter_row(").unwrap(), enter.find("None=>azos_caps::seccomp::narrow_to_image(profile),}").unwrap());
    assert!(other < own, "into another program of its own row it gives up what that one gave up");

    let loader = code(&body(include_str!("../../../../kernel/src/tasks/loader.rs"), "fn load_and_exec_image("));
    let at = |needle: &str| loader.find(needle).unwrap_or_else(|| panic!("the loader misses {needle}"));
    let commit = at("exec_commit(prepared)");
    let weak = at("azos_syscall::row_seed::any_shadow(t,&[\"autorun\",mem_row])");
    let seed = at("azos_syscall::row_seed::seed(topo,tid,row,weak,Some(profile.ifaces),");
    assert!(weak < seed && seed < at("matchseeded.whole(){") && at("matchseeded.whole(){") < commit);
    assert!(at("if!azos_syscall::personality::row_is_native(mem_row){") < at("exec_prepare_mem("), "native rows only");
    assert!(at("azos_syscall::families::install_autorun(tid,mem_row,&digest);") < commit);
    let filter = at("install_image_profile(profile)!=0{");
    let floor = at("azos_syscall::exec_grant::floor_check(azos_sched::current_task_tid(),azos_syscall::exec_grant::Site::Autorun,&digest,)");
    let server = at("ifletSome(ep)=served_endpoint(profile.image){");
    assert!(floor < server && server < filter, "a refused program leaves no filter on the loader's task");
    assert!(at("resolve_mem(profile.image,Some(\"autorun\"))") < commit, "the budget of the row the bytes run under");
}

/// An instance an exec starts is noted as a spawn's is (`row_since`).
#[test]
fn exec_notes_row_start() {
    let commit = code(&body(include_str!("../../../../crates/core/sched/src/process.rs"), "pub fn exec_commit("));
    assert!(commit.contains("set_current_mem_row(spec.row);crate::scheduler::row_note_start(spec.row,azos_time::now());"));
}

#[test]
fn streamed_image_is_hashed_again() {
    let with = code(&body(include_str!("../../../../crates/core/syscall/src/spawn.rs"), "pub(crate) fn with_elf<R>("));
    let fill = with.find("fill_elf_segments(").expect("the segments are streamed");
    let same = with.find("ifh.finalize()==img.digest{returntrue;}").expect("the copied bytes are compared with the planned digest");
    let refused = with.find("record_exec_refused_recorded(SPAWN_REFUSED_ACTION_STREAM_DIGEST,").expect("a mismatch is recorded");
    assert!(fill < same && same < refused, "copy, compare, refuse");
    assert_eq!(with.matches("returntrue;").count(), 1, "nothing else admits the copy");
    assert!(with[refused..].contains(");false};"), "a mismatch answers false");
}

/// An `execve` into another row takes the motor capability with the rest: a wheel it left turning is stopped before that, and once
/// more after, for a ring entry the old image had submitted.
///
/// Mutants `exec-wheel-keeps-turning`, `exec-late-ring-drive`, `exit-late-ring-drive`.
#[test]
fn exec_stops_commanded_wheels() {
    let enter = code(&body(include_str!("../../../../crates/core/syscall/src/linux.rs"), "fn enter_row("));
    let gone = enter.find("crate::spawn::reseat_caps(me,").expect("the capabilities go");
    let stop = "let_=crate::motor_commander::exit_stop(me);";
    assert!(enter[..gone].contains(stop), "the capability goes while the wheel turns");
    // `reseat` runs it between the two rows' capabilities (`exec_keeps_inherited_only`).
    assert!(enter[gone..].contains(&format!("||{{{stop}}});")), "a write between the stop and the revoke stays");
    // An exit too: the last stop comes once the capabilities are gone.
    let exit = code(include_str!("../../../../kernel/src/boot/sched/exit.rs"));
    let gone = exit.find("azos_ipc::task_release_all(&azos_irq::CHIP,tid);}").expect("the exit takes the capabilities");
    assert!(exit[gone..].starts_with("azos_ipc::task_release_all(&azos_irq::CHIP,tid);}let_=azos_syscall::motor_commander::exit_stop(tid);"),
            "a drive on its way in the ring's poller outlives the task");
    // The record is the same as an exit's.
    let seams = code(include_str!("../../../../kernel/src/boot/seams.rs"));
    assert!(seams.contains("motor_commander::set_on_lost(super::sched::commander_lost);"), "nobody records the loss");
}

// Small closes of the 11-11 audit's lows, read from the source for the same
// reason: `sched_getaffinity` asks `may_signal` for a task that is not the
// caller (L-6); `close` releases only on the slot's own transition (L-4); a
// personality entry whose TID is no longer a Linux task's is reusable (L-5).
// **Canary (by hand).** Delete the check named: red.
#[test]
fn the_personality_closes_its_probes_and_races() {
    let linux = include_str!("../../../../crates/core/syscall/src/linux.rs");
    let aff = code(&body(linux, "nr::SCHED_GETAFFINITY =>"));
    assert!(aff.contains("tid!=me_thread&&!may_signal("), "a TID the caller may not signal is ESRCH");
    let close = code(&body(linux, "fn sys_close("));
    assert!(close.contains("p.fds[fdasusize].kind==Kind::Closed{returnNone;}"), "a closed slot is not closed twice");
    assert!(close.contains("Some(None)=>returnneg(le::EBADF)"), "the loser of the race gets EBADF");
    let init = code(&body(linux, "pub fn proc_init("));
    assert!(init.contains("!azos_sched::scheduler::tid_is_linux(p.tid)"), "an entry of a recycled TID is reusable");
}

/// A call the personality answers `Unsupported`, and a translated call a seccomp
/// profile refuses, are counted per number (`NOT_ANSWERED`, `SECCOMP_REFUSED`):
/// the evidence the next Linux call is added on. The count itself is
/// `tests/host/linux-abi-tests` `unanswered_tally`; this reads that the two
/// places feed it. **Canary (by hand).** Delete either `record`: red.
#[test]
fn the_unanswered_and_refused_calls_are_counted() {
    let linux = include_str!("../../../../crates/core/syscall/src/linux.rs");
    let un = code(&body(linux, "fn unanswered("));
    assert!(un.contains("NOT_ANSWERED.record(num)") && un.contains("neg(le::ENOSYS)"));
    let reach = code(&body(linux, "fn reach("));
    assert!(reach.contains("SECCOMP_REFUSED.record(num);crate::handlers::seccomp_deny_kill(num)"), "a refusal is counted before the task is ended");
}

/// One claim for every fork: the foreign `sys_fork` (reached through
/// `SYS_FOREIGN_FORK`) and the personality's `clone` both fork through
/// `sys_fork_impl_hooked`, which is where the row's instance is claimed
/// (`the_fork_claims_its_row_before_the_child_exists_and_gives_it_back`), and
/// neither creates a child task of its own. **Canary (by hand).** Make either
/// caller create the child itself: red.
#[test]
fn native_and_linux_forks_share_the_one_claim() {
    let handlers = code(&body(include_str!("../../../../crates/core/syscall/src/handlers.rs"), "pub fn sys_fork("));
    let linux = code(&body(include_str!("../../../../crates/core/syscall/src/linux.rs"), "fn sys_clone("));
    for (who, src) in [("sys_fork", &handlers), ("sys_clone", &linux)] {
        assert!(src.contains("sys_fork_impl_hooked("), "{who} forks through the shared path");
        assert!(!src.contains("try_task_create"), "{who} creates no child of its own");
    }
}

/// One dead descriptor does not stop a Linux fork: the child's stays taken and names nothing, as in a native fork.
#[test]
fn fork_passes_a_dead_descriptor() {
    let linux = include_str!("../../../../crates/core/syscall/src/linux.rs");
    let dup = code(&body(linux, "fn dup_handle_into("));
    assert!(dup.contains("cap_store::fork_source(parent,h)else{returnSome(DEAD_HANDLE)};"), "a dead source fails the fork");
    assert!(code(linux).contains("constDEAD_HANDLE:azos_abi::cap::HandleWord=0;"), "a dead descriptor names a handle");
}

/// A Linux `futex` answers what the native futex answered only through the
/// status table: each native call's word goes through `futex_answer`
/// (`lx::errno_from_native`), never back to the program as it is. Canary (by
/// hand): unwrap any one of them and this is red.
#[test]
fn every_native_futex_answer_reaches_linux_through_the_table() {
    let linux = include_str!("../../../../crates/core/syscall/src/linux.rs");
    let answer = code(&body(linux, "fn futex_answer("));
    assert!(answer.contains("lx::errno_from_native(r,"), "futex_answer is the table's translation");
    let futex = code(&body(linux, "fn sys_futex("));
    for call in [
        "azos_sched::futex::wait(",
        "azos_sched::futex::wait_requeue_pi(",
        "azos_sched::futex::cmp_requeue_pi(",
        "crate::vdso_notify::futex_pi_linux(",
        "crate::vdso_notify::wake_word(",
    ] {
        let mut seen = 0;
        for (at, _) in futex.match_indices(call) {
            assert!(futex[..at].ends_with("futex_answer("), "{call} answers Linux untranslated");
            seen += 1;
        }
        assert!(seen > 0, "{call} moved out of sys_futex");
    }
    let prechecks = futex.matches("futex_precheck(uaddr,valasu32){returnfutex_answer(e);}").count();
    assert_eq!(prechecks, futex.matches("futex_precheck(").count(), "a precheck refusal answers untranslated");
    assert!(futex.contains("Err(e)=>futex_answer(e),"), "a requeue refusal answers untranslated");
}

/// The bare `-1` (`Refused`) of a file read or write reaches a Linux program
/// as EPERM, as relibc's `check` answers it (relibc-azos-tests holds the two
/// equal): each of the personality's four file transfers names EPERM as its
/// generic errno, and the reads answer the end of a stream as 0.
#[test]
fn a_refused_file_transfer_is_eperm_as_in_relibc() {
    let linux = code(include_str!("../../../../crates/core/syscall/src/linux.rs"));
    for (via, call) in [
        ("errno_from_native(write_file(", "sys_file_write_at("),
        ("read_from_native(read_file(", "sys_file_read_at("),
        ("errno_from_native(write_file(", "file_write_typed_kbuf("),
        ("read_from_native(read_file(", "file_read_typed_kbuf("),
    ] {
        let at = linux.find(&format!("crate::handlers::{call}")).unwrap_or_else(|| panic!("{call} moved"));
        let head = &linux[at.saturating_sub(60)..at];
        assert!(head.contains(&format!("lx::{via}")), "{call} answers Linux untranslated: {head}");
        let tail = &linux[at..(at + 200).min(linux.len())];
        assert!(tail.contains("),le::EPERM)"), "{call} names another generic errno: {tail}");
    }
}
