// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// The body of the `match` arm `FilterVerdict::<verdict> =>` in the
/// dispatcher's filter check: from the arrow to the next arm or the end of
/// the match.
fn verdict_arm(gate: &str, verdict: &str) -> String {
    let head = format!("FilterVerdict::{verdict} =>");
    let at = gate.find(&head).unwrap_or_else(|| panic!("no `{head}` arm in the filter check"));
    let body = &gate[at + head.len()..];
    let end = body.find("azos_sched::filter::FilterVerdict::").unwrap_or(body.len());
    lex(&body[..end], false)
}

/// **Recorded, and not copied.** The dispatcher's filter check stated as
/// code, from its source:
///  * it asks `current_syscall_verdict(num)`, on the full number, before the
///    fast path;
///  * `Deny` calls `seccomp_deny_kill(num)`, which never returns —
///    a denied call kills the task
///    instead of returning `-1`, because a `-1` a compromised or buggy
///    binary can silently ignore is not containment. The record →
///    console line → exit sequence itself lives in
///    `handlers::seccomp_deny_kill` (checked below), not inlined at
///    the call site;
///  * `Audit` calls `record_seccomp_audit` and does NOT return, so the call
///    goes on to its arm;
///  * `Allow` does nothing;
///  * nothing in the dispatcher fetches the filter by value any more.
#[test]
fn the_dispatcher_refuses_and_records_as_the_verdict_says() {
    let gate_at = DISPATCH
        .find("match azos_sched::scheduler::current_syscall_verdict(num) {")
        .expect("the dispatcher's filter check moved or changed shape");
    let fast = DISPATCH.find("SYS_GETPID => return sys_getpid()").expect("fast path moved");
    assert!(gate_at < fast, "the filter must be checked before the fast path");
    let gate = &DISPATCH[gate_at..fast];

    // `Deny` no longer records-and-returns inline — it calls the
    // kill path and diverges. Checking `return E_PERM;` here would
    // pass on a dispatcher that silently stopped killing at all (the
    // arm would just be empty), which is the one regression this test
    // exists to catch.
    let deny = verdict_arm(gate, "Deny");
    assert!(
        deny.contains("seccomp_deny_kill(num)") && !deny.contains("return"),
        "Deny must call seccomp_deny_kill(num) and diverge, not inline its own \
         record/return: {deny}",
    );

    let audit = verdict_arm(gate, "Audit");
    assert!(
        audit.contains("record_seccomp_audit(num as u16)"),
        "Audit must record the call: {audit}",
    );
    assert!(!audit.contains("return"), "Audit must let the call through: {audit}");

    let allow = verdict_arm(gate, "Allow");
    assert_eq!(allow.trim(), "{}", "Allow must do nothing");

    assert!(
        !lex(DISPATCH, false).contains("current_syscall_filter()"),
        "the dispatcher copies the filter out of the TCB again",
    );

    // The kill path itself, in order: recorded, THEN an
    // operator-visible line, THEN the exit that never returns.
    // `uhello`'s own userspace probe used to observe and print the
    // refusal itself; since V1.8 the syscall that would have told it
    // never returns, so the console line moved into this function —
    // it is the one place on this path that still runs.
    // Braces inside `kwarn!`'s own format string (`"...{}..."`)
    // would confuse a raw-text brace count, so this operates on the
    // comments-stripped, strings-BLANKED lexing — same as
    // `verdict_arm` above. None of the substrings this checks for
    // (`trace_event(`, `TRACE_SYSCALL`, `0xDEAD`, `kwarn!`,
    // `task_exit_with_code(..)`) live inside a string literal.
    let code = lex(HANDLERS, false);
    let fn_at = code
        .find("pub(crate) fn seccomp_deny_kill(num: u64) -> !")
        .expect("seccomp_deny_kill moved, was renamed, or stopped diverging");
    let body_start = code[fn_at..].find('{').unwrap() + fn_at + 1;
    let close = close_of(&code, body_start - 1, b'{', b'}');
    let body = &code[body_start..close];

    let rec = body.find("trace_event(").expect("a refusal by the filter is no longer recorded");
    assert!(
        body[rec..].contains("TRACE_SYSCALL") && body[rec..].contains("0xDEAD"),
        "the record must still be TRACE_SYSCALL / the 0xDEAD denied marker",
    );
    // At warn level (`kwarn!`), so a release build (log level warn) still
    // prints it; a plain `kprintln!` is info and compiled out there.
    let line = body.find("kwarn!").expect("the operator-visible kill line is gone, or is no longer warn level");
    // With a breach note naming the refused number (a Linux parent
    // reads it as WIFSIGNALED SIGSYS).
    let exit = body
        .find("task_exit_with_code(breach_exit(azos_abi::exit_note::BreachKind::Syscall, num))")
        .expect("seccomp_deny_kill no longer exits with the syscall breach note");
    assert!(rec < line && line < exit, "must be record, THEN console line, THEN exit: {body}");
    assert!(
        HANDLERS.contains("pub const fn breach_exit("),
        "the breach note's constructor is gone — update every test/doc/gate row that pins it",
    );
}

/// **In place.** The verdict the dispatcher asks is computed on the task
/// slot through a pointer, not on a by-value copy of the 132-byte filter.
#[test]
fn the_verdict_is_read_on_the_task_slot_in_place() {
    const SCHEDULER: &str = concat!(
        include_str!("../../../../../crates/core/sched/src/scheduler/mod.rs"),
        include_str!("../../../../../crates/core/sched/src/scheduler/wake.rs"),
        include_str!("../../../../../crates/core/sched/src/scheduler/ipc_fast.rs"),
        include_str!("../../../../../crates/core/sched/src/scheduler/lifecycle.rs"),
        include_str!("../../../../../crates/core/sched/src/scheduler/budget.rs"),
        include_str!("../../../../../crates/core/sched/src/scheduler/donation.rs"),
    );
    let code = lex(SCHEDULER, false);
    let at = code
        .find("pub fn current_syscall_verdict(num: u64)")
        .expect("current_syscall_verdict moved or changed signature");
    let body = &code[at..close_of(&code, at + code[at..].find('{').unwrap(), b'{', b'}')];
    assert!(body.contains("table::with_current_filter("), "{body}");
    assert!(body.contains("f.verdict_for(num)"), "{body}");
    assert!(!body.contains("current_syscall_filter()"), "{body}");
    assert!(!body.contains("let f = TASKS["), "{body}");
    // The whole point of the cached pointer: the syscall path must not walk
    // back to the task array. A re-derivation here would silently restore
    // the MAX_TASKS bound, the ×1088 stride and the TASKS base this removed.
    assert!(
        !body.contains("addr_of!(TASKS["),
        "the syscall path derives the filter address again: {body}",
    );
}

#[test]
fn ring_verdict_rechecks_tid() {
    let budget = lex(include_str!("../../../../../crates/core/sched/src/scheduler/budget.rs"), false);
    let at = budget.find("fn task_filter_verdict(").unwrap();
    let body = &budget[at..close_of(&budget, at + budget[at..].find('{').unwrap(), b'{', b'}')];
    let read = body.find("read(&TASKS[idx].syscall_filter)").unwrap();
    assert!(read < body.find("tid_for_idx(idx) == Some(tid)").unwrap());
    for verdict in ["verdict_for(num)", "op_verdict(kind, class)", "iface_verdict(key)"] {
        assert!(budget.contains(&format!("task_filter_verdict(tid, |f| f.{verdict})")));
    }
}

#[test]
fn spawn_filters_before_tid() {
    let life = lex(include_str!("../../../../../crates/core/sched/src/scheduler/lifecycle.rs"), false);
    let store = life.find("task.syscall_filter.store(").unwrap();
    let publish = life.find("task.publish_tid(tid);").unwrap();
    assert!(life[..store].contains("DonationCell::lock(&dc)"));
    assert!(store < publish && publish < life.find("DonationCell::unlock(&dc)").unwrap());
}

/// **The cached filter pointer cannot drift from the index it mirrors.**
///
/// `PerCpuSched::current_filter` exists so the syscall path does not
/// re-derive `&TASKS[idx].syscall_filter` on every call. A writer that
/// stored `current_idx` and left the pointer alone would leave a hart
/// answering syscalls against the PREVIOUS task's whitelist: a containment
/// failure that refuses nothing, crashes nothing and shows up in no log.
///
/// The guarantee is structural rather than careful — exactly one place in
/// the scheduler writes the index, and it derives the pointer from that
/// same index in the same function, so the two cannot disagree. This test
/// is what keeps a third writer from ever being added quietly.
#[test]
fn only_set_current_task_writes_current_idx() {
    const SCHEDULER: &str = concat!(
        include_str!("../../../../../crates/core/sched/src/scheduler/mod.rs"),
        include_str!("../../../../../crates/core/sched/src/scheduler/table.rs"),
        include_str!("../../../../../crates/core/sched/src/scheduler/wake.rs"),
        include_str!("../../../../../crates/core/sched/src/scheduler/ipc_fast.rs"),
        include_str!("../../../../../crates/core/sched/src/scheduler/lifecycle.rs"),
        include_str!("../../../../../crates/core/sched/src/scheduler/budget.rs"),
        include_str!("../../../../../crates/core/sched/src/scheduler/donation.rs"),
    );
    let code = lex(SCHEDULER, false);

    let writes = code.matches("current_idx.store(").count();
    assert_eq!(
        writes, 1,
        "`current_idx` is stored in {writes} places; only `set_current_task` may, \
         or a hart runs one task under another task's syscall filter",
    );

    let at = code
        .find("unsafe fn set_current_task(cpu: usize, next_idx: usize")
        .expect("set_current_task moved or changed signature");
    let body = &code[at..close_of(&code, at + code[at..].find('{').unwrap(), b'{', b'}')];
    assert!(body.contains("current_idx.store(next_idx"), "the one write is not the setter's: {body}");
    assert!(
        body.contains("table::switched_filter(next_idx, &FILTER_WORD[next_idx])"),
        "the setter must derive the cached pointer from the index it just stored, \
         not take it as an argument: {body}",
    );
    assert!(body.contains("current_filter.store("), "the setter no longer caches: {body}");
    let at = code.find("fn switched_filter(idx: usize").expect("switched_filter moved or changed signature");
    let word = &code[at..close_of(&code, at + code[at..].find('{').unwrap(), b'{', b'}')];
    assert!(word.contains("core::ptr::addr_of!(TASKS[idx].syscall_filter)"), "a native slot's word is its own filter: {word}");
}

/// No row reaches the filter's capacity: `allow` would drop the rest in
/// silence, and the task would find out at that call on the board.
#[test]
fn no_image_profile_fills_the_filter() {
    for p in IMAGE_PROFILES {
        let f = image_filter(p);
        let distinct: BTreeSet<u16> = p.syscalls.iter().copied().collect();
        assert_eq!(f.count as usize, distinct.len(), "{}: entries were dropped", p.image);
        assert_eq!(f.audit, p.audit, "{}: the filter must carry the row's audit mode", p.image);
        assert!(
            (f.count as usize) < SYSCALL_FILTER_MAX,
            "{} fills {}/{SYSCALL_FILTER_MAX}",
            p.image,
            f.count,
        );
    }
    // The list went from 64 to 96 because the widest row
    // (ABITEST.ELF, audit mode) listed 62 of 64. Keep a quarter of the
    // list free, so the next row that grows trips here, not on a board.
    let widest = IMAGE_PROFILES.iter().map(|p| image_filter(p).count as usize).max().unwrap();
    assert!(
        widest * 4 <= SYSCALL_FILTER_MAX * 3,
        "the widest image profile lists {widest} of {SYSCALL_FILTER_MAX}: less than a quarter free",
    );
}
