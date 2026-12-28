// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Host tests for `SYS_INVOKE` (`crates/core/syscall/src/invoke.rs`): what the
// entry refuses before any op body runs, and the console's right split.
//
// **What is real here.** The entry itself, its decode and its dispatch, the
// real `SyscallFilter::op_verdict` on the current task's filter, the real
// `seccomp_deny_op_kill`, and the task's real capability table
// (`shims/ipc` pulls `cap_store` in whole). **What is not.** The sched shim's
// exit (a panic that records the code), and the terminal server's `ushell`
// ops, which answer `ushell::REACHED` so a test tells "the op was reached"
// from a refusal.
//
// Each test names the mutation of `invoke.rs` that turns it red (a canary,
// run by hand when the test was written: the mutated entry fails the test
// that names it and no other of this file).

use super::harness::{serial, UserHandle};
use crate::dispatch::SyscallOut;
use crate::invoke::sys_invoke;
use azos_abi::cap::{CapHandle, CapKind, CapPerms, CapType};
use azos_caps::cap::targets;
use azos_abi::error::Status;
use azos_abi::invoke::{
    op, DOMAIN_SELF, DOMAIN_ADOPT_ORPHANS, INVOKE_REGS, LOG_CONSOLE_WAIT, LOG_CONSOLE_WRITE, CLASS_ADMIN, CLASS_READ,
};
use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
use azos_abi::syscall_nr::ADOPT_ORPHANS_GET;
use azos_arch_api::PagePerms;
use azos_sched::filter::SyscallFilter;
use std::sync::atomic::{AtomicU32, Ordering};

const SLOT: usize = 61;
static NEXT_TID: AtomicU32 = AtomicU32::new(0x7c20_0001);
/// A page mapped user-RW.
pub(super) const SCRATCH: usize = 0x0075_0000;
/// A page nothing maps.
const UNMAPPED: usize = 0x0076_0000;

/// The calling domain's self handle, as the call receives it.
const SELF: u64 = DOMAIN_SELF.to_wire();
/// `DOMAIN_ADOPT_ORPHANS` in the register form, reading the mark: a deterministic
/// op with no side effect, the positive control of every refusal below. It is
/// served to a [`host`] alone.
const SUBREAPER_REGS: u64 = INVOKE_REGS | DOMAIN_ADOPT_ORPHANS as u64;

/// A ring-3 task: its own capability table, a user page table with [`SCRATCH`]
/// mapped (the page as the host reaches it is returned), no filter.
pub(super) fn ring3() -> (u32, *mut u8) {
    let tid = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(tid);
    let page = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, SCRATCH, page, PagePerms::USER_RW).expect("map");
    azos_sched::scheduler::set_current_syscall_filter(SyscallFilter::disabled());
    (tid, page as *mut u8)
}

/// [`ring3`], hosting a foreign program: the ops of the foreign family are served to it.
fn host() -> (u32, *mut u8) {
    let task = ring3();
    azos_sched::foreign::shim_set_entry(0x40_0000);
    task
}

/// A native program has no subreaper mark: it adopts nobody's children, and waits for its own by their handles. A foreign
/// program's host has it. Canary `native-subreaper-served-canary`: it is served to both.
#[test]
fn native_has_no_subreaper_mark() {
    let _g = serial();
    ring3();
    let unsupported = Status::Unsupported.to_syscall_ret();
    for op in [ADOPT_ORPHANS_GET, azos_abi::syscall_nr::ADOPT_ORPHANS_SET, azos_abi::syscall_nr::ADOPT_ORPHANS_CLEAR] {
        assert_eq!(invoke(SELF, SUBREAPER_REGS, op, 0, 0, 0), unsupported);
    }
    host();
    assert_eq!(invoke(SELF, SUBREAPER_REGS, ADOPT_ORPHANS_GET, 0, 0, 0), 0, "a refused set left no mark");
    assert_eq!(invoke(SELF, SUBREAPER_REGS, azos_abi::syscall_nr::ADOPT_ORPHANS_SET, 0, 0, 0), 1);
    assert_eq!(invoke(SELF, SUBREAPER_REGS, azos_abi::syscall_nr::ADOPT_ORPHANS_CLEAR, 0, 0, 0), 0);
}

fn invoke(handle: u64, opw: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let mut out = SyscallOut::new();
    sys_invoke(handle, opw, a2, a3, a4, a5, &mut out)
}

/// Write `d` at the start of the scratch page.
pub(super) fn put_desc(page: *mut u8, d: &MsgDesc) {
    // SAFETY: the page is the host's own arena frame, a page long; a
    // `MsgDesc` is plain data and fits in it.
    unsafe { core::ptr::copy_nonoverlapping(d as *const MsgDesc as *const u8, page, core::mem::size_of::<MsgDesc>()) };
}

fn desc(n_words: u8, n_caps: u8) -> MsgDesc {
    let mut d = MsgDesc { version: MSG_VERSION, n_words, n_caps, ..MsgDesc::default() };
    d.words[0] = ADOPT_ORPHANS_GET;
    d
}

/// An enforcing filter that lists the op classes `classes` of the domain kind.
fn enforcing(classes: &[u8], audit: bool) -> SyscallFilter {
    let mut f = SyscallFilter::disabled();
    f.enabled = true;
    f.audit = audit;
    for &c in classes {
        f.allow_op(op(CapKind::Domain, c, 1));
    }
    f
}

/// Run `f`, a call the profile kills: the exit code the task was ended with,
/// or `None` if the call returned.
fn killed(f: impl FnOnce() -> i64) -> Option<i32> {
    let _ = azos_sched::shim_take_exit_codes();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(_) => None,
        Err(e) => {
            let msg = e.downcast_ref::<String>().cloned().unwrap_or_default();
            assert!(msg.contains(azos_sched::TASK_EXIT_MARKER), "panicked elsewhere than at the exit: {msg}");
            azos_sched::shim_take_exit_codes().first().copied()
        }
    }
}

/// **A flag the call does not know is `Invalid`, and a handle word with a stray
/// bit is `CapStale`** as in every call, before anything is resolved. The same call without the stray
/// bit is the control: it reads the subreaper mark.
///
/// **Canary.** Drop the `opw & !(INVOKE_OP_MASK | INVOKE_FLAGS_KNOWN) != 0`
/// clause from `sys_invoke` (for the second half, canary
/// `cap-open-truncates-canary`): the stray bit is ignored and the call answers 0.
#[test]
fn stray_op_handle_bit_refused() {
    let _g = serial();
    host();
    let einval = Status::Invalid.to_syscall_ret();
    assert_eq!(invoke(SELF, SUBREAPER_REGS, ADOPT_ORPHANS_GET, 0, 0, 0), 0, "the control call");
    assert_eq!(invoke(SELF, SUBREAPER_REGS | (1 << 17), ADOPT_ORPHANS_GET, 0, 0, 0), einval, "bit 17 of the op word");
    assert_eq!(invoke(SELF, SUBREAPER_REGS | (1 << 40), ADOPT_ORPHANS_GET, 0, 0, 0), einval, "bit 40 of the op word");
    assert_eq!(invoke(SELF ^ (1 << 40), SUBREAPER_REGS, ADOPT_ORPHANS_GET, 0, 0, 0), Status::CapStale.to_syscall_ret(), "a bit no handle has");
}

/// A word the op does not name refuses the op, in both forms. Canary `unused-words-ignored-canary`: it runs.
#[test]
fn unnamed_word_refuses_the_op() {
    let _g = serial();
    let (_, page) = host();
    let einval = Status::Invalid.to_syscall_ret();
    for (a3, a4, a5) in [(1, 0, 0), (0, 1, 0), (0, 0, 1 << 63)] {
        assert_eq!(invoke(SELF, SUBREAPER_REGS, ADOPT_ORPHANS_GET, a3, a4, a5), einval, "w1..w3 = {a3} {a4} {a5:#x}");
    }
    let mut d = desc(8, 0);
    put_desc(page, &d);
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, SCRATCH as u64, 0, 0, 0), 0, "the control call");
    d.words[7] = 1;
    put_desc(page, &d);
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, SCRATCH as u64, 0, 0, 0), einval, "a word past the register form");
}

/// `DOMAIN_TASKINFO` names `w2` for its snapshot bit alone: the bit answers as the plain call does, any other bit refuses.
#[test]
fn taskinfo_accepts_only_snapshot_bit() {
    use azos_abi::syscall_nr::{TASKINFO_BYTES, TASKINFO_PMM_SNAPSHOT};
    let _g = serial();
    let _ = ring3();
    let regs = INVOKE_REGS | azos_abi::invoke::DOMAIN_TASKINFO as u64;
    let (ptr, n) = (SCRATCH as u64, TASKINFO_BYTES as u64);
    assert_eq!(invoke(SELF, regs, ptr, n, 0, 0), TASKINFO_BYTES as i64, "the control call");
    assert_eq!(invoke(SELF, regs, ptr, n, TASKINFO_PMM_SNAPSHOT, 0), TASKINFO_BYTES as i64, "the snapshot bit");
    for bit in [1u64 << 1, 1 << 63] {
        assert_eq!(invoke(SELF, regs, ptr, n, bit, 0), Status::Invalid.to_syscall_ret(), "w2 = {bit:#x}");
    }
}

/// An op the word table does not list runs with no word or not at all, and a listed one is left alone.
/// Mutant `invoke-unlisted-op-runs`.
#[test]
fn unlisted_op_takes_no_word() {
    use crate::invoke::listed_op;
    let _g = serial();
    host();
    let spare = op(CapKind::Domain, CLASS_READ, 250);
    assert_eq!(listed_op(spare, &[0; 8]), spare);
    assert_ne!(listed_op(spare, &[0, 0, 0, 0, 0, 0, 0, 1]), spare);
    assert_eq!(listed_op(DOMAIN_ADOPT_ORPHANS, &[1; 8]), DOMAIN_ADOPT_ORPHANS);
    for o in [spare, listed_op(spare, &[1; 8])] {
        assert_eq!(invoke(SELF, INVOKE_REGS | u64::from(o), 1, 0, 0, 0), Status::Unsupported.to_syscall_ret(), "op {o:#06x}");
    }
}

/// **An op the handle's type has none of is `Unsupported`**, not a guess at
/// the nearest one.
///
/// **Canary.** Make the `_` arm of `domain_self_op` return 0: the call
/// answers 0.
#[test]
fn a_missing_op_is_unsupported() {
    let _g = serial();
    ring3();
    let unknown = op(CapKind::Domain, CLASS_READ, 250) as u64;
    assert_eq!(invoke(SELF, INVOKE_REGS | unknown, 0, 0, 0, 0), Status::Unsupported.to_syscall_ret());
}

/// **The descriptor form takes its words from the descriptor alone**: `a3`,
/// `a4` and `a5` must be zero, or the call is `Invalid`. A descriptor in
/// `a2` with the three clear is the control.
///
/// **Canary.** Delete the `a3 != 0 || a4 != 0 || a5 != 0` check from the
/// descriptor branch: each stray word is ignored and the call answers 0.
#[test]
fn the_descriptor_form_takes_no_words_in_a3_to_a5() {
    let _g = serial();
    let (_, page) = host();
    put_desc(page, &desc(1, 0));
    let einval = Status::Invalid.to_syscall_ret();
    let a2 = SCRATCH as u64;
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), 0, "the control call");
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 1, 0, 0), einval, "a3");
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 1, 0), einval, "a4");
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 1), einval, "a5");
}

/// **A descriptor must be readable, well formed and carry no capability**: an
/// unmapped one is `Fault`, an unknown version or a count past the ABI's is
/// `Invalid`, and so is `n_caps != 0` (an op takes words only; a transfer is
/// an IPC call). The descriptor with words alone is the control.
///
/// **Canary.** Drop `|| desc.n_caps != 0` from the descriptor check: the
/// descriptor with one capability entry is served and answers 0.
#[test]
fn a_descriptor_must_be_readable_well_formed_and_carry_no_capability() {
    let _g = serial();
    let (_, page) = host();
    let einval = Status::Invalid.to_syscall_ret();
    let a2 = SCRATCH as u64;
    put_desc(page, &desc(1, 0));
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), 0, "the control call");
    put_desc(page, &desc(1, 1));
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), einval, "n_caps = 1");
    put_desc(page, &MsgDesc { reply_caps: 1, ..desc(1, 0) });
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), einval, "reply_caps = 1");
    use azos_abi::ipc_msg::{MSG_MAJOR, MSG_MINOR, MSG_MIN_SIZE};
    use azos_abi::version::Header;
    let with = |h: Header| MsgDesc { version: h, ..desc(1, 0) };
    put_desc(page, &with(Header::new(MSG_MAJOR + 1, MSG_MINOR, MSG_MIN_SIZE)));
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), einval, "another major");
    put_desc(page, &with(Header::new(MSG_MAJOR, MSG_MINOR, MSG_MIN_SIZE - 8)));
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), einval, "a short descriptor");
    put_desc(page, &MsgDesc { _pad: 1, ..desc(1, 0) });
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), einval, "the reserved half-word");
    put_desc(page, &with(Header::new(MSG_MAJOR, MSG_MINOR + 1, MSG_MIN_SIZE + 8)));
    // SAFETY: the 8 bytes past the descriptor, in the host's own page frame.
    unsafe { core::ptr::write_bytes(page.add(MSG_MIN_SIZE), 0, 16) };
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), 0, "a newer minor is read");
    put_desc(page, &desc(255, 0));
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), einval, "more words than the ABI has");
    assert_eq!(
        invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, UNMAPPED as u64, 0, 0, 0),
        Status::Fault.to_syscall_ret(),
        "an unmapped descriptor",
    );
}

/// **A descriptor is read as far as its header declares**: one that declares
/// its header only, placed at the end of the mapped page, is `Invalid` (a size
/// below the kernel's minimum), not `Fault` from a read of the next page.
/// Canary `msg-read-whole-canary`: the whole struct is read and the call
/// faults.
#[test]
fn short_descriptor_reads_no_further() {
    use azos_abi::ipc_msg::{MSG_MAJOR, MSG_MINOR};
    use azos_abi::version::Header;
    let _g = serial();
    let (_, page) = host();
    let head = Header::new(MSG_MAJOR, MSG_MINOR, 8);
    let at = SCRATCH + 4096 - 8;
    // SAFETY: the last 8 bytes of the host's own page frame; `Header` is plain data.
    unsafe { core::ptr::copy_nonoverlapping(&head as *const Header as *const u8, page.add(4096 - 8), 8) };
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, at as u64, 0, 0, 0), Status::Invalid.to_syscall_ret());
}

/// **An accept takes `n_caps` and nothing else from its descriptor**: any other field set, the payload and a
/// later minor's bytes included, is `Invalid`, so a server never runs without a limit it wrote.
///
/// Mutants: `accept-fields-ignored`, `accept-takes-unbounded`.
#[test]
fn accept_refuses_fields_it_ignores() {
    use azos_abi::ipc_msg::{CapDesc, MSG_CAPS_MAX, MSG_MAJOR, MSG_MINOR};
    use azos_abi::version::Header;
    use crate::ipc_handlers::read_accept_desc;
    let _g = serial();
    let (_, page) = ring3();
    let einval = Err(Status::Invalid.to_syscall_ret());
    let read = |d: MsgDesc| {
        put_desc(page, &d);
        read_accept_desc(SCRATCH as u64)
    };
    let blank = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    for n in [0, MSG_CAPS_MAX as u8] {
        assert_eq!(read(MsgDesc { n_caps: n, ..blank }), Ok((MSG_VERSION, n)));
    }
    assert_eq!(read(MsgDesc { n_caps: MSG_CAPS_MAX as u8 + 1, ..blank }), einval);
    let (mut word, mut cap) = (blank, blank);
    word.words[7] = 1;
    cap.caps[MSG_CAPS_MAX - 1] = CapDesc { handle: 1, ..cap.caps[0] };
    for (what, d) in [
        ("n_words", MsgDesc { n_words: 1, ..blank }), ("reply_caps", MsgDesc { reply_caps: 1, ..blank }),
        ("pad", MsgDesc { _pad: 1, ..blank }), ("flags", MsgDesc { flags: 1, ..blank }),
        ("badge", MsgDesc { badge: 1, ..blank }), ("deadline", MsgDesc { deadline: 1, ..blank }),
        ("clock", MsgDesc { clock_id: 1, ..blank }), ("label", MsgDesc { label: 1, ..blank }),
        ("origin", MsgDesc { origin: 1, ..blank }), ("label_wide", MsgDesc { label_wide: 1, ..blank }),
        ("endpoint", MsgDesc { endpoint: 1, ..blank }), ("request", MsgDesc { request: 1, ..blank }), ("a word", word), ("a capability", cap),
    ] {
        assert_eq!(read(d), einval, "{what}");
    }
    let own = core::mem::size_of::<MsgDesc>();
    // SAFETY: inside the host's own page frame.
    unsafe { page.add(own).write_bytes(0, 8) };
    let later = Header::new(MSG_MAJOR, MSG_MINOR + 1, own + 8);
    assert_eq!(read(MsgDesc { version: later, ..blank }), Ok((later, 0)));
    // SAFETY: as above.
    unsafe { page.add(own).write(1) };
    assert_eq!(read(MsgDesc { version: later, ..blank }), einval, "a later minor's field");
    assert_eq!(read(MsgDesc::default()), einval, "no header");
    assert_eq!(read_accept_desc(UNMAPPED as u64), Err(Status::Fault.to_syscall_ret()));
}

/// **A field of a later minor is refused when set, never dropped**: the call
/// would run without what its writer asked. Zero fields pass, a size no minor
/// declares is refused unread, and a tail that is not mapped faults.
///
/// Mutant: `msg-later-field-dropped`.
#[test]
fn later_minor_field_is_refused() {
    use azos_abi::ipc_msg::{MSG_MAJOR, MSG_MAX_SIZE, MSG_MINOR};
    use azos_abi::version::Header;
    let _g = serial();
    let (_, page) = host();
    let own = core::mem::size_of::<MsgDesc>();
    let einval = Status::Invalid.to_syscall_ret();
    let put = |at: usize, size: usize| put_desc(
        // SAFETY: a descriptor at `at` ends inside the host's own page frame.
        unsafe { page.add(at) }, &MsgDesc { version: Header::new(MSG_MAJOR, MSG_MINOR + 1, size), ..desc(1, 0) });
    let call = |at: usize| invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, (SCRATCH + at) as u64, 0, 0, 0);
    // SAFETY: the page is the host's own arena frame.
    unsafe { core::ptr::write_bytes(page, 0, 4096) };
    put(0, own + 72);
    assert_eq!(call(0), 0, "later fields, all zero");
    for byte in [0, 63, 64, 71] {
        // SAFETY: inside the page.
        unsafe { page.add(own + byte).write(1) };
        assert_eq!(call(0), einval, "byte {byte} past the struct");
        // SAFETY: inside the page.
        unsafe { page.add(own + byte).write(0) };
    }
    put(0, MSG_MAX_SIZE);
    assert_eq!(call(0), 0, "the longest");
    put(0, MSG_MAX_SIZE + 8);
    assert_eq!(call(0), einval, "longer than any minor");
    let last = 4096 - own;
    put(last, own + 8);
    assert_eq!(call(last), Status::Fault.to_syscall_ret(), "later fields that are not mapped");
}

/// **A descriptor's fields no op reads must be zero**: its flags, badge, endpoint,
/// deadline and clock are each `Invalid` when set, so an op that gives one a
/// meaning later can tell a caller that set it. The words-only descriptor is
/// the control. Canary `invoke-desc-unused-canary`: each is served.
#[test]
fn a_descriptor_sets_none_of_the_fields_an_op_does_not_read() {
    let _g = serial();
    let (_, page) = host();
    let einval = Status::Invalid.to_syscall_ret();
    let a2 = SCRATCH as u64;
    put_desc(page, &desc(1, 0));
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), 0, "the control call");
    let set: [(&str, fn(&mut MsgDesc)); 5] = [
        ("flags", |d| d.flags = azos_abi::ipc_msg::MSG_KEEP),
        ("badge", |d| d.badge = 1),
        ("endpoint", |d| d.endpoint = 1),
        ("deadline", |d| d.deadline = 1),
        ("clock", |d| d.clock_id = 1),
    ];
    for (what, f) in set {
        let mut d = desc(1, 0);
        f(&mut d);
        put_desc(page, &d);
        assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), einval, "{what}");
    }
}

/// **An op of another kind than the handle's is refused before the profile is
/// asked.** The task's profile lists no op class at all; a console op on the
/// domain's self handle is `Invalid` (the op does not belong to that kind) and
/// the task lives. Without the check the profile would be asked about the
/// op's class on the HANDLE's kind and kill the task for a mistake that is not
/// a breach.
///
/// **Canary.** Delete the `op_kind(c.op) != kind` check in `dispatch`: the
/// profile is consulted and the task is killed (the test sees the exit).
#[test]
fn an_op_of_another_kind_is_einval_and_does_not_reach_the_profile() {
    let _g = serial();
    ring3();
    azos_sched::scheduler::set_current_syscall_filter(enforcing(&[], false));
    let rc = killed(|| invoke(SELF, INVOKE_REGS | LOG_CONSOLE_WRITE as u64, SCRATCH as u64, 1, 0, 0));
    assert_eq!(rc, None, "the task was killed for an op of another kind");
    assert_eq!(
        invoke(SELF, INVOKE_REGS | LOG_CONSOLE_WRITE as u64, SCRATCH as u64, 1, 0, 0),
        Status::Invalid.to_syscall_ret(),
    );
}

/// **A domain op takes the self handle and no other.** A handle that names a
/// domain by a slot (a forged or stale one: the generation of a stored
/// handle is never 0, the self handle's is) is `CapKind`, not an action on
/// the caller's domain.
///
/// **Canary.** Delete the `!is_domain_self(c.handle)` refusal from
/// `domain_self_op`: the forged handle reads the subreaper mark and answers 0.
#[test]
fn a_domain_op_on_a_handle_that_is_not_self_is_ecapkind() {
    let _g = serial();
    host();
    let forged = CapHandle::pack_checked(CapType::new(CapKind::Domain, 1), 1, 3).expect("handle fields fit").user_word(azos_sched::current_task_tid());
    assert_ne!(forged, SELF);
    assert_eq!(invoke(SELF, SUBREAPER_REGS, ADOPT_ORPHANS_GET, 0, 0, 0), 0, "the control call");
    assert_eq!(invoke(forged, SUBREAPER_REGS, ADOPT_ORPHANS_GET, 0, 0, 0), Status::CapKind.to_syscall_ret());
}

/// **An op class the image's profile does not list kills the task** (exit
/// 159, the same as an unlisted syscall number), a listed one runs, and in
/// audit mode the unlisted one runs and is recorded instead.
///
/// **Canary.** Make the `Deny` arm of `dispatch`'s verdict match fall through
/// as `Allow`: the unlisted op runs and the first half sees no exit.
#[test]
fn a_denied_op_class_kills_the_task_and_a_listed_one_runs() {
    let _g = serial();
    host();
    // Unlisted: the subreaper op is class ADMIN of the domain.
    azos_sched::scheduler::set_current_syscall_filter(enforcing(&[CLASS_READ], false));
    let rc = killed(|| invoke(SELF, SUBREAPER_REGS, ADOPT_ORPHANS_GET, 0, 0, 0));
    assert_eq!(rc, Some(crate::handlers::breach_exit(azos_abi::exit_note::BreachKind::Op, u64::from(azos_abi::invoke::DOMAIN_ADOPT_ORPHANS))), "an op class outside the profile");
    // Listed.
    azos_sched::scheduler::set_current_syscall_filter(enforcing(&[CLASS_ADMIN], false));
    assert_eq!(killed(|| invoke(SELF, SUBREAPER_REGS, ADOPT_ORPHANS_GET, 0, 0, 0)), None);
    assert_eq!(invoke(SELF, SUBREAPER_REGS, ADOPT_ORPHANS_GET, 0, 0, 0), 0, "a listed class runs");
    // Audit mode: nothing listed, the call goes through.
    azos_sched::scheduler::set_current_syscall_filter(enforcing(&[], true));
    assert_eq!(killed(|| invoke(SELF, SUBREAPER_REGS, ADOPT_ORPHANS_GET, 0, 0, 0)), None);
    assert_eq!(invoke(SELF, SUBREAPER_REGS, ADOPT_ORPHANS_GET, 0, 0, 0), 0, "audit mode lets it through");
}

/// A console handle with `perms`, as the task's table holds it.
pub(super) fn console_cap(tid: u32, perms: CapPerms) -> u64 {
    azos_caps::cap_store::grant::<targets::Console>(tid, perms, 0)
        .expect("cap table full")
        .raw()
        .user_word(tid)
}

/// **The console's right split.** `WRITE` writes whatever the system's state:
/// a contained (degraded) task still reports on the console, so the write is
/// uncontained. `WAIT` needs `READ` on the handle, and a handle with `WRITE`
/// alone is `CapPerms` before the wait is reached; a forged handle is
/// `CapStale`.
///
/// **Canaries.** `contained_ok` false for `LOG_CONSOLE_WRITE` in `console_op`:
/// the write under containment answers `E_CONTAINED`. `CapPerms::READ` replaced
/// by `CapPerms::WRITE` for `LOG_CONSOLE_WAIT`: the write-only handle reaches
/// the wait.
#[test]
fn the_console_write_is_uncontained_and_its_wait_needs_read() {
    let _g = serial();
    let (tid, page) = ring3();
    // SAFETY: the host's own frame, one page long.
    unsafe { core::ptr::copy_nonoverlapping(b"ok".as_ptr(), page, 2) };
    let wr = console_cap(tid, CapPerms::WRITE);
    let rw = console_cap(tid, CapPerms::READ.union(CapPerms::WRITE));
    let write = INVOKE_REGS | LOG_CONSOLE_WRITE as u64;
    let wait = INVOKE_REGS | LOG_CONSOLE_WAIT as u64;
    syscall_test_drivers::shim_fwd::arm(syscall_test_drivers::shim_fwd::Fwd::default());

    assert_eq!(invoke(wr, write, SCRATCH as u64, 2, 0, 0), 2, "a write with the right");
    azos_caps::cap::degraded_set(true);
    let contained = invoke(wr, write, SCRATCH as u64, 2, 0, 0);
    azos_caps::cap::degraded_set(false);
    assert_eq!(contained, 2, "a contained task's console write was refused");

    assert_eq!(invoke(wr, wait, 0, 0, 0, 0), Status::CapPerms.to_syscall_ret(), "WAIT on a write-only handle");
    assert_eq!(invoke(rw, wait, 0, 0, 0, 0), crate::ushell::REACHED, "WAIT with READ reaches the wait");
    let forged = CapHandle::pack_checked(azos_abi::cap::ty::CONSOLE, 1, 200).expect("handle fields fit").to_wire();
    assert_eq!(invoke(forged, write, SCRATCH as u64, 2, 0, 0), Status::CapStale.to_syscall_ret(), "a console handle nothing stored");

    let log = syscall_test_drivers::shim_fwd::disarm().map(|f| f.log).unwrap_or_default();
    assert_eq!(log.len(), 2, "the two accepted writes reached the console: {log:?}");
}

// ── ENDPOINT_DERIVE: the caveated derive of an endpoint (B3) ────────────────

/// An endpoint the task serves, and a handle on it with `perms`.
fn endpoint_with(tid: u32, perms: CapPerms) -> u64 {
    use azos_caps::cap::{targets::Endpoint, Cap};
    let made = crate::ipc_handlers::sys_endpoint_create_typed();
    assert!(made > 0, "an endpoint: {made}");
    let r = azos_caps::cap_store::get(tid, Cap::<Endpoint>::from_raw(crate::caps::open_handle(tid, made as u64).expect("a handle")), CapPerms::NONE)
        .expect("a live capability");
    let h = azos_caps::cap_store::grant::<Endpoint>(tid, perms, r).expect("cap table full").raw();
    crate::caps::seal_handle(tid, h)
}

/// **An endpoint's word is told to its server alone**: every handle with
/// `READ` on it answers the same word, another endpoint's differs, and a
/// handle that may only call answers 0.
///
/// Mutant: `query-endpoint-to-callers`.
#[test]
fn query_names_endpoint_to_server() {
    let _g = serial();
    let (tid, _) = ring3();
    let query = |h: u64| {
        let mut out = SyscallOut::new();
        let word = crate::caps::sys_cap_info(h, azos_abi::syscall_nr::CAP_INFO_QUERY, 0, 0, &mut out);
        assert!(word > 0);
        let place = word >> azos_abi::reserved::CAP_INFO_PLACE_SHIFT & ((1 << azos_abi::reserved::CAP_INFO_PLACE_BITS) - 1);
        assert_eq!(place, i64::from(azos_abi::reserved::PLACE_UNTOLD), "where the server lives is not told");
        out.regs[2]
    };
    let served = endpoint_with(tid, CapPerms::READ);
    let handle = crate::caps::open_handle(tid, served).expect("a handle");
    let r = azos_caps::cap_store::read_table(tid, |t| t.peek_raw(handle).map(|(_, _, r)| r)).flatten().expect("a live slot");
    assert_eq!(query(served), azos_ipc::endpoint::word_of_ref(r));
    assert_ne!(query(served), 0);
    assert_ne!(query(served), query(endpoint_with(tid, CapPerms::READ)), "another endpoint");
    assert_eq!(query(endpoint_with(tid, CapPerms::WRITE)), 0, "a caller learns no word");
    assert_eq!(query(console_cap(tid, CapPerms::RW)), 0, "no endpoint");
}

/// The words of an `ENDPOINT_DERIVE`: the copy's rights, badge and deadline,
/// then its caveats as `(kind, argument)`.
fn derive_desc(rights: u8, badge: u32, expiry_ns: u64, caveats: &[(u8, u64)]) -> MsgDesc {
    let mut d = MsgDesc { version: MSG_VERSION, n_words: 7, ..MsgDesc::default() };
    d.words[0] = rights as u64 | (caveats.len() as u64) << 8 | (badge as u64) << 32;
    d.words[1] = expiry_ns;
    for (i, &(k, a)) in caveats.iter().enumerate() {
        d.words[2] |= (k as u64) << (8 * i);
        d.words[3 + i] = a;
    }
    d
}

/// `ENDPOINT_DERIVE` on `h` with `d`, in the descriptor form.
fn derive_with(h: u64, page: *mut u8, d: &MsgDesc) -> i64 {
    put_desc(page, d);
    invoke(h, azos_abi::invoke::ENDPOINT_DERIVE as u64, SCRATCH as u64, 0, 0, 0)
}

/// **A derive through the entry mints a child of the source, with the
/// source's caveats first and the request's after, the badge and the rights
/// asked for.** The copy is in the caller's table as an endpoint, revoking the
/// source revokes it, and it is the handle the call returns.
///
/// **Canary.** Replace `mint_badged_caveated` by `mint_badged_until` in
/// `endpoint_derive` (the caveats are dropped): the caveat list below is
/// empty, red.
#[test]
fn an_endpoint_derive_mints_a_caveated_child_of_the_source() {
    use azos_caps::cap::{caveat, Caveat};
    let _g = serial();
    let (tid, page) = ring3();
    let src = endpoint_with(tid, CapPerms::RW_DELEGATE);
    let asked = [(caveat::OP_MASK, 0b0110), (caveat::RECEIPT, caveat::receipt::arg(0x0103, 0, 500))];
    let rc = derive_with(src, page, &derive_desc(CapPerms::WRITE.bits(), 0xB3, 0, &asked));
    assert!(rc > 0, "a handle: {rc}");
    let h = rc as u64;
    assert_eq!(CapHandle::from_wire(h as u64).expect("a handle").kind(), azos_abi::cap::ty::ENDPOINT.raw(), "an endpoint");
    assert_ne!(h, src);
    if azos_caps::cap::SLOT_EXT {
        let w = azos_caps::cap_store::with_table(tid, |t| t.warrant_of(crate::caps::open_handle(tid, h as u64).expect("a handle"))).flatten().unwrap();
        assert_eq!(
            w.caveats.as_slice(),
            &[Caveat::new(caveat::OP_MASK, 0b0110), Caveat::new(caveat::RECEIPT, asked[1].1)],
            "the request's caveats on the copy"
        );
        assert_eq!(w.depth, 1, "a child of the source");
    }
    // A caveat-less derive is the plain one: no caveats on the copy.
    let plain = derive_with(src, page, &derive_desc(CapPerms::WRITE.bits(), 0xB4, 0, &[]));
    assert!(plain > 0, "{plain}");
    if azos_caps::cap::SLOT_EXT {
        let w = azos_caps::cap_store::with_table(tid, |t| t.warrant_of(crate::caps::open_handle(tid, plain as u64).expect("a handle"))).flatten().unwrap();
        assert!(w.caveats.as_slice().is_empty());
    }
    // Revoking the source revokes the copy.
    azos_caps::cap_store::revoke_derived(tid, crate::caps::open_handle(tid, src).expect("a handle")).expect("revoke");
    let after = derive_with(h, page, &derive_desc(CapPerms::WRITE.bits(), 0xB5, 0, &[]));
    assert_eq!(after, Status::CapStale.to_syscall_ret(), "the copy went with its source");
}

/// The derive reply names the copy in the caller's Domain, including the upper
/// half of the warrant reference, independently of the returned handle encoding.
#[test]
fn derive_returns_copy_identity() {
    let _g = serial();
    let (tid, page) = ring3();
    let src = endpoint_with(tid, CapPerms::RW_DELEGATE);
    let domain = azos_caps::cap_store::domain_key_of(tid);
    assert_ne!(domain, 0);
    let mut previous = 0;
    for badge in [1, 2] {
        let before = azos_decision::total();
        let rc = derive_with(src, page, &derive_desc(CapPerms::WRITE.bits(), badge, 0, &[]));
        assert!(rc > 0);
        let copy = crate::caps::open_handle(tid, rc as u64).expect("a handle");
        assert!(azos_caps::cap_store::with_table(tid, |t| t.warrant_of(copy)).flatten().is_some());
        let expected = azos_decision::warrant_ref(domain, u16::try_from(copy.slot()).unwrap(), u16::try_from(copy.generation()).unwrap());
        let reply = azos_sched::UserPtr::<MsgDesc>::new(SCRATCH as u64).read().unwrap();
        assert_eq!(reply.n_words, 1);
        assert_eq!(reply.words[0], expected);
        assert_ne!(reply.words[0], previous);
        assert!((before + 1..=azos_decision::total()).filter_map(azos_decision::get).any(|r| {
            r.rule == azos_decision::Rule::CapDerive as u8 && r.subject == domain && r.n[0] == expected
        }));
        previous = reply.words[0];
    }
}

/// The descriptor may be readable but unwritable. A failed reply must release
/// the copy because the caller receives no handle with which to close it.
#[test]
fn derive_reply_fault_releases_copy() {
    let _g = serial();
    let (tid, page) = ring3();
    let src = endpoint_with(tid, CapPerms::RW_DELEGATE);
    let count = || azos_caps::cap_store::with_table(tid, |t| {
        t.handles_where(azos_abi::cap::ty::ENDPOINT, |_, _, _| true).count()
    }).unwrap();
    let before = count();
    let pt = azos_sched::current_user_pt();
    assert_eq!(azos_mm::vmm::protect_user_range(pt, SCRATCH, SCRATCH + azos_arch::mmu::PAGE_SIZE, false), 1);
    let rc = derive_with(src, page, &derive_desc(CapPerms::WRITE.bits(), 1, 0, &[]));
    assert_eq!(rc, Status::Fault.to_syscall_ret());
    assert_eq!(count(), before);
}

/// **The files word is asked through the derive and told to the callers of the copy.** A copy minted with
/// `TRANSFER` alone takes no file; one minted with the word does.
///
/// **Canary.** Read `TRANSFER` again in `endpoint_takes_files`: the first row is red. Drop `d.files` in
/// `endpoint_derive`: the second is.
#[test]
fn derive_stamps_the_files_word() {
    let _g = serial();
    let (tid, page) = ring3();
    let src = endpoint_with(tid, CapPerms::RW_DELEGATE);
    let rights = CapPerms::WRITE.union(CapPerms::TRANSFER).bits();
    let takes = |rc: i64| {
        assert!(rc > 0, "a handle: {rc}");
        azos_caps::cap_store::endpoint_takes_files(tid, crate::caps::open_handle(tid, rc as u64).expect("a handle"))
    };
    assert!(!takes(derive_with(src, page, &derive_desc(rights, 1, 0, &[]))), "TRANSFER read as the files word");
    let mut d = derive_desc(rights, 2, 0, &[]);
    d.words[0] |= azos_abi::invoke::ENDPOINT_DERIVE_FILES;
    assert!(takes(derive_with(src, page, &d)), "the copy took no files");
}

/// **The words are checked whole before anything is minted.** A caveat count
/// past four, a stray bit of the first word, a kind byte or an argument past
/// the count, rights the capability model has no bit for: `Invalid`. A caveat
/// kind the kernel does not know is `CapPerms`; a source without `DUP`
/// `CapPerms`; a handle nothing stored `CapStale`. The positive control
/// is the plain derive, which answers a handle.
///
/// **Canary.** Delete the `n > ENDPOINT_DERIVE_CAVEATS_MAX` test of
/// `EndpointDerive::decode`: the count of five reads the words past the
/// seventh and the first assertion goes red; drop the `d.rights` check in
/// `endpoint_derive`: the rights assertion answers a handle.
#[test]
fn an_endpoint_derive_refuses_what_it_cannot_decode_or_mint() {
    use azos_caps::cap::caveat;
    let _g = serial();
    let (tid, page) = ring3();
    let einval = Status::Invalid.to_syscall_ret();
    let src = endpoint_with(tid, CapPerms::RW_DELEGATE);
    let w = CapPerms::WRITE.bits();
    let four = [(caveat::QUOTA, 3); 4];
    assert!(derive_with(src, page, &derive_desc(w, 1, 0, &four)) > 0, "four caveats fit");
    for kind in [caveat::RANGE, caveat::CEILING, caveat::PLAN, caveat::NET] {
        assert!(caveat::known(kind));
        assert_eq!(derive_with(src, page, &derive_desc(w, 1, 0, &[(kind, 1)])), einval, "reserved kind {kind}");
    }

    let mut d = derive_desc(w, 1, 0, &[]);
    d.words[0] |= 5 << 8;
    assert_eq!(derive_with(src, page, &d), einval, "five caveats");
    let mut d = derive_desc(w, 1, 0, &[]);
    d.words[0] |= 1 << 17;
    assert_eq!(derive_with(src, page, &d), einval, "a stray bit of the first word");
    let mut d = derive_desc(w, 1, 0, &[(caveat::QUOTA, 3)]);
    d.words[2] |= 7 << 8;
    assert_eq!(derive_with(src, page, &d), einval, "a kind byte past the count");
    let mut d = derive_desc(w, 1, 0, &[(caveat::QUOTA, 3)]);
    d.words[4] = 1;
    assert_eq!(derive_with(src, page, &d), einval, "an argument past the count");
    assert_eq!(derive_with(src, page, &derive_desc(0x40, 1, 0, &[])), einval, "rights past the sixth bit");
    assert_eq!(
        derive_with(src, page, &derive_desc(w, 0, 0, &[])),
        Status::CapPerms.to_syscall_ret(),
        "badge 0 is the unbadged source's own"
    );
    assert_eq!(
        derive_with(src, page, &derive_desc(w, 1, 0, &[(99, 0)])),
        Status::CapPerms.to_syscall_ret(),
        "a caveat kind the kernel does not know"
    );
    let no_dup = endpoint_with(tid, CapPerms::RW);
    assert_eq!(derive_with(no_dup, page, &derive_desc(w, 1, 0, &[])), Status::CapPerms.to_syscall_ret(), "no DUP");
    let forged = CapHandle::pack_checked(azos_abi::cap::ty::ENDPOINT, 1, 200).expect("handle fields fit").to_wire();
    assert_eq!(derive_with(forged, page, &derive_desc(w, 1, 0, &[])), Status::CapStale.to_syscall_ret(), "nothing stored");
}

/// A copy is tied to the caller's own reservation and to no other: the request names none, and a caller without one gets no copy.
/// Mutant `window-of-another`.
#[test]
fn window_is_the_callers_own() {
    use azos_caps::cap::{caveat, Caveat};
    let _g = serial();
    let (tid, page) = ring3();
    static HOLDER: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    azos_caps::cap::set_window_probe(|t| (t == HOLDER.load(core::sync::atomic::Ordering::SeqCst)).then_some(true));
    let src = endpoint_with(tid, CapPerms::RW_DELEGATE);
    let ask = |arg| derive_with(src, page, &derive_desc(CapPerms::WRITE.bits(), 1, 0, &[(caveat::WINDOW, arg)]));
    let einval = Status::Invalid.to_syscall_ret();
    HOLDER.store(tid + 1, core::sync::atomic::Ordering::SeqCst);
    assert_eq!(ask(0), einval, "no reservation");
    assert_eq!(ask(u64::from(tid) + 1), einval, "another task's");
    HOLDER.store(tid, core::sync::atomic::Ordering::SeqCst);
    assert_eq!(ask(u64::from(tid)), einval, "its own, named");
    let h = ask(0);
    assert!(h > 0, "{h}");
    let handle = super::harness::table_handle(tid, h as u64);
    let w = azos_caps::cap_store::with_table(tid, |t| t.warrant_of(handle)).flatten().expect("live");
    assert_eq!(w.caveats.as_slice(), &[Caveat::new(caveat::WINDOW, u64::from(tid))]);
    HOLDER.store(0, core::sync::atomic::Ordering::SeqCst);
}

/// **A declassification warrant is issued only to a user principal.** The
/// caveat is the one that grants, so the entry stamps it by the issuer's own
/// rule: an agent, a service and a task with no principal are `CapPerms`
/// (nothing minted); a user's request is checked whole first (no bit, a bit
/// that is no kind, two warrants in one call: `Invalid`) and its copy carries
/// the warrant after the request's other caveats.
///
/// **Canary.** Drop the principal test in `endpoint::mint_badged_issued`: the
/// agent row answers a handle, red. Let the entry pass `DECLASSIFY` through
/// the caveat list (`caveats.with`): `narrow_warrant` refuses it for every
/// issuer and the user row is red.
#[test]
fn a_declassify_warrant_is_issued_only_to_a_user_principal() {
    use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_USER};
    use azos_caps::cap::{caveat, Caveat};
    use azos_ipc::endpoint::label;
    let _g = serial();
    let (tid, page) = ring3();
    host_needs!(label::ENABLED && azos_caps::cap::SLOT_EXT, "CONFIG_IPC_LABELS=y+CONFIG_CAP_SLOT_EXT=y");
    let src = endpoint_with(tid, CapPerms::RW_DELEGATE);
    let w = CapPerms::WRITE.bits();
    let derive = |caveats: &[(u8, u64)]| derive_with(src, page, &derive_desc(w, 1, 0, caveats));
    let denied = Status::CapPerms.to_syscall_ret();
    let einval = Status::Invalid.to_syscall_ret();
    let warrant_of = |h: i64| {
        azos_caps::cap_store::with_table(tid, |t| t.warrant_of(crate::caps::open_handle(tid, h as u64).expect("a handle"))).flatten().unwrap()
    };

    assert_eq!(derive(&[(caveat::DECLASSIFY, LABEL_AGENT as u64)]), denied, "no principal");
    for kind in [1u8, 3] {
        assert!(label::set_principal(tid, kind));
        assert_eq!(derive(&[(caveat::DECLASSIFY, LABEL_AGENT as u64)]), denied, "principal kind {kind}");
    }
    assert!(label::set_principal(tid, 2));
    assert_eq!(derive(&[(caveat::DECLASSIFY, 0)]), einval, "a warrant that names nothing is spent");
    assert_eq!(derive(&[(caveat::DECLASSIFY, 1 << 5)]), einval, "a bit that is no kind");
    assert_eq!(
        derive(&[(caveat::DECLASSIFY, LABEL_AGENT as u64), (caveat::DECLASSIFY, LABEL_USER as u64)]),
        einval,
        "two warrants in one copy"
    );
    let rc = derive(&[(caveat::OP_MASK, 0b0110), (caveat::DECLASSIFY, LABEL_AGENT as u64)]);
    assert!(rc > 0, "a user principal issues: {rc}");
    assert_eq!(
        warrant_of(rc).caveats.as_slice(),
        &[Caveat::new(caveat::OP_MASK, 0b0110), Caveat::new(caveat::DECLASSIFY, LABEL_AGENT as u64)],
        "the request's caveats, then the warrant"
    );
    label::__reset_for_tests();
}

/// The third number of a `deadline-expired` record about capability `word` of `tid`: the mark and the unmasked handle.
fn late_source(tid: u32, word: u64) -> u64 {
    1 << 63 | crate::caps::open_handle(tid, word).expect("a held word").to_word() as u64
}

/// The two other ways to name a deadline already past record the same number: `SYS_CAP_DERIVE`, and a message that lends the capability.
///
/// **Mutation.** Record the caller's word instead of the opened handle, or drop the mark: red.
#[test]
fn expired_records_name_one_handle() {
    let _g = serial();
    let (tid, _page) = ring3();
    let src = endpoint_with(tid, CapPerms::RW_DELEGATE);
    let ms = |n: u64| n * 1_000_000;
    azos_drv_irqchip::clint::set_time(ms(10) / 1_000 * (azos_drv_irqchip::clint::TIMER_FREQ / 1_000_000));
    let before = azos_decision::total();
    let late = Err(Status::Deadline.to_syscall_ret());
    assert_eq!(Err(crate::caps::sys_cap_derive(src, u64::from(CapPerms::WRITE.bits()), 0, ms(5), 0)), late);
    let mut d = desc(1, 1);
    d.caps[0].handle = src;
    d.caps[0].expiry_ns = ms(5);
    assert_eq!(crate::ipc_deadline::check_caps(&d, ms(10), tid), late);
    let third: Vec<u64> = (before + 1..=azos_decision::total())
        .filter_map(azos_decision::get)
        .filter(|r| r.rule == azos_decision::Rule::DeadlineExpired as u8 && r.subject == tid)
        .map(|r| r.n[2])
        .collect();
    assert_eq!(third, [late_source(tid, src); 2]);
    azos_drv_irqchip::clint::set_time(0);
}

/// **A copy born expired is refused before it is minted**, with
/// `Deadline` and a `DeadlineExpired` record, the rule of `SYS_CAP_DERIVE`;
/// a deadline still ahead mints.
///
/// **Canary.** Delete the `d.expiry_ns <= now` refusal in `endpoint_derive`:
/// the dead deadline mints a copy and the first assertion goes red.
#[test]
fn an_endpoint_derive_refuses_a_deadline_already_past() {
    let _g = serial();
    let (tid, page) = ring3();
    let src = endpoint_with(tid, CapPerms::RW_DELEGATE);
    let ms = |n: u64| n * 1_000_000;
    let ticks = |ns: u64| ns / 1_000 * (azos_drv_irqchip::clint::TIMER_FREQ / 1_000_000);
    azos_drv_irqchip::clint::set_time(ticks(ms(10)));
    let before = azos_decision::total();
    let w = CapPerms::WRITE.bits();
    assert_eq!(derive_with(src, page, &derive_desc(w, 1, ms(5), &[])), Status::Deadline.to_syscall_ret());
    assert_eq!(derive_with(src, page, &derive_desc(w, 1, ms(10), &[])), Status::Deadline.to_syscall_ret(), "at the instant");
    let refused = |since| -> Vec<u64> {
        (since + 1..=azos_decision::total())
            .filter_map(azos_decision::get)
            .filter(|r| r.rule == azos_decision::Rule::DeadlineExpired as u8 && r.subject == tid)
            .map(|r| r.n[2])
            .collect()
    };
    assert_eq!(refused(before), [late_source(tid, src); 2], "one record a refusal, with the source's handle");
    assert!(derive_with(src, page, &derive_desc(w, 1, ms(20), &[])) > 0, "a deadline ahead mints");
    azos_drv_irqchip::clint::set_time(0);
}

/// **The op belongs to the endpoint kind and the image's profile lists its
/// class.** An endpoint op on a handle of another kind is `Invalid` and the
/// task lives; a profile with no endpoint class kills the task at the call; one
/// listing `ENDPOINT_DERIVE` runs it; an op number of the kind the endpoint arm
/// does not know is `Unsupported`.
///
/// **Canary.** Delete the `ty::ENDPOINT` arm of `dispatch`: the listed call
/// answers `CapKind`; make `endpoint_op` answer 0 for any op: the unknown op
/// answers 0.
/// **An op the handle's kind does not have is `Unsupported`**, on every kind
/// (a newer minor's op on an older kernel); an op word of another kind stays
/// `Invalid`.
///
/// **Canary.** `invoke-unknown-op-invalid-canary`: the unknown op is `Invalid`.
#[test]
fn unknown_ops_answer_unsupported() {
    use azos_abi::invoke::{op, CLASS_CTL, ENDPOINT_DERIVE};
    let _g = serial();
    let (tid, _) = ring3();
    let unsupported = Status::Unsupported.to_syscall_ret();
    let regs = |h: u64, o: u16| invoke(h, INVOKE_REGS | o as u64, 0, 0, 0, 0);
    assert_eq!(regs(SELF, op(CapKind::Domain, CLASS_CTL, 0xEE)), unsupported, "the domain");
    let con = console_cap(tid, CapPerms::WRITE);
    let con_op = op(CapKind::Log, CLASS_CTL, 0xEE);
    assert_eq!(regs(con, con_op), unsupported, "the console");
    let ep = endpoint_with(tid, CapPerms::RW_DELEGATE);
    assert_eq!(regs(ep, op(CapKind::Endpoint, CLASS_CTL, 0xEE)), unsupported, "an endpoint");
    assert_eq!(regs(SELF, ENDPOINT_DERIVE), Status::Invalid.to_syscall_ret(), "an op of another kind");
}

/// **A `SYS_CAP_INFO` query this kernel does not have is `Unsupported`**; a
/// known one on a handle the caller does not hold answers its own refusal.
///
/// **Canary.** `cap-info-unknown-invalid-canary`: the unknown query is `Invalid`.
#[test]
fn unknown_queries_answer_unsupported() {
    let _g = serial();
    ring3();
    let mut out = SyscallOut::new();
    assert_eq!(crate::caps::sys_cap_info(0, 0xEE, 0, 0, &mut out), Status::Unsupported.to_syscall_ret());
    let stale = CapHandle::pack_checked(azos_abi::cap::ty::PORT, 3, 9).expect("handle fields fit").to_wire();
    let q = azos_abi::syscall_nr::CAP_INFO_QUERY;
    assert_eq!(crate::caps::sys_cap_info(stale, q, 0, 0, &mut out), Status::CapStale.to_syscall_ret());
}

/// **A server's words never share the register of the call's status.**
///
/// Mutant: `ipc-reply-word-as-status`.
#[test]
fn call_status_apart_from_words() {
    for w0 in [Status::PeerDied.to_syscall_ret() as u64, u64::MAX, 1 << 63, 7] {
        let mut out = SyscallOut::new();
        assert_eq!(out.answer([w0, 1, 2, 3]), 0);
        assert_eq!((out.written, out.regs), (true, [w0, 1, 2, 3, 0, 0]));
    }
}

#[test]
fn an_endpoint_derive_is_an_endpoint_op_and_a_profile_class() {
    use azos_abi::invoke::{op, ENDPOINT_DERIVE, CLASS_CTL};
    let _g = serial();
    let (tid, page) = ring3();
    let src = endpoint_with(tid, CapPerms::RW_DELEGATE);
    let w = CapPerms::WRITE.bits();
    let d = derive_desc(w, 1, 0, &[]);
    put_desc(page, &d);
    let call = |h: u64, o: u16| invoke(h, o as u64, SCRATCH as u64, 0, 0, 0);

    assert_eq!(call(SELF, ENDPOINT_DERIVE), Status::Invalid.to_syscall_ret(), "an endpoint op on the domain");
    let con = console_cap(tid, CapPerms::WRITE);
    assert_eq!(call(con, ENDPOINT_DERIVE), Status::Invalid.to_syscall_ret(), "an endpoint op on the console");
    assert_eq!(call(src, op(CapKind::Endpoint, CLASS_CTL, 2)), Status::Unsupported.to_syscall_ret(), "an op the endpoint does not have");

    let mut profile = SyscallFilter::disabled();
    profile.enabled = true;
    azos_sched::scheduler::set_current_syscall_filter(profile.clone());
    assert_eq!(killed(|| call(src, ENDPOINT_DERIVE)), Some(crate::handlers::breach_exit(azos_abi::exit_note::BreachKind::Op, u64::from(ENDPOINT_DERIVE))), "unlisted");
    profile.allow_op(ENDPOINT_DERIVE);
    azos_sched::scheduler::set_current_syscall_filter(profile);
    put_desc(page, &d);
    assert!(call(src, ENDPOINT_DERIVE) > 0, "listed");
}

/// **Ring-3 port I/O answers by the ISA's port space, before the handle.**
/// This suite's build has none (its .config is not x86_64's, Kconfig
/// `X86_IOPORT_BITMAP_PORTS` 0, as on riscv64 and aarch64): the open op on
/// a port-range handle the task does not hold is `NoDevice`, not the
/// handle's refusal, and an op the type does not have is still `Invalid`.
///
/// **Canary.** Move the `PORTS == 0` test of `ioport_op` after the
/// capability check: the call answers `CapStale`.
#[test]
fn the_port_op_answers_enodev_without_a_port_space() {
    use azos_abi::invoke::{CLASS_DRIVER, DEVICE_IOPORT_ENABLE};
    let _g = serial();
    ring3();
    assert_eq!(azos_arch_api::ioport::PORTS, 0, "this suite's build has no port space");
    let forged = CapHandle::pack_checked(azos_abi::cap::ty::IOPORT, 3, 7).expect("handle fields fit").user_word(azos_sched::current_task_tid());
    assert_eq!(invoke(forged, INVOKE_REGS | DEVICE_IOPORT_ENABLE as u64, 0, 0, 0, 0),
               Status::NoDevice.to_syscall_ret());
    assert_eq!(invoke(forged ^ (1 << 40), INVOKE_REGS | DEVICE_IOPORT_ENABLE as u64, 0, 0, 0, 0),
               Status::NoDevice.to_syscall_ret());
    let unknown = op(CapKind::Device, CLASS_DRIVER, 250) as u64;
    assert_eq!(invoke(forged, INVOKE_REGS | unknown, 0, 0, 0, 0), Status::Unsupported.to_syscall_ret());
}

/// **A port-range capability takes its ports with it.** `SYS_CAP_CLOSE` on
/// one revokes it (a second close is stale), and the capability store's
/// event for it, as for any revocation, closes its range in the holder's
/// table (`azos_sched::ioport::revoke`, the shim records the ask): the
/// table's index and the range's bounds.
///
/// **Canary.** Drop the `ty::IOPORT` arm of `sys_close_typed`: the close is
/// `CapKind` and nothing closes.
#[test]
fn closing_a_port_capability_closes_its_ports() {
    let _g = serial();
    let (tid, _) = ring3();
    let table = azos_caps::cap_store::table_slot(tid).expect("a live table") as u32;
    let range = azos_abi::cap::ioport_range(0x80, 1).unwrap();
    let cap = azos_caps::cap_store::grant::<targets::IoPorts>(tid, CapPerms::RW, range).expect("a free slot");
    azos_caps::cap_store::set_cap_event_hook(crate::ioport::ioport_cap_event);
    azos_sched::ioport::REVOKED.lock().unwrap().clear();
    let r = crate::handlers::sys_close_typed(cap.raw().user_word(tid));
    let second = crate::handlers::sys_close_typed(cap.raw().user_word(tid));
    azos_caps::cap_store::set_cap_event_hook(|_| {});
    assert_eq!(r, 0, "the holder closes its port range");
    assert_eq!(*azos_sched::ioport::REVOKED.lock().unwrap(), vec![(table, 0x80, 0x80)]);
    assert_eq!(second, Status::CapStale.to_syscall_ret(), "the capability went with the close");
}

/// **Binding an interrupt line by `PORT_BIND` needs the line's class in the
/// profile (`DRIVER` of a `Device`), not only the port's (`CTL`):** a profile
/// that lists `PORT_BIND` for its rings or timers is killed when it binds a
/// line, and one that also lists the line's class reaches the bind.
///
/// **Canary.** Drop the line-class verdict from `port_bind_irq`: the first
/// bind is not killed.
#[test]
fn an_irq_bind_needs_the_lines_op_class() {
    use azos_abi::invoke::{CLASS_CTL, CLASS_DRIVER, PORT_BIND};
    let _g = serial();
    ring3();
    let port = crate::ipc_handlers::sys_port_create_typed();
    assert!(port > 0);
    let mut f = SyscallFilter::disabled();
    f.enabled = true;
    f.allow_op(op(CapKind::Port, CLASS_CTL, 1));
    azos_sched::scheduler::set_current_syscall_filter(f);
    let opw = INVOKE_REGS | PORT_BIND as u64;
    let bind = || invoke(port as u64, opw, azos_abi::syscall_nr::PORT_SRC_IRQ, 0, 0, 0);
    assert_eq!(killed(bind), Some(crate::handlers::breach_exit(azos_abi::exit_note::BreachKind::Op, u64::from(op(CapKind::Device, CLASS_DRIVER, 0)))), "a ring-and-timer profile bound a line: the line class is the breach");
    f.allow_op(op(CapKind::Device, CLASS_DRIVER, 1));
    azos_sched::scheduler::set_current_syscall_filter(f);
    assert_eq!(killed(bind), None, "a profile that lists the line's class reaches the bind");
    assert_eq!(bind(), Status::CapStale.to_syscall_ret(), "and the bind checks the line handle");
    azos_sched::scheduler::set_current_syscall_filter(SyscallFilter::disabled());
}

/// **A sharer's bind answers 0, never a CPU:** `irq_bind` of the library reads a reply above 0 as the
/// handle to acknowledge with, and a sharer acknowledges with its seed.
///
/// **Canary.** Answer the CPU again: the body names it.
#[test]
fn a_sharers_bind_answers_zero() {
    let src = include_str!("../../../../crates/core/syscall/src/handlers.rs");
    let at = src.find("fn route_shared_line").expect("the sharer's bind");
    let body = &src[at..];
    let body = &body[..body.find("\n}\n").expect("end of the function")];
    assert!(!body.contains("i64::from(cpu)"), "the reply is a CPU, read by the library as a handle");
    assert!(body.trim_end().ends_with("0"), "a successful sharer bind answers 0");
}

/// **Join and leave are live, the rest of the serve class is reserved:** the
/// other ops of the class answer `Unsupported` on the server's own handle, the
/// numbers past the named ones too, and a join by a handle with no mask is
/// refused for lacking the class.
///
/// **Canary.** `debug-class-live-canary` serves the reserved classes: the call answers 0.
#[test]
fn serve_info_and_spares_refused() {
    use azos_abi::invoke::{reserved_op::ENDPOINT_SERVE_INFO, CLASS_SERVE, ENDPOINT_JOIN, ENDPOINT_LEAVE};
    let _g = serial();
    let (tid, _page) = ring3();
    let h = endpoint_with(tid, CapPerms::RW_DELEGATE);
    let rest = (4..=255u8).map(|n| azos_abi::invoke::op(CapKind::Endpoint, CLASS_SERVE, n));
    for o in [ENDPOINT_SERVE_INFO].into_iter().chain(rest) {
        assert_eq!(invoke(h, INVOKE_REGS | u64::from(o), 0, 0, 0, 0), Status::Unsupported.to_syscall_ret(), "op {o:#06x}");
    }
    for o in [ENDPOINT_JOIN, ENDPOINT_LEAVE] {
        assert_eq!(invoke(h, INVOKE_REGS | u64::from(o), 0, 0, 0, 0), Status::CapPerms.to_syscall_ret(), "no mask, no class");
        assert_eq!(invoke(h, INVOKE_REGS | u64::from(o), 0, 0, 1, 0), Status::Invalid.to_syscall_ret(), "they name no word");
    }
}

/// The capability of `tid` that serves the endpoint `resource`: `READ` and the serve class in its mask.
fn serve_cap(tid: u32, resource: u32) -> u64 {
    use azos_abi::invoke::CLASS_SERVE;
    use azos_caps::cap::{caveat::OP_MASK, CapExt, Caveat, Caveats, Warrant};
    let mask = super::harness::classes(&[0, 1, 2, 3, 4, 5, 6, CLASS_SERVE]);
    let w = Warrant { caveats: Caveats::NONE.with(Caveat::new(OP_MASK, mask)).expect("a known caveat"), ..Warrant::ROOT };
    azos_caps::cap_store::with_table(tid, |t| {
        t.grant_warranted(azos_abi::cap::ty::ENDPOINT, CapPerms::READ, resource, CapExt::NONE, w).expect("a free slot")
    })
    .expect("a capability table")
    .user_word(tid)
}

/// **Each refusal of the server group has its own answer:** the count comes back as it is, a capability fault
/// is its own errno, nobody to serve and the owner leaving are `Refused`, an update under way and a call in
/// service are `Busy`, another Domain is `Denied`, a second join `Exists`, a leave by a non-member `NotFound`, a
/// full group `Quota`.
///
/// Mutant `serve-status-members-swapped`.
#[test]
fn serve_status_names_each_refusal() {
    use azos_ipc::endpoint::GroupError as G;
    let _g = serial();
    let (tid, _page) = ring3();
    let st = |s: Status| s.to_syscall_ret();
    let table = [
        (Ok(2), 2),
        (Err(G::Cap(azos_caps::cap::CapError::Stale)), st(Status::CapStale)),
        (Err(G::Unserved), st(Status::Refused)),
        (Err(G::Owner), st(Status::Refused)),
        (Err(G::Handover), st(Status::Busy)),
        (Err(G::InService(1)), st(Status::Busy)),
        (Err(G::Domain), st(Status::Denied)),
        (Err(G::Member), st(Status::Exists)),
        (Err(G::NotMember), st(Status::NotFound)),
        (Err(G::Full), st(Status::Quota)),
    ];
    for (r, want) in table {
        assert_eq!(crate::invoke::serve_status(tid, r), want, "{r:?}");
    }
}

/// **A capability that serves an endpoint joins and leaves through the call:** the join answers the group's size,
/// the leave the size left; a task of another Domain than the owner's is `Denied` and an endpoint nobody serves
/// is `Refused`.
///
/// Mutants `serve-count-dropped`, `serve-domain-as-refused`, `serve-leave-calls-join`.
#[test]
fn serve_cap_joins_and_leaves() {
    use azos_abi::invoke::{ENDPOINT_JOIN, ENDPOINT_LEAVE};
    let _g = serial();
    let (tid, _page) = ring3();
    let r = azos_ipc::endpoint::endpoint_create(tid).expect("an endpoint");
    let mine = serve_cap(tid, r);
    assert_eq!(invoke(mine, INVOKE_REGS | u64::from(ENDPOINT_JOIN), 0, 0, 0, 0), 2, "the owner and one more");
    assert_eq!(invoke(mine, INVOKE_REGS | u64::from(ENDPOINT_LEAVE), 0, 0, 0, 0), 1, "the owner alone");

    let other = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    ipc_task_pool::shim_bind(other, SLOT + 1);
    azos_caps::cap_store::reset(other);
    let theirs = serve_cap(other, r);
    azos_sched::set_current_task_tid(other);
    assert_eq!(
        invoke(theirs, INVOKE_REGS | u64::from(ENDPOINT_JOIN), 0, 0, 0, 0),
        Status::Denied.to_syscall_ret(),
        "a task of another Domain than the owner's"
    );
    azos_sched::set_current_task_tid(tid);

    assert!(azos_ipc::endpoint::endpoint_declare(b"cover-serve"));
    let unserved = azos_ipc::endpoint::endpoint_ref_by_name(b"cover-serve").expect("the declared name");
    let none = serve_cap(tid, unserved);
    assert_eq!(
        invoke(none, INVOKE_REGS | u64::from(ENDPOINT_JOIN), 0, 0, 0, 0),
        Status::Refused.to_syscall_ret(),
        "nobody serves it"
    );
}

/// **The creator of an endpoint makes its serve capability itself:** the handle the creation gives cannot join, a copy
/// derived from it whose mask names the class can.
///
/// Mutant `serve-creator-cannot-derive`.
#[test]
fn creator_derives_its_serve_cap() {
    use azos_abi::invoke::{CLASS_SERVE, ENDPOINT_JOIN};
    use azos_caps::cap::caveat::OP_MASK;
    host_needs!(azos_limits::CAP_SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let _g = serial();
    let (_tid, page) = ring3();
    let made = crate::ipc_handlers::sys_endpoint_create_typed();
    assert!(made > 0, "an endpoint: {made}");
    let join = |h: i64| invoke(h as u64, INVOKE_REGS | u64::from(ENDPOINT_JOIN), 0, 0, 0, 0);
    assert_eq!(join(made), Status::CapPerms.to_syscall_ret(), "a handle with no mask names no class of the kind");
    let mask = super::harness::classes(&[0, 1, 2, 3, CLASS_SERVE]);
    let copy = derive_with(made as u64, page, &derive_desc(CapPerms::READ.bits(), 1, 0, &[(OP_MASK, mask)]));
    assert!(copy > 0, "a copy that names the class: {copy}");
    assert_eq!(join(copy), 2, "the owner and one more");
}

/// **A derive opens no class:** the holder of an endpoint with no mask asks for a
/// copy whose mask names a class of the endpoint's own and is refused, for each
/// of them; a mask of the shared classes is a restriction and passes.
#[test]
fn derive_opens_no_class() {
    use azos_abi::invoke::{CLASSES, CLASS_PER_KIND};
    use azos_caps::cap::caveat::OP_MASK;
    let _g = serial();
    let (tid, page) = ring3();
    let src = endpoint_with(tid, CapPerms::RW_DELEGATE);
    let w = CapPerms::WRITE.bits();
    for class in CLASS_PER_KIND..CLASSES {
        let asked = derive_desc(w, 1, 0, &[(OP_MASK, 1 | 1 << class)]);
        let result = derive_with(src, page, &asked);
        if class == azos_abi::invoke::CLASS_SERVE {
            assert!(result > 0, "the reader root issues serve");
        } else {
            assert_eq!(result, Status::CapPerms.to_syscall_ret(), "class {class}");
        }
    }
    assert!(derive_with(src, page, &derive_desc(w, 1, 0, &[(OP_MASK, 1)])) > 0);
}

/// **The creation ops read `w0..w3` and refuse what they do not give a meaning
/// to**: `w1..w3` of `DOMAIN_CREATE_PORT` and `DOMAIN_CREATE_ENDPOINT` are
/// zero (a port also takes the flags it serves) or `Invalid`, and nothing is created by the refusal. The call with
/// every word zero is the control.
///
/// **Canary.** `creation-words-ignored-canary`: `w1..w3` pass and a port is
/// made.
#[test]
fn port_and_endpoint_creation_refuse_reserved_words() {
    use azos_abi::invoke::{DOMAIN_CREATE_ENDPOINT, DOMAIN_CREATE_PORT};
    let _g = serial();
    ring3();
    let einval = Status::Invalid.to_syscall_ret();
    let served = azos_abi::syscall_nr::PORT_CREATE_F_SERVED;
    for op in [DOMAIN_CREATE_PORT, DOMAIN_CREATE_ENDPOINT] {
        let regs = INVOKE_REGS | op as u64;
        assert!(invoke(SELF, regs, 0, 0, 0, 0) > 0, "{op}: the control call");
        let flag = if op == DOMAIN_CREATE_PORT { served } else { 1 };
        for (w1, w2, w3) in [(flag << 1 | 1 << 40, 0, 0), (0, 1, 0), (0, 0, 1), (u64::MAX, u64::MAX, u64::MAX)] {
            assert_eq!(invoke(SELF, regs, 0, w1, w2, w3), einval, "{op}: w1..w3 = {w1} {w2} {w3}");
        }
        if op == DOMAIN_CREATE_ENDPOINT {
            assert_eq!(invoke(SELF, regs, 0, 1, 0, 0), einval, "an endpoint has no flags");
        }
    }
    assert!(invoke(SELF, INVOKE_REGS | DOMAIN_CREATE_PORT as u64, 0, served, 0, 0) > 0, "a served flag makes the port");
}

/// **A mobility class other than pinned is refused by every call that
/// carries one**, and nothing is created: `w0` of the two creation ops, the
/// class field of the `SYS_MO_CREATE` word and `a1` of `SYS_RING_SETUP`. Pinned
/// (0) is the control.
///
/// **Canary.** `mobility-class-served-canary`: any class is served.
#[test]
fn a_mobility_class_other_than_pinned_is_refused_everywhere() {
    use azos_abi::invoke::{DOMAIN_CREATE_ENDPOINT, DOMAIN_CREATE_PORT};
    use azos_abi::mobility::{MO_CREATE_MASK, MO_CREATE_SHIFT};
    let _g = serial();
    ring3();
    let einval = Status::Invalid.to_syscall_ret();
    for op in [DOMAIN_CREATE_PORT, DOMAIN_CREATE_ENDPOINT] {
        assert!(invoke(SELF, INVOKE_REGS | op as u64, 0, 0, 0, 0) > 0, "{op}: the control call");
        for class in [1, 2, 0xFF, u64::MAX] {
            assert_eq!(invoke(SELF, INVOKE_REGS | op as u64, class, 0, 0, 0), einval, "{op}: class {class}");
        }
    }
    let create = |pages: u64, creation: u64| crate::ipc_handlers::sys_shm_create_typed(pages, creation, 0);
    let made = create(1, 1);
    assert!(made > 0, "the control call");
    assert_eq!(crate::ipc_handlers::sys_shm_release_typed(made as u64), 0);
    for bit in 0..4 {
        let word = 1 | (1u64 << (MO_CREATE_SHIFT + bit));
        assert_ne!(word & MO_CREATE_MASK, 0);
        assert_eq!(create(1, word), einval, "creation word {word:#x}");
    }
    for class in [1, 0x10, u64::MAX] {
        assert_eq!(crate::ipc_handlers::sys_ioring_create_typed(SCRATCH as u64, class, 0), einval, "ring setup a1 = {class}");
    }
}

/// **A descriptor's minor-1 tail is zero**: `label_wide` means nothing yet,
/// and `origin` only beside `MSG_FOR`, so a descriptor that sets one is `Invalid`
/// in the descriptor form of `SYS_INVOKE` and on an IPC send (`sent_desc_kernel_words_clear`).
///
/// **Canary.** `msg-tail-ignored-canary`: a set tail passes.
#[test]
fn a_descriptor_tail_is_refused_until_it_has_a_meaning() {
    let _g = serial();
    let (_, page) = host();
    let einval = Status::Invalid.to_syscall_ret();
    let a2 = SCRATCH as u64;
    put_desc(page, &desc(1, 0));
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), 0, "the control call");
    assert!(crate::ipc_handlers::sent_desc_kernel_words_clear(&desc(1, 0)));
    let mut d = desc(1, 0);
    d.request = 1;
    put_desc(page, &d);
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), einval, "an op has no request");
    let set: [(&str, fn(&mut MsgDesc)); 2] = [("origin", |d| d.origin = 1), ("label_wide", |d| d.label_wide = 1)];
    for (what, f) in set {
        let mut d = desc(1, 0);
        f(&mut d);
        put_desc(page, &d);
        assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), einval, "{what} on an invoke");
        assert!(!crate::ipc_handlers::sent_desc_kernel_words_clear(&d), "{what} on a send");
    }
}

/// **An invoke works on the words its count names**: with none, an op reads 0, not the word the caller left behind,
/// and entries past `n_caps` are not looked at. Mutant `invoke-surplus-words-read`.
#[test]
fn invoke_reads_only_its_words() {
    use azos_abi::ipc_msg::{CapDesc, MSG_CAPS_MAX, MSG_WORDS_MAX};
    let _g = serial();
    let (_, page) = host();
    let a2 = SCRATCH as u64;
    let mut d = desc(0, 0);
    d.words = [u64::MAX; MSG_WORDS_MAX];
    d.caps = [CapDesc { handle: u64::MAX, mode: 0xFF, _pad: 0xFF, rights: u16::MAX, _pad2: u32::MAX, expiry_ns: u64::MAX }; MSG_CAPS_MAX];
    put_desc(page, &d);
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), 0, "the op was read as ADOPT_ORPHANS_GET");
    put_desc(page, &MsgDesc { n_words: 1, ..d });
    assert_eq!(invoke(SELF, DOMAIN_ADOPT_ORPHANS as u64, a2, 0, 0, 0), Status::Invalid.to_syscall_ret(), "a word the count names is read");
}

/// **The reserved `DOMAIN_HANDOVER` is `Unsupported` on a Domain handle**,
/// whatever request it carries, and moves nothing: the control call after it
/// still answers.
///
/// **Canary.** `handover-op-honoured-canary`: the op answers 0.
#[test]
fn handover_op_is_not_served() {
    use azos_abi::invoke::{DOMAIN_HANDOVER, HANDOVER_COMMIT, HANDOVER_QUIESCE, HANDOVER_ROLLBACK};
    let _g = serial();
    host();
    let unsupported = Status::Unsupported.to_syscall_ret();
    for (req, arg) in [(HANDOVER_QUIESCE, 1), (HANDOVER_COMMIT, 1), (HANDOVER_ROLLBACK, 0)] {
        assert_eq!(invoke(SELF, INVOKE_REGS | DOMAIN_HANDOVER as u64, req, arg, 0, 0), unsupported, "request {req}");
    }
    assert_eq!(invoke(SELF, SUBREAPER_REGS, 0, 0, 0, 0), 0, "the control call");
}

/// The host stands in for an ISA whose ring 3 writes the register: refused, and nothing written.
#[test]
fn thread_pointer_op_is_unsupported() {
    use azos_abi::invoke::DOMAIN_SET_THREAD_POINTER;
    let _g = serial();
    ring3();
    azos_sched::fp::SHIM_THREAD_POINTER.store(7, Ordering::SeqCst);
    let r = invoke(SELF, INVOKE_REGS | DOMAIN_SET_THREAD_POINTER as u64, 0x1000, 0, 0, 0);
    assert_eq!(r, Status::Unsupported.to_syscall_ret());
    assert_eq!(azos_sched::fp::SHIM_THREAD_POINTER.load(Ordering::SeqCst), 7);
}

#[test]
fn thread_pointer_past_user_half() {
    use crate::invoke::thread_pointer_refusal;
    use azos_arch_api::ThreadPointer::{InFrame, KernelWritten, UserWritten};
    for base in [0, 8, (1 << 47) - 1] {
        assert_eq!(thread_pointer_refusal(KernelWritten, base), None, "{base:#x}");
    }
    for base in [1 << 47, 0xFFFF_8000_0000_0000, u64::MAX] {
        assert_eq!(thread_pointer_refusal(KernelWritten, base), Some(Status::Invalid), "{base:#x}");
    }
    for how in [InFrame, UserWritten] {
        assert_eq!(thread_pointer_refusal(how, 0), Some(Status::Unsupported));
    }
}

/// **A send that carries the reserved handover flag is refused**; the keep
/// flag is the control.
///
/// **Canary.** `msg-handover-known-canary`: the flag passes.
#[test]
fn handover_send_flag_is_refused() {
    use azos_abi::ipc_msg::{MSG_HANDOVER, MSG_KEEP};
    let sent = |flags| crate::ipc_handlers::sent_desc_kernel_words_clear(&MsgDesc { flags, ..desc(1, 0) });
    assert!(sent(MSG_KEEP), "the control");
    assert!(!sent(MSG_HANDOVER));
    assert!(!sent(MSG_KEEP | MSG_HANDOVER));
}

/// **A send that states an outcome is refused** until a kernel serves it.
///
/// Mutants: `msg-outcome-sent`, `msg-outcome-held-sent`.
#[test]
fn kept_send_flags_are_refused() {
    use azos_abi::reserved::{MSG_OUTCOME_MASK, MSG_OUTCOME_SHIFT};
    let sent = |flags| crate::ipc_handlers::sent_desc_kernel_words_clear(&MsgDesc { flags, ..desc(1, 0) });
    assert!(sent(0), "the control");
    for o in 1..=MSG_OUTCOME_MASK >> MSG_OUTCOME_SHIFT {
        assert!(!sent(o << MSG_OUTCOME_SHIFT), "outcome {o}");
    }
}

/// **A creation word with the reserved retain attribute is `Invalid`** and
/// creates nothing; the served attributes are the control.
///
/// **Canary.** `memobj-retain-known-canary`: the attribute is served.
#[test]
fn retain_attribute_is_refused() {
    use azos_abi::syscall_nr::{SHM_ATTR_NO_KERNEL_MAP, SHM_ATTR_RETAIN, SHM_CREATE_ATTR_SHIFT};
    let _g = serial();
    ring3();
    let create = |pages: u64, creation: u64| crate::ipc_handlers::sys_shm_create_typed(pages, creation, 0);
    let made = create(1, 1 | SHM_ATTR_NO_KERNEL_MAP << SHM_CREATE_ATTR_SHIFT);
    assert!(made > 0, "a served attribute");
    assert_eq!(crate::ipc_handlers::sys_shm_release_typed(made as u64), 0);
    for extra in [0, SHM_ATTR_NO_KERNEL_MAP] {
        let word = 1 | (SHM_ATTR_RETAIN | extra) << SHM_CREATE_ATTR_SHIFT;
        assert_eq!(create(1, word), Status::Invalid.to_syscall_ret(), "creation word {word:#x}");
    }
}

/// **A creation word with the reserved secret attribute or a block class is
/// `Invalid`** and creates nothing; the served attribute is the control.
///
/// **Canaries.** `memobj-secret-known-canary`: the attribute is served.
/// `memobj-class-known-canary`: the class field is read.
#[test]
fn secret_and_class_are_refused() {
    use azos_abi::syscall_nr::{SHM_ATTR_NO_KERNEL_MAP, SHM_ATTR_SECRET, SHM_CLASS_2M, SHM_CLASS_MASK, SHM_CLASS_SHIFT, SHM_CREATE_ATTR_SHIFT};
    let _g = serial();
    ring3();
    let create = |pages: u64, creation: u64| crate::ipc_handlers::sys_shm_create_typed(pages, creation, 0);
    let made = create(1, 1 | SHM_ATTR_NO_KERNEL_MAP << SHM_CREATE_ATTR_SHIFT);
    assert!(made > 0, "a served attribute");
    assert_eq!(crate::ipc_handlers::sys_shm_release_typed(made as u64), 0);
    let invalid = Status::Invalid.to_syscall_ret();
    assert_eq!(create(1, 1 | SHM_ATTR_SECRET << SHM_CREATE_ATTR_SHIFT), invalid, "secret");
    assert_eq!(create(1, 1 | (SHM_ATTR_NO_KERNEL_MAP | SHM_ATTR_SECRET) << SHM_CREATE_ATTR_SHIFT), invalid, "secret with a served attribute");
    for class in [SHM_CLASS_2M, SHM_CLASS_MASK >> SHM_CLASS_SHIFT] {
        assert_eq!(create(1, 1 | class << SHM_CLASS_SHIFT), invalid, "class {class}");
    }
}
