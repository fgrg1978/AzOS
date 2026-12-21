// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `SYS_STOP` is in every build. `DOMAIN_CAP` adds `DOMAIN_INFO` and `DOMAIN_NARROW`.
//
// **Canaries.** `domain-cap-no-gen-check-canary` resolves a handle by the
// Domain's slot alone: `a_handle_does_not_outlive_its_domain_or_name_the_next`
// goes red. `alert-any-domain-canary` stops asking the handle for `WRITE`:
// `an_alert_needs_write_on_the_domain_handle` goes red, and so does
// `alert-needs-domain-cap-canary` in the build without DOMAIN_CAP, which it
// makes answer `-ENOSYS`. `narrow-widens-canary`:
// `a_parent_narrows_a_child_and_never_widens_it` goes red. `DOMAIN_CHILD_CAP`:
// `child-cap-remint-canary` (`a_linux_parent_is_given_its_childs_handle_once`),
// `child-cap-any-caller-canary` (`a_native_task_is_refused_a_childs_handle`),
// `child-cap-ancestry-canary` (`a_grandparent_without_a_handle_is_refused_one`),
// `spawn-mint-unclaimed-canary` (`a_read_watcher_is_refused_a_read_write_handle`)
// and, with `personality-foreign`, `child-cap-linux-only-canary`
// (`a_foreign_runtime_thread_is_given_its_childs_handle`).

use super::harness::serial;
use crate::dispatch::SyscallOut;
use crate::invoke::sys_invoke;
use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::invoke::*;
use azos_abi::ushell::SPAWN_REQ_DOMAIN_CAP_OFFSET;
use azos_caps::cap::{targets::Domain as DomainTarget, Cap};
use azos_sched::domain::{self, Key};
use azos_sched::filter::SyscallFilter;
use std::sync::atomic::{AtomicU32, Ordering};

const SLOT_PARENT: usize = 52;
const SLOT_OTHER: usize = 53;
static NEXT_TID: AtomicU32 = AtomicU32::new(0x7b40_0001);

/// A fresh task in the Domain `dom`, made the calling one.
fn task_in(slot: usize, dom: Key) -> u32 {
    let tid = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    ipc_task_pool::shim_bind(tid, slot);
    azos_caps::cap_store::reset(tid);
    azos_sched::set_current_task_tid(tid);
    azos_sched::scheduler::set_current_syscall_filter(SyscallFilter::disabled());
    azos_sched::shim_bind_domain(tid, dom);
    tid
}

/// A task that exists in the Domain `dom` but is not the caller (the child).
fn child_in(dom: Key) -> u32 {
    let tid = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    azos_sched::shim_bind_domain(tid, dom);
    tid
}

fn done(tids: &[u32], doms: &[Key]) {
    azos_sched::set_current_task_tid(0);
    azos_sched::shim_unbind_domains();
    for &t in tids {
        azos_caps::cap_store::reset(t);
    }
    for &k in doms.iter().rev() {
        domain::leave(k);
    }
}

fn errno(e: Status) -> i64 {
    e.to_syscall_ret()
}

/// `DOMAIN_INFO` on `h`: the return and the four reply words.
fn info(h: CapHandle) -> (i64, [u64; 4]) {
    let mut out = SyscallOut::new();
    let rc = sys_invoke(u64::from(h.as_raw()), INVOKE_REGS | u64::from(DOMAIN_INFO), 0, 0, 0, 0, &mut out);
    (rc, [out.regs[0], out.regs[1], out.regs[2], out.regs[3]])
}

/// **A spawn's mint puts a handle to the child's Domain in the caller's table,
/// `READ | WRITE`, and `DOMAIN_INFO` describes that Domain.** Without
/// DOMAIN_CAP the handle is minted the same, and the op answers `Unsupported`.
#[test]
fn a_spawn_mints_a_handle_to_the_childs_domain_that_describes_it() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create_child(domain::NONE).unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let child = child_in(cd);
    domain::set_security_boundary(cd, true);
    domain::set_partition(cd, 7);
    let h = crate::domain_cap::mint(me, child).expect("every build mints a handle");
    assert_eq!(CapType_of(h), ty::DOMAIN, "class 2 of the Domain kind");
    // The slot is the caller's, with the rights a parent gets and no more.
    let perms = azos_caps::cap_store::read_table(me, |t| t.peek_raw(h)).flatten().map(|(_, p, _)| p);
    assert_eq!(perms, Some(CapPerms::RW));
    if !azos_limits::DOMAIN_CAP {
        assert_eq!(info(h).0, errno(Status::Unsupported), "no describe without the option");
        done(&[me], &[pd, cd]);
        return;
    }
    let (rc, w) = info(h);
    assert_eq!(rc, 0);
    assert_eq!(w[0] & 0xFFFF_FFFF, 1, "one member");
    assert_eq!(w[0] >> 32, 0, "a root");
    assert_eq!(w[2] & DOMAIN_INFO_F_SECURITY_BOUNDARY, DOMAIN_INFO_F_SECURITY_BOUNDARY, "the row's boundary bit");
    assert_eq!(w[2] >> 32, 7, "the partition");
    done(&[me], &[pd, cd]);
}

#[expect(non_snake_case, reason = "The assertion helper mirrors the ABI enum's CapType spelling")]
fn CapType_of(h: CapHandle) -> azos_abi::cap::CapType {
    azos_abi::cap::CapType::from_raw(h.kind()).unwrap()
}

/// **A handle does not outlive its Domain, and the Domain that takes its slot
/// is not the one it names.** A task with no such handle cannot describe the
/// Domain by guessing the word.
#[test]
fn a_handle_does_not_outlive_its_domain_or_name_the_next() {
    if !azos_limits::DOMAIN_CAP {
        return;
    }
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let child = child_in(cd);
    let h = crate::domain_cap::mint(me, child).unwrap();
    assert_eq!(info(h).0, 0);
    // The Domain ends.
    assert!(domain::leave(cd));
    assert_eq!(info(h).0, errno(Status::CapStale), "its Domain has ended");
    // Another Domain takes the slot: the old handle still names the old one.
    let next = domain::create().unwrap();
    assert_eq!(domain::index(next), domain::index(cd), "the slot is reused");
    assert_ne!(next, cd, "under another generation");
    assert_eq!(info(h).0, errno(Status::CapStale), "and the handle does not name it");
    // A sibling that was never given the handle.
    let other = task_in(SLOT_OTHER, next);
    assert_eq!(info(h).0, errno(Status::CapStale), "a task without the slot has nothing at the word");
    azos_sched::set_current_task_tid(me);
    // Closing a handle to a Domain that ended works like any close.
    assert_eq!(crate::handlers::sys_close_typed(u64::from(h.as_raw())), 0);
    assert_eq!(crate::handlers::sys_close_typed(u64::from(h.as_raw())), errno(Status::CapStale), "and once");
    done(&[me, other], &[pd, next]);
}

/// The sweep the scheduler runs before a domain slot wraps finds the handle by the key's slot.
#[test]
fn wrap_sweep_revokes_the_handle() {
    assert_eq!(azos_caps::cap::objref::DOMAIN, domain::LAYOUT, "one packing on both sides");
    if !azos_limits::DOMAIN_CAP {
        return;
    }
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let h = crate::domain_cap::mint(me, child_in(cd)).unwrap();
    assert_eq!(info(h).0, 0);
    assert_eq!(azos_caps::cap::objref::sweep_index(ty::DOMAIN, domain::index(cd) as u32), 1);
    assert_eq!(info(h).0, errno(Status::CapStale), "revoked while its Domain lives");
    done(&[me], &[pd, cd]);
}

/// **The rights are the authority:** a handle without `READ` cannot describe
/// the Domain, and closing a handle leaves the Domain alone.
#[test]
fn describing_a_domain_needs_read_and_closing_the_handle_leaves_it_running() {
    if !azos_limits::DOMAIN_CAP {
        return;
    }
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let write_only: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::WRITE, cd).unwrap();
    assert_eq!(info(write_only.raw()).0, errno(Status::CapPerms));
    let both = crate::domain_cap::mint(me, child_in(cd)).unwrap();
    assert_eq!(crate::handlers::sys_close_typed(u64::from(both.as_raw())), 0);
    assert_eq!(domain::live(cd), 1, "closing is not stopping");
    // An op the Domain kind's class 2 does not have.
    let mut out = SyscallOut::new();
    let other = op(azos_abi::cap::CapKind::Domain, CLASS_READ, 60);
    assert_eq!(
        sys_invoke(u64::from(write_only.raw().as_raw()), INVOKE_REGS | u64::from(other), 0, 0, 0, 0, &mut out),
        errno(Status::Unsupported)
    );
    done(&[me], &[pd, cd]);
}

/// **The out word the kernel writes is at the offset the ABI names, in a block
/// a caller can write:** the offset is the one `SpawnReq` asserts.
#[test]
fn the_out_word_is_at_the_offset_the_block_names() {
    let req = azos_abi::ushell::SpawnReq { domain_cap: 0xABCD, ..Default::default() };
    let bytes: [u8; core::mem::size_of::<azos_abi::ushell::SpawnReq>()] = unsafe { core::mem::transmute(req) };
    assert_eq!(&bytes[SPAWN_REQ_DOMAIN_CAP_OFFSET..SPAWN_REQ_DOMAIN_CAP_OFFSET + 4], &0xABCDu32.to_ne_bytes());
}

/// **`SYS_STOP` takes a Domain handle with `WRITE` and nothing else:** a
/// read-only handle is `CapPerms`, a word that is no handle of the caller's
/// is `CapStale`, a Domain that ended is `CapStale`, and the caller's own
/// Domain is `Invalid`. The same without DOMAIN_CAP: a supervisor can always
/// stop what it started.
#[test]
fn an_alert_needs_write_on_the_domain_handle() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let child = child_in(cd);
    let both = crate::domain_cap::mint(me, child).unwrap();
    assert_eq!(crate::domain_cap::resolve_alert(me, u64::from(both.as_raw())), Ok(cd), "the child's Domain");
    let read_only: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::READ, cd).unwrap();
    assert_eq!(
        crate::domain_cap::resolve_alert(me, u64::from(read_only.raw().as_raw())),
        Err(errno(Status::CapPerms)),
        "READ does not stop a Domain"
    );
    assert_eq!(crate::domain_cap::resolve_alert(me, u64::from(child)), Err(errno(Status::CapStale)), "a TID is no handle");
    assert_eq!(crate::domain_cap::resolve_alert(me, 1 << 33), Err(errno(Status::CapStale)), "not even 32 bits");
    let own: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::RW, pd).unwrap();
    assert_eq!(
        crate::domain_cap::resolve_alert(me, u64::from(own.raw().as_raw())),
        Err(errno(Status::Invalid)),
        "a task does not stop its own Domain"
    );
    assert!(domain::leave(cd));
    assert_eq!(crate::domain_cap::resolve_alert(me, u64::from(both.as_raw())), Err(errno(Status::CapStale)), "it ended");
    done(&[me], &[pd]);
}

/// `DOMAIN_CHILD_CAP` asked by the running task for `tid`.
#[cfg(feature = "personality-linux")]
fn ask_child_cap(tid: u32) -> i64 {
    let mut out = SyscallOut::new();
    sys_invoke(
        u64::from(azos_abi::invoke::DOMAIN_SELF.as_raw()),
        INVOKE_REGS | u64::from(DOMAIN_CHILD_CAP),
        u64::from(tid),
        0,
        0,
        0,
        &mut out,
    )
}

/// **A Linux task is given a handle to a child no spawn gave it one for (a
/// fork's child, an orphan it adopted), once, by the relationship:** a task
/// that is not its child, or is in its own Domain, is `NoTask`; the handle is
/// then like any other, and asking again is `Denied`, while it is held and
/// after it is closed. Canary `child-cap-remint-canary` mints again: red.
#[cfg(feature = "personality-linux")]
#[test]
fn a_linux_parent_is_given_its_childs_handle_once() {
    let _g = serial();
    let (pd, cd, xd) = (domain::create().unwrap(), domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    azos_sched::shim_set_linux(true);
    let (child, stranger) = (child_in(cd), child_in(xd));
    azos_sched::scheduler::shim_set_parent(child, me);
    assert_eq!(ask_child_cap(stranger), errno(Status::NoTask), "not a child");
    assert_eq!(ask_child_cap(me), errno(Status::NoTask), "not itself");
    assert_eq!(ask_child_cap(0x7fff_0000), errno(Status::NoTask), "no such task");
    let h = ask_child_cap(child);
    assert!(h > 0, "a handle: {h}");
    let h = CapHandle::from_raw(h as u32);
    assert_eq!(CapType_of(h), ty::DOMAIN);
    assert_eq!(crate::domain_cap::resolve_alert(me, u64::from(h.as_raw())), Ok(cd));
    assert_eq!(info(h).0, if azos_limits::DOMAIN_CAP { 0 } else { errno(Status::Unsupported) });
    assert_eq!(ask_child_cap(child), errno(Status::Denied), "a second handle while the first is held");
    assert_eq!(crate::domain_cap::close(h), 0);
    assert_eq!(ask_child_cap(child), errno(Status::Denied), "nor after it is closed");
    done(&[me], &[pd, cd, xd]);
}

/// **A native task is not given a handle by the relationship, even for its own
/// child:** the op is `Invalid` for it, as in a build without the
/// personality, before the task id is looked at. Canary
/// `child-cap-any-caller-canary` serves every caller: red.
#[cfg(feature = "personality-linux")]
#[test]
fn a_native_task_is_refused_a_childs_handle() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let child = child_in(cd);
    azos_sched::scheduler::shim_set_parent(child, me);
    assert_eq!(ask_child_cap(child), errno(Status::Invalid), "its own child");
    assert_eq!(ask_child_cap(0x7fff_0000), errno(Status::Invalid), "no task: the same word");
    done(&[me], &[pd, cd]);
}

/// **A grandparent that holds no handle for a grandchild is not given one:**
/// only the task's parent is, so a child's narrowing of its own children is
/// not undone from above. Canary `child-cap-ancestry-canary` serves any
/// ancestor: red.
#[cfg(feature = "personality-linux")]
#[test]
fn a_grandparent_without_a_handle_is_refused_one() {
    let _g = serial();
    let (gd, pd, cd) = (domain::create().unwrap(), domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, gd);
    azos_sched::shim_set_linux(true);
    let (parent, grandchild) = (child_in(pd), child_in(cd));
    azos_sched::scheduler::shim_set_parent(parent, me);
    azos_sched::scheduler::shim_set_parent(grandchild, parent);
    assert_eq!(ask_child_cap(grandchild), errno(Status::NoTask));
    assert!(ask_child_cap(parent) > 0, "its own child it is");
    done(&[me], &[gd, pd, cd]);
}

/// **A task that holds a `READ` watcher of its child's Domain, the spawn's
/// handle closed, is not given a `READ | WRITE` one:** the spawn's mint was
/// the relationship's one handle. Canary `spawn-mint-unclaimed-canary` leaves
/// the spawn's mint unmarked: red.
#[cfg(feature = "personality-linux")]
#[test]
fn a_read_watcher_is_refused_a_read_write_handle() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    azos_sched::shim_set_linux(true);
    let child = child_in(cd);
    azos_sched::scheduler::shim_set_parent(child, me);
    let spawned = crate::domain_cap::mint(me, child).unwrap();
    let watcher: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::READ, cd).unwrap();
    assert_eq!(crate::domain_cap::close(spawned), 0);
    assert_eq!(ask_child_cap(child), errno(Status::Denied));
    assert_eq!(
        crate::domain_cap::resolve_alert(me, u64::from(watcher.raw().as_raw())),
        Err(errno(Status::CapPerms)),
        "the watcher still cannot stop it"
    );
    done(&[me], &[pd, cd]);
}

/// **A native thread that registered a foreign entry (the ring-3 runtime
/// hosting a program) is given its child's handle, as a Linux task is.**
/// Canary `child-cap-linux-only-canary` asks the Linux tag alone: red.
#[cfg(all(feature = "personality-linux", feature = "personality-foreign"))]
#[test]
fn a_foreign_runtime_thread_is_given_its_childs_handle() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let child = child_in(cd);
    azos_sched::scheduler::shim_set_parent(child, me);
    assert_eq!(ask_child_cap(child), errno(Status::Invalid), "no entry registered");
    azos_sched::foreign::shim_set_entry(0x40_0000);
    assert!(ask_child_cap(child) > 0, "with one");
    done(&[me], &[pd, cd]);
}

/// **Without the Linux personality a Domain handle comes only from a spawn:**
/// `DOMAIN_CHILD_CAP` is not an op of the build (`Unsupported`), though the task
/// asking is the child's parent and looks like a Linux task. Canary
/// `domain-child-cap-canary` serves it anyway and the test goes red.
#[cfg(not(feature = "personality-linux"))]
#[test]
fn without_the_personality_a_domain_handle_comes_only_from_a_spawn() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    azos_sched::shim_set_linux(true);
    let child = child_in(cd);
    azos_sched::scheduler::shim_set_parent(child, me);
    let mut out = SyscallOut::new();
    let r = sys_invoke(
        u64::from(azos_abi::invoke::DOMAIN_SELF.as_raw()),
        INVOKE_REGS | u64::from(DOMAIN_CHILD_CAP),
        u64::from(child),
        0,
        0,
        0,
        &mut out,
    );
    assert_eq!(r, errno(Status::Unsupported));
    done(&[me], &[pd, cd]);
}

/// **`DOMAIN_NARROW` takes a handle with `WRITE` and only ever narrows:** the
/// child's creation limits and page limit change, a request above what is in
/// force is `Denied` and changes nothing, a bit that names nothing and a word
/// past 32 bits are `Invalid`, and a handle without `WRITE` is `CapPerms`.
/// Without DOMAIN_CAP the op is `Unsupported` on the handle a spawn still mints.
#[test]
fn a_parent_narrows_a_child_and_never_widens_it() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let child = child_in(cd);
    let narrow = |h: CapHandle, w: [u64; 3]| {
        let mut out = SyscallOut::new();
        sys_invoke(u64::from(h.as_raw()), INVOKE_REGS | u64::from(DOMAIN_NARROW), w[0], w[1], w[2], 0, &mut out)
    };
    let h = crate::domain_cap::mint(me, child).unwrap();
    if !azos_limits::DOMAIN_CAP {
        assert_eq!(narrow(h, [DOMAIN_NARROW_NO_PORTS, 0, 0]), errno(Status::Unsupported));
        assert!(domain::refusal(cd, domain::Create::Port).is_none(), "and nothing is narrowed");
        done(&[me], &[pd, cd]);
        return;
    }
    domain::set_limit(cd, 100);
    let read_only: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::READ, cd).unwrap();
    assert_eq!(narrow(read_only.raw(), [DOMAIN_NARROW_NO_PORTS, 0, 0]), errno(Status::CapPerms), "READ does not narrow");
    assert!(domain::refusal(cd, domain::Create::Port).is_none());

    assert_eq!(narrow(h, [DOMAIN_NARROW_NO_PORTS, 64, 40]), 0);
    assert!(domain::refusal(cd, domain::Create::Port).is_some(), "no ports");
    assert!(domain::refusal(cd, domain::Create::Endpoint).is_none());
    assert!(domain::refusal(cd, domain::Create::MemObj(65)).is_some());
    assert_eq!(domain::base(cd), 40);

    assert_eq!(narrow(h, [0, 128, 0]), errno(Status::Denied), "a ceiling above the one in force");
    assert_eq!(narrow(h, [DOMAIN_NARROW_NO_ENDPOINTS, 0, 41]), errno(Status::Denied), "a page limit above it");
    assert!(domain::refusal(cd, domain::Create::Endpoint).is_none(), "and nothing of that request took effect");
    assert_eq!(narrow(h, [4, 0, 0]), errno(Status::Invalid), "a bit that names nothing");
    assert_eq!(narrow(h, [0, 1 << 32, 0]), errno(Status::Invalid), "a word past 32 bits");
    assert_eq!(narrow(h, [DOMAIN_NARROW_NO_ENDPOINTS, 0, 0]), 0);
    assert!(domain::refusal(cd, domain::Create::Endpoint).is_some());

    assert!(domain::leave(cd));
    assert_eq!(narrow(h, [DOMAIN_NARROW_NO_PORTS, 0, 0]), errno(Status::CapStale), "the Domain ended");
    done(&[me], &[pd]);
}

// ── DOMAIN_WAIT on a child's handle, DOMAIN_SUP_GIVE_UP ─────────────────────
//
// The exit-notice table is the sched shim's, programmed per test with the key
// of the Domain each child ran in (the real table keeps it from the child's
// exit, `exit_note.rs`). No Kconfig option: every build that spawns waits, so
// the gate runs these with DOMAIN_CAP on and off.

fn exit_note(parent: u32, child: u32, code: i32, domain: Key) -> azos_sched::ShimExitNote {
    azos_sched::ShimExitNote { parent, child, code, domain }
}

/// `DOMAIN_WAIT` on the word `h`, not blocking: the answer and the reply word.
fn wait_on(h: u32) -> (i64, u64) {
    let mut out = SyscallOut::new();
    out.regs[0] = 0xEEEE;
    let rc = sys_invoke(u64::from(h), INVOKE_REGS | u64::from(DOMAIN_WAIT), 0, 0, 0, 0, &mut out);
    (rc, out.regs[0])
}

/// **A parent waits on one child by its handle:** the handle to B's Domain
/// reaps B, with B's note, also after B's Domain has ended, and leaves A's
/// notice; A's handle while A runs is `TimedOut`; B's handle once B is reaped is
/// `NotChild`. A task holding a handle to a child it is not the parent of
/// reaches no notice. The same without DOMAIN_CAP.
#[test]
fn a_parent_waits_on_one_child_by_its_handle() {
    let _g = serial();
    let (pd, ad, bd) = (domain::create().unwrap(), domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let (a, b) = (child_in(ad), child_in(bd));
    let (ha, hb) = (crate::domain_cap::mint(me, a).unwrap(), crate::domain_cap::mint(me, b).unwrap());
    assert!(domain::leave(bd), "B's Domain ends with B");
    azos_sched::shim_program_exit_notes(&[exit_note(me, a, 7, ad), exit_note(me, b, 3, bd)], &[]);
    azos_sched::shim_set_live_domains(&[]);
    assert_eq!(wait_on(hb.as_raw()), (i64::from(b), 3), "B, with B's note");
    assert_eq!(wait_on(hb.as_raw()).0, errno(Status::NotChild), "B is reaped");
    let (left, _) = azos_sched::shim_take_exit_table().unwrap();
    assert_eq!(left, vec![exit_note(me, a, 7, ad)], "A's notice stays");
    azos_sched::shim_program_exit_notes(&[], &[]);
    azos_sched::shim_set_live_domains(&[(me, ad)]);
    assert_eq!(wait_on(ha.as_raw()), (errno(Status::TimedOut), 0xEEEE), "A runs");
    // A stranger holding a handle to A's Domain is not A's parent.
    let xd = domain::create().unwrap();
    let stranger = task_in(SLOT_OTHER, xd);
    let theirs: Cap<DomainTarget> = azos_caps::cap_store::grant(stranger, CapPerms::READ, ad).unwrap();
    azos_sched::shim_program_exit_notes(&[exit_note(me, a, 7, ad)], &[]);
    assert_eq!(wait_on(theirs.raw().as_raw()).0, errno(Status::NotChild), "a holder that is not the parent");
    let (left, _) = azos_sched::shim_take_exit_table().unwrap();
    assert_eq!(left.len(), 1, "the parent's notice stays");
    done(&[me, stranger], &[pd, ad, xd]);
}

/// **A task id or a closed handle reaches no child:** B's id as the word, a
/// forged Domain word, a handle without `READ` and B's handle once closed are
/// refused (none is `TimedOut`, "poll again"), the other words of the wait must be
/// 0, and B's notice stays for the handle that names it.
#[test]
fn a_task_id_or_a_closed_handle_reaches_no_child() {
    let _g = serial();
    let (pd, bd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let b = child_in(bd);
    let hb = crate::domain_cap::mint(me, b).unwrap();
    azos_sched::shim_program_exit_notes(&[exit_note(me, b, 3, bd)], &[(me, b)]);
    azos_sched::shim_set_live_domains(&[]);
    let refused = |w: u32, what: &str| {
        let (rc, rep) = wait_on(w);
        assert!(rc < 0 && rc != errno(Status::TimedOut), "{what}: {rc}");
        assert_eq!(rep, 0xEEEE, "{what}: no note");
    };
    refused(b, "B's task id");
    refused(CapHandle::pack(ty::DOMAIN, 1, 900).as_raw(), "a forged Domain word");
    let write_only: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::WRITE, bd).unwrap();
    assert_eq!(wait_on(write_only.raw().as_raw()).0, errno(Status::CapPerms), "a wait needs READ");
    let mut out = SyscallOut::new();
    let rc = sys_invoke(u64::from(hb.as_raw()), INVOKE_REGS | u64::from(DOMAIN_WAIT), 0, u64::from(b), 0, 0, &mut out);
    assert_eq!(rc, errno(Status::Invalid), "a second word");
    let copy = hb;
    assert_eq!(crate::handlers::sys_close_typed(u64::from(hb.as_raw())), 0);
    assert_eq!(wait_on(copy.as_raw()).0, errno(Status::CapStale), "a closed handle");
    let (left, _) = azos_sched::shim_take_exit_table().unwrap();
    assert_eq!(left, vec![exit_note(me, b, 3, bd)], "B's notice stays");
    done(&[me], &[pd, bd]);
}

/// **A give-up names the dead child's Domain by its handle** (`WRITE`, valid
/// after the child ended): the supervisor's hook is reached with that
/// Domain's key; the child's task id, a forged word and a handle without
/// `WRITE` are refused and the hook is not reached.
#[test]
fn a_give_up_names_the_dead_childs_domain_by_its_handle() {
    let _g = serial();
    let (pd, bd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let b = child_in(bd);
    let hb = crate::domain_cap::mint(me, b).unwrap();
    let give_up = |w: u64| {
        *crate::ushell::GAVE_UP.lock().unwrap() = None;
        let mut out = SyscallOut::new();
        let rc = sys_invoke(
            u64::from(DOMAIN_SELF.as_raw()),
            INVOKE_REGS | u64::from(DOMAIN_SUP_GIVE_UP),
            w,
            0,
            0,
            0,
            &mut out,
        );
        (rc, crate::ushell::GAVE_UP.lock().unwrap().take())
    };
    assert_eq!(give_up(u64::from(b)).1, None, "B's task id");
    assert_eq!(give_up(u64::from(CapHandle::pack(ty::DOMAIN, 1, 900).as_raw())).1, None, "a forged word");
    let read_only: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::READ, bd).unwrap();
    assert_eq!(give_up(u64::from(read_only.raw().as_raw())), (errno(Status::CapPerms), None), "READ gives nothing up");
    assert!(domain::leave(bd), "B ended");
    assert_eq!(give_up(u64::from(hb.as_raw())), (crate::ushell::REACHED, Some((me, bd))), "B's Domain, by the handle");
    done(&[me], &[pd]);
}

/// **The Linux personality waits on a forked child that has already ended:**
/// `DOMAIN_CHILD_CAP` gives the parent a handle to the Domain the child ran
/// in while its notice waits, and the wait on that handle reaps it; a task
/// whose notice is another parent's is `NoTask`.
#[cfg(feature = "personality-linux")]
#[test]
fn an_ended_forked_child_is_waited_on_by_a_child_handle() {
    let _g = serial();
    let (pd, kd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    azos_sched::shim_set_linux(true);
    let (kid, other) = (0x7b4f_0001, 0x7b4f_0002);
    assert!(domain::leave(kd), "the child and its Domain are gone");
    azos_sched::shim_program_exit_notes(&[exit_note(me, kid, 9, kd), exit_note(99, other, 1, kd)], &[]);
    azos_sched::shim_set_live_domains(&[]);
    let ask = |tid: u32| {
        let mut out = SyscallOut::new();
        sys_invoke(u64::from(DOMAIN_SELF.as_raw()), INVOKE_REGS | u64::from(DOMAIN_CHILD_CAP), u64::from(tid), 0, 0, 0, &mut out)
    };
    assert_eq!(ask(other), errno(Status::NoTask), "another parent's child");
    let h = ask(kid);
    assert!(h > 0, "a handle for the ended child: {h}");
    assert_eq!(wait_on(h as u32), (i64::from(kid), 9));
    let _ = azos_sched::shim_take_exit_table();
    azos_sched::shim_set_linux(false);
    done(&[me], &[pd]);
}
