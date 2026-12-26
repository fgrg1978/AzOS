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
// (`a_foreign_runtime_thread_is_given_its_childs_handle`). `DOMAIN_TRIM`:
// `trim-needs-read-canary` (`trim_needs_write`), `trim-no-clamp-canary`
// (`trim_posts_and_clamps`), `trim-no-listener-ok-canary` (`trim_without_listener`),
// `trim-unused-word-canary` (`trim_refuses_bad_words`).
// Mutants: `spawn-lends-by-default`, `spawn-lends-any-row` (`child_lending_is_checked`).

use super::harness::{op_masked, serial, table_handle, UserHandle};
use crate::dispatch::SyscallOut;
use crate::invoke::sys_invoke;
use azos_abi::cap::{ty, CapHandle, CapPerms, HandleWord};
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
fn info(me: u32, h: CapHandle) -> (i64, [u64; 4]) {
    let mut out = SyscallOut::new();
    let rc = sys_invoke(h.user_word(me), INVOKE_REGS | u64::from(DOMAIN_INFO), 0, 0, 0, 0, &mut out);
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
    let h = crate::domain_cap::mint(me, child, CapPerms::RW).expect("every build mints a handle");
    assert_eq!(CapType_of(h), ty::DOMAIN, "class 2 of the Domain kind");
    // The slot is the caller's, with the rights over an object it created.
    let perms = azos_caps::cap_store::read_table(me, |t| t.peek_raw(h)).flatten().map(|(_, p, _)| p);
    assert_eq!(perms, Some(CapPerms::RW), "the parent acts on it and cannot lend it");
    if !azos_limits::DOMAIN_CAP {
        assert_eq!(info(me, h).0, errno(Status::Unsupported), "no describe without the option");
        done(&[me], &[pd, cd]);
        return;
    }
    let (rc, w) = info(me, h);
    assert_eq!(rc, 0);
    assert_eq!(w[0] & 0xFFFF_FFFF, 1, "one member");
    assert_eq!(w[0] >> 32, 0, "a root");
    assert_eq!(w[2] & DOMAIN_INFO_F_SECURITY_BOUNDARY, DOMAIN_INFO_F_SECURITY_BOUNDARY, "the row's boundary bit");
    assert_eq!(w[2] >> 32, 7, "the partition");
    done(&[me], &[pd, cd]);
}

/// **`DOMAIN_INFO` on `DOMAIN_SELF` answers the caller's own numbers**, in every build: not its parent's, and nothing of
/// what is above it. A handle word that is not the self handle is no way to them.
/// Mutants `own-info-of-parent`, `own-info-tells-above`.
#[test]
fn own_info_is_the_callers() {
    let _g = serial();
    let pd = domain::create().unwrap();
    let cd = domain::create_child(pd).unwrap();
    let me = task_in(SLOT_PARENT, cd);
    domain::set_limit(pd, 900);
    domain::set_limit(cd, 100);
    domain::set_security_boundary(cd, true);
    domain::set_partition(cd, 7);
    assert!(domain::begin_login(cd, 0x77, domain::LoginOrigin::Console));
    let own = || {
        let mut out = SyscallOut::new();
        let rc = sys_invoke(DOMAIN_SELF.to_wire(), INVOKE_REGS | u64::from(DOMAIN_INFO), 0, 0, 0, 0, &mut out);
        (rc, out.regs[..4].to_vec())
    };
    let (used, limit) = domain::used_limit(cd);
    assert_eq!(limit, 100);
    assert_eq!(own(), (0, vec![1, u64::from(used) | 100 << 32, 0, 0]));
    assert!(domain::charge(cd, 3).is_some());
    assert_eq!(own().1[1] as u32, used + 3, "a charge is seen at once");
    domain::discharge(cd, 3);
    let mut out = SyscallOut::new();
    assert_eq!(sys_invoke(DOMAIN_SELF.to_wire(), INVOKE_REGS | u64::from(DOMAIN_INFO), 1, 0, 0, 0, &mut out), errno(Status::Invalid), "it names no word");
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
    host_needs!(azos_limits::DOMAIN_CAP, "CONFIG_DOMAIN_CAP=y");
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let child = child_in(cd);
    let h = crate::domain_cap::mint(me, child, CapPerms::RW).unwrap();
    assert_eq!(info(me, h).0, 0);
    // The Domain ends.
    assert!(domain::leave(cd));
    assert_eq!(info(me, h).0, errno(Status::CapStale), "its Domain has ended");
    // Another Domain takes the slot: the old handle still names the old one.
    let next = domain::create().unwrap();
    assert_eq!(domain::index(next), domain::index(cd), "the slot is reused");
    assert_ne!(next, cd, "under another generation");
    assert_eq!(info(me, h).0, errno(Status::CapStale), "and the handle does not name it");
    // A sibling that was never given the handle.
    let other = task_in(SLOT_OTHER, next);
    assert_eq!(info(me, h).0, errno(Status::CapStale), "a task without the slot has nothing at the word");
    azos_sched::set_current_task_tid(me);
    // Closing a handle to a Domain that ended works like any close.
    assert_eq!(crate::handlers::sys_close_typed(h.user_word(me)), 0);
    assert_eq!(crate::handlers::sys_close_typed(h.user_word(me)), errno(Status::CapStale), "and once");
    done(&[me, other], &[pd, next]);
}

/// The sweep the scheduler runs before a domain slot wraps finds the handle by the key's slot.
#[test]
fn wrap_sweep_revokes_the_handle() {
    assert_eq!(azos_caps::cap::objref::DOMAIN, domain::LAYOUT, "one packing on both sides");
    host_needs!(azos_limits::DOMAIN_CAP, "CONFIG_DOMAIN_CAP=y");
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let h = crate::domain_cap::mint(me, child_in(cd), CapPerms::RW).unwrap();
    assert_eq!(info(me, h).0, 0);
    assert_eq!(azos_caps::cap::objref::sweep_index(ty::DOMAIN, domain::index(cd) as u32), 1);
    assert_eq!(info(me, h).0, errno(Status::CapStale), "revoked while its Domain lives");
    done(&[me], &[pd, cd]);
}

/// **The rights are the authority:** a handle without `READ` cannot describe
/// the Domain, and closing a handle leaves the Domain alone.
#[test]
fn describing_a_domain_needs_read_and_closing_the_handle_leaves_it_running() {
    host_needs!(azos_limits::DOMAIN_CAP, "CONFIG_DOMAIN_CAP=y");
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let write_only: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::WRITE, cd).unwrap();
    assert_eq!(info(me, write_only.raw()).0, errno(Status::CapPerms));
    let both = crate::domain_cap::mint(me, child_in(cd), CapPerms::RW).unwrap();
    assert_eq!(crate::handlers::sys_close_typed(both.user_word(me)), 0);
    assert_eq!(domain::live(cd), 1, "closing is not stopping");
    // An op the Domain kind's class 2 does not have.
    let mut out = SyscallOut::new();
    let other = op(azos_abi::cap::CapKind::Domain, CLASS_READ, 60);
    assert_eq!(
        sys_invoke(write_only.raw().user_word(me), INVOKE_REGS | u64::from(other), 0, 0, 0, 0, &mut out),
        errno(Status::Unsupported)
    );
    done(&[me], &[pd, cd]);
}

/// **The out word the kernel writes is at the offset the ABI names, in a block
/// a caller can write:** the offset is the one `SpawnReq` asserts.
#[test]
fn the_out_word_is_at_the_offset_the_block_names() {
    let req = azos_abi::ushell::SpawnReq { domain_cap: 0x1122_3344_5566_7788, ..Default::default() };
    let bytes = req.to_bytes();
    assert_eq!(&bytes[SPAWN_REQ_DOMAIN_CAP_OFFSET..SPAWN_REQ_DOMAIN_CAP_OFFSET + 8], &req.domain_cap.to_le_bytes());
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
    let both = crate::domain_cap::mint(me, child, CapPerms::RW).unwrap();
    assert_eq!(crate::domain_cap::resolve_alert(me, both.user_word(me)), Ok(cd), "the child's Domain");
    let read_only: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::READ, cd).unwrap();
    assert_eq!(
        crate::domain_cap::resolve_alert(me, read_only.raw().user_word(me)),
        Err(errno(Status::CapPerms)),
        "READ does not stop a Domain"
    );
    assert_eq!(crate::domain_cap::resolve_alert(me, u64::from(child)), Err(errno(Status::CapStale)), "a TID is no handle");
    assert_eq!(crate::domain_cap::resolve_alert(me, 1 << 33), Err(errno(Status::CapStale)), "not even 32 bits");
    let own: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::RW, pd).unwrap();
    assert_eq!(
        crate::domain_cap::resolve_alert(me, own.raw().user_word(me)),
        Err(errno(Status::Invalid)),
        "a task does not stop its own Domain"
    );
    assert!(domain::leave(cd));
    assert_eq!(crate::domain_cap::resolve_alert(me, both.user_word(me)), Err(errno(Status::CapStale)), "it ended");
    done(&[me], &[pd]);
}

/// `DOMAIN_CHILD_CAP` asked by the running task for `tid`.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn ask_child_cap(tid: u32) -> i64 {
    let mut out = SyscallOut::new();
    sys_invoke(
        azos_abi::invoke::DOMAIN_SELF.to_wire(),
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
    let h = table_handle(me, h as u64);
    assert_eq!(CapType_of(h), ty::DOMAIN);
    assert_eq!(crate::domain_cap::resolve_alert(me, h.user_word(me)), Ok(cd));
    assert_eq!(info(me, h).0, if azos_limits::DOMAIN_CAP { 0 } else { errno(Status::Unsupported) });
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
    let spawned = crate::domain_cap::mint(me, child, CapPerms::RW).unwrap();
    let watcher: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::READ, cd).unwrap();
    assert_eq!(crate::domain_cap::close(spawned), 0);
    assert_eq!(ask_child_cap(child), errno(Status::Denied));
    assert_eq!(
        crate::domain_cap::resolve_alert(me, watcher.raw().user_word(me)),
        Err(errno(Status::CapPerms)),
        "the watcher still cannot stop it"
    );
    done(&[me], &[pd, cd]);
}

/// **A native thread that registered a foreign entry (the ring-3 runtime
/// hosting a program) is given its child's handle, as a Linux task is**, also
/// in a build without the Linux personality: it is the one way to stop or wait
/// for the child it forked. Canary `child-cap-linux-only-canary` asks the Linux
/// tag alone: red. Mutant `child-cap-needs-linux`.
#[cfg(feature = "personality-foreign")]
#[test]
fn a_foreign_runtime_thread_is_given_its_childs_handle() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let child = child_in(cd);
    azos_sched::scheduler::shim_set_parent(child, me);
    assert_eq!(ask_child_cap(child), errno(Status::Invalid), "no entry registered");
    azos_sched::foreign::shim_set_entry(0x40_0000);
    let given = ask_child_cap(child);
    azos_sched::foreign::shim_set_entry(0);
    assert!(given > 0, "with one: {given}");
    done(&[me], &[pd, cd]);
}

/// **With neither personality option a Domain handle comes only from a spawn:**
/// `DOMAIN_CHILD_CAP` is not an op of the build (`Unsupported`), though the task
/// asking is the child's parent and looks like a Linux task. Canary
/// `domain-child-cap-canary` serves it anyway and the test goes red.
#[cfg(not(any(feature = "personality-linux", feature = "personality-foreign")))]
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
        azos_abi::invoke::DOMAIN_SELF.to_wire(),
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
        sys_invoke(h.user_word(me), INVOKE_REGS | u64::from(DOMAIN_NARROW), w[0], w[1], w[2], 0, &mut out)
    };
    let h = crate::domain_cap::mint(me, child, CapPerms::RW).unwrap();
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

/// **A spawn's page limit holds the child's own Domain, one way, before it runs** (`SpawnReq::page_limit`): with no handle
/// asked for and whatever Kconfig `DOMAIN_CAP` says. A limit above the one in force is `Denied` and changes nothing, a word
/// past 32 bits is `Invalid`, and a child in the spawner's own Domain is refused rather than narrowing the spawner.
/// Mutants `spawn-limit-skipped`, `spawn-limit-shared-domain`.
#[test]
fn a_spawn_holds_its_child_to_the_limit_it_asked() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let child = child_in(cd);
    let sibling = child_in(pd);
    domain::set_limit(pd, 200);
    domain::set_limit(cd, 100);
    let limit = |tid, pages| crate::domain_cap::limit_spawned(me, tid, pages);
    assert_eq!(limit(child, 101), Err(Status::Denied), "above the limit in force");
    assert_eq!(domain::base(cd), 100, "and nothing changed");
    assert_eq!(limit(child, 1 << 32), Err(Status::Invalid));
    assert_eq!(limit(child, 40), Ok(()));
    assert_eq!(domain::base(cd), 40);
    assert_eq!(limit(child, 41), Err(Status::Denied), "a limit only loses");
    assert_eq!(limit(sibling, 10), Err(Status::Invalid), "the spawner's own Domain");
    assert_eq!(domain::base(pd), 200);
    assert_eq!(limit(0x7fff_fff0, 10), Err(Status::NoTask));
    done(&[me, child, sibling], &[pd, cd]);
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
fn wait_on(h: azos_abi::cap::HandleWord) -> (i64, u64) {
    let mut out = SyscallOut::new();
    out.regs[0] = 0xEEEE;
    let rc = sys_invoke(h as u64, INVOKE_REGS | u64::from(DOMAIN_WAIT), 0, 0, 0, 0, &mut out);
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
    let (ha, hb) = (crate::domain_cap::mint(me, a, CapPerms::RW).unwrap(), crate::domain_cap::mint(me, b, CapPerms::RW).unwrap());
    assert!(domain::leave(bd), "B's Domain ends with B");
    azos_sched::shim_program_exit_notes(&[exit_note(me, a, 7, ad), exit_note(me, b, 3, bd)], &[]);
    azos_sched::shim_set_live_domains(&[]);
    assert_eq!(wait_on(hb.user_word(me) as usize), (i64::from(b), 3), "B, with B's note");
    assert_eq!(wait_on(hb.user_word(me) as usize).0, errno(Status::NotChild), "B is reaped");
    let (left, _) = azos_sched::shim_take_exit_table().unwrap();
    assert_eq!(left, vec![exit_note(me, a, 7, ad)], "A's notice stays");
    azos_sched::shim_program_exit_notes(&[], &[]);
    azos_sched::shim_set_live_domains(&[(me, ad)]);
    assert_eq!(wait_on(ha.user_word(me) as usize), (errno(Status::TimedOut), 0xEEEE), "A runs");
    // A stranger holding a handle to A's Domain is not A's parent.
    let xd = domain::create().unwrap();
    let stranger = task_in(SLOT_OTHER, xd);
    let theirs: Cap<DomainTarget> = azos_caps::cap_store::grant(stranger, CapPerms::READ, ad).unwrap();
    azos_sched::shim_program_exit_notes(&[exit_note(me, a, 7, ad)], &[]);
    assert_eq!(wait_on(theirs.raw().user_word(stranger) as usize).0, errno(Status::NotChild), "a holder that is not the parent");
    let (left, _) = azos_sched::shim_take_exit_table().unwrap();
    assert_eq!(left.len(), 1, "the parent's notice stays");
    done(&[me, stranger], &[pd, ad, xd]);
}

/// **A wait for a subtree takes the child's note once all beneath it ended**, also what outlived the child. Until then the note stays;
/// one who is not the parent is told so at once.
#[test]
fn wait_takes_the_subtree() {
    let _g = serial();
    let wait = |h: u64, flags| {
        let mut out = SyscallOut::new();
        let rc = sys_invoke(h, INVOKE_REGS | u64::from(DOMAIN_WAIT), 0, flags, 0, 0, &mut out);
        (rc, out.regs[0])
    };
    let (pd, bd, xd) = (domain::create().unwrap(), domain::create().unwrap(), domain::create().unwrap());
    let kid = domain::create_child(bd).unwrap();
    let me = task_in(SLOT_PARENT, pd);
    let b = child_in(bd);
    let hb = crate::domain_cap::mint(me, b, CapPerms::RW).unwrap().user_word(me);
    assert!(domain::leave(bd));
    azos_sched::shim_program_exit_notes(&[exit_note(me, b, 3, bd)], &[]);
    azos_sched::shim_set_live_domains(&[]);
    assert_eq!(wait(hb, 2).0, errno(Status::Invalid), "a flag that is none");
    assert_eq!(wait(hb, WAIT_SUBTREE).0, errno(Status::TimedOut), "what it started runs");
    assert_eq!(azos_sched::shim_take_exit_table().unwrap().0.len(), 1, "the note stays");

    azos_sched::shim_program_exit_notes(&[exit_note(me, b, 3, bd)], &[]);
    let stranger = task_in(SLOT_OTHER, xd);
    let theirs: Cap<DomainTarget> = azos_caps::cap_store::grant(stranger, CapPerms::READ, bd).unwrap();
    assert_eq!(wait(theirs.raw().user_word(stranger), WAIT_SUBTREE).0, errno(Status::NotChild));
    azos_sched::set_current_task_tid(me);
    assert!(domain::leave(kid));
    assert_eq!(wait(hb, WAIT_SUBTREE), (i64::from(b), 3));
    assert_eq!(wait(hb, WAIT_SUBTREE).0, errno(Status::NotChild), "reaped");
    done(&[me, stranger], &[pd, xd]);
}

/// The place of a child that ended starts its generations over while its parent sleeps in a wait for all beneath it. The kernel keeps
/// nothing of the old Domain then: the wait says the handle is gone, not that all ended, and the note stays.
///
/// **Canary (mutant `subtree-wait-past-the-wrap`).** It takes the note with a grandchild running.
#[test]
fn subtree_wait_past_the_wrap() {
    static ENDED: AtomicU32 = AtomicU32::new(0);
    static NEXT: AtomicU32 = AtomicU32::new(0);
    fn wrap() {
        let slot = domain::index(ENDED.load(Ordering::SeqCst));
        assert!(domain::seed_gen(slot, domain::LAYOUT.gen_max()));
        let next = domain::create().unwrap();
        assert_eq!((domain::index(next), domain::LAYOUT.gen(next)), (slot, 1), "its place starts over");
        NEXT.store(next, Ordering::SeqCst);
    }
    let _g = serial();
    domain::set_sweep_hook(|slot| {
        azos_caps::cap::objref::sweep_index(ty::DOMAIN, slot);
    });
    let (pd, bd) = (domain::create().unwrap(), domain::create().unwrap());
    let kid = domain::create_child(bd).unwrap();
    let me = task_in(SLOT_PARENT, pd);
    let b = child_in(bd);
    let hb = crate::domain_cap::mint(me, b, CapPerms::RW).unwrap().user_word(me);
    assert!(domain::leave(bd));
    azos_sched::shim_program_exit_notes(&[exit_note(me, b, 3, bd)], &[]);
    azos_sched::shim_set_live_domains(&[]);
    ENDED.store(bd, Ordering::SeqCst);
    *crate::ushell::ASLEEP.lock().unwrap() = Some(wrap);
    let mut out = SyscallOut::new();
    let rc = sys_invoke(hb, INVOKE_REGS | u64::from(DOMAIN_WAIT), WAIT_FOREVER, WAIT_SUBTREE, 0, 0, &mut out);
    let next = NEXT.load(Ordering::SeqCst);
    assert_ne!(next, 0, "it slept");
    assert_eq!(domain::live(kid), 1);
    assert_eq!(rc, errno(Status::CapStale));
    assert_eq!(azos_sched::shim_take_exit_table().unwrap().0.len(), 1, "the note stays");
    done(&[me], &[pd, kid, next]);
}

/// **A ring reaps the child its owner's handle names, once:** nothing while it
/// runs, then its note; `NotChild` when it is reaped or the owner is not its
/// parent; and a handle with no `WAIT` class or gone from the table reaches no
/// notice.
#[test]
fn ring_reaps_child_by_handle() {
    let look = crate::ioring_ops::KERNEL_IORING_OPS.child_note;
    let _g = serial();
    let (pd, ad, xd) = (domain::create().unwrap(), domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let a = child_in(ad);
    let ha = crate::domain_cap::mint(me, a, CapPerms::RW).unwrap().user_word(me);
    let refused = |e| Some(Err(errno(e) as i32));
    azos_sched::shim_program_exit_notes(&[], &[]);
    azos_sched::shim_set_live_domains(&[(me, ad)]);
    assert_eq!(look(me, ha), None, "it runs");

    azos_sched::shim_program_exit_notes(&[exit_note(me, a, 7, ad)], &[]);
    let blind = op_masked(me, ha, ((1 << CLASS_PER_KIND) - 1) & !(1 << CLASS_WAIT));
    assert_eq!(look(me, blind), refused(Status::CapPerms));
    let stranger = task_in(SLOT_OTHER, xd);
    let theirs: Cap<DomainTarget> = azos_caps::cap_store::grant(stranger, CapPerms::READ, ad).unwrap();
    assert_eq!(look(stranger, theirs.raw().user_word(stranger)), refused(Status::NotChild));
    assert_eq!(look(me, ha), Some(Ok(7)));
    assert_eq!(look(me, ha), refused(Status::NotChild), "reaped");

    azos_sched::shim_program_exit_notes(&[exit_note(me, a, 7, ad)], &[]);
    azos_caps::cap_store::with_table(me, |t| t.delete_raw(table_handle(me, ha)));
    assert_eq!(look(me, ha), refused(Status::CapStale));
    assert_eq!(azos_sched::shim_take_exit_table().unwrap().0.len(), 1, "the notice stays");
    done(&[me, stranger], &[pd, ad, xd]);
}

/// **The authority to wait is op class `WAIT`:** a parent's handle whose mask
/// leaves the class out does not reap the child although it carries `READ`, the
/// notice stays, and a handle with that class alone reaps it. The handle a spawn
/// gives has no mask, so it waits.
#[test]
fn wait_needs_wait_class() {
    let _g = serial();
    let (pd, bd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let b = child_in(bd);
    let hb = crate::domain_cap::mint(me, b, CapPerms::RW).unwrap().user_word(me);
    azos_sched::shim_program_exit_notes(&[exit_note(me, b, 3, bd)], &[]);
    azos_sched::shim_set_live_domains(&[]);
    let shared = (1u64 << CLASS_PER_KIND) - 1;
    let blind = op_masked(me, hb, shared & !(1 << CLASS_WAIT));
    assert_eq!(wait_on(blind as usize), (errno(Status::CapPerms), 0xEEEE), "every shared class but WAIT");
    assert_eq!(wait_on(op_masked(me, hb, 1 << CLASS_WAIT) as usize), (i64::from(b), 3), "WAIT alone");
    done(&[me], &[pd, bd]);
}

/// **A parent lends its child's handle without the wait:** the derived copy has the
/// rights asked and every class but `WAIT`, cannot be waited on, cannot be copied
/// again, and closing it leaves the parent's, which still reaps.
///
/// Nothing widens it: a right the source lacks and a class of the kind's own are
/// `CapPerms`; a bit past the classes and a badge are `Invalid`.
#[test]
fn lent_handle_without_wait() {
    use crate::caps::sys_cap_derive;
    let _g = serial();
    let (pd, bd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let b = child_in(bd);
    let hb = crate::domain_cap::mint(me, b, CapPerms::RW_DELEGATE).unwrap().user_word(me);
    azos_sched::shim_program_exit_notes(&[exit_note(me, b, 3, bd)], &[]);
    azos_sched::shim_set_live_domains(&[]);
    let read = u64::from(CapPerms::READ.bits());
    let blind = ((1u64 << CLASS_PER_KIND) - 1) & !(1 << CLASS_WAIT);

    let copy = sys_cap_derive(hb, read, 0, 0, blind);
    assert!(copy > 0, "{copy}");
    let copy = copy as u64;
    let perms = azos_caps::cap_store::read_table(me, |t| t.peek_raw(table_handle(me, copy))).flatten().map(|(_, p, _)| p);
    assert_eq!(perms, Some(CapPerms::READ));
    assert_eq!(wait_on(copy as usize), (errno(Status::CapPerms), 0xEEEE), "no WAIT");
    assert_eq!(sys_cap_derive(copy, read, 0, 0, 0), errno(Status::CapPerms), "no DUP");

    assert_eq!(sys_cap_derive(hb, u64::from(CapPerms::EXEC.bits()), 0, 0, 0), errno(Status::CapPerms));
    for class in CLASS_PER_KIND..CLASSES {
        assert_eq!(sys_cap_derive(hb, read, 0, 0, 1 << class), errno(Status::CapPerms), "class {class}");
    }
    assert_eq!(sys_cap_derive(hb, read, 0, 0, 1 << CLASSES), errno(Status::Invalid));
    assert_eq!(sys_cap_derive(hb, read, 7, 0, 0), errno(Status::Invalid), "a Domain has no badge");

    assert_eq!(crate::handlers::sys_close_typed(copy), 0);
    assert_eq!(wait_on(hb as usize), (i64::from(b), 3), "the parent's handle is whole");
    done(&[me], &[pd, bd]);
}

/// **What a Domain's memory is made of**: on its own handle in every build and on a child's with `READ`. The words nobody
/// counts read "not told" and never 0, a short block is filled as far as it goes, and a block with no room is refused.
/// Mutant `domain-memory-tells-zero`.
#[test]
fn memory_words_not_told() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    domain::set_limit(pd, 1 << 20);
    let most = u64::from(domain::borrowed_limit(pd).1) * 4096;
    assert!(most != 0, "a row with a limit has a ceiling");
    assert!(domain::borrow(pd, 3) && domain::borrow(cd, 5));
    let ask = |h: u64, len: usize| {
        let mut block = [7u64; DOMAIN_MEMORY_BYTES / 8 + 1];
        let mut out = SyscallOut::new();
        let rc = sys_invoke(h, INVOKE_REGS | u64::from(DOMAIN_MEMORY), block.as_mut_ptr() as u64, len as u64, 0, 0, &mut out);
        (rc, block)
    };
    let (rc, w) = ask(DOMAIN_SELF.to_wire(), usize::MAX);
    assert_eq!((rc, w[DOMAIN_MEMORY_BYTES / 8]), (DOMAIN_MEMORY_BYTES as i64, 7), "nothing past the block");
    assert_eq!(w[0], 1 << MEMORY_COMMITTED | 1 << MEMORY_RESIDENT | 1 << MEMORY_KERNEL | 1 << MEMORY_BORROWED);
    let word = |i: usize| (w[1 + 2 * i], w[2 + 2 * i]);
    assert_eq!(word(MEMORY_PINNED), (u64::MAX, u64::MAX));
    assert_eq!(word(MEMORY_BORROWED), (3 * 4096, most));
    assert_eq!(word(MEMORY_KERNEL).0, domain::kmem_used_limit(pd, domain::KmemClass::CapTable).0);
    let (rc, w) = ask(DOMAIN_SELF.to_wire(), 8);
    assert_eq!((rc, w[1]), (8, 7), "the mask alone");
    let four = 8 + 16 * MEMORY_BORROWED;
    let (rc, w) = ask(DOMAIN_SELF.to_wire(), four);
    assert_eq!((rc, w[1 + 2 * MEMORY_KERNEL], w[four / 8]), (four as i64, word(MEMORY_KERNEL).0, 7), "a program that names four words");
    assert_eq!(ask(DOMAIN_SELF.to_wire(), 7).0, errno(Status::Invalid));
    if azos_limits::DOMAIN_CAP {
        let h = crate::domain_cap::mint(me, child_in(cd), CapPerms::READ).unwrap().user_word(me);
        assert_eq!(ask(h, DOMAIN_MEMORY_BYTES).1[1 + 2 * MEMORY_BORROWED], 5 * 4096, "the child's");
    }
    domain::borrow_end(pd, 3);
    domain::borrow_end(cd, 5);
    done(&[me], &[pd, cd]);
}

/// **A page nobody touched is promised, not resident.** Mutant `resident-counts-untouched`.
#[test]
fn memory_tells_untouched_pages() {
    let _g = serial();
    let pd = domain::create().unwrap();
    let me = task_in(SLOT_PARENT, pd);
    domain::set_limit(pd, 100);
    assert!(domain::charge(pd, 10).is_some());
    // Another task of the Domain owns the space: this one's block stays a host address.
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_user_pt(0);
    let space = azos_sched::shim_space(pt);
    azos_sched::shim_set_other_task(child_in(pd), pt, 0);
    let (base, page) = (0x40_0000, azos_arch::mmu::PAGE_SIZE);
    azos_mm::pager::reserve(space, base, base + 4 * page, true).unwrap();
    let ask = || {
        let mut block = [0u64; DOMAIN_MEMORY_BYTES / 8];
        let mut out = SyscallOut::new();
        let rc = sys_invoke(DOMAIN_SELF.to_wire(), INVOKE_REGS | u64::from(DOMAIN_MEMORY), block.as_mut_ptr() as u64, DOMAIN_MEMORY_BYTES as u64, 0, 0, &mut out);
        assert_eq!(rc, DOMAIN_MEMORY_BYTES as i64);
        let word = |i: usize| (block[1 + 2 * i], block[2 + 2 * i]);
        (word(MEMORY_COMMITTED), word(MEMORY_RESIDENT))
    };
    assert_eq!(ask(), ((10 * 4096, 100 * 4096), (6 * 4096, 0)));
    assert!(azos_mm::vmm::handle_demand_fault(space, base).is_ok());
    let left = 4 - azos_mm::pager::space_pages(space).1 as u64;
    assert_eq!(ask(), ((10 * 4096, 100 * 4096), ((10 - left) * 4096, 0)), "a touch charges nothing");
    azos_sched::shim_forget_space(pt);
    done(&[me], &[pd]);
}

/// `DOMAIN_LABEL` on the word `h`: the return and the label.
fn label_on(h: u64) -> (i64, u64) {
    let mut out = SyscallOut::new();
    let rc = sys_invoke(h, INVOKE_REGS | u64::from(DOMAIN_LABEL), 0, 0, 0, 0, &mut out);
    (rc, out.regs[0])
}

/// **A parent learns its child's label at any time:** alive, ended, and ended with another Domain in the slot, until it
/// closes the handle. It is the number the child reads for itself. It needs `READ`, and names nothing as a handle.
///
/// Mutants: `domain-label-live-only`, `domain-label-by-slot`.
#[test]
fn label_outlives_the_child() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let h = crate::domain_cap::mint(me, child_in(cd), CapPerms::READ).unwrap().user_word(me);
    let (rc, label) = label_on(h);
    assert_eq!(rc, 0);
    assert_eq!(label_on(DOMAIN_SELF.to_wire()), (0, domain::launch_id(pd)));
    assert_ne!(label, domain::launch_id(pd));

    assert!(domain::leave(cd));
    assert_eq!(label_on(h), (0, label), "ended");
    let next = domain::create().unwrap();
    assert_eq!(domain::index(next), domain::index(cd));
    assert_eq!(label_on(h), (0, label), "its slot is another's");
    let child = task_in(SLOT_OTHER, next);
    assert_eq!(label_on(DOMAIN_SELF.to_wire()), (0, domain::launch_id(next)));
    assert_ne!(domain::launch_id(next), label);
    azos_sched::set_current_task_tid(me);

    let write_only: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::WRITE, cd).unwrap();
    assert_eq!(label_on(write_only.raw().user_word(me)).0, errno(Status::CapPerms));
    assert!(label_on(label).0 < 0, "a label is no handle");
    assert_eq!(crate::handlers::sys_close_typed(h), 0);
    assert_eq!(label_on(h).0, errno(Status::CapStale));
    done(&[me, child], &[pd, next]);
}

/// **A spawn lends its child's handle only when asked, and only a child its row answers for:** one of the
/// caller's own row, or one whose launch row says `transfer`. A task with no row answers for none.
#[test]
fn child_lending_is_checked() {
    use crate::domain_cap::handed;
    use crate::exec_grant::launch_lends;
    let _g = serial();
    let pd = domain::create().unwrap();
    let me = task_in(SLOT_PARENT, pd);
    let grant = |target: &str, rights| azos_ipc::launch_cap::launch_grant_cap(me, target, rights).map(|c| c.raw().user_word(me));
    let plain = grant("XLEND01.ELF", CapPerms::EXEC).unwrap();
    let lending = grant("XLEND02.ELF", CapPerms::EXEC.union(CapPerms::DELEGATE)).unwrap();
    assert_eq!(grant("XLEND01.ELF", CapPerms::EXEC.union(CapPerms::WRITE)), None);
    let port: Cap<azos_caps::cap::targets::Port> = azos_caps::cap_store::grant(me, CapPerms::ALL, 0).unwrap();
    let ask = |lend, own, child, launch| handed(lend, own, child, || launch_lends(me, launch));
    assert_eq!(ask(false, Some(1), Some(1), lending), Ok(CapPerms::RW), "not asked");
    assert_eq!(ask(true, Some(1), Some(1), plain), Ok(CapPerms::RW_DELEGATE), "its own row");
    assert_eq!(ask(true, Some(1), Some(2), lending), Ok(CapPerms::RW_DELEGATE), "the row says transfer");
    assert_eq!(ask(true, Some(1), Some(2), plain), Err(Status::Denied));
    assert_eq!(ask(true, None, None, plain), Err(Status::Denied), "no row is not the same row");
    assert_eq!(ask(true, Some(1), Some(2), port.raw().user_word(me)), Err(Status::Denied), "no launch grant");
    assert_eq!(ask(true, Some(1), Some(2), 0), Err(Status::Denied));
    done(&[me], &[pd]);
}

/// The kernel's side of abitest's `lent_wait`: a parent `me` whose launch grant `launch` is on an image of another row.
struct LentWait {
    me: u32,
    launch: u64,
    child: Key,
    failed: Vec<String>,
    checks: usize,
}

impl LentWait {
    fn copy(&self, held: HandleWord, classes: u16) -> Result<HandleWord, isize> {
        let rc = crate::caps::sys_cap_derive(held as u64, u64::from(CapPerms::READ.bits()), 0, 0, u64::from(classes));
        if rc > 0 { Ok(rc as HandleWord) } else { Err(rc as isize) }
    }
}

impl crate::lent_wait::Env for LentWait {
    fn spawn(&mut self, code: i32, lend: bool) -> Result<(isize, HandleWord), isize> {
        self.child = domain::create().unwrap();
        let child = child_in(self.child);
        let rights = crate::domain_cap::handed(lend, Some(1), Some(2), || crate::exec_grant::launch_lends(self.me, self.launch))
            .map_err(|e| errno(e) as isize)?;
        let held = crate::domain_cap::mint(self.me, child, rights).expect("a free slot").user_word(self.me);
        azos_sched::shim_program_exit_notes(&[exit_note(self.me, child, code, self.child)], &[]);
        azos_sched::shim_set_live_domains(&[]);
        Ok((child as isize, held as HandleWord))
    }
    fn masked(&mut self, held: HandleWord, classes: u16) -> Result<HandleWord, isize> {
        self.copy(held, classes)
    }
    fn read_only(&mut self, held: HandleWord) -> Result<HandleWord, isize> {
        self.copy(held, 0)
    }
    fn label(&mut self, held: HandleWord) -> Result<u64, isize> {
        let (rc, label) = label_on(held as u64);
        if rc == 0 { Ok(label) } else { Err(rc as isize) }
    }
    fn own_label(&mut self) -> Result<u64, isize> {
        self.label(DOMAIN_SELF.to_word())
    }
    fn wait(&mut self, held: HandleWord) -> (isize, i32) {
        let (rc, note) = wait_on(held);
        (rc as isize, note as u32 as i32)
    }
    fn reap(&mut self, held: HandleWord) -> (isize, i32) {
        let end = self.wait(held);
        assert!(domain::leave(self.child));
        end
    }
    fn stop(&mut self, held: HandleWord) -> isize {
        let reason = u64::from(azos_abi::ushell::StopReason::TEST.word());
        crate::domain_cap::sys_stop([held as u64, azos_abi::ushell::KILL_FORCE, reason, 0, 0], &mut crate::dispatch::SyscallOut::new()) as isize
    }
    fn close(&mut self, held: HandleWord) {
        assert_eq!(crate::handlers::sys_close_typed(held as u64), 0);
    }
    fn report(&mut self, name: &[u8], ok: bool, rc: isize) {
        self.checks += 1;
        if !ok {
            self.failed.push(format!("{} rc={rc}", String::from_utf8_lossy(name)));
        }
    }
}

/// **abitest's own check of a lent child handle passes over the handlers it reaches in ring 3:** the program asks for a
/// handle it may lend, by a launch row that lends, and looks at the handle only while it holds it.
///
/// Mutants: `abitest-child-not-lent`, `abitest-label-after-close`.
#[test]
fn lent_wait_check_holds() {
    let _g = serial();
    let pd = domain::create().unwrap();
    let me = task_in(SLOT_PARENT, pd);
    let launch = azos_ipc::launch_cap::launch_grant_cap(me, "XLEND03.ELF", CapPerms::EXEC.union(CapPerms::DELEGATE)).unwrap();
    let mut env = LentWait { me, launch: launch.raw().user_word(me), child: domain::NONE, failed: Vec::new(), checks: 0 };
    crate::lent_wait::run(&mut env);
    let (failed, checks) = (env.failed, env.checks);
    done(&[me], &[pd]);
    assert!(failed.is_empty(), "{failed:?}");
    assert_eq!(checks, 7, "a check is not reached");
}

/// **A launch grant that may lend a child stays with its holder:** a message can neither move nor copy it, so nobody
/// else starts the image by it. A port with every right is the control.
///
/// Mutant: `launch-grant-sendable`.
#[test]
fn lending_grant_is_not_sent() {
    use azos_caps::cap::{targets, CapError};
    use azos_caps::cap_store::{move_caps, CapXfer};
    let _g = serial();
    let (pd, od) = (domain::create().unwrap(), domain::create().unwrap());
    let other = task_in(SLOT_OTHER, od);
    let me = task_in(SLOT_PARENT, pd);
    let grant = azos_ipc::launch_cap::launch_grant_cap(me, "XLEND02.ELF", CapPerms::EXEC.union(CapPerms::DELEGATE)).unwrap();
    let port: Cap<targets::Port> = azos_caps::cap_store::grant(me, CapPerms::ALL, 0).unwrap();
    let send = |h: CapHandle, dup: bool| move_caps(me, other, &[CapXfer::new(h, dup)], true, &mut [azos_abi::cap::CAP_NULL]);
    for dup in [false, true] {
        assert_eq!(send(grant.raw(), dup), Err(CapError::MissingPerms), "dup {dup}");
    }
    assert!(crate::exec_grant::launch_grant(me, grant.raw().user_word(me)).is_ok(), "the holder keeps it");
    assert_eq!(send(port.raw(), true), Ok(1));
    done(&[me, other], &[pd, od]);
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
    let hb = crate::domain_cap::mint(me, b, CapPerms::RW).unwrap();
    azos_sched::shim_program_exit_notes(&[exit_note(me, b, 3, bd)], &[(me, b)]);
    azos_sched::shim_set_live_domains(&[]);
    let refused = |w: azos_abi::cap::HandleWord, what: &str| {
        let (rc, rep) = wait_on(w);
        assert!(rc < 0 && rc != errno(Status::TimedOut), "{what}: {rc}");
        assert_eq!(rep, 0xEEEE, "{what}: no note");
    };
    refused(b as azos_abi::cap::HandleWord, "B's task id");
    refused(CapHandle::pack_checked(ty::DOMAIN, 1, 900).expect("handle fields fit").to_word(), "a forged Domain word");
    let write_only: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::WRITE, bd).unwrap();
    assert_eq!(wait_on(write_only.raw().user_word(me) as usize).0, errno(Status::CapPerms), "a wait needs READ");
    let mut out = SyscallOut::new();
    let rc = sys_invoke(hb.user_word(me), INVOKE_REGS | u64::from(DOMAIN_WAIT), 0, u64::from(b), 0, 0, &mut out);
    assert_eq!(rc, errno(Status::Invalid), "a second word");
    let copy = hb;
    assert_eq!(crate::handlers::sys_close_typed(hb.user_word(me)), 0);
    assert_eq!(wait_on(copy.user_word(me) as usize).0, errno(Status::CapStale), "a closed handle");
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
    let hb = crate::domain_cap::mint(me, b, CapPerms::RW).unwrap();
    let give_up = |w: u64| {
        *crate::ushell::GAVE_UP.lock().unwrap() = None;
        let mut out = SyscallOut::new();
        let rc = sys_invoke(
            DOMAIN_SELF.to_wire(),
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
    assert_eq!(give_up(CapHandle::pack_checked(ty::DOMAIN, 1, 900).expect("handle fields fit").to_wire()).1, None, "a forged word");
    let read_only: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::READ, bd).unwrap();
    assert_eq!(give_up(read_only.raw().user_word(me)), (errno(Status::CapPerms), None), "READ gives nothing up");
    assert!(domain::leave(bd), "B ended");
    assert_eq!(give_up(hb.user_word(me)), (crate::ushell::REACHED, Some((me, bd))), "B's Domain, by the handle");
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
        sys_invoke(DOMAIN_SELF.to_wire(), INVOKE_REGS | u64::from(DOMAIN_CHILD_CAP), u64::from(tid), 0, 0, 0, &mut out)
    };
    assert_eq!(ask(other), errno(Status::NoTask), "another parent's child");
    let h = ask(kid);
    assert!(h > 0, "a handle for the ended child: {h}");
    assert_eq!(wait_on(h as azos_abi::cap::HandleWord), (i64::from(kid), 9));
    let _ = azos_sched::shim_take_exit_table();
    azos_sched::shim_set_linux(false);
    done(&[me], &[pd]);
}

/// **A spawn whose handle cannot be minted (the caller's table is full) gives the claim back:**
/// the relationship's one handle is still to be minted. Canary `spawn-mint-claim-kept-canary`
/// keeps the claim after the refusal: red.
#[test]
fn refused_mint_leaves_domain_claimable() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let child = child_in(cd);
    while azos_caps::cap_store::grant::<azos_caps::cap::targets::Port>(me, CapPerms::READ, 0).is_some() {}
    assert!(crate::domain_cap::mint(me, child, CapPerms::RW).is_none(), "the table is full");
    assert!(domain::claim_handle(cd), "the refused mint left the Domain claimed");
    done(&[me], &[pd, cd]);
}

// ── DOMAIN_TRIM ─────────────────────────────────────────────────────────────

/// `DOMAIN_TRIM` on `h` asking for `pages` and `wait_ms`, `w2` and `w3` as given.
fn trim(me: u32, h: CapHandle, pages: u64, wait_ms: u64, w2: u64, w3: u64) -> i64 {
    let mut out = SyscallOut::new();
    sys_invoke(h.user_word(me), INVOKE_REGS | u64::from(DOMAIN_TRIM), pages, wait_ms, w2, w3, &mut out)
}

/// A Domain `vd` with one task that listens on a Port it bound for its own pressure under `key`.
fn listener(vd: Key, key: u64) -> (u32, u32) {
    let vic = task_in(SLOT_OTHER, vd);
    let r = azos_ipc::port::port_create_ref(vic as usize).expect("a port");
    let epoch = azos_ipc::port::port_live_epoch(r).unwrap();
    assert!(domain::set_pressure_port(vd, domain::PressureBind { port: r, epoch, key }));
    (vic, r)
}

fn trim_records(vd: Key) -> Vec<(u8, [u64; 3])> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == azos_decision::Rule::TrimRequest as u8 && r.subject == vd {
            v.push((r.verdict, r.n));
        }
    });
    v
}

/// **A request on a handle with `WRITE` posts one `PORT_EVENT_TRIM` on the Port the Domain bound for its
/// pressure, with the key it bound, and records it.** The pages are held to what the Domain has charged
/// (at least 1); a holder that asks for more gets the Domain's own figure.
///
/// **Canary.** `trim-no-clamp-canary`: the pages asked for go through.
#[test]
fn trim_posts_and_clamps() {
    let _g = serial();
    let (pd, vd) = (domain::create().unwrap(), domain::create().unwrap());
    let (vic, r) = listener(vd, 0x77);
    let me = task_in(SLOT_PARENT, pd);
    let h = azos_caps::cap_store::grant::<DomainTarget>(me, CapPerms::WRITE, vd).unwrap().raw();
    if !azos_limits::DOMAIN_CAP {
        assert_eq!(trim(me, h, 10, 2000, 0, 0), errno(Status::Unsupported));
        done(&[me, vic], &[pd, vd]);
        return;
    }
    domain::set_limit(vd, 100);
    domain::charge(vd, 30).expect("charged");
    let before = trim_records(vd).len();
    assert_eq!(trim(me, h, 10, 2000, 0, 0), 0);
    let e = azos_ipc::port::port_poll_ref(r).expect("one event");
    assert_eq!((e.source_type, e.key, e.source_id, e.code), (azos_abi::syscall_nr::PORT_EVENT_TRIM, 0x77, 10, 2000));
    assert!(azos_ipc::port::port_poll_ref(r).is_err(), "only one");
    assert_eq!(trim(me, h, 500, 1, 0, 0), 0);
    assert_eq!(azos_ipc::port::port_poll_ref(r).unwrap().source_id, 30, "held to what the Domain holds");
    assert_eq!(trim(me, h, 1, TRIM_WAIT_MS_MAX, 0, 0), 0, "the longest wait");
    assert_eq!(azos_ipc::port::port_poll_ref(r).unwrap().code, TRIM_WAIT_MS_MAX as u16);
    let rec = trim_records(vd);
    assert_eq!(rec.len(), before + 3, "each request is recorded");
    assert!(rec.contains(&(azos_decision::Verdict::Admit as u8, [10, 2000, 0])));
    done(&[me, vic], &[pd, vd]);
}

/// **A request needs `WRITE` on the handle:** a handle with `READ` is `CapPerms` and nothing is posted.
///
/// **Canary.** `trim-needs-read-canary`: `READ` is enough.
#[test]
fn trim_needs_write() {
    host_needs!(azos_limits::DOMAIN_CAP, "CONFIG_DOMAIN_CAP=y");
    let _g = serial();
    let (pd, vd) = (domain::create().unwrap(), domain::create().unwrap());
    let (vic, r) = listener(vd, 1);
    let me = task_in(SLOT_PARENT, pd);
    let read = azos_caps::cap_store::grant::<DomainTarget>(me, CapPerms::READ, vd).unwrap().raw();
    assert_eq!(trim(me, read, 1, 100, 0, 0), errno(Status::CapPerms));
    assert!(azos_ipc::port::port_poll_ref(r).is_err(), "nothing was posted");
    done(&[me, vic], &[pd, vd]);
}

/// **A Domain with no Port for its pressure, or whose Port is gone, is `NotFound`, and the dead binding is taken away.**
/// The request is recorded as refused with the status.
///
/// **Canary.** `trim-no-listener-ok-canary`: a Domain with no Port is answered 0.
#[test]
fn trim_without_listener() {
    host_needs!(azos_limits::DOMAIN_CAP, "CONFIG_DOMAIN_CAP=y");
    let _g = serial();
    let (pd, vd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let h = azos_caps::cap_store::grant::<DomainTarget>(me, CapPerms::WRITE, vd).unwrap().raw();
    let before = trim_records(vd).len();
    assert_eq!(trim(me, h, 1, 100, 0, 0), errno(Status::NotFound), "no Port");
    let (vic, r) = listener(vd, 1);
    azos_sched::set_current_task_tid(me);
    azos_ipc::port::port_destroy_ref(r).unwrap();
    assert_eq!(trim(me, h, 1, 100, 0, 0), errno(Status::NotFound), "a Port that is gone");
    assert_eq!(domain::pressure_port(vd), None, "and the binding with it");
    let rec = trim_records(vd);
    assert_eq!(rec.len(), before + 2);
    assert!(rec.contains(&(azos_decision::Verdict::Deny as u8, [1, 100, Status::NotFound as u64])));
    done(&[me, vic], &[pd, vd]);
}

/// **A request the event cannot carry is `Invalid`:** no pages, no wait, a wait past the longest, pages past
/// 32 bits, a word past `w1`. A full queue is `Again`, and the next poll still finds the events that fit.
///
/// **Canary.** `trim-unused-word-canary`: `w2` and `w3` pass.
#[test]
fn trim_refuses_bad_words() {
    host_needs!(azos_limits::DOMAIN_CAP, "CONFIG_DOMAIN_CAP=y");
    let _g = serial();
    let (pd, vd) = (domain::create().unwrap(), domain::create().unwrap());
    let (vic, r) = listener(vd, 1);
    let me = task_in(SLOT_PARENT, pd);
    let h = azos_caps::cap_store::grant::<DomainTarget>(me, CapPerms::WRITE, vd).unwrap().raw();
    let bad = errno(Status::Invalid);
    assert_eq!(trim(me, h, 0, 100, 0, 0), bad);
    assert_eq!(trim(me, h, 1, 0, 0, 0), bad);
    assert_eq!(trim(me, h, 1, TRIM_WAIT_MS_MAX + 1, 0, 0), bad);
    assert_eq!(trim(me, h, 1 << 32, 100, 0, 0), bad);
    assert_eq!(trim(me, h, 1, 100, 1, 0), bad);
    assert_eq!(trim(me, h, 1, 100, 0, 1), bad);
    assert!(azos_ipc::port::port_poll_ref(r).is_err(), "nothing was posted");
    let mut posted = 0;
    let mut rc = 0;
    while rc == 0 && posted < 4096 {
        rc = trim(me, h, 1, 100, 0, 0);
        posted += i32::from(rc == 0);
    }
    assert_eq!(rc, errno(Status::Again), "a full queue is told");
    assert!(posted > 0);
    done(&[me, vic], &[pd, vd]);
}
