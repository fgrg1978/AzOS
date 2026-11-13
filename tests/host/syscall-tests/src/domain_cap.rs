// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `Cap<Domain>` (`crates/core/syscall/src/domain_cap.rs`, Kconfig DOMAIN_CAP):
// the handle a spawn mints for the child's Domain, and the ops behind it,
// through `SYS_INVOKE` with the real Domain table
// (`crates/core/sched/src/domain.rs`, which the sched shim pulls) and the real
// capability store. `SYS_SPAWN_EX` itself is not hosted here: `mint` is what
// its `before_release` hook calls.
//
// Every test states what the build without DOMAIN_CAP does and runs under both:
// the gate has a row for each.
//
// **Canaries.** `domain-cap-no-gen-check-canary` resolves a handle by the
// Domain's slot alone: `a_handle_does_not_outlive_its_domain_or_name_the_next`
// goes red. `alert-any-domain-canary` stops asking the handle for `WRITE`:
// `an_alert_needs_write_on_the_domain_handle` goes red. `narrow-widens-canary`:
// `a_parent_narrows_a_child_and_never_widens_it` goes red.

use super::harness::serial;
use crate::dispatch::SyscallOut;
use crate::invoke::sys_invoke;
use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::invoke::*;
use azos_abi::ushell::SPAWN_REQ_DOMAIN_CAP_OFFSET;
use azos_ipc::cap::{targets::Domain as DomainTarget, Cap};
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
    azos_ipc::cap_store::reset(tid);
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
        azos_ipc::cap_store::reset(t);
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
/// DOMAIN_CAP nothing is minted and the op answers `Unsupported`.
#[test]
fn a_spawn_mints_a_handle_to_the_childs_domain_that_describes_it() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create_child(domain::NONE).unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let child = child_in(cd);
    domain::set_security_boundary(cd, true);
    domain::set_partition(cd, 7);
    let Some(h) = crate::domain_cap::mint(me, child) else {
        assert!(!azos_limits::DOMAIN_CAP, "the build mints a handle");
        // A handle the build never minted is refused as the Unsupported it is.
        let forged = CapHandle::pack(ty::DOMAIN, 1, 0);
        assert_eq!(info(forged).0, errno(Status::Unsupported));
        done(&[me], &[pd, cd]);
        return;
    };
    assert!(azos_limits::DOMAIN_CAP);
    assert_eq!(CapType_of(h), ty::DOMAIN, "class 2 of the Domain kind");
    let (rc, w) = info(h);
    assert_eq!(rc, 0);
    assert_eq!(w[0] & 0xFFFF_FFFF, 1, "one member");
    assert_eq!(w[0] >> 32, 0, "a root");
    assert_eq!(w[2] & DOMAIN_INFO_F_SECURITY_BOUNDARY, DOMAIN_INFO_F_SECURITY_BOUNDARY, "the row's boundary bit");
    assert_eq!(w[2] >> 32, 7, "the partition");
    // The slot is the caller's, with the rights a parent gets and no more.
    let perms = azos_ipc::cap_store::read_table(me, |t| t.peek_raw(h)).flatten().map(|(_, p, _)| p);
    assert_eq!(perms, Some(CapPerms::RW));
    done(&[me], &[pd, cd]);
}

#[allow(non_snake_case)]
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
    let write_only: Cap<DomainTarget> = azos_ipc::cap_store::grant(me, CapPerms::WRITE, cd).unwrap();
    assert_eq!(info(write_only.raw()).0, errno(Status::CapPerms));
    let both = crate::domain_cap::mint(me, child_in(cd)).unwrap();
    assert_eq!(crate::handlers::sys_close_typed(u64::from(both.as_raw())), 0);
    assert_eq!(domain::live(cd), 1, "closing is not stopping");
    // An op the Domain kind's class 2 does not have.
    let mut out = SyscallOut::new();
    let other = op(azos_abi::cap::CapKind::Domain, CLASS_READ, 60);
    assert_eq!(
        sys_invoke(u64::from(write_only.raw().as_raw()), INVOKE_REGS | u64::from(other), 0, 0, 0, 0, &mut out),
        errno(Status::Invalid)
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

/// **`SYS_ALERT` takes a Domain handle with `WRITE` and nothing else:** a
/// read-only handle is `CapPerms`, a word that is no handle of the caller's
/// is `CapStale`, a Domain that ended is `CapStale`, and the caller's own
/// Domain is `Invalid`. Without DOMAIN_CAP the call is `Unsupported`.
#[test]
fn an_alert_needs_write_on_the_domain_handle() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let child = child_in(cd);
    if !azos_limits::DOMAIN_CAP {
        assert_eq!(crate::domain_cap::resolve_alert(me, 1), Err(errno(Status::Unsupported)));
        done(&[me], &[pd, cd]);
        return;
    }
    let both = crate::domain_cap::mint(me, child).unwrap();
    assert_eq!(crate::domain_cap::resolve_alert(me, u64::from(both.as_raw())), Ok(cd), "the child's Domain");
    let read_only: Cap<DomainTarget> = azos_ipc::cap_store::grant(me, CapPerms::READ, cd).unwrap();
    assert_eq!(
        crate::domain_cap::resolve_alert(me, u64::from(read_only.raw().as_raw())),
        Err(errno(Status::CapPerms)),
        "READ does not stop a Domain"
    );
    assert_eq!(crate::domain_cap::resolve_alert(me, u64::from(child)), Err(errno(Status::CapStale)), "a TID is no handle");
    assert_eq!(crate::domain_cap::resolve_alert(me, 1 << 33), Err(errno(Status::CapStale)), "not even 32 bits");
    let own: Cap<DomainTarget> = azos_ipc::cap_store::grant(me, CapPerms::RW, pd).unwrap();
    assert_eq!(
        crate::domain_cap::resolve_alert(me, u64::from(own.raw().as_raw())),
        Err(errno(Status::Invalid)),
        "a task does not stop its own Domain"
    );
    assert!(domain::leave(cd));
    assert_eq!(crate::domain_cap::resolve_alert(me, u64::from(both.as_raw())), Err(errno(Status::CapStale)), "it ended");
    done(&[me], &[pd]);
}

/// **A parent is given a handle to a descendant it did not spawn with one (a
/// fork's child, an orphan it adopted), once, by the relationship;** a task
/// that is not its descendant, or is in its own Domain, is `NoTask`, and the
/// handle is then like any other.
#[cfg(feature = "linux-abi")]
#[test]
fn a_parent_is_given_a_handle_to_a_descendant_by_the_relationship() {
    let _g = serial();
    let (pd, cd, xd) = (domain::create().unwrap(), domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
    let (child, stranger) = (child_in(cd), child_in(xd));
    azos_sched::scheduler::shim_set_parent(child, me);
    let ask = |tid: u32| {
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
    };
    if !azos_limits::DOMAIN_CAP {
        assert_eq!(ask(child), errno(Status::Unsupported));
        done(&[me], &[pd, cd, xd]);
        return;
    }
    assert_eq!(ask(stranger), errno(Status::NoTask), "not a descendant");
    assert_eq!(ask(me), errno(Status::NoTask), "not itself");
    assert_eq!(ask(0x7fff_0000), errno(Status::NoTask), "no such task");
    let h = ask(child);
    assert!(h > 0, "a handle: {h}");
    let h = CapHandle::from_raw(h as u32);
    assert_eq!(CapType_of(h), ty::DOMAIN);
    assert_eq!(crate::domain_cap::resolve_alert(me, u64::from(h.as_raw())), Ok(cd));
    assert_eq!(info(h).0, 0);
    done(&[me], &[pd, cd, xd]);
}

/// **Without the Linux personality a Domain handle comes only from a spawn:**
/// `DOMAIN_CHILD_CAP` is not an op of the build (`Invalid`), though the task
/// asking is the descendant's parent. Canary `domain-child-cap-canary` serves it
/// anyway and the test goes red.
#[cfg(not(feature = "linux-abi"))]
#[test]
fn without_the_personality_a_domain_handle_comes_only_from_a_spawn() {
    let _g = serial();
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = task_in(SLOT_PARENT, pd);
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
    assert_eq!(r, errno(Status::Invalid));
    done(&[me], &[pd, cd]);
}

/// **`DOMAIN_NARROW` takes a handle with `WRITE` and only ever narrows:** the
/// child's creation limits and page limit change, a request above what is in
/// force is `Denied` and changes nothing, a bit that names nothing and a word
/// past 32 bits are `Invalid`, and a handle without `WRITE` is `CapPerms`.
/// Without DOMAIN_CAP the op is `Unsupported`.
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
    let Some(h) = crate::domain_cap::mint(me, child) else {
        assert!(!azos_limits::DOMAIN_CAP);
        assert_eq!(narrow(CapHandle::pack(ty::DOMAIN, 1, 0), [0; 3]), errno(Status::Unsupported));
        done(&[me], &[pd, cd]);
        return;
    };
    domain::set_limit(cd, 100);
    let read_only: Cap<DomainTarget> = azos_ipc::cap_store::grant(me, CapPerms::READ, cd).unwrap();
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
