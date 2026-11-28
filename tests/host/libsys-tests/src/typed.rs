// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The typed calls of `libsys` (`domain`, `thread`, `time`, `sched`, `caps`, `mem`, `fs`,
//! `ring`, `port`, `ipc`, `device`) over a fake kernel. The modules are pulled in as shipped; their `super::`
//! is this module, whose trap functions record each call and answer the word
//! the test queued, as the kernel's handler would.

use std::cell::RefCell;
use std::collections::VecDeque;

use azos_abi::ipc_msg::MsgDesc;
use azos_abi::syscall_nr::{SYS_INVOKE, SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY_ACCEPT, SYS_RING_SETUP, SYS_SPAWN_EX};
use azos_abi::ushell::{SpawnReq, SPAWN_F_DOMAIN_CAP, SPAWN_REQ_DOMAIN_CAP_OFFSET};

pub(crate) use crate::libsys::{below_root, has_nul, stream_of, Stream};

/// The roles of a process without a startup block: none.
pub(crate) fn startup_roles() -> Option<&'static [azos_abi::ushell::RoleEntry; azos_abi::ushell::STARTUP_ROLES]> {
    None
}

/// The place a process without a startup block starts at.
pub(crate) fn start_place() -> &'static [u8] {
    b"/"
}

#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/caps.rs"]
pub mod caps;
#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/device.rs"]
pub mod device;
#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/domain.rs"]
pub mod domain;
#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/ipc.rs"]
pub mod ipc;
#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/fs.rs"]
pub mod fs;
#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/mem.rs"]
pub mod mem;
#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/port.rs"]
pub mod port;
#[allow(dead_code, unused_imports)]
#[path = "../../../../crates/core/libsys/src/ring.rs"]
pub mod ring;
#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/sched.rs"]
pub mod sched;
#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/time.rs"]
pub mod time;

#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/thread.rs"]
pub mod thread;

#[allow(dead_code)]
pub type ThreadEntry = extern "C" fn(u64, u64, u64) -> !;

/// One trap: the number and its six argument words.
type Call = (u64, [u64; 6]);

#[derive(Default)]
struct Kernel {
    calls: Vec<Call>,
    answers: VecDeque<isize>,
    /// What a spawn that asks for the Domain handle finds written back.
    domain_cap: u32,
    /// What `DOMAIN_WAIT` answers in its first reply word.
    exit_code: i32,
    closed: Vec<u32>,
    /// What `NODE_STATAT` writes through its record pointer.
    stat: Option<[u8; azos_abi::syscall_nr::STAT_BYTES]>,
    /// What a ring setup writes as the page's address.
    ring_va: u64,
    /// What the register forms leave in a1..a6: the caller (a1) and the
    /// words, then the moved handle (a6).
    regs: (u64, [u64; 4], u64),
    /// The reply words of the next `SYS_INVOKE` (its words when none).
    reply: Option<[u64; 4]>,
}

thread_local! {
    static K: RefCell<Kernel> = RefCell::new(Kernel::default());
}

fn trap(nr: u64, a: [u64; 6]) -> isize {
    K.with(|k| {
        let mut k = k.borrow_mut();
        k.calls.push((nr, a));
        let r = k.answers.pop_front().expect("a trap the test queued no answer for");
        if nr == SYS_RING_SETUP && r > 0 {
            // SAFETY: the wrapper passed its own 8-byte out-word.
            unsafe { (a[0] as *mut [u8; 8]).write(k.ring_va.to_le_bytes()) };
        }
        if nr == SYS_SPAWN_EX && r > 0 && a[1] != 0 {
            // SAFETY: the wrapper passed its own request block.
            let req = unsafe { &mut *(a[1] as *mut SpawnReq) };
            if req.flags & SPAWN_F_DOMAIN_CAP != 0 {
                let at = (req as *mut SpawnReq as *mut u8).wrapping_add(SPAWN_REQ_DOMAIN_CAP_OFFSET) as *mut u32;
                // SAFETY: the offset is the field's (`azos_abi` asserts it).
                unsafe { at.write(k.domain_cap) };
            }
        }
        r
    })
}

pub(crate) unsafe fn syscall0(nr: u64) -> isize {
    trap(nr, [0; 6])
}
pub(crate) unsafe fn syscall1(nr: u64, a0: u64) -> isize {
    trap(nr, [a0, 0, 0, 0, 0, 0])
}
pub(crate) unsafe fn syscall2(nr: u64, a0: u64, a1: u64) -> isize {
    trap(nr, [a0, a1, 0, 0, 0, 0])
}
pub(crate) unsafe fn syscall3(nr: u64, a0: u64, a1: u64, a2: u64) -> isize {
    trap(nr, [a0, a1, a2, 0, 0, 0])
}
pub(crate) unsafe fn syscall4(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    trap(nr, [a0, a1, a2, a3, 0, 0])
}
pub(crate) unsafe fn syscall5(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> isize {
    trap(nr, [a0, a1, a2, a3, a4, 0])
}
pub(crate) unsafe fn syscall6(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> isize {
    trap(nr, [a0, a1, a2, a3, a4, a5])
}

pub(crate) const FAST_ACCEPT_SENTINEL: u64 = u64::MAX;

/// The root items `device`'s kit glue names (`azos_libsys`'s own).
pub(crate) const PAGE_SIZE: usize = 4096;
pub(crate) const SHM_RW: u64 = 1;
pub(crate) fn vdso_now_ns() -> u64 {
    0
}
pub(crate) fn shm_release_typed(cap: u32) -> isize {
    unsafe { syscall3(azos_abi::syscall_nr::SYS_MO_UNMAP, cap as u64, 0, 0) }
}

pub(crate) fn fast_call_regs(endpoint: u32, w: [u64; 4]) -> (isize, [u64; 4]) {
    let r = trap(SYS_IPC_CALL, [endpoint as u64, 0, w[0], w[1], w[2], w[3]]);
    let (_, words, _) = K.with(|k| k.borrow().regs);
    (r, [r as u64, words[0], words[1], words[2]])
}

pub(crate) fn fast_accept_regs() -> (isize, u64, [u64; 4], u64) {
    let r = trap(SYS_IPC_ACCEPT, [0, FAST_ACCEPT_SENTINEL, 0, 0, 0, 0]);
    let (caller, words, moved) = K.with(|k| k.borrow().regs);
    (r, caller, words, moved)
}

pub(crate) fn fast_reply_accept_regs(handle: u64, w: [u64; 4]) -> (isize, u64, [u64; 4], u64) {
    let r = trap(SYS_IPC_REPLY_ACCEPT, [handle, FAST_ACCEPT_SENTINEL, w[0], w[1], w[2], w[3]]);
    let (caller, words, moved) = K.with(|k| k.borrow().regs);
    (r, caller, words, moved)
}

pub(crate) fn invoke(handle: u32, op: u16, w: [u64; 4]) -> (isize, [u64; 4]) {
    let r = trap(SYS_INVOKE, [handle as u64, op as u64, w[0], w[1], w[2], w[3]]);
    if let Some(reply) = K.with(|k| k.borrow_mut().reply.take()) {
        return (r, reply);
    }
    if op == azos_abi::invoke::DOMAIN_WAIT && r > 0 {
        return (r, [u64::from(K.with(|k| k.borrow().exit_code) as u32), 0, 0, 0]);
    }
    if op == azos_abi::invoke::NODE_STATAT && r == 0 {
        if let Some(rec) = K.with(|k| k.borrow().stat) {
            // SAFETY: the wrapper passed its own record of this size.
            unsafe { core::ptr::copy_nonoverlapping(rec.as_ptr(), w[1] as *mut u8, rec.len()) };
        }
    }
    (r, K.with(|k| k.borrow_mut().reply.take()).unwrap_or(w))
}

pub(crate) fn invoke_desc(handle: u32, op: u16, desc: &mut MsgDesc) -> isize {
    trap(SYS_INVOKE, [handle as u64, op as u64, desc.words[0], desc.words[1], desc.words[2], desc.words[3]])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapInfo {
    pub ty: u8,
    pub rights: u8,
    pub badge: u32,
    pub expiry_ns: u64,
}

pub(crate) fn cap_info(handle: u32) -> Result<CapInfo, isize> {
    let r = trap(azos_abi::syscall_nr::SYS_CAP_INFO, [handle as u64, 0, 0, 0, 0, 0]);
    if r < 0 {
        return Err(r);
    }
    Ok(CapInfo { ty: (r & 0xFF) as u8, rights: (r >> 8) as u8, badge: 0, expiry_ns: 0 })
}

// What `libsys` defines on the target: here it records the word.
#[no_mangle]
extern "Rust" fn azos_cap_close(raw: u32) {
    K.with(|k| k.borrow_mut().closed.push(raw));
}

#[cfg(test)]
mod tests {
    use super::*;
    use azos_abi::error::Status;
    use azos_abi::call_error::{DomainError, FsError, IoError, MemError, SchedError, SleepError, SpawnError, StopError, TableError, WaitError};
    use azos_abi::cap::{targets, Cap, CapHandle, CapPerms, CapRef, CapTarget, CapError};
    use azos_abi::invoke::{DOMAIN_PLEDGE, DOMAIN_SELF, DOMAIN_WAIT};
    use azos_abi::syscall_nr::*;
    use azos_abi::ushell::{KILL_FORCE, KILL_REQUEST, KILL_SUBTREE};

    fn word<T: CapTarget>(slot: u16) -> u32 {
        CapHandle::pack(T::TYPE, 3, slot).as_raw()
    }

    /// A fresh kernel answering `answers` in order.
    fn kernel(answers: &[isize]) {
        K.with(|k| *k.borrow_mut() = Kernel { answers: answers.iter().copied().collect(), ..Kernel::default() });
    }

    fn set(f: impl FnOnce(&mut Kernel)) {
        K.with(|k| f(&mut k.borrow_mut()));
    }

    fn calls() -> Vec<Call> {
        K.with(|k| core::mem::take(&mut k.borrow_mut().calls))
    }

    fn closed() -> Vec<u32> {
        K.with(|k| core::mem::take(&mut k.borrow_mut().closed))
    }

    /// **A spawn hands back the child's Domain handle, not its task id.** The
    /// wrapper always asks for the handle (`SPAWN_F_DOMAIN_CAP`, with the
    /// out-word zeroed as the kernel requires) and takes the word the kernel
    /// wrote into the block; the call's value is the id `wait` names.
    ///
    /// **Canary** `spawned-task-is-tid-canary`: the handle is built from the
    /// call's value, so it carries no Domain type tag and the asserts fail.
    #[test]
    fn a_spawn_holds_the_childs_domain_handle_not_its_task_id() {
        let dom = word::<targets::Domain>(5);
        kernel(&[7]);
        set(|k| k.domain_cap = dom);
        let mut req = SpawnReq { version: azos_abi::ushell::SPAWN_REQ_VERSION, ..SpawnReq::default() };
        let child = domain::spawn(grant(), b"/fat/CAT.ELF\0", Some(&mut req)).expect("spawned");
        assert_eq!(child.id, 7);
        let task = child.task.expect("a Domain handle");
        assert_eq!(task.raw(), dom, "the handle the kernel wrote, not the call's value");
        assert!(Cap::<targets::Domain>::from_raw(task.into_raw()).map(Cap::into_raw).is_some());
        assert_ne!(req.flags & SPAWN_F_DOMAIN_CAP, 0, "the handle is always asked for");
        let c = calls();
        assert_eq!(c.len(), 1, "one trap");
        assert_eq!(c[0].0, SYS_SPAWN_EX);
        assert_eq!(c[0].1[0], u64::from(grant().raw()), "the launch grant is the first word");
        // SAFETY: the third word is the path the wrapper passed, 13 bytes.
        let path = unsafe { core::slice::from_raw_parts(c[0].1[2] as *const u8, 13) };
        assert_eq!(path, b"/fat/CAT.ELF\0", "the path is the third");
    }

    fn grant() -> CapRef<'static, targets::Launch> {
        CapRef::from_raw(word::<targets::Launch>(6)).unwrap()
    }

    /// **A launch grant is found by the name of the file it starts**: the last
    /// component of the path, its NUL dropped; a grant the caller does not hold
    /// is `NoGrant`, as the spawn answers it.
    #[test]
    fn launch_for_names_the_file() {
        let w = word::<targets::Launch>(3);
        kernel(&[w as isize, -(Status::NotFound as isize)]);
        assert_eq!(domain::launch_for(b"/fat/TOOLBOX.ELF\0").map(|l| l.raw()), Ok(w));
        assert_eq!(domain::launch_for(b"SH.ELF").err(), Some(SpawnError::NoGrant));
        let c = calls();
        assert_eq!((c[0].0, c[0].1[1], c[0].1[2]), (SYS_CAP_INFO, CAP_INFO_LAUNCH, 11), "TOOLBOX.ELF, no slash, no NUL");
        assert_eq!(c[1].1[2], 6, "a bare name is its own");
        assert!(closed().is_empty(), "a looked-up grant is never closed");
    }

    /// No request is a request of no arguments: the handle is still asked
    /// for; a kernel without Domain handles writes none and the child has no
    /// handle; a name without its NUL never reaches the kernel.
    #[test]
    fn a_spawn_without_a_request_or_a_handle() {
        kernel(&[9]);
        set(|k| k.domain_cap = word::<targets::Domain>(2));
        let child = domain::spawn(grant(), b"/fat/HELLO.ELF\0", None).expect("spawned");
        assert_eq!(child.task.as_ref().map(|t| t.raw()), Some(word::<targets::Domain>(2)));
        drop(child);
        assert_eq!(closed(), vec![word::<targets::Domain>(2)], "the dropped child closes its handle once");
        kernel(&[9]);
        let child = domain::spawn(grant(), b"/fat/HELLO.ELF\0", None).expect("spawned");
        assert!(child.task.is_none(), "no handle written: none held");
        drop(child);
        assert!(closed().is_empty(), "nothing to close");
        kernel(&[]);
        assert_eq!(domain::spawn(grant(), b"/fat/HELLO.ELF", None).err(), Some(SpawnError::Invalid));
        assert!(calls().is_empty(), "refused before the trap");
    }

    #[test]
    fn a_refused_spawn_decodes_to_its_family() {
        for (w, e) in [(-1, SpawnError::Refused), (-(Status::Denied as isize), SpawnError::NoGrant), (-(Status::Busy as isize), SpawnError::Busy), (-(Status::TableFull as isize), SpawnError::Cap(CapError::NoSpace))] {
            kernel(&[w]);
            assert_eq!(domain::spawn(grant(), b"/fat/X.ELF\0", None).err(), Some(e), "word {w}");
        }
        assert!(closed().is_empty(), "a refused spawn holds nothing");
    }

    /// The stop goes through the handle with the how, the reason word and the
    /// subtree flag; the kernel's refusals come back named.
    #[test]
    fn a_stop_names_the_domain_by_its_handle() {
        use azos_abi::ushell::StopReason;
        let dom = Cap::<targets::Domain>::from_raw(word::<targets::Domain>(4)).unwrap();
        kernel(&[2, -(Status::Again as isize), -(Status::NoTask as isize), -(Status::CapStale as isize)]);
        assert_eq!(domain::stop(&dom, domain::Stop::force(StopReason::SUPERVISOR).subtree()), Ok(2));
        let asked = StopReason::OPERATOR.with_tag(7);
        assert_eq!(domain::stop(&dom, domain::Stop::request(asked)), Err(StopError::Contained));
        assert_eq!(domain::stop(&dom, domain::Stop::request(asked)), Err(StopError::NoTask));
        assert_eq!(domain::stop(&dom, domain::Stop::request(asked)), Err(StopError::Cap(CapError::Stale)));
        let c = calls();
        assert_eq!(c[0], (SYS_STOP, [dom.raw() as u64, KILL_FORCE, 2, KILL_SUBTREE, 0, 0]));
        assert_eq!(c[1], (SYS_STOP, [dom.raw() as u64, KILL_REQUEST, 1 | 7 << 16, 0, 0, 0]));
        drop(dom);
        assert_eq!(closed().len(), 1);
    }

    /// The caller's id is one trap with no argument; a pledge that left the
    /// domain family out is a typed refusal, not a task id of -13.
    #[test]
    fn the_callers_id_is_a_task_id_and_its_refusal_is_typed() {
        kernel(&[77, -(Status::Denied as isize)]);
        assert_eq!(domain::self_id().map(|t| t.raw()), Ok(77));
        assert_eq!(domain::self_id(), Err(DomainError::Denied));
        assert_eq!(calls()[0], (SYS_GETPID, [0; 6]));
    }

    /// The wait is an op on the child's Domain handle, whose one word is the
    /// time, and reads the exit note from the reply word; a child still
    /// running is `Pending`, one not ours `NotHeld`, and a word this ABI does
    /// not name is kept whole (`Other`): the child is reaped either way. No
    /// task id goes in.
    #[test]
    fn a_wait_on_a_handle_answers_the_exit_note() {
        use azos_abi::exit_note::{ExitNote, FaultKind};
        let h = azos_abi::cap::CapHandle::pack(azos_abi::cap::ty::DOMAIN, 1, 4).as_raw();
        let task = azos_abi::cap::CapRef::<azos_abi::cap::targets::Domain>::from_raw(h).unwrap();
        kernel(&[12, 12, 12, -(Status::TimedOut as isize), -(Status::NotChild as isize), -(Status::Interrupted as isize)]);
        set(|k| k.exit_code = 3);
        assert_eq!(domain::wait(task, 0), Ok(ExitNote::Exited(3)));
        set(|k| k.exit_code = ExitNote::Faulted(FaultKind::Segv).code());
        assert_eq!(domain::wait(task, 0), Ok(ExitNote::Faulted(FaultKind::Segv)));
        set(|k| k.exit_code = 0x7000_0000);
        assert_eq!(domain::wait(task, 0), Ok(ExitNote::Other(0x7000_0000)));
        assert_eq!(domain::wait(task, 0), Err(WaitError::Pending));
        assert_eq!(domain::wait(task, 0), Err(WaitError::NotHeld));
        assert_eq!(domain::wait(task, azos_abi::invoke::WAIT_FOREVER), Err(WaitError::Interrupted));
        let c = calls();
        assert_eq!(c[0].1, [u64::from(h), DOMAIN_WAIT as u64, 0, 0, 0, 0], "the handle, the op, the time");
        assert_eq!(c[5].1[2], azos_abi::invoke::WAIT_FOREVER);
    }

    /// Any child: an op on `DOMAIN_SELF` whose one word is the time; the id
    /// comes back with its exit note, typed; none ended is `Pending`, and a
    /// sleeping wait with no child to end `NotHeld`.
    #[test]
    fn a_reap_of_any_child_answers_its_id_and_code() {
        kernel(&[41, -(Status::TimedOut as isize), -(Status::NotChild as isize)]);
        set(|k| k.exit_code = 9);
        assert_eq!(domain::reap_any(0).map(|(t, n)| (t.raw(), n)), Ok((41, azos_abi::exit_note::ExitNote::Exited(9))));
        assert_eq!(domain::reap_any(0), Err(WaitError::Pending));
        assert_eq!(domain::reap_any(5), Err(WaitError::NotHeld));
        let c = calls();
        assert_eq!(c[0].1, [DOMAIN_SELF.as_raw() as u64, DOMAIN_WAIT as u64, 0, 0, 0, 0]);
        assert_eq!(c[2].1[2], 5, "the time is the one word");
    }

    /// The subreaper mark is read back as a bool after each op; the op word is
    /// the ABI's.
    #[test]
    fn the_subreaper_mark_is_set_cleared_and_read() {
        use azos_abi::invoke::DOMAIN_SUBREAPER;
        kernel(&[1, 0, 0, -(Status::Denied as isize)]);
        assert_eq!(domain::subreaper(domain::Subreaper::Set), Ok(true));
        assert_eq!(domain::subreaper(domain::Subreaper::Clear), Ok(false));
        assert_eq!(domain::subreaper(domain::Subreaper::Get), Ok(false));
        assert_eq!(domain::subreaper(domain::Subreaper::Get), Err(DomainError::Denied));
        let words: Vec<(u64, u64)> = calls().iter().map(|c| (c.1[1], c.1[2])).collect();
        let op = DOMAIN_SUBREAPER as u64;
        assert_eq!(words, [(op, SUBREAPER_SET), (op, SUBREAPER_CLEAR), (op, SUBREAPER_GET), (op, SUBREAPER_GET)]);
    }

    #[test]
    fn a_pledge_answers_the_mask_in_force() {
        kernel(&[0x0100_0003, -(Status::Denied as isize)]);
        assert_eq!(domain::pledge(3), Ok(0x0100_0003));
        assert_eq!(domain::pledge(7), Err(DomainError::Denied));
        assert_eq!(calls()[0].1[1], DOMAIN_PLEDGE as u64);
    }

    /// A revoke keeps the handle in place: it becomes the replacement, the
    /// stale word is not closed (that would be a trap answering `CapStale`),
    /// and the drop closes the replacement once. A failed revoke leaves it.
    #[test]
    fn a_revoke_replaces_the_handle_without_closing_the_stale_word() {
        let (old, new) = (word::<targets::Endpoint>(1), word::<targets::Endpoint>(2));
        let mut h = Cap::<targets::Endpoint>::from_raw(old).unwrap();
        kernel(&[new as isize, -(Status::TableFull as isize)]);
        assert_eq!(caps::revoke(&mut h), Ok(()));
        assert_eq!(h.raw(), new);
        assert!(closed().is_empty(), "the stale word is not closed");
        assert_eq!(caps::revoke(&mut h), Err(TableError::Cap(CapError::NoSpace)));
        assert_eq!(h.raw(), new, "a failed revoke keeps the handle");
        assert_eq!(calls().iter().map(|c| c.0).collect::<Vec<_>>(), vec![SYS_CAP_REVOKE; 2]);
        drop(h);
        assert_eq!(closed(), vec![new]);
    }

    /// A lookup asks by the marker's wire type; an explicit close is one trap
    /// and no second close on drop.
    #[test]
    fn a_lookup_asks_by_type_and_a_close_closes_once() {
        let shm = word::<targets::Shm>(6);
        kernel(&[shm as isize, -(Status::NotFound as isize), 0]);
        let h = caps::lookup::<targets::Shm>(0x5354_0002).expect("held");
        assert_eq!(caps::lookup::<targets::Shm>(1).err(), Some(TableError::NotFound));
        assert_eq!(caps::close(h), Ok(()));
        let c = calls();
        assert_eq!(c[0], (SYS_CAP_INFO, [0, CAP_INFO_LOOKUP, targets::Shm::TYPE.raw() as u64, 0x5354_0002, 0, 0]));
        assert_eq!(c[2], (SYS_CAP_CLOSE, [shm as u64, 0, 0, 0, 0, 0]));
        assert!(closed().is_empty(), "closed by the call, not again by a drop");
    }

    #[test]
    fn a_derive_mints_a_copy_and_more_caveats_than_fit_never_trap() {
        let ep = Cap::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(3)).unwrap();
        kernel(&[word::<targets::Endpoint>(8) as isize, -(Status::Deadline as isize)]);
        let copy = caps::derive(&ep, CapPerms::WRITE, 42, 0).expect("derived");
        assert_eq!(copy.raw(), word::<targets::Endpoint>(8));
        assert_eq!(caps::derive(&ep, CapPerms::WRITE, 42, 1).err(), Some(TableError::Expired));
        assert_eq!(calls()[0], (SYS_CAP_DERIVE, [ep.raw() as u64, CapPerms::WRITE.bits() as u64, 42, 0, 0, 0]));
        let too_many = [(1u8, 0u64); azos_abi::invoke::ENDPOINT_DERIVE_CAVEATS_MAX + 1];
        assert_eq!(caps::derive_with(&ep, CapPerms::WRITE, 1, 0, &too_many).err(), Some(TableError::Invalid));
        assert!(calls().is_empty(), "refused before the trap");
        drop((copy, ep));
        assert_eq!(closed().len(), 2);
    }

    #[test]
    fn a_sleep_answers_slept_or_overrun() {
        kernel(&[0, 1, -(Status::Invalid as isize)]);
        assert_eq!(time::sleep_until(10), Ok(time::Sleep::Slept));
        assert_eq!(time::sleep_until(1), Ok(time::Sleep::Overrun));
        assert_eq!(time::sleep_for(5), Err(SleepError::Invalid));
        let c = calls();
        assert_eq!(c[0], (SYS_SLEEP_UNTIL, [10, 0, 0, 0, 0, 0]));
        assert_eq!(c[2], (SYS_SLEEP_UNTIL, [5, SLEEP_RELATIVE, 0, 0, 0, 0]));
    }

    /// A deadline class passes its reservation and the warrant's word, on the
    /// caller (target 0); the QoS hint is the hint, not a class.
    #[test]
    fn a_class_is_set_on_the_caller_with_its_warrant() {
        let warrant = Cap::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(9)).unwrap();
        kernel(&[0, -(Status::Busy as isize), 0, 0]);
        let dl = sched::Class::Deadline { prio: 2, runtime_us: 500, period_us: 2000, warrant: warrant.as_ref() };
        assert_eq!(sched::schedule(dl), Ok(()));
        assert_eq!(sched::schedule(sched::Class::Fair { prio: 1, warrant: None }), Err(SchedError::Busy));
        assert_eq!(sched::qos(sched::Qos::Background), Ok(()));
        assert_eq!(sched::schedule(sched::Class::Fair { prio: 1, warrant: Some(warrant.as_ref()) }), Ok(()));
        let c = calls();
        assert_eq!(c[0], (SYS_SCHEDCTL, [0, SCHEDCTL_CLASS_DL, 2, 500, 2000, warrant.raw() as u64]));
        assert_eq!(c[1], (SYS_SCHEDCTL, [0, SCHEDCTL_CLASS_FAIR, 1, 0, 0, 0]));
        assert_eq!(c[2], (SYS_SCHEDCTL, [0, SCHEDCTL_HINT_QOS, QOS_BACKGROUND as u64, 0, 0, 0]));
        assert_eq!(c[3], (SYS_SCHEDCTL, [0, SCHEDCTL_CLASS_FAIR, 1, 0, 0, warrant.raw() as u64]));
        let _ = warrant.into_raw();
    }

    #[test]
    fn a_map_answers_the_base_or_its_refusal() {
        let shm = Cap::<targets::Shm>::from_raw(word::<targets::Shm>(1)).unwrap();
        kernel(&[0x4000_0000, -1, 0x5000_0000, -(Status::Busy as isize)]);
        assert_eq!(mem::map_anon(8192, mem::Prot::READ_WRITE).map(|p| p.as_ptr() as usize), Ok(0x4000_0000));
        assert_eq!(mem::map_anon(8192, mem::Prot::NONE).err(), Some(MemError::Refused));
        assert_eq!(mem::map(&shm).map(|p| p.as_ptr() as usize), Ok(0x5000_0000));
        assert_eq!(mem::map(&shm).err(), Some(MemError::Busy));
        let c = calls();
        assert_eq!(c[0], (SYS_MO_MAP, [0, 0, 8192, 3, 0, 0]));
        assert_eq!(c[1].1[3], 0, "a reservation maps nothing");
        assert_eq!(c[2], (SYS_MO_MAP, [shm.raw() as u64, 0, 0, 0, 0, 0]));
        let _ = shm.into_raw();
    }

    /// **A placed anonymous map is exact; a map the kernel places takes only
    /// the commit bits.** `map_anon_at` hands the kernel its address with
    /// `EXACT`, given or not; `map_anon_with` hands `POPULATE` and `LOCKED`
    /// through and refuses `EXACT` and a file's bits without the call.
    ///
    /// **Canary.** `anon-exact-dropped-canary`: the placed form leaves
    /// `EXACT` off, and the address it names is only a hint.
    #[test]
    fn a_placed_anonymous_map_is_exact() {
        use azos_abi::mem::MapFlags;
        let at = core::ptr::NonNull::new(0x6000_0000usize as *mut u8).unwrap();
        kernel(&[0x6000_0000, 0x6000_0000, 0x7000_0000]);
        assert_eq!(mem::map_anon_at(at, 4096, mem::Prot::READ_WRITE, MapFlags::NONE), Ok(at));
        assert_eq!(mem::map_anon_at(at, 4096, mem::Prot::READ_WRITE, MapFlags::LOCKED.union(MapFlags::EXACT)), Ok(at));
        let lp = MapFlags::POPULATE.union(MapFlags::LOCKED);
        assert!(mem::map_anon_with(4096, mem::Prot::READ, lp).is_ok());
        let c = calls();
        assert_eq!(c[0], (SYS_MO_MAP, [0, 0x6000_0000, 4096, 3, MapFlags::EXACT.bits(), 0]));
        assert_eq!(c[1].1[4], MapFlags::LOCKED.union(MapFlags::EXACT).bits());
        assert_eq!(c[2], (SYS_MO_MAP, [0, 0, 4096, 1, lp.bits(), 0]));
        kernel(&[]);
        for bad in [MapFlags::EXACT, MapFlags::SHARED, MapFlags::PRIVATE] {
            assert_eq!(mem::map_anon_with(4096, mem::Prot::READ, bad).err(), Some(MemError::Invalid));
        }
        assert_eq!(mem::map_anon_at(at, 4096, mem::Prot::READ, MapFlags::SHARED).err(), Some(MemError::Invalid));
        assert!(calls().is_empty(), "refused before the trap");
    }

    /// A restore is an op of the region's own handle; a process that does not
    /// pin memory is refused.
    #[test]
    fn a_restore_is_an_op_of_the_region() {
        let shm = Cap::<targets::Shm>::from_raw(word::<targets::Shm>(2)).unwrap();
        kernel(&[0, -(Status::Invalid as isize)]);
        assert_eq!(mem::restore(&shm), Ok(()));
        assert_eq!(mem::restore(&shm), Err(MemError::Invalid));
        assert_eq!(calls()[0].1[..2], [shm.raw() as u64, azos_abi::invoke::MEMOBJ_RESTORE as u64]);
        let _ = shm.into_raw();
    }

    fn errno(e: azos_abi::error::Status) -> isize {
        -(e as isize)
    }

    fn dir(slot: u16) -> Cap<targets::Dir> {
        Cap::from_raw(word::<targets::Dir>(slot)).unwrap()
    }

    /// **An open beneath a directory mints a file, closed when it is
    /// dropped.** One `NODE_OPENAT` on the directory's word with the name and
    /// the native flags; the answer is the `Cap<File>`, and its drop is the
    /// one close.
    #[test]
    fn an_open_beneath_a_directory_mints_a_file_closed_on_drop() {
        use azos_abi::fs::OpenFlags;
        let d = dir(4);
        let file = word::<targets::File>(9);
        kernel(&[file as isize]);
        let name = b"LOGS/A.TXT\0";
        let f = fs::open_at(d.as_ref(), name, OpenFlags::WRITE | OpenFlags::CREATE).expect("opened");
        assert_eq!(f.raw(), file);
        let c = calls();
        assert_eq!(c.len(), 1, "one trap");
        assert_eq!(c[0].0, SYS_INVOKE);
        assert_eq!(c[0].1[..4], [d.raw() as u64, azos_abi::invoke::NODE_OPENAT as u64, name.as_ptr() as u64, 6]);
        assert!(closed().is_empty());
        drop(f);
        assert_eq!(closed(), vec![file], "the dropped file closes once");
        let _ = d.into_raw();
    }

    /// A refused open decodes to the files' family and holds nothing; a name
    /// without its NUL never reaches the kernel.
    #[test]
    fn a_refused_open_decodes_and_holds_nothing() {
        use azos_abi::error::Status::*;
        use azos_abi::fs::OpenFlags;
        let d = dir(4);
        for (w, e) in [
            (-1, FsError::Refused),
            (errno(NotFound), FsError::NotFound),
            (errno(CapKind), FsError::Cap(CapError::WrongKind)),
            (errno(CapPerms), FsError::Cap(CapError::MissingPerms)),
            (errno(TableFull), FsError::Cap(CapError::NoSpace)),
            (0, FsError::Other(azos_abi::call_error::NOT_A_STATUS)),
        ] {
            kernel(&[w]);
            assert_eq!(fs::open_at(d.as_ref(), b"x\0", OpenFlags::READ).err(), Some(e), "{w}");
        }
        kernel(&[]);
        assert_eq!(fs::open_at(d.as_ref(), b"x", OpenFlags::READ).err(), Some(FsError::Invalid));
        assert!(calls().is_empty(), "refused before the trap");
        assert!(closed().is_empty(), "nothing was minted, nothing is closed");
        let _ = d.into_raw();
    }

    /// **A directory the spawner lent is the root; without one the row's is.**
    /// The lookup is not even made when a directory was lent.
    ///
    /// **Canary.** `startup-dir-ignored-canary`: the row's root wins.
    #[test]
    fn lent_directory_is_the_root() {
        let lent = azos_abi::cap::CapRef::<targets::Dir>::from_raw(word::<targets::Dir>(8)).unwrap();
        let row = azos_abi::cap::CapRef::<targets::Dir>::from_raw(word::<targets::Dir>(1)).unwrap();
        assert_eq!(fs::pick_root(Some(lent), || Ok(row)).map(|r| r.raw()), Ok(lent.raw()));
        assert_eq!(fs::pick_root(None, || Ok(row)).map(|r| r.raw()), Ok(row.raw()), "no directory lent");
        assert_eq!(fs::pick_root(None, || Err(FsError::NotFound)).err(), Some(FsError::NotFound));
    }

    /// **The own directory is the one the row grants, or the one that only
    /// reads among write trees; never one of two that write.**
    ///
    /// **Canary.** `own-dir-first-canary`: the first of several is taken.
    #[test]
    fn own_dir_names_the_tree() {
        let d = |slot, w| azos_abi::cap::CapRef::<targets::Dir>::from_raw(word::<targets::Dir>(slot)).map(|d| (d, w));
        let pick = |v: Vec<Option<_>>| fs::sole_dir(v.into_iter()).map(|r| r.raw());
        assert_eq!(pick(vec![None, d(5, true), None]), Ok(word::<targets::Dir>(5)));
        assert_eq!(pick(vec![d(5, true), d(6, false)]), Ok(word::<targets::Dir>(6)), "the reader names");
        assert_eq!(pick(vec![d(5, true), None, d(6, true)]), Err(FsError::Invalid), "two write trees");
        assert_eq!(pick(vec![d(5, false), d(6, false)]), Err(FsError::Invalid), "two readers");
        assert_eq!(pick(vec![None, None]), Err(FsError::NotFound));
    }

    /// **The root directory is looked up once and never closed.** The first
    /// call asks the table for the `Dir` on `ROOT_DIR_RESOURCE`; later calls
    /// answer the same word without a trap, and no view of it closes it. A
    /// path beneath it is its name without the leading `/`s (`.` for `/`).
    #[test]
    fn the_root_directory_is_looked_up_once_and_never_closed() {
        use azos_abi::fs::OpenFlags;
        use azos_abi::invoke::ROOT_DIR_RESOURCE;
        let root = word::<targets::Dir>(1);
        kernel(&[root as isize]);
        assert_eq!(fs::root().map(|r| r.raw()), Ok(root));
        assert_eq!(fs::root().map(|r| r.raw()), Ok(root));
        assert_eq!(calls(), vec![(SYS_CAP_INFO, [0, CAP_INFO_LOOKUP, targets::Dir::TYPE.raw() as u64, ROOT_DIR_RESOURCE as u64, 0, 0])]);
        let (r, name) = fs::beneath_root(b"//fat/X.TXT\0").unwrap();
        assert_eq!((r.raw(), name), (root, &b"fat/X.TXT\0"[..]));
        assert_eq!(fs::beneath_root(b"/\0").unwrap().1, b".\0");
        let path = b"/fat/CONFIG.INI\0";
        kernel(&[word::<targets::File>(3) as isize]);
        let f = fs::open_root(path, OpenFlags::READ).expect("opened");
        assert_eq!(calls()[0].1[..3], [root as u64, azos_abi::invoke::NODE_OPENAT as u64, path[1..].as_ptr() as u64]);
        drop(f);
        assert_eq!(closed(), vec![word::<targets::File>(3)], "the file closes, the root does not");
    }

    /// **A program's place is a path beneath the directory it holds.** A
    /// path resolved against the place is named beneath the directory, `/`
    /// as the directory itself, and an open goes to the directory's word:
    /// the place gives no authority, the handle does.
    ///
    /// **Canary.** `place-root-unnamed-canary`: `/` is named by the empty
    /// name, which the kernel refuses.
    #[test]
    fn a_place_names_paths_beneath_its_directory() {
        use azos_abi::fs::OpenFlags;
        let d = azos_abi::cap::CapRef::<targets::Dir>::from_raw(word::<targets::Dir>(5)).unwrap();
        let here = fs::Here { dir: d, at: b"/fat/logs" };
        assert_eq!(here.name(b"/fat/logs/A.TXT\0"), b"fat/logs/A.TXT\0");
        assert_eq!(here.name(b"/\0"), b".\0", "the directory itself");
        assert_eq!(here.name(b"//\0"), b".\0");
        let file = word::<targets::File>(9);
        kernel(&[file as isize]);
        let f = fs::open_at(here.dir, here.name(b"/fat/logs/A.TXT\0"), OpenFlags::READ).expect("opened");
        assert_eq!(calls()[0].1[..2], [d.raw() as u64, azos_abi::invoke::NODE_OPENAT as u64]);
        drop(f);
    }

    /// **A file is read, written and synced through its own handle**, the
    /// counts are the kernel's, and a failure is the bytes' family. A
    /// directory's word passed where a file is wanted is not caught by the
    /// wire type (both are `FILE`): the kernel refuses it, and the refusal
    /// decodes to `Cap(WrongKind)`.
    #[test]
    fn a_file_reads_writes_and_syncs_through_its_handle() {
        use azos_abi::error::Status::*;
        use azos_abi::invoke::{NODE_FSYNC, NODE_READ, NODE_WRITE};
        let f = Cap::<targets::File>::from_raw(word::<targets::File>(7)).unwrap();
        let mut buf = [0u8; 16];
        kernel(&[5, 3, 0, errno(Interrupted), errno(Again), errno(Io)]);
        assert_eq!(fs::read(f.as_ref(), &mut buf), Ok(5));
        assert_eq!(fs::write(f.as_ref(), b"abc"), Ok(3));
        assert_eq!(fs::fsync(f.as_ref()), Ok(()));
        assert_eq!(fs::read(f.as_ref(), &mut buf), Err(IoError::Interrupted));
        assert_eq!(fs::write(f.as_ref(), b"abc"), Err(IoError::Again));
        assert_eq!(fs::fsync(f.as_ref()), Err(IoError::Io));
        let c = calls();
        let ops: Vec<u64> = c.iter().map(|c| c.1[1]).collect();
        assert_eq!(ops, [NODE_READ, NODE_WRITE, NODE_FSYNC, NODE_READ, NODE_WRITE, NODE_FSYNC].map(u64::from));
        assert!(c.iter().all(|c| c.1[0] == f.raw() as u64), "every op names the file");
        assert_eq!((c[0].1[3], c[1].1[3]), (16, 3), "the lengths given");

        let d = dir(2);
        let as_file = Cap::<targets::File>::from_raw(d.raw()).expect("the wire type is one");
        kernel(&[errno(CapKind)]);
        assert_eq!(fs::read(as_file.as_ref(), &mut buf), Err(IoError::Cap(CapError::WrongKind)));
        let _ = (as_file.into_raw(), d.into_raw(), f.into_raw());
    }

    /// The ops on names answer the tree's family: the record of a name, an
    /// entry of a directory, and the changes, each one trap on the directory.
    #[test]
    fn the_ops_on_names_answer_the_trees_family() {
        use azos_abi::cap::CapPerms;
        use azos_abi::error::Status::*;
        use azos_abi::fs::{NodeKind, Stat};
        use azos_abi::invoke::*;
        let d = dir(5);
        let rec = Stat { size: 42, kind: NodeKind::File, rights: CapPerms::READ, atime: 1, mtime: 2, ctime: 3 };
        kernel(&[0, errno(NotFound)]);
        set(|k| k.stat = Some(rec.to_bytes()));
        assert_eq!(fs::stat_at(d.as_ref(), b"a\0"), Ok(rec));
        assert_eq!(fs::stat_at(d.as_ref(), b"a\0"), Err(FsError::NotFound));
        kernel(&[0]);
        set(|k| k.stat = Some([0; STAT_BYTES]));
        assert_eq!(
            fs::stat_at(d.as_ref(), b"a\0").map(|s| s.kind),
            Ok(NodeKind::Other(0)),
            "a record of no kind this ABI names keeps its word"
        );

        let mut name = [0u8; READDIR_NAME_BYTES];
        kernel(&[1, 0, errno(NotDir)]);
        set(|k| k.reply = Some([9, 1, 0, 0]));
        assert_eq!(fs::readdir_at(d.as_ref(), b".\0", 0, &mut name), Ok(Some(fs::DirEntry { size: 9, is_dir: true, cut: false })));
        assert_eq!(fs::readdir_at(d.as_ref(), b".\0", 1, &mut name), Ok(None));
        assert_eq!(fs::readdir_at(d.as_ref(), b".\0", 0, &mut name), Err(FsError::NotDir));

        kernel(&[0, errno(Exists), 0, errno(IsDir), errno(NotEmpty), errno(Invalid), errno(ReadOnly), errno(NoSpace)]);
        assert_eq!(fs::mkdir_at(d.as_ref(), b"n\0"), Ok(()));
        assert_eq!(fs::mkdir_at(d.as_ref(), b"n\0"), Err(FsError::Exists));
        assert_eq!(fs::unlink_at(d.as_ref(), b"n\0"), Ok(()));
        assert_eq!(fs::unlink_at(d.as_ref(), b"n\0"), Err(FsError::IsDir));
        assert_eq!(fs::rmdir_at(d.as_ref(), b"n\0"), Err(FsError::NotEmpty));
        let (from, to) = (b"a\0", b"b\0");
        assert_eq!(fs::rename_at(d.as_ref(), from, to), Err(FsError::Invalid));
        assert_eq!(fs::truncate_at(d.as_ref(), b"a\0", 7), Err(FsError::ReadOnly));
        let mut out = [0u8; STATFS_BYTES];
        assert_eq!(fs::statfs_at(d.as_ref(), b".\0", &mut out), Err(FsError::NoSpace));
        let c = calls();
        let ops: Vec<(u64, u64)> = c.iter().map(|c| (c.1[1], c.1[3])).collect();
        assert_eq!(
            ops,
            [
                (NODE_MKDIRAT as u64, 0),
                (NODE_MKDIRAT as u64, 0),
                (NODE_UNLINKAT as u64, 0),
                (NODE_UNLINKAT as u64, 0),
                (NODE_UNLINKAT as u64, UNLINK_DIR),
                (NODE_RENAMEAT as u64, to.as_ptr() as u64),
                (NODE_TRUNCATEAT as u64, 7),
                (NODE_STATFS as u64, out.as_ptr() as u64),
            ]
        );
        assert_eq!(c[5].1[2], from.as_ptr() as u64);
        assert!(c.iter().all(|c| c.1[0] == d.raw() as u64), "every op names the directory");

        // A subdirectory handle: the rights go as the bits, the answer is the
        // handle, and a refusal decodes in the tree's family.
        let minted = word::<targets::Dir>(6);
        kernel(&[minted as isize, errno(Invalid), errno(azos_abi::error::Status::CapPerms), errno(Unsupported)]);
        let sub = fs::subdir(d.as_ref(), b"a/b\0", CapPerms::READ).expect("minted");
        assert_eq!(sub.raw(), minted);
        assert_eq!(fs::subdir(d.as_ref(), b"..\0", CapPerms::READ).err(), Some(FsError::Invalid));
        assert!(matches!(fs::subdir(d.as_ref(), b"a\0", CapPerms::RW).err(), Some(FsError::Cap(_))));
        assert_eq!(fs::subdir(d.as_ref(), b"a\0", CapPerms::READ).err(), Some(FsError::Unsupported));
        let c = calls();
        let ops: Vec<(u64, u64)> = c.iter().map(|c| (c.1[1], c.1[3])).collect();
        assert_eq!(ops, [(NODE_SUBDIR as u64, 1), (NODE_SUBDIR as u64, 1), (NODE_SUBDIR as u64, 3), (NODE_SUBDIR as u64, 1)]);
        assert!(c.iter().all(|c| c.1[0] == d.raw() as u64), "named the directory");
        drop(sub);

        kernel(&[]);
        for r in [
            fs::subdir(d.as_ref(), b"a", CapPerms::READ).err(),
            fs::stat_at(d.as_ref(), b"a").err(),
            fs::mkdir_at(d.as_ref(), b"a").err(),
            fs::rename_at(d.as_ref(), b"a\0", b"b").err(),
            fs::readdir_at(d.as_ref(), b"a", 0, &mut name).err(),
        ] {
            assert_eq!(r, Some(FsError::Invalid), "a name without its NUL");
        }
        assert!(calls().is_empty(), "refused before the trap");
        let _ = d.into_raw();
    }
}

/// The io_ring, the ports and the calls through endpoints (`ring`, `port`,
/// `ipc`), as shipped, over the same fake kernel and over a ring page on the
/// heap.
#[cfg(test)]
mod rings_ports_calls {
    use super::*;
    use azos_abi::error::Status;
    use azos_abi::call_error::{IoError, IpcError, PortError, RingError};
    use azos_abi::cap::{targets, Cap, CapError, CapHandle, CapRef, CapTarget};
    use azos_abi::invoke::{DOMAIN_CREATE_ENDPOINT, DOMAIN_CREATE_PORT, PORT_BIND, PORT_DESTROY};
    use azos_abi::syscall_nr::*;
    use azos_abi::version::Header;
    use azos_abi::io_ring::{CQ_ENTRIES, CQ_TAIL, DATA, DATA_SIZE, SQ_ENTRIES, SQ_SIZE, SQ_TAIL};
    use ring::{Buf, Geometry, Ring, CALL_WINDOW, CALL_WORDS, GEOMETRY, HEADER, IO_RING_VERSION};

    fn word<T: CapTarget>(slot: u16) -> u32 {
        CapHandle::pack(T::TYPE, 3, slot).as_raw()
    }

    fn kernel(answers: &[isize]) {
        K.with(|k| *k.borrow_mut() = Kernel { answers: answers.iter().copied().collect(), ..Kernel::default() });
    }

    fn set(f: impl FnOnce(&mut Kernel)) {
        K.with(|k| f(&mut k.borrow_mut()));
    }

    fn calls() -> Vec<Call> {
        K.with(|k| core::mem::take(&mut k.borrow_mut().calls))
    }

    fn closed() -> Vec<u32> {
        K.with(|k| core::mem::take(&mut k.borrow_mut().closed))
    }

    #[repr(align(4096))]
    struct Page([u8; 4096]);

    /// A ring page as this kernel writes it: the header and the constants' geometry.
    fn page(version: Header) -> Box<Page> {
        let mut p = Box::new(Page([0; 4096]));
        p.0[HEADER..HEADER + 8].copy_from_slice(&version.to_word().to_le_bytes());
        put_geometry(&mut p, Geometry::of_constants(4096));
        p
    }

    /// Write `g` at `GEOMETRY`, its words in field order.
    fn put_geometry(p: &mut Page, g: Geometry) {
        let words = [
            g.sq_head_off, g.sq_tail_off, g.sq_off, g.sq_entries, g.cq_head_off, g.cq_tail_off, g.cq_off,
            g.cq_entries, g.data_off, g.data_len, g.map_len, g.reserved,
        ];
        for (i, w) in words.iter().enumerate() {
            p.0[GEOMETRY + 4 * i..GEOMETRY + 4 * i + 4].copy_from_slice(&w.to_ne_bytes());
        }
    }

    fn ring_over(p: &mut Page) -> Ring {
        let cap = Cap::<targets::IoRing>::from_raw(word::<targets::IoRing>(1)).unwrap();
        Ring::adopt(cap, p.0.as_mut_ptr() as usize).expect("this layout")
    }

    /// The entry at SQ index `i`, as the kernel's `SqEntry` lays it out:
    /// `opcode`/`flags` at 0/2, `param0..2` at 4/8/12, `addr`/`reg` at
    /// 16/18, the tag at 24.
    fn entry(p: &Page, i: usize) -> (u16, u16, u32, u32, u32, u16, u16, u64) {
        let b = &p.0[SQ_ENTRIES + i * 32..SQ_ENTRIES + (i + 1) * 32];
        let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        (u16_at(0), u16_at(2), u32_at(4), u32_at(8), u32_at(12), u16_at(16), u16_at(18),
         u64::from_le_bytes(b[24..32].try_into().unwrap()))
    }

    fn word_at(p: &Page, at: usize) -> u64 {
        u64::from_ne_bytes(p.0[at..at + 8].try_into().unwrap())
    }

    /// Publish a completion at CQ index `i`, as the kernel writes it.
    fn complete(p: &mut Page, i: usize, tag: u64, result: i32, flags: u32) {
        let c = CQ_ENTRIES + i * 16;
        p.0[c..c + 8].copy_from_slice(&tag.to_ne_bytes());
        p.0[c + 8..c + 12].copy_from_slice(&result.to_ne_bytes());
        p.0[c + 12..c + 16].copy_from_slice(&flags.to_ne_bytes());
        p.0[CQ_TAIL..CQ_TAIL + 4].copy_from_slice(&(i as u32 + 1).to_ne_bytes());
    }

    /// **A completion carries the tag its entry was queued with**, whatever
    /// its place in the CQ; its word decodes to a count or to the entry's
    /// error, and the refusal flag reads back.
    ///
    /// **Canary** `cqe-tag-mismatch-canary`: the tag is the completion's
    /// index in the CQ, so the tags read 0 and 1 and the asserts fail.
    #[test]
    fn a_completion_carries_the_tag_its_entry_was_queued_with() {
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        complete(&mut p, 0, 0x51, 7, CQE_F_QUEUED);
        complete(&mut p, 1, 0x52, -(Status::Again as i32), CQE_F_REFUSED);
        assert_eq!(r.ready(), 2);
        let a = r.pop().expect("one");
        assert_eq!((a.tag(), a.result(), a.queued(), a.refused()), (0x51, Ok(7), true, false));
        let b = r.pop().expect("two");
        assert_eq!((b.tag(), b.result(), b.refused()), (0x52, Err(IoError::Again), true));
        assert!(r.pop().is_none());
        drop(r);
        assert_eq!(closed(), vec![word::<targets::IoRing>(1)], "the dropped ring closes its handle once");
    }

    /// **`set_deadline` writes the page's deadline word and nothing else**: the
    /// 8 bytes at `DEADLINE`, and no neighbour (the geometry follows it).
    /// Canary: write at `HEADER` instead: the header is overwritten and the
    /// first assertion goes red.
    #[test]
    fn set_deadline_writes_one_word() {
        use ring::{DEADLINE, RING_LAYOUT_SIZE};
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        r.set_deadline(0x1122_3344_5566_7788);
        assert_eq!(DEADLINE + 8, GEOMETRY, "the geometry follows the word");
        assert_eq!(DEADLINE % 8, 0, "8-aligned");
        assert_eq!(&p.0[DEADLINE..DEADLINE + 8], &0x1122_3344_5566_7788u64.to_ne_bytes());
        assert_eq!(&p.0[HEADER..HEADER + 8], &IO_RING_VERSION.to_word().to_le_bytes(), "the header is untouched");
        let geo = page(IO_RING_VERSION);
        assert_eq!(&p.0[GEOMETRY..RING_LAYOUT_SIZE], &geo.0[GEOMETRY..RING_LAYOUT_SIZE], "the geometry is untouched");
        assert!(p.0[RING_LAYOUT_SIZE..].iter().all(|b| *b == 0), "nothing past the layout");
        r.set_deadline(0);
        assert_eq!(&p.0[DEADLINE..DEADLINE + 8], &[0u8; 8], "0 is no deadline");
        drop(r);
    }

    use ring::{CQE_F_QUEUED, CQE_F_REFUSED, OP_BUF_REGISTER, OP_BUF_UNREGISTER, OP_CALL, OP_NET_RECV, OP_NOP, OP_TIMER, SQE_F_FIXED};

    /// A connect names its `ConnectReq` window, an accept only the listener;
    /// an accept's completion is read as the handle it minted, all 32 bits,
    /// and no other completion is.
    #[test]
    fn a_ring_connects_and_accepts_and_the_handle_rides_in_the_completion() {
        use ring::{CQE_F_HANDLE, OP_NET_ACCEPT, OP_NET_CONNECT};
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        let sock = CapRef::<targets::Socket>::from_raw(word::<targets::Socket>(8)).unwrap();
        assert!(r.connect(sock, 64, 0xC1));
        assert!(r.accept(sock, 0xA1));
        let w = word::<targets::Socket>(8);
        assert_eq!(entry(&p, 0), (OP_NET_CONNECT, 0, w, 64, azos_abi::net::CONNECT_REQ_LEN as u32, 0, 0, 0xC1));
        assert_eq!(entry(&p, 1), (OP_NET_ACCEPT, 0, w, 0, 0, 0, 0, 0xA1));
        let new = word::<targets::Socket>(9);
        assert!((new as i32) < 0, "a socket handle reads negative as an i32");
        complete(&mut p, 0, 0xA1, new as i32, CQE_F_HANDLE);
        complete(&mut p, 1, 0xC1, 0, 0);
        let a = r.pop().unwrap();
        assert_eq!((a.tag(), a.accepted()), (0xA1, Some(new)));
        let c = r.pop().unwrap();
        assert_eq!((c.accepted(), c.result()), (None, Ok(0)));
    }

    /// The setup maps the page the kernel wrote and checks its layout; a page
    /// of another layout, or an address that is no page, is refused and the
    /// handle closed; a refused setup holds nothing.
    #[test]
    fn a_setup_checks_the_page_and_closes_what_it_refuses() {
        let mut p = page(IO_RING_VERSION);
        let w = word::<targets::IoRing>(2);
        kernel(&[w as isize]);
        set(|k| k.ring_va = p.0.as_mut_ptr() as u64);
        let r = ring::setup().expect("this layout");
        assert_eq!((r.cap().raw(), r.data() as usize), (w, p.0.as_ptr() as usize + DATA));
        assert_eq!(calls()[0].0, SYS_RING_SETUP);
        drop(r);
        assert_eq!(closed(), vec![w]);

        use azos_abi::io_ring::IO_RING_MIN_SIZE;
        use ring::{IO_RING_MAJOR, RING_LAYOUT_SIZE};
        for h in [Header::new(IO_RING_MAJOR - 1, 0, RING_LAYOUT_SIZE), Header::new(IO_RING_MAJOR, 0, IO_RING_MIN_SIZE - 8)] {
            let mut old = page(h);
            kernel(&[w as isize]);
            set(|k| k.ring_va = old.0.as_mut_ptr() as u64);
            assert_eq!(ring::setup().err(), Some(RingError::Abi), "{h:?}");
            assert_eq!(closed(), vec![w], "the handle of a ring it cannot read is closed");
        }
        for va in [0u64, 4100] {
            kernel(&[w as isize]);
            set(|k| k.ring_va = va);
            assert_eq!(ring::setup().err(), Some(RingError::Fault));
            assert_eq!(closed(), vec![w]);
        }
        kernel(&[-(Status::NoMemory as isize)]);
        assert_eq!(ring::setup().err(), Some(RingError::NoMemory));
        assert!(closed().is_empty());
    }

    /// **A page of a newer minor, with a longer layout, is read**: ring 3 uses
    /// the fields it knows.
    ///
    /// **Canary.** `version-exact-canary`: only its own minor and size pass.
    #[test]
    fn a_newer_ring_page_is_read() {
        use ring::{IO_RING_MAJOR, IO_RING_MINOR, RING_LAYOUT_SIZE};
        let mut p = page(Header::new(IO_RING_MAJOR, IO_RING_MINOR + 1, RING_LAYOUT_SIZE + 16));
        let w = word::<targets::IoRing>(2);
        kernel(&[w as isize]);
        set(|k| k.ring_va = p.0.as_mut_ptr() as u64);
        assert!(ring::setup().is_ok(), "a newer minor is this layout and more");
    }

    /// `enter` is the one trap of a batch: how many completed, or `Full`; the
    /// destroy closes once and the drop does not close again.
    #[test]
    fn enter_answers_the_count_and_destroy_closes_once() {
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        kernel(&[3, -(Status::Busy as isize), -(Status::BadHandle as isize), 0]);
        assert_eq!(ring::enter(&r), Ok(3));
        assert_eq!(ring::enter(&r), Err(RingError::Full));
        let Err((e, r)) = ring::destroy(r) else { panic!("refused") };
        assert_eq!(e, RingError::Closed, "a refused destroy hands the ring back");
        assert!(ring::destroy(r).is_ok());
        let c = calls();
        let w = word::<targets::IoRing>(1) as u64;
        assert_eq!((c[0].0, c[0].1[0]), (SYS_RING_ENTER, w));
        assert_eq!((c[3].0, c[3].1[0]), (SYS_CAP_CLOSE, w));
        assert!(closed().is_empty(), "closed by the call, not again by a drop");
    }

    /// The builders lay their entries out as the kernel reads them: a timer's
    /// deadline in `param0`/`param1`, a fixed buffer's slot in `reg` with
    /// `SQE_F_FIXED`, a data window in `param1`/`param2`, a registration's
    /// slot in `reg`. **Canary:** write the slot into `addr`: the `reg` lines
    /// go red.
    #[test]
    fn the_builders_lay_entries_out_as_the_kernel_reads_them() {
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        let sock = CapRef::<targets::Socket>::from_raw(word::<targets::Socket>(8)).unwrap();
        let shm = CapRef::<targets::Shm>::from_raw(word::<targets::Shm>(3)).unwrap();
        assert!(r.nop(1));
        assert!(r.timer(0x1_0000_0002, 2));
        assert!(r.register(shm, 100, 512, 2, 3));
        assert!(r.recv(sock, Buf::Fixed { slot: 2, off: 8, len: 64 }, 4));
        assert!(r.recv(sock, Buf::Data { off: 16, len: 32 }, 5));
        assert!(r.unregister(2, 6));
        assert_eq!(entry(&p, 0), (OP_NOP, 0, 0, 0, 0, 0, 0, 1));
        assert_eq!(entry(&p, 1), (OP_TIMER, 0, 2, 1, 0, 0, 0, 2));
        assert_eq!(entry(&p, 2), (OP_BUF_REGISTER, 0, shm.raw(), 100, 512, 0, 2, 3));
        assert_eq!(entry(&p, 3), (OP_NET_RECV, SQE_F_FIXED, sock.raw(), 8, 64, 0, 2, 4));
        assert_eq!(entry(&p, 4), (OP_NET_RECV, 0, sock.raw(), 16, 32, 0, 0, 5));
        assert_eq!(entry(&p, 5), (OP_BUF_UNREGISTER, 0, 0, 0, 0, 0, 2, 6));
        let _ = r.cap();
    }

    /// **A builder writes every byte of its entry**: `param3` (bytes 20..24),
    /// which no opcode reads and the kernel refuses non-zero, is zero over a
    /// slot ring 3 left dirty. Canary (by hand): store `addr_reg` as a `u32`.
    #[test]
    fn a_builder_zeroes_param3() {
        let mut p = page(IO_RING_VERSION);
        p.0[SQ_ENTRIES..SQ_ENTRIES + 32].fill(0xFF);
        let r = ring_over(&mut p);
        assert!(r.nop(9));
        assert_eq!(entry(&p, 0), (OP_NOP, 0, 0, 0, 0, 0, 0, 9));
        assert_eq!(p.0[SQ_ENTRIES + 20..SQ_ENTRIES + 24], [0; 4]);
    }

    /// A call entry names the endpoint in `param0`, the window and the word
    /// count in `param1`/`param2`, and puts the request words in the window,
    /// where `reply` reads the answer back. **Canary:** swap the count and
    /// the offset: the entry line goes red.
    #[test]
    fn a_call_entry_names_its_window_and_its_words() {
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        let ep = CapRef::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(4)).unwrap();
        assert!(r.call(ep, 128, &[0xAB_0001_0001, 30], 5));
        assert_eq!(entry(&p, 0), (OP_CALL, 0, ep.raw(), 128, 2, 0, 0, 5));
        assert_eq!((word_at(&p, DATA + 128), word_at(&p, DATA + 136)), (0xAB_0001_0001, 30));
        p.0[DATA + 136..DATA + 144].copy_from_slice(&9u64.to_ne_bytes());
        assert_eq!(r.reply(128)[..2], [0xAB_0001_0001, 9]);
    }

    #[azos_idl::azos_interface(id = 0x5052_4F42, level = 1)]
    trait Probe {
        fn scale(&self, v: u32, by: u32) -> u32;
    }

    /// A generated ring stub queues its call as one `OP_CALL` entry in the
    /// slot's window, with the IDL header first and the tag it was given, and
    /// decodes the reply the window holds once the entry completed.
    ///
    /// **Canary** `call-slot-window-canary`: the call lands in the first
    /// window, where another call in flight has its own.
    #[test]
    fn a_ring_stub_queues_on_its_slot_and_decodes_the_window() {
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        let ep = CapRef::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(4)).unwrap();
        let slot = ring::CallSlot::new(&r, ep, 256);
        let stub = ProbeRing::new(slot);
        assert!(stub.scale(17, 6, 7));
        let hdr = azos_idl::header(ProbeIdl::ID, ProbeIdl::LEVEL, ProbeIdl::OP_SCALE);
        assert_eq!(entry(&p, 0), (OP_CALL, 0, ep.raw(), 256, 3, 0, 0, 17));
        assert_eq!([word_at(&p, DATA + 256), word_at(&p, DATA + 264), word_at(&p, DATA + 272)], [hdr, 6, 7]);
        p.0[DATA + 256..DATA + 264].copy_from_slice(&azos_idl::STATUS_OK.to_ne_bytes());
        p.0[DATA + 264..DATA + 272].copy_from_slice(&42u64.to_ne_bytes());
        assert_eq!(stub.scale_reply(&slot.reply_words()), Ok(42));
    }

    /// No word, too many, a misaligned window or one past the buffer: refused,
    /// nothing queued.
    #[test]
    fn a_call_that_does_not_fit_its_window_is_not_queued() {
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        let ep = CapRef::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(4)).unwrap();
        let last = (DATA_SIZE - CALL_WINDOW) as u32;
        assert!(!r.call(ep, 0, &[], 0));
        assert!(!r.call(ep, 0, &[0; CALL_WORDS + 1], 0));
        assert!(!r.call(ep, 4, &[1], 0));
        assert!(!r.call(ep, last + 8, &[1], 0));
        assert_eq!(p.0[SQ_TAIL..SQ_TAIL + 4], [0; 4], "sq_tail moved");
        assert!(r.call(ep, last, &[1; CALL_WORDS], 0));
    }

    /// **Entries, completions and windows go where the page's geometry puts
    /// them**, not where the constants do: heads and tails on lines of their
    /// own, 16 SQ entries, 64 CQ entries, a 1 KiB data buffer, both queues
    /// wrapping. A geometry that does not fit its mapping is refused and the
    /// handle closed. Canary `ring-geometry-constant-canary`: the constants
    /// are used, and the SQ holds 32.
    #[test]
    fn a_page_geometry_is_obeyed() {
        let g = Geometry {
            sq_head_off: 64, sq_tail_off: 128, sq_off: 192, sq_entries: 16,
            cq_head_off: 704, cq_tail_off: 768, cq_off: 832, cq_entries: 64,
            data_off: 1856, data_len: 1024, map_len: 4096, reserved: 0,
        };
        assert!(g.fits());
        let mut p = page(IO_RING_VERSION);
        put_geometry(&mut p, g);
        let r = ring_over(&mut p);
        let u32_at = |p: &Page, o: usize| u32::from_ne_bytes(p.0[o..o + 4].try_into().unwrap());
        let put = |p: &mut Page, o: usize, v: u32| p.0[o..o + 4].copy_from_slice(&v.to_ne_bytes());
        let sq_tag = |p: &Page, i: usize| u64::from_ne_bytes(p.0[192 + i * 32 + 24..192 + i * 32 + 32].try_into().unwrap());

        assert_eq!(r.room(), 16);
        for i in 0..16 {
            assert!(r.nop(100 + i));
        }
        assert!(!r.nop(0), "16 entries fill the SQ");
        assert_eq!((u32_at(&p, 128), u32_at(&p, SQ_TAIL)), (16, 0), "the tail is the geometry's");
        assert_eq!((sq_tag(&p, 0), sq_tag(&p, 15)), (100, 115));
        put(&mut p, 64, 16);
        assert!(r.nop(7));
        assert_eq!(sq_tag(&p, 0), 7, "the 17th entry wraps to slot 0");

        put(&mut p, 704, 63);
        for (i, tag) in [(63usize, 0xC63u64), (0, 0xC64)] {
            let c = 832 + i * 16;
            p.0[c..c + 8].copy_from_slice(&tag.to_ne_bytes());
        }
        put(&mut p, 768, 65);
        assert_eq!(r.ready(), 2);
        assert_eq!((r.pop().map(|c| c.tag()), r.pop().map(|c| c.tag())), (Some(0xC63), Some(0xC64)));
        assert!(r.pop().is_none());
        assert_eq!(u32_at(&p, 704), 65, "the head is the geometry's");

        assert_eq!((r.data() as usize - p.0.as_ptr() as usize, r.data_len()), (1856, 1024));
        let ep = CapRef::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(4)).unwrap();
        put(&mut p, 64, 17);
        let last = (1024 - CALL_WINDOW) as u32;
        assert!(!r.call(ep, last + 8, &[1], 0), "a window past the geometry's buffer");
        assert!(r.call(ep, last, &[0xAB], 0));
        assert_eq!(word_at(&p, 1856 + last as usize), 0xAB);

        let w = word::<targets::IoRing>(2);
        for bad in [
            Geometry { sq_entries: 24, ..g },
            Geometry { cq_entries: 0, ..g },
            Geometry { cq_off: 4096 - 512, ..g },
            Geometry { data_off: 1860, ..g },
            Geometry { sq_tail_off: 4094, ..g },
            Geometry { map_len: 2048, ..g },
            Geometry { cq_head_off: 196, ..g },
            Geometry { data_off: 3000, ..g },
        ] {
            let mut q = page(IO_RING_VERSION);
            put_geometry(&mut q, bad);
            kernel(&[w as isize]);
            set(|k| k.ring_va = q.0.as_mut_ptr() as u64);
            assert_eq!(ring::setup().err(), Some(RingError::Abi), "{bad:?}");
            assert_eq!(closed(), vec![w], "the handle of a ring it cannot use is closed");
        }
    }

    /// `room` counts the SQ entries a builder may still fill; a full SQ takes
    /// none. **Canary:** answer `SQ_SIZE` always: the full-SQ line goes red.
    #[test]
    fn room_counts_what_the_kernel_has_not_consumed() {
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        assert_eq!(r.room(), SQ_SIZE);
        assert!(r.nop(0));
        assert_eq!(r.room(), SQ_SIZE - 1);
        for _ in 1..SQ_SIZE {
            assert!(r.nop(0));
        }
        assert_eq!(r.room(), 0, "a full SQ has room");
        assert!(!r.nop(0));
    }

    /// A port is created on the caller's Domain; each source binds with its
    /// type, its handle and the key; an unbind of nothing is `NoSource`; a
    /// refused bind of calls is `NotServer`.
    #[test]
    fn a_port_binds_its_sources_by_type_handle_and_key() {
        let pw = word::<targets::Port>(5);
        kernel(&[pw as isize, 0, 0, 0, -1, -(Status::NotFound as isize), 0]);
        let port = port::create().expect("created");
        let ep = CapRef::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(6)).unwrap();
        let dom = CapRef::<targets::Domain>::from_raw(word::<targets::Domain>(7)).unwrap();
        assert_eq!(port::bind(port.as_ref(), port::Source::Calls(ep), 11), Ok(()));
        assert_eq!(port::bind(port.as_ref(), port::Source::Timer { deadline_ns: 99 }, 12), Ok(()));
        assert_eq!(port::bind(port.as_ref(), port::Source::Domain(dom), 13), Ok(()));
        assert_eq!(port::bind(port.as_ref(), port::Source::Calls(ep), 14), Err(PortError::NotServer));
        assert_eq!(port::unbind(port.as_ref(), port::Kind::Timer, 12), Err(PortError::NoSource));
        assert_eq!(port::destroy(port.as_ref()), Ok(()));
        let c = calls();
        assert_eq!(c[0].1[1], DOMAIN_CREATE_PORT as u64);
        assert_eq!(c[1].1, [pw as u64, PORT_BIND as u64, PORT_SRC_CALLS, ep.raw() as u64, 11, 0]);
        assert_eq!(c[2].1, [pw as u64, PORT_BIND as u64, PORT_SRC_TIMER, 99, 12, 0]);
        assert_eq!(c[3].1, [pw as u64, PORT_BIND as u64, PORT_SRC_DOMAIN, dom.raw() as u64, 13, 0]);
        assert_eq!(c[5].1[2], PORT_SRC_TIMER | PORT_BIND_F_REMOVE);
        assert_eq!(c[6].1[1], PORT_DESTROY as u64);
        assert!(closed().is_empty(), "a destroy keeps the word");
        drop(port);
        assert_eq!(closed(), vec![pw]);
    }

    /// A wait past its deadline and an empty poll are no event, not an error;
    /// the port's refusals come back named.
    #[test]
    fn nothing_ready_is_none_and_a_refusal_is_named() {
        let port = Cap::<targets::Port>::from_raw(word::<targets::Port>(1)).unwrap();
        kernel(&[0, 16, -(Status::Again as isize), 16, -(Status::CapStale as isize), -(Status::TableFull as isize)]);
        assert_eq!(port::wait(port.as_ref(), 5).map(|e| e.is_some()), Ok(false));
        assert_eq!(port::wait(port.as_ref(), u64::MAX).map(|e| e.is_some()), Ok(true));
        assert_eq!(port::poll(port.as_ref()).map(|e| e.is_some()), Ok(false));
        assert_eq!(port::poll(port.as_ref()).map(|e| e.is_some()), Ok(true));
        assert_eq!(port::wait(port.as_ref(), 0).err(), Some(PortError::Cap(CapError::Stale)));
        assert_eq!(port::wait(port.as_ref(), 0).err(), Some(PortError::Cap(CapError::NoSpace)));
        let c = calls();
        assert_eq!((c[0].0, c[0].1[0], c[0].1[2]), (SYS_PORT_WAIT, port.raw() as u64, 5));
        let _ = port.into_raw();
    }

    /// The register-form call: the reply's four words, or the refusal named;
    /// the endpoint creation is an op of the caller's Domain.
    #[test]
    fn a_register_call_answers_the_reply_words() {
        let ew = word::<targets::Endpoint>(2);
        kernel(&[ew as isize, 42, -1, -(Status::PeerDied as isize)]);
        set(|k| k.regs = (0, [7, 8, 9, 0], 0));
        let ep = ipc::create_endpoint().expect("created");
        assert_eq!(ipc::call(ep.as_ref(), [41, 0, 0, 0]), Ok([42, 7, 8, 9]));
        assert_eq!(ipc::call(ep.as_ref(), [41, 0, 0, 0]), Err(IpcError::Refused));
        assert_eq!(ipc::call(ep.as_ref(), [41, 0, 0, 0]), Err(IpcError::PeerDied));
        let c = calls();
        assert_eq!(c[0].1[1], DOMAIN_CREATE_ENDPOINT as u64);
        assert_eq!(c[1], (SYS_IPC_CALL, [ew as u64, 0, 41, 0, 0, 0]));
        drop(ep);
        assert_eq!(closed(), vec![ew]);
    }

    /// A move that fails hands the handle back; one that succeeds gives the
    /// word up: neither closes it.
    #[test]
    fn a_failed_move_hands_the_handle_back() {
        let ep = CapRef::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(2)).unwrap();
        let shm = Cap::<targets::Shm>::from_raw(word::<targets::Shm>(9)).unwrap();
        kernel(&[-1, 0]);
        let (e, back) = ipc::call_moving(ep, [1, 0, 0, 0], shm).expect_err("refused");
        assert_eq!((e, back.raw()), (IpcError::Refused, word::<targets::Shm>(9)));
        assert!(ipc::call_moving(ep, [1, 0, 0, 0], back).is_ok());
        assert!(closed().is_empty());
        assert_eq!(calls()[1].0, SYS_IPC_CALL);
    }

    /// The replies: `Over` (the exchange is gone), `NotOwner` is `NotHolder`;
    /// a reply-and-accept that delivered and found nothing is `Ok(None)`; an
    /// accept with nothing is `None`.
    #[test]
    fn the_replies_name_a_call_that_is_over_or_not_held() {
        kernel(&[0, -(Status::Over as isize), 0x40, -1, -(Status::NotOwner as isize), -1, 0x41]);
        set(|k| k.regs = (77, [1, 2, 3, 4], 0));
        assert_eq!(ipc::reply(0x40, [1, 0, 0, 0]), Ok(()));
        assert_eq!(ipc::reply(0x40, [1, 0, 0, 0]), Err(IpcError::Over));
        let next = ipc::reply_accept(0x40, [1, 0, 0, 0]).expect("delivered").expect("a request");
        assert_eq!((next.handle, next.caller_tid, next.words, next.delivered), (0x40, 77, [1, 2, 3, 4], true));
        assert_eq!(ipc::reply_accept(0x40, [1, 0, 0, 0]).map(|r| r.is_none()), Ok(true));
        assert_eq!(ipc::reply_accept(0x40, [1, 0, 0, 0]).err(), Some(IpcError::NotHolder));
        assert!(ipc::accept().is_none());
        set(|k| k.regs = (FAST_ACCEPT_SENTINEL, [0; 4], 0));
        let r = ipc::accept().expect("a handle");
        assert_eq!((r.handle, r.slot, r.delivered), (0x41, 1, false));
    }

    /// The descriptor-form accept: `-1` (nothing in the blocking wait) and
    /// `Again` (nothing queued, polling) are no call, not errors.
    #[test]
    fn a_descriptor_accept_of_nothing_is_none() {
        kernel(&[5, -1, -(Status::Again as isize), -(Status::Fault as isize), 0, -(Status::Over as isize)]);
        let mut m = MsgDesc::default();
        assert_eq!(ipc::accept_msg(&mut m), Ok(Some(5)));
        assert_eq!(ipc::accept_msg(&mut m), Ok(None));
        assert_eq!(ipc::accept_msg_poll(&mut m), Ok(None));
        assert_eq!(ipc::accept_msg_poll(&mut m), Err(IpcError::Fault));
        assert_eq!(ipc::reply_msg(5, &m), Ok(()));
        let worker = word::<targets::Thread>(3);
        let worker = Cap::<targets::Thread>::from_raw(worker).expect("a Thread word");
        assert_eq!(ipc::reply_delegate(5, worker.as_ref()), Err(IpcError::Over));
        let c = calls();
        assert_eq!(c[2].1[1], IPC_ACCEPT_F_POLL);
        assert_eq!(c[5], (SYS_IPC_REPLY_DELEGATE, [5, u64::from(worker.raw()), 0, 0, 0, 0]), "the handle, not a number");
        drop(worker);
        assert_eq!(closed(), vec![word::<targets::Thread>(3)]);
    }

    extern "C" fn no_entry(_: u64, _: u64, _: u64) -> ! {
        unreachable!()
    }

    /// **A thread create hands back the new thread's handle:** the word the
    /// call answers, typed `Cap<Thread>`, closed once when dropped. A failed
    /// create is its family's error, and holds nothing.
    #[test]
    fn a_thread_create_holds_the_threads_handle() {
        use azos_abi::call_error::ThreadError;
        let h = word::<targets::Thread>(4);
        kernel(&[h as isize, -(Status::Again as isize), -(Status::TableFull as isize), -1]);
        let t = thread::create(no_entry, 0x1000, 7, core::ptr::null_mut()).expect("started");
        assert_eq!(t.raw(), h);
        assert_eq!(thread::create(no_entry, 0x1000, 7, core::ptr::null_mut()).err(), Some(ThreadError::Again));
        assert_eq!(
            thread::create_with_tls(no_entry, 0x1000, 7, core::ptr::null_mut(), 0x50).err(),
            Some(ThreadError::Cap(CapError::NoSpace))
        );
        assert_eq!(thread::create(no_entry, 0x1000, 7, core::ptr::null_mut()).err(), Some(ThreadError::Refused));
        let c = calls();
        let entry: super::ThreadEntry = no_entry;
        assert_eq!(c[0], (SYS_THREAD_CREATE, [entry as usize as u64, 0x1000, 7, 0, 0, 0]));
        assert_eq!(c[2].1[4], 0x50, "the thread pointer");
        assert!(closed().is_empty());
        drop(t);
        assert_eq!(closed(), vec![h], "closed once");
    }
}

/// The devices (`device`), as shipped, over the same fake kernel.
#[cfg(test)]
mod devices {
    use super::*;
    use azos_abi::call_error::DeviceError;
    use azos_abi::cap::{targets, Cap, CapError, CapHandle, CapPerms, CapRef, CapTarget};
    use azos_abi::error::Status;
    use azos_abi::invoke::*;
    use azos_abi::syscall_nr::*;
    use azos_rings::region::SpscBytes;
    use device::{Ack, DmaDir};

    fn word<T: CapTarget>(slot: u16) -> u32 {
        CapHandle::pack(T::TYPE, 3, slot).as_raw()
    }

    fn kernel(answers: &[isize]) {
        K.with(|k| *k.borrow_mut() = Kernel { answers: answers.iter().copied().collect(), ..Kernel::default() });
    }

    fn reply(r: [u64; 4]) {
        K.with(|k| k.borrow_mut().reply = Some(r));
    }

    fn calls() -> Vec<Call> {
        K.with(|k| core::mem::take(&mut k.borrow_mut().calls))
    }

    fn closed() -> Vec<u32> {
        K.with(|k| core::mem::take(&mut k.borrow_mut().closed))
    }

    fn ops() -> Vec<u64> {
        calls().iter().filter(|c| c.0 == SYS_INVOKE).map(|c| c.1[1]).collect()
    }

    /// A device is looked up by the bus's handle as a view of its grant; its
    /// window maps by that handle on the caller's Domain; a refusal is named;
    /// letting the device go closes nothing (the grant is the task's for its
    /// life).
    #[test]
    fn a_device_maps_its_window_by_the_bus_handle() {
        let dw = word::<targets::Mmio>(4);
        kernel(&[dw as isize, 0x6000_0000, -1, -(Status::NotFound as isize)]);
        let dev = device::open(0x21).expect("granted");
        assert_eq!(device::mmio_map(&dev, CapPerms::READ).map(|p| p.as_ptr() as usize), Ok(0x6000_0000));
        assert_eq!(device::mmio_map(&dev, CapPerms::RW).err(), Some(DeviceError::Refused));
        assert_eq!(device::open(0x22).err(), Some(DeviceError::NotFound));
        let c = calls();
        assert_eq!(c[0], (SYS_CAP_INFO, [0, CAP_INFO_LOOKUP, targets::Mmio::TYPE.raw() as u64, 0x21, 0, 0]));
        assert_eq!(c[1].1, [DOMAIN_SELF.as_raw() as u64, DOMAIN_MMIO_MAP as u64, 0x21, CapPerms::READ.bits() as u64, 0, 0]);
        assert_eq!(c[2].1[3], CapPerms::RW.bits() as u64);
        assert_eq!(dev.cap().raw(), dw);
        drop(dev);
        assert!(closed().is_empty(), "a grant is not closed");
    }

    /// A line and a NIC queue are looked up by type and resource as views of
    /// their grants: nothing closes them.
    #[test]
    fn a_line_and_a_queue_are_views_of_their_grants() {
        let (lw, qw) = (word::<targets::Irq>(2), word::<targets::NicQueue>(3));
        kernel(&[lw as isize, qw as isize, -(Status::NotFound as isize)]);
        assert_eq!(device::irq(33).map(|l| l.raw()), Ok(lw));
        assert_eq!(device::nicq(0x0100).map(|q| q.raw()), Ok(qw));
        assert_eq!(device::irq(34).err(), Some(DeviceError::NotFound));
        let c = calls();
        assert_eq!(c[0], (SYS_CAP_INFO, [0, CAP_INFO_LOOKUP, targets::Irq::TYPE.raw() as u64, 33, 0, 0]));
        assert_eq!(c[1].1[2], targets::NicQueue::TYPE.raw() as u64);
        assert!(closed().is_empty());
    }

    /// A line binds to a port on the port, by the line's handle, the key and
    /// the CPU (any when none is asked): the CPU it went to. The ack tells a
    /// live line from a held one.
    #[test]
    fn a_line_binds_on_the_port_and_its_ack_says_live_or_held() {
        let line = CapRef::<targets::Irq>::from_raw(word::<targets::Irq>(2)).unwrap();
        let port = CapRef::<targets::Port>::from_raw(word::<targets::Port>(3)).unwrap();
        kernel(&[1, -(Status::Busy as isize), -(Status::NoDevice as isize), 0, 0, 1, -(Status::NotFound as isize)]);
        assert_eq!(device::irq_bind(line, port, 7, None), Ok(1));
        assert_eq!(device::irq_bind(line, port, 7, Some(2)), Err(DeviceError::Taken));
        assert_eq!(device::irq_bind(line, port, 7, None), Err(DeviceError::NoDevice));
        assert_eq!(device::irq_unbind(line, port), Ok(()));
        assert_eq!(device::irq_ack(line), Ok(Ack::Live));
        assert_eq!(device::irq_ack(line), Ok(Ack::Held));
        assert_eq!(device::irq_ack(line), Err(DeviceError::NotFound));
        let c = calls();
        assert_eq!(c[0].1, [port.raw() as u64, PORT_BIND as u64, PORT_SRC_IRQ, line.raw() as u64, 7, DEVICE_IRQ_CPU_ANY]);
        assert_eq!(c[1].1[5], 2);
        assert_eq!(c[3].1[2], PORT_SRC_IRQ | PORT_BIND_F_REMOVE);
        assert_eq!(c[4].1[..2], [line.raw() as u64, DEVICE_IRQ_ACK as u64]);
        assert!(closed().is_empty(), "a view closes nothing");
    }

    /// A DMA binding answers the bus address, the length and the coherence;
    /// it is unmapped exactly once, by its drop or by an explicit unmap
    /// (which also says how it went).
    ///
    /// **Canary** `dma-unmapped-twice-canary`: the explicit unmap leaves the
    /// drop armed, and the binding is unmapped twice.
    #[test]
    fn a_dma_binding_is_unmapped_exactly_once() {
        let dw = word::<targets::Mmio>(4);
        let shm = Cap::<targets::Shm>::from_raw(word::<targets::Shm>(5)).unwrap();
        // The last answer is for a second unmap, which must not come.
        kernel(&[dw as isize, 0, 0, -(Status::Busy as isize), 0, -(Status::Io as isize), 0]);
        let dev = device::open(0x21).expect("granted");
        reply([0x8000_0000, 0x4000, 1, 0]);
        let m = device::dma_map(&dev, &shm, DmaDir::Bidirectional).expect("bound");
        assert_eq!((m.bus(), m.len(), m.coherent()), (0x8000_0000, 0x4000, true));
        drop(m);
        assert_eq!(device::dma_map(&dev, &shm, DmaDir::FromDevice).err(), Some(DeviceError::Taken));
        let m = device::dma_map(&dev, &shm, DmaDir::ToDevice).expect("bound");
        assert_eq!(device::dma_unmap(m), Err(DeviceError::Io));
        let c: Vec<_> = calls().into_iter().filter(|c| c.0 == SYS_INVOKE).collect();
        let unmaps = c.iter().filter(|c| c.1[1] == DEVICE_DMA_UNMAP as u64).count();
        assert_eq!(unmaps, 2, "two bindings, each unmapped once");
        assert_eq!(c[0].1, [dw as u64, DEVICE_DMA_MAP as u64, shm.raw() as u64, DMA_BIDIRECTIONAL, 0, 0]);
        assert_eq!(c[1].1[..3], [dw as u64, DEVICE_DMA_UNMAP as u64, shm.raw() as u64]);
        assert_eq!(c[3].1[3], DMA_TO_DEVICE);
        let _ = shm.into_raw();
    }

    /// The kit's ring-3 DMA calls (`KitDma`, under `azos_drvkit::ring3::Ring3Dma`):
    /// one contiguous read-write object, mapped, bound to the device; a
    /// device that does not snoop is refused and its object goes back
    /// (unbound, then released with its mapping); a free does the same.
    #[test]
    fn kit_dma_binds_one_object() {
        use azos_drvkit::{Direction, Dma, DmaBuf, DmaError};
        let dw = word::<targets::Mmio>(4);
        let ow = word::<targets::Shm>(9) as isize;
        kernel(&[dw as isize, ow, 0x4000_0000, 0, 0, 0, ow, 0x4000_8000, 0, 0, 0]);
        let dev = device::open(0x21).expect("granted");
        let dma = azos_drvkit::ring3::Ring3Dma::new(device::KitDma { dev: &dev });
        reply([0x8000_0000, 0x2000, 1, 0]);
        let b = dma.alloc(5000, Direction::FromDevice).expect("bound");
        assert_eq!((b.cpu() as usize, b.bus(), b.len()), (0x4000_0000, 0x8000_0000, 5000));
        assert_eq!(dma.free(b), Ok(()));
        reply([0x8000_0000, 0x1000, 0, 0]);
        assert_eq!(dma.alloc(100, Direction::ToDevice).err(), Some(DmaError::NonCoherent));
        let c = calls();
        assert_eq!(c[1], (SYS_MO_CREATE, [2, 1 | SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT, 0, 0, 0, 0]));
        assert_eq!(c[2].0, SYS_MO_MAP);
        assert_eq!(c[3].1[..4], [dw as u64, DEVICE_DMA_MAP as u64, ow as u64, DMA_FROM_DEVICE]);
        assert_eq!(c[4].1[..3], [dw as u64, DEVICE_DMA_UNMAP as u64, ow as u64]);
        assert_eq!(c[5], (SYS_MO_UNMAP, [ow as u64, 0, 0, 0, 0, 0]));
        assert_eq!(c[9].1[1], DEVICE_DMA_UNMAP as u64, "the refused object is unbound");
        assert_eq!(c[10].0, SYS_MO_UNMAP, "and released");
        assert!(closed().is_empty());
    }

    /// A port range is looked up by its range, then opened; an empty range
    /// never traps; a close is one trap, and no second on drop; a range that
    /// did not open keeps its grant (another thread may have it open).
    #[test]
    fn a_port_range_opens_by_its_grant_and_closes_once() {
        let pw = word::<targets::IoPorts>(6);
        kernel(&[pw as isize, 0, 0, -(Status::NotFound as isize), pw as isize, -(Status::NoDevice as isize)]);
        let io = device::ioport_open(0x40, 4).expect("opened");
        assert_eq!(io.bounds(), (0x40, 0x43));
        assert_eq!(device::ioport_close(io), Ok(()));
        assert!(closed().is_empty(), "closed by the call, not again by a drop");
        assert_eq!(device::ioport_open(0x40, 0).err(), Some(DeviceError::Invalid));
        assert_eq!(device::ioport_open(0x60, 1).err(), Some(DeviceError::NotFound));
        assert_eq!(device::ioport_open(0x40, 4).err(), Some(DeviceError::NoDevice));
        assert!(closed().is_empty(), "a range that did not open is not closed");
        let c = calls();
        let range = azos_abi::cap::ioport_range(0x40, 4).unwrap() as u64;
        assert_eq!(c[0], (SYS_CAP_INFO, [0, CAP_INFO_LOOKUP, targets::IoPorts::TYPE.raw() as u64, range, 0, 0]));
        assert_eq!(c[1].1[..2], [pw as u64, DEVICE_IOPORT_ENABLE as u64]);
        assert_eq!(c[2], (SYS_CAP_CLOSE, [pw as u64, 0, 0, 0, 0, 0]));
        assert_eq!(c.len(), 6, "the empty range trapped");
    }

    #[repr(align(64))]
    struct Region([u8; 1024]);

    /// A NIC queue attaches on two mapped rings whose geometry the kernel
    /// wrote, answers the MAC, the frame size and the stamp, kicks on the
    /// queue, and is detached before its rings close; the queue's grant stays.
    #[test]
    fn a_nic_queue_runs_on_its_rings_and_detaches_on_drop() {
        let (mut rx, mut tx) = (Box::new(Region([0; 1024])), Box::new(Region([0; 1024])));
        let (rx_at, tx_at) = (rx.0.as_mut_ptr() as usize, tx.0.as_mut_ptr() as usize);
        for at in [rx_at, tx_at] {
            SpscBytes { base: at, cap: 4, slot_bytes: 128 }.init();
        }
        let q = CapRef::<targets::NicQueue>::from_raw(word::<targets::NicQueue>(1)).unwrap();
        let (rw, tw) = (word::<targets::Shm>(2), word::<targets::Shm>(3));
        let (r, t) = (Cap::<targets::Shm>::from_raw(rw).unwrap(), Cap::<targets::Shm>::from_raw(tw).unwrap());
        kernel(&[rx_at as isize, tx_at as isize, 0, 3, -(Status::Busy as isize), 0]);
        let mac = [2, 0, 0, 0, 0, 9];
        reply([azos_abi::nic_queue::mac_word(mac), 1514, azos_abi::nic_queue::STAMP_HW as u64, 0]);
        let rings = device::nicq_attach(q, r, t, 1024).expect("attached");
        assert_eq!((rings.mac(), rings.frame_max(), rings.stamp()), (mac, 1514, azos_abi::nic_queue::STAMP_HW));
        assert_eq!((rings.rx().base, rings.tx().base, rings.rx().cap), (rx_at, tx_at, 4));
        assert_eq!(device::nicq_kick(rings.queue()), Ok(3));
        assert_eq!(device::nicq_kick(rings.queue()), Err(DeviceError::Taken));
        drop(rings);
        let c = calls();
        assert_eq!(c[0], (SYS_MO_MAP, [rw as u64, 0, 0, 0, 0, 0]));
        assert_eq!(c[2].1, [word::<targets::NicQueue>(1) as u64, QUEUE_NICQ_ATTACH as u64, rw as u64, tw as u64, 0, 0]);
        assert_eq!(c[5].1[1], QUEUE_NICQ_DETACH as u64);
        assert_eq!(closed(), vec![rw, tw], "detached, then its rings closed, and the queue's grant kept");
    }

    /// A refused attach closes the regions, keeps the queue's grant and
    /// detaches nothing; a capability refusal is named.
    #[test]
    fn a_refused_attach_gives_everything_back() {
        let q = CapRef::<targets::NicQueue>::from_raw(word::<targets::NicQueue>(1)).unwrap();
        let (r, t) = (Cap::<targets::Shm>::from_raw(word::<targets::Shm>(2)).unwrap(), Cap::<targets::Shm>::from_raw(word::<targets::Shm>(3)).unwrap());
        kernel(&[0x1000, 0x2000, -(Status::CapPerms as isize)]);
        assert_eq!(device::nicq_attach(q, r, t, 4096).err(), Some(DeviceError::Cap(CapError::MissingPerms)));
        assert_eq!(ops(), vec![QUEUE_NICQ_ATTACH as u64]);
        assert_eq!(closed().len(), 2);
    }
}
