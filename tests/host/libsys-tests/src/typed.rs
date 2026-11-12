// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The typed calls of `libsys` (`domain`, `time`, `sched`, `caps`, `mem`)
//! over a fake kernel. The modules are pulled in as shipped; their `super::`
//! is this module, whose trap functions record each call and answer the word
//! the test queued, as the kernel's handler would.

use std::cell::RefCell;
use std::collections::VecDeque;

use azos_abi::ipc_msg::MsgDesc;
use azos_abi::syscall_nr::{SYS_INVOKE, SYS_SPAWN_EX};
use azos_abi::ushell::{SpawnReq, SPAWN_F_DOMAIN_CAP, SPAWN_REQ_DOMAIN_CAP_OFFSET};

pub(crate) use crate::libsys::has_nul;

#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/caps.rs"]
pub mod caps;
#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/domain.rs"]
pub mod domain;
#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/mem.rs"]
pub mod mem;
#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/sched.rs"]
pub mod sched;
#[allow(dead_code)]
#[path = "../../../../crates/core/libsys/src/time.rs"]
pub mod time;

/// One trap: the number and its six argument words.
type Call = (u64, [u64; 6]);

#[derive(Default)]
struct Kernel {
    calls: Vec<Call>,
    answers: VecDeque<isize>,
    /// What a spawn that asks for the Domain handle finds written back.
    domain_cap: u32,
    /// What `DOMAIN_WAIT` writes through its status pointer.
    exit_code: i32,
    closed: Vec<u32>,
}

thread_local! {
    static K: RefCell<Kernel> = RefCell::new(Kernel::default());
}

fn trap(nr: u64, a: [u64; 6]) -> isize {
    K.with(|k| {
        let mut k = k.borrow_mut();
        k.calls.push((nr, a));
        let r = k.answers.pop_front().expect("a trap the test queued no answer for");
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

pub(crate) fn invoke(handle: u32, op: u16, w: [u64; 4]) -> (isize, [u64; 4]) {
    let r = trap(SYS_INVOKE, [handle as u64, op as u64, w[0], w[1], w[2], w[3]]);
    if op == azos_abi::invoke::DOMAIN_WAIT && r > 0 && w[1] != 0 {
        // SAFETY: the wrapper passed a pointer to its own `i32`.
        unsafe { (w[1] as *mut i32).write(K.with(|k| k.borrow().exit_code)) };
    }
    (r, w)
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
    use azos_abi::call_error::{DomainError, MemError, SchedError, SleepError, SpawnError, StopError, TableError, WaitError};
    use azos_abi::cap::{targets, Cap, CapHandle, CapPerms, CapTarget, CapError};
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
        let child = domain::spawn(b"/fat/CAT.ELF\0", Some(&mut req)).expect("spawned");
        assert_eq!(child.id, 7);
        let task = child.task.expect("a Domain handle");
        assert_eq!(task.raw(), dom, "the handle the kernel wrote, not the call's value");
        assert!(Cap::<targets::Domain>::from_raw(task.into_raw()).map(Cap::into_raw).is_some());
        assert_ne!(req.flags & SPAWN_F_DOMAIN_CAP, 0, "the handle is always asked for");
        let c = calls();
        assert_eq!(c.len(), 1, "one trap");
        assert_eq!(c[0].0, SYS_SPAWN_EX);
    }

    /// No request is a request of no arguments: the handle is still asked
    /// for; a kernel without Domain handles writes none and the child has no
    /// handle; a name without its NUL never reaches the kernel.
    #[test]
    fn a_spawn_without_a_request_or_a_handle() {
        kernel(&[9]);
        set(|k| k.domain_cap = word::<targets::Domain>(2));
        let child = domain::spawn(b"/fat/HELLO.ELF\0", None).expect("spawned");
        assert_eq!(child.task.as_ref().map(|t| t.raw()), Some(word::<targets::Domain>(2)));
        drop(child);
        assert_eq!(closed(), vec![word::<targets::Domain>(2)], "the dropped child closes its handle once");
        kernel(&[9]);
        let child = domain::spawn(b"/fat/HELLO.ELF\0", None).expect("spawned");
        assert!(child.task.is_none(), "no handle written: none held");
        drop(child);
        assert!(closed().is_empty(), "nothing to close");
        kernel(&[]);
        assert_eq!(domain::spawn(b"/fat/HELLO.ELF", None).err(), Some(SpawnError::Invalid));
        assert!(calls().is_empty(), "refused before the trap");
    }

    #[test]
    fn a_refused_spawn_decodes_to_its_family() {
        for (w, e) in [(-1, SpawnError::Refused), (-13, SpawnError::NoGrant), (-16, SpawnError::Busy), (-24, SpawnError::Cap(CapError::NoSpace))] {
            kernel(&[w]);
            assert_eq!(domain::spawn(b"/fat/X.ELF\0", None).err(), Some(e), "word {w}");
        }
        assert!(closed().is_empty(), "a refused spawn holds nothing");
    }

    /// The stop goes through the handle with the how, the code and the
    /// subtree flag; the kernel's refusals come back named.
    #[test]
    fn a_stop_names_the_domain_by_its_handle() {
        let dom = Cap::<targets::Domain>::from_raw(word::<targets::Domain>(4)).unwrap();
        kernel(&[2, -11, -3, -202]);
        assert_eq!(domain::stop(&dom, domain::Stop::force(9).subtree()), Ok(2));
        assert_eq!(domain::stop(&dom, domain::Stop::request(15)), Err(StopError::Contained));
        assert_eq!(domain::stop(&dom, domain::Stop::request(15)), Err(StopError::NoTask));
        assert_eq!(domain::stop(&dom, domain::Stop::request(15)), Err(StopError::Cap(CapError::Stale)));
        let c = calls();
        assert_eq!(c[0], (SYS_ALERT, [dom.raw() as u64, KILL_FORCE, 9, KILL_SUBTREE, 0, 0]));
        assert_eq!(c[1], (SYS_ALERT, [dom.raw() as u64, KILL_REQUEST, 15, 0, 0, 0]));
        drop(dom);
        assert_eq!(closed().len(), 1);
    }

    /// The wait names the child by its id and reads the exit code; a child
    /// still running is `Pending`, one not ours `NotHeld`.
    #[test]
    fn a_wait_answers_the_exit_code() {
        let child = domain::Spawned { task: None, id: 12 };
        kernel(&[12, -1, -10, -4]);
        set(|k| k.exit_code = 3);
        assert_eq!(domain::wait(&child, 0), Ok(3));
        assert_eq!(domain::wait(&child, 0), Err(WaitError::Pending));
        assert_eq!(domain::wait(&child, 0), Err(WaitError::NotHeld));
        assert_eq!(domain::wait(&child, azos_abi::invoke::WAIT_FOREVER), Err(WaitError::Interrupted));
        let c = calls();
        assert_eq!((c[0].1[0], c[0].1[1], c[0].1[2]), (DOMAIN_SELF.as_raw() as u64, DOMAIN_WAIT as u64, 12));
        assert_eq!(c[3].1[4], azos_abi::invoke::WAIT_FOREVER);
    }

    #[test]
    fn a_pledge_answers_the_mask_in_force() {
        kernel(&[0x0100_0003, -13]);
        assert_eq!(domain::pledge(3), Ok(0x0100_0003));
        assert_eq!(domain::pledge(7), Err(DomainError::Denied));
        assert_eq!(calls()[0].1[1], DOMAIN_PLEDGE as u64);
    }

    /// A revoke keeps the handle in place: it becomes the replacement, the
    /// stale word is not closed (that would be a trap answering `ECAPSTALE`),
    /// and the drop closes the replacement once. A failed revoke leaves it.
    #[test]
    fn a_revoke_replaces_the_handle_without_closing_the_stale_word() {
        let (old, new) = (word::<targets::Endpoint>(1), word::<targets::Endpoint>(2));
        let mut h = Cap::<targets::Endpoint>::from_raw(old).unwrap();
        kernel(&[new as isize, -24]);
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
        kernel(&[shm as isize, -2, 0]);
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
        kernel(&[word::<targets::Endpoint>(8) as isize, -216]);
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
        kernel(&[0, 1, -22]);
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
        kernel(&[0, -16, 0]);
        let dl = sched::Class::Deadline { prio: 2, runtime_us: 500, period_us: 2000, warrant: warrant.as_ref() };
        assert_eq!(sched::schedule(dl), Ok(()));
        assert_eq!(sched::schedule(sched::Class::Fair { prio: 1 }), Err(SchedError::Busy));
        assert_eq!(sched::qos(sched::Qos::Background), Ok(()));
        let c = calls();
        assert_eq!(c[0], (SYS_SCHEDCTL, [0, SCHEDCTL_CLASS_DL, 2, 500, 2000, warrant.raw() as u64]));
        assert_eq!(c[1], (SYS_SCHEDCTL, [0, SCHEDCTL_CLASS_FAIR, 1, 0, 0, 0]));
        assert_eq!(c[2], (SYS_SCHEDCTL, [0, SCHEDCTL_HINT_QOS, QOS_BACKGROUND as u64, 0, 0, 0]));
        let _ = warrant.into_raw();
    }

    #[test]
    fn a_map_answers_the_base_or_its_refusal() {
        let shm = Cap::<targets::Shm>::from_raw(word::<targets::Shm>(1)).unwrap();
        kernel(&[0x4000_0000, -1, 0x5000_0000, -16]);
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
}
