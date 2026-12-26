// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Typed `libsys` calls over a fake kernel. The modules are included as shipped: `super` is this file, and its traps record each call and return the queued word.

use std::cell::RefCell;
use std::collections::VecDeque;

use azos_abi::ipc_msg::MsgDesc;
use azos_abi::syscall_nr::{SYS_INVOKE, SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY_ACCEPT, SYS_RING_SETUP, SYS_SPAWN_EX};
use azos_abi::ushell::{SpawnReq, SPAWN_F_DOMAIN_CAP, SPAWN_REQ_DOMAIN_CAP_OFFSET};

pub(crate) use crate::libsys::{below_root, has_nul};

/// `azos_libsys` leaves these items out on riscv32; the host builds them all.
macro_rules! word64 {
    ($($item:item)*) => { $( $item )* };
}

#[allow(dead_code, reason = "The host fixture exercises the encoder under cfg(test)")]
#[path = "../../../../crates/core/libsys/src/spawn.rs"]
pub mod spawn;

#[expect(dead_code, reason = "the fixture exercises selected capability calls through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/caps.rs"]
pub mod caps;
#[expect(dead_code, reason = "the fixture exercises selected device calls through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/device.rs"]
pub mod device;
#[expect(dead_code, reason = "the fixture exercises selected domain calls through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/domain.rs"]
pub mod domain;
#[expect(dead_code, reason = "the fixture exercises selected IPC calls through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/ipc.rs"]
pub mod ipc;
#[expect(dead_code, reason = "the fixture exercises selected filesystem calls through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/fs.rs"]
pub mod fs;
#[expect(dead_code, reason = "the fixture exercises selected memory calls through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/mem.rs"]
pub mod mem;
#[allow(dead_code, reason = "cfg(test) exercises the module calls through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/module.rs"]
pub mod module;
#[allow(dead_code, reason = "cfg(test) exercises the socket calls through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/net.rs"]
pub mod net;
#[expect(dead_code, reason = "the fixture exercises selected port calls through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/port.rs"]
pub mod port;
#[expect(dead_code, reason = "the fixture exercises selected ring calls through a fake syscall")]
#[expect(unused_imports, reason = "the fixture exercises selected ring calls through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/ring.rs"]
pub mod ring;
#[expect(dead_code, reason = "the fixture exercises selected scheduler calls through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/sched.rs"]
pub mod sched;
#[allow(dead_code, reason = "cfg(test) exercises the time wrappers through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/time.rs"]
pub mod time;

/// `std::process`'s child, as `azos_stdrt` compiles it: over `domain` and `spawn` of this same list.
#[allow(dead_code, reason = "cfg(test) exercises the child through a fake syscall")]
#[path = "../../../../crates/core/stdrt/src/native/process.rs"]
pub mod process;

#[allow(dead_code, reason = "cfg(test) exercises the thread wrappers through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/thread.rs"]
pub mod thread;
#[allow(dead_code, reason = "cfg(test) exercises the swap wrappers through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/swap.rs"]
pub mod swap;

#[allow(dead_code, reason = "cfg(test) exercises the futex calls through a fake syscall")]
#[path = "../../../../crates/core/libsys/src/pi_word.rs"]
mod pi_word;
use super::status_of;

/// The safe forms of the trap, over this file's `invoke`.
#[allow(dead_code, reason = "the fixture exercises selected forms through a fake syscall")]
#[path = "../../../../crates/core/rt-core/src/checked.rs"]
mod checked;
pub(crate) use checked::{invoke_args, invoke_desc_values, invoke_name, invoke_reads, invoke_values, invoke_writes, Name};

pub type ThreadEntry = extern "C" fn(u64, u64, u64) -> !;

type Call = (u64, [u64; 6]);

#[derive(Default)]
struct Kernel {
    calls: Vec<Call>,
    answers: VecDeque<isize>,
    /// What a spawn that asks for the Domain handle finds written back.
    domain_cap: u64,
    /// The handle a failed descriptor-form call or spawn finds written over its first entry: what came back.
    came_back: Option<u64>,
    /// What `DOMAIN_WAIT` answers in its first reply word.
    exit_code: i32,
    closed: Vec<azos_abi::cap::HandleWord>,
    /// What `NODE_STATAT` writes through its record pointer.
    stat: Option<[u8; azos_abi::syscall_nr::STAT_BYTES]>,
    /// What a ring setup writes as the page's address.
    ring_va: u64,
    /// Register-form results in a1..a6: the caller (a1), the words, then the moved handle (a6).
    regs: (u64, [u64; 4], u64),
    /// The reply words of the next `SYS_INVOKE` (its words when none).
    reply: Option<[u64; 4]>,
    /// The directory `NODE_READDIR` lists.
    dir: Vec<azos_abi::fs::DirItem<'static>>,
}

thread_local! {
    static K: RefCell<Kernel> = RefCell::new(Kernel::default());
}

fn trap(nr: u64, a: [u64; 6]) -> isize {
    // The kernel's own rule: a wrapper that leaves an unnamed register or word set is refused.
    assert!(azos_abi::syscall_nr::unused_args_zero(nr, &a, 64), "call {nr} with {a:x?}");
    if nr == SYS_INVOKE {
        let w = [a[2], a[3], a[4], a[5], 0, 0, 0, 0];
        assert!(azos_abi::invoke::unused_words_zero(a[1] as u16, &w), "op {:#x} with {w:x?}", a[1]);
    }
    K.with(|k| {
        let mut k = k.borrow_mut();
        k.calls.push((nr, a));
        let r = k.answers.pop_front().expect("a trap the test queued no answer for");
        if nr == SYS_RING_SETUP && r > 0 {
            // SAFETY: the wrapper passed its own 8-byte out-word.
            unsafe { (a[0] as *mut [u8; 8]).write(k.ring_va.to_le_bytes()) };
        }
        if nr == SYS_IPC_CALL && r < 0 && a[1] != 0 {
            if let Some(h) = k.came_back {
                // SAFETY: the wrapper passed its own descriptor.
                unsafe { (*(a[1] as *mut MsgDesc)).caps[0].handle = h };
            }
        }
        if nr == SYS_SPAWN_EX && r < 0 {
            if let Some(h) = k.came_back {
                // SAFETY: the wrapper passed its own request block, whose move list follows the fixed fields.
                unsafe { ((a[1] as usize + azos_abi::ushell::SPAWN_REQ_SIZE) as *mut [u8; 8]).write(h.to_le_bytes()) };
            }
        }
        if nr == SYS_SPAWN_EX && r > 0 && a[1] != 0 {
            // SAFETY: the wrapper passed its own request block.
            let raw = unsafe { core::slice::from_raw_parts_mut(a[1] as *mut u8, azos_abi::ushell::SPAWN_REQ_SIZE) };
            let req = SpawnReq::from_bytes(raw).unwrap();
            if req.flags & SPAWN_F_DOMAIN_CAP != 0 {
                raw[SPAWN_REQ_DOMAIN_CAP_OFFSET..SPAWN_REQ_DOMAIN_CAP_OFFSET + 8].copy_from_slice(&k.domain_cap.to_le_bytes());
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
    if nr == SYS_INVOKE {
        // SAFETY: the descriptor form passes its own descriptor. Its first words are recorded, as the register form's are.
        let w = unsafe { &(*(a2 as *const MsgDesc)).words };
        return trap(nr, [a0, a1, w[0], w[1], w[2], w[3]]);
    }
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

/// Root items `device`'s kit glue names, the same ones `azos_libsys` defines.
pub(crate) fn page_size() -> usize {
    4096
}
pub(crate) const SHM_RW: u64 = 1;
pub(crate) fn vdso_now_ns() -> u64 {
    0
}

pub(crate) fn fast_call_regs(endpoint: azos_abi::cap::HandleWord, w: [u64; 4]) -> (isize, [u64; 4]) {
    let r = trap(SYS_IPC_CALL, [endpoint as u64, 0, w[0], w[1], w[2], w[3]]);
    (r, K.with(|k| k.borrow().regs).1)
}

pub(crate) fn fast_accept_regs() -> (isize, u64, [u64; 4], u64) {
    let r = trap(SYS_IPC_ACCEPT, [0; 6]);
    let (caller, words, moved) = K.with(|k| k.borrow().regs);
    (r, caller, words, moved)
}

pub(crate) fn fast_reply_accept_regs(handle: u64, w: [u64; 4]) -> (isize, u64, [u64; 4], u64) {
    let r = trap(SYS_IPC_REPLY_ACCEPT, [handle, 0, w[0], w[1], w[2], w[3]]);
    let (caller, words, moved) = K.with(|k| k.borrow().regs);
    (r, caller, words, moved)
}

pub(crate) unsafe fn invoke(handle: azos_abi::cap::HandleWord, op: u16, w: [u64; 4]) -> (isize, [u64; 4]) {
    let r = trap(SYS_INVOKE, [handle as u64, op as u64, w[0], w[1], w[2], w[3]]);
    if let Some(reply) = K.with(|k| k.borrow_mut().reply.take()) {
        return (r, reply);
    }
    if op == azos_abi::invoke::MEMOBJ_ACQUIRE && r >= 0 {
        // SAFETY: the wrapper passed its own record. Three pages, read-write.
        unsafe { (w[0] as *mut [u8; 8]).write([3, 0, 0, 0, 1, 0, 0, 0]) };
    }
    if op == azos_abi::invoke::DOMAIN_WAIT && r > 0 {
        return (r, [u64::from(K.with(|k| k.borrow().exit_code) as u32), 0, 0, 0]);
    }
    if op == azos_abi::invoke::NODE_READDIR && r >= 0 {
        // SAFETY: the wrapper passed its own buffer and that buffer's length.
        let buf = unsafe { core::slice::from_raw_parts_mut(w[2] as *mut u8, w[3] as usize) };
        let mut used = 0;
        let rest = K.with(|k| k.borrow().dir.iter().filter(|e| e.next > w[1]).copied().collect::<Vec<_>>());
        for e in &rest {
            match e.put(&mut buf[used..]) {
                Some(n) => used += n,
                None => return (r, [used as u64, 0, 0, 0]),
            }
        }
        return (r, [used as u64, 1, 0, 0]);
    }
    if op == azos_abi::invoke::NODE_STATAT && r == 0 {
        if let Some(rec) = K.with(|k| k.borrow().stat) {
            // SAFETY: the wrapper passed its own record of this size.
            unsafe { core::ptr::copy_nonoverlapping(rec.as_ptr(), w[1] as *mut u8, rec.len()) };
        }
    }
    (r, K.with(|k| k.borrow_mut().reply.take()).unwrap_or(w))
}

pub(crate) fn syscall_replies(nr: u64, a: [u64; 6]) -> (isize, [u64; 4]) {
    let r = trap(nr, a);
    (r, K.with(|k| k.borrow_mut().reply.take()).unwrap_or([0; 4]))
}

// What `libsys` defines on the target: here it records the word.
#[no_mangle]
extern "Rust" fn azos_cap_close(raw: azos_abi::cap::HandleWord) {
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

    fn word<T: CapTarget>(slot: u32) -> azos_abi::cap::HandleWord {
        CapHandle::pack_checked(T::TYPE, 3, (slot) as u32).expect("handle fields fit").to_word()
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

    fn closed() -> Vec<azos_abi::cap::HandleWord> {
        K.with(|k| core::mem::take(&mut k.borrow_mut().closed))
    }

    /// The wrapper always sets `SPAWN_F_DOMAIN_CAP` with the out-word zeroed. The call's value is the id `wait` names.
    /// **Canary** `spawned-task-is-tid-canary`: the handle is built from the call's value, so it carries no Domain type tag and the asserts fail.
    #[test]
    fn a_spawn_holds_the_childs_domain_handle_not_its_task_id() {
        let dom = word::<targets::Domain>(5);
        kernel(&[7]);
        set(|k| k.domain_cap = dom as u64);
        let mut req = SpawnReq { version: azos_abi::ushell::SPAWN_REQ_VERSION, ..SpawnReq::default() }.to_bytes();
        let child = domain::spawn(grant(), b"/fat/CAT.ELF\0", Some(&mut req)).expect("spawned");
        assert_eq!(child.id, 7);
        let task = child.task.expect("a Domain handle");
        assert_eq!(task.raw(), dom, "the handle the kernel wrote, not the call's value");
        assert!(Cap::<targets::Domain>::from_raw(task.into_raw()).map(Cap::into_raw).is_some());
        assert_ne!(SpawnReq::from_bytes(&req).unwrap().flags & SPAWN_F_DOMAIN_CAP, 0, "the handle is always asked for");
        let c = calls();
        assert_eq!(c.len(), 1, "one trap");
        assert_eq!(c[0].0, SYS_SPAWN_EX);
        assert_eq!(c[0].1[0], grant().raw() as u64, "the launch grant is the first word");
        // SAFETY: the third word is the path the wrapper passed, 13 bytes.
        let path = unsafe { core::slice::from_raw_parts(c[0].1[2] as *const u8, 13) };
        assert_eq!(path, b"/fat/CAT.ELF\0", "the path is the third");
    }

    /// The caller owns a single request including the move, argument and personality tails.
    /// **Canary** `spawn-copy-tail-canary`: omitting the move bytes loses the role, rights and expiry.
    #[test]
    fn spawn_wire_keeps_large_tails() {
        use azos_abi::ushell::{Move, Role, SPAWN_REQ_SIZE};
        let mut moves = core::array::from_fn::<_, 32, _>(|i| Move::handle(Role::Grant(i as u8), i as u64 + 1));
        moves[31].expiry_ns = 0x0123_4567_89ab_cdef;
        let mut argv = vec![b'x'; 100 * 1024];
        for i in 0..299 { argv[i * 2 + 1] = 0; }
        *argv.last_mut().unwrap() = 0;
        let pers = b"A=1\0B=two\0";
        let mut buf = vec![0; SPAWN_REQ_SIZE + moves.len() * size_of::<Move>() + argv.len() + pers.len()];
        let raw = super::spawn::encode(&mut buf, 0, &moves, &argv, pers).unwrap();
        let req = SpawnReq::from_bytes(raw).unwrap();
        let end = SPAWN_REQ_SIZE + 32 * size_of::<Move>();
        let decoded: Vec<_> = raw[SPAWN_REQ_SIZE..end].chunks_exact(size_of::<Move>()).map(|m| Move::from_bytes(m).unwrap()).collect();
        assert_eq!(decoded, moves);
        assert_eq!(req.argc, 300);
        assert_eq!(req.check_shape(&decoded, &raw[end..end + argv.len()], &raw[end + argv.len()..], 32, 256 * 1024), Ok(()));
        assert_eq!(&raw[end..end + argv.len()], &argv);
        assert_eq!(&raw[end + argv.len()..], pers);
    }

    /// The page limit goes into the request the spawn sends, and the wrapper keeps it while it asks for the handle: the kernel
    /// holds the child to it before the child runs. 0 pages is no limit to set. Mutant `libsys-spawn-limit-dropped`.
    #[test]
    fn a_page_limit_travels_in_the_request() {
        use azos_abi::ushell::{Move, Role, SPAWN_REQ_SIZE};
        let mut buf = vec![0; SPAWN_REQ_SIZE + size_of::<Move>() + 2];
        let raw = super::spawn::encode(&mut buf, 0, &[Move::console()], b"a\0", &[]).unwrap();
        assert_eq!(super::spawn::set_page_limit(raw, 0), None);
        assert_eq!(SpawnReq::from_bytes(raw).unwrap().page_limit, 0);
        assert_eq!(super::spawn::set_page_limit(raw, 16), Some(()));
        let req = SpawnReq::from_bytes(raw).unwrap();
        assert_eq!(req.page_limit, 16);
        assert_eq!(Move::from_bytes(&raw[SPAWN_REQ_SIZE..]).unwrap().role(), Some(Role::Console), "the move list is untouched");
        kernel(&[7]);
        set(|k| k.domain_cap = word::<targets::Domain>(5) as u64);
        let child = domain::spawn(grant(), b"/fat/CAT.ELF\0", Some(raw)).expect("spawned");
        let _ = child.task.map(Cap::into_raw);
        assert_eq!(SpawnReq::from_bytes(raw).unwrap().page_limit, 16, "the handle's flag did not take it out");
        let _ = calls();
    }

    /// A spawn that fails after its move closes what came back: its caller only has the stale word. One that moved
    /// nothing closes nothing. Mutant `libsys-spawn-returned-kept`.
    #[test]
    fn failed_spawn_closes_what_came_back() {
        use azos_abi::ushell::{Move, Role, SPAWN_REQ_SIZE};
        let (sent, now) = (word::<targets::File>(3) as u64, word::<targets::File>(4) as u64);
        let mut buf = [0; SPAWN_REQ_SIZE + size_of::<Move>() + 2];
        let mut spawn = |came_back| {
            kernel(&[-(Status::TableFull as isize), 0]);
            set(|k| k.came_back = came_back);
            let req = super::spawn::encode(&mut buf, 0, &[Move::handle(Role::Out, sent)], b"a\0", &[]).unwrap();
            assert!(domain::spawn(grant(), b"/fat/CAT.ELF\0", Some(req)).is_err());
            calls()[1..].iter().map(|c| (c.0, c.1[0])).collect::<Vec<_>>()
        };
        assert_eq!(spawn(Some(now)), [(SYS_CAP_CLOSE, now)]);
        assert_eq!(spawn(None), []);
    }

    #[test]
    fn spawn_refuses_short_storage() {
        kernel(&[]);
        let mut req = SpawnReq { version: azos_abi::ushell::SPAWN_REQ_VERSION, ..SpawnReq::default() };
        req.version.size += 24;
        assert_eq!(domain::spawn(grant(), b"X\0", Some(&mut req.to_bytes())).err(), Some(SpawnError::Invalid));
        assert!(calls().is_empty());
    }

    fn grant() -> CapRef<'static, targets::Launch> {
        CapRef::from_raw(word::<targets::Launch>(6)).unwrap()
    }

    /// The grant name is the path's last component with the NUL dropped. A grant the caller does not hold is `NoGrant`.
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

    /// No request still asks for the handle. A kernel that writes none leaves the child without one, and a name without its NUL never traps.
    #[test]
    fn a_spawn_without_a_request_or_a_handle() {
        kernel(&[9]);
        set(|k| k.domain_cap = word::<targets::Domain>(2) as u64);
        let child = domain::spawn(grant(), b"/fat/HELLO.ELF\0", None).expect("spawned");
        assert_eq!(child.task.as_ref().map(|t| t.raw()), Some(word::<targets::Domain>(2)));
        drop(child);
        assert_eq!(closed(), vec![word::<targets::Domain>(2)], "the dropped child closes its handle once");
        kernel(&[9]);
        let child = domain::spawn(grant(), b"/fat/HELLO.ELF\0", None).expect("spawned");
        assert!(child.task.is_none(), "no handle written: none held");
        drop(child);
        assert!(closed().is_empty(), "nothing to close");
        kernel(&[9]);
        set(|k| k.domain_cap = 1u64 << 63 | word::<targets::Domain>(2) as u64);
        let child = domain::spawn(grant(), b"/fat/HELLO.ELF\0", None).expect("spawned");
        assert!(child.task.is_none(), "a noncanonical wire handle cannot acquire a typed capability");
        drop(child);
        assert!(closed().is_empty());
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

    fn child(answers: &[isize]) -> super::process::Child {
        let all: Vec<isize> = [word::<targets::Launch>(6) as isize, 7].iter().chain(answers).copied().collect();
        kernel(&all);
        set(|k| k.domain_cap = word::<targets::Domain>(5) as u64);
        let mut room = vec![0; super::process::request_len(0, 4)];
        let c = super::process::start(b"/fat/CAT.ELF\0", b"cat\0", &[], &mut room).ok().expect("started");
        calls();
        c
    }

    /// The kernel gives both the same handle word here, as it may once the first is reaped.
    #[test]
    fn children_have_their_own_numbers() {
        let (a, b) = (child(&[]), child(&[]));
        assert_ne!(a.id(), 0);
        assert_ne!(a.id(), b.id());
    }

    const STILL: isize = -(Status::TimedOut as isize);

    /// `Child::try_wait` asks with no time to wait and `Child::wait` with no limit. The kernel tells an end once, so both answer it again from what they kept.
    /// **Canary.** Pass `WAIT_FOREVER` from `try_wait`: the first assertion on the timeout goes red. Drop the `ended` check in `reap`: a trap with no answer queued.
    #[test]
    fn try_wait_never_sleeps() {
        let mut c = child(&[STILL, 7]);
        assert_eq!(c.try_wait(), Ok(None));
        let asked = calls();
        assert_eq!((asked[0].1[0], asked[0].1[1], asked[0].1[2]), (word::<targets::Domain>(5) as u64, u64::from(azos_abi::invoke::DOMAIN_WAIT), 0));
        set(|k| k.exit_code = 3);
        assert_eq!(c.wait(), Ok(azos_abi::exit_note::ExitNote::Exited(3)));
        assert_eq!(calls()[0].1[2], azos_abi::invoke::WAIT_FOREVER);
        assert_eq!(c.wait(), Ok(azos_abi::exit_note::ExitNote::Exited(3)));
        assert_eq!(c.try_wait(), Ok(Some(azos_abi::exit_note::ExitNote::Exited(3))));
        assert!(calls().is_empty(), "a reaped child is not asked for again");
    }

    /// `Child::stop` (std's `kill`) forces a stop through the child's own handle. A child that already ended is no error, and one already reaped is not asked about.
    /// **Canary.** Make `stop` return `Ok(())` at once: no `SYS_STOP` is recorded.
    #[test]
    fn stop_names_the_childs_domain() {
        let mut c = child(&[1, -(Status::NoTask as isize), -(Status::Denied as isize), 7]);
        assert_eq!(c.stop(), Ok(()));
        let asked = calls();
        assert_eq!((asked[0].0, asked[0].1[0], asked[0].1[1]), (azos_abi::syscall_nr::SYS_STOP, word::<targets::Domain>(5) as u64, azos_abi::ushell::KILL_FORCE));
        assert_eq!(c.stop(), Ok(()), "it ended first");
        assert_eq!(c.stop(), Err(StopError::Denied));
        assert!(c.wait().is_ok());
        calls();
        assert_eq!(c.stop(), Ok(()));
        assert!(calls().is_empty());
        drop(c);
        assert_eq!(closed(), vec![word::<targets::Domain>(5)], "the child's handle closes once");
    }

    /// A start without a launch grant asks the kernel to start nothing.
    #[test]
    fn std_child_needs_a_grant() {
        kernel(&[-(Status::NotFound as isize)]);
        let mut room = vec![0; super::process::request_len(0, 4)];
        assert_eq!(super::process::start(b"/fat/CAT.ELF\0", b"cat\0", &[], &mut room).err(), Some(SpawnError::NoGrant));
        assert!(calls().iter().all(|c| c.0 != SYS_SPAWN_EX));
        assert_eq!(super::process::start(b"/fat/CAT.ELF\0", b"cat", &[], &mut room).err(), Some(SpawnError::Invalid), "arguments with no NUL");
    }

    /// The stop passes the handle, the how, the reason word and the subtree flag. Refusals come back named.
    #[test]
    fn a_stop_names_the_domain_by_its_handle() {
        use azos_abi::ushell::StopReason;
        let dom = Cap::<targets::Domain>::from_raw(word::<targets::Domain>(4)).unwrap();
        kernel(&[2, -(Status::Contained as isize), -(Status::NoTask as isize), -(Status::CapStale as isize)]);
        assert_eq!(domain::stop(&dom, domain::Stop::force(StopReason::SUPERVISOR).subtree()), Ok(2));
        let asked = StopReason::OPERATOR.with_tag(7);
        assert_eq!(domain::stop(&dom, domain::Stop::request(asked)), Err(StopError::Cap(CapError::Contained)));
        assert_eq!(domain::stop(&dom, domain::Stop::request(asked)), Err(StopError::NoTask));
        assert_eq!(domain::stop(&dom, domain::Stop::request(asked)), Err(StopError::Cap(CapError::Stale)));
        let c = calls();
        assert_eq!(c[0], (SYS_STOP, [dom.raw() as u64, KILL_FORCE, 2, KILL_SUBTREE, 0, 0]));
        assert_eq!(c[1], (SYS_STOP, [dom.raw() as u64, KILL_REQUEST, 1 | 7 << 16, 0, 0, 0]));
        drop(dom);
        assert_eq!(closed().len(), 1);
    }

    /// The thread's own number comes from the task facts and the process's from its label. A pledge that left the domain family
    /// out is a typed refusal, not a number of -13.
    #[test]
    fn ids_come_from_the_domain() {
        let refused = -(Status::Denied as isize);
        kernel(&[refused, refused, 0]);
        assert_eq!(domain::task_id(), Err(DomainError::Denied));
        assert_eq!(domain::self_label(), Err(DomainError::Denied));
        assert!(domain::task_id().is_ok());
        let c = calls();
        let op = |i: usize| (c[i].0, c[i].1[0], c[i].1[1] & 0xFFFF);
        let own = DOMAIN_SELF.to_wire();
        assert_eq!(op(0), (SYS_INVOKE, own, u64::from(azos_abi::invoke::DOMAIN_TASKINFO)));
        assert_eq!(op(1), (SYS_INVOKE, own, u64::from(azos_abi::invoke::DOMAIN_LABEL)));
    }

    /// An op on the child's Domain handle. The one word is the time, the reply word is the exit note, and no task id goes in.
    /// A child still running is `Pending`, one not ours is `NotHeld`, and a word this ABI does not name is kept whole (`Other`). The child is reaped either way.
    #[test]
    fn a_wait_on_a_handle_answers_the_exit_note() {
        use azos_abi::exit_note::{ExitNote, FaultKind};
        let h = azos_abi::cap::CapHandle::pack_checked(azos_abi::cap::ty::DOMAIN, 1, 4).expect("handle fields fit").to_word();
        let task = azos_abi::cap::CapRef::<azos_abi::cap::targets::Domain>::from_raw(h).unwrap();
        kernel(&[12, 12, 12, -(Status::TimedOut as isize), -(Status::NotChild as isize), -(Status::Interrupted as isize)]);
        set(|k| k.exit_code = 3);
        assert_eq!(domain::wait(task, 0), Ok(ExitNote::Exited(3)));
        set(|k| k.exit_code = ExitNote::Faulted(FaultKind::Access).code());
        assert_eq!(domain::wait(task, 0), Ok(ExitNote::Faulted(FaultKind::Access)));
        set(|k| k.exit_code = 0x7000_0000);
        assert_eq!(domain::wait(task, 0), Ok(ExitNote::Other(0x7000_0000)));
        assert_eq!(domain::wait(task, 0), Err(WaitError::Pending));
        assert_eq!(domain::wait(task, 0), Err(WaitError::NotHeld));
        assert_eq!(domain::wait(task, azos_abi::invoke::WAIT_FOREVER), Err(WaitError::Interrupted));
        let c = calls();
        assert_eq!(c[0].1, [h as u64, DOMAIN_WAIT as u64, 0, 0, 0, 0], "the handle, the op, the time");
        assert_eq!(c[5].1[2], azos_abi::invoke::WAIT_FOREVER);
    }

    /// The same op with the flag in its second word. What the kernel cannot tell is no `Pending`: asking again does not help.
    #[test]
    fn subtree_wait_states_the_flag() {
        let h = azos_abi::cap::CapHandle::pack_checked(azos_abi::cap::ty::DOMAIN, 1, 4).expect("handle fields fit").to_word();
        let task = azos_abi::cap::CapRef::<azos_abi::cap::targets::Domain>::from_raw(h).unwrap();
        kernel(&[12, -(Status::TooDeep as isize)]);
        set(|k| k.exit_code = 3);
        assert_eq!(domain::wait_subtree(task, 9), Ok(azos_abi::exit_note::ExitNote::Exited(3)));
        assert_eq!(domain::wait_subtree(task, 0), Err(WaitError::Cap(azos_abi::cap::CapError::TooDeep)));
        assert_eq!(calls()[0].1, [h as u64, DOMAIN_WAIT as u64, 9, 1, 0, 0]);
    }

    /// An op on `DOMAIN_SELF`. The one word is the time. None ended is `Pending`, and a sleeping wait with no child is `NotHeld`.
    #[test]
    fn a_reap_of_any_child_answers_its_id_and_code() {
        kernel(&[41, -(Status::TimedOut as isize), -(Status::NotChild as isize)]);
        set(|k| k.exit_code = 9);
        assert_eq!(domain::reap_any(0).map(|(t, n)| (t.raw(), n)), Ok((41, azos_abi::exit_note::ExitNote::Exited(9))));
        assert_eq!(domain::reap_any(0), Err(WaitError::Pending));
        assert_eq!(domain::reap_any(5), Err(WaitError::NotHeld));
        let c = calls();
        assert_eq!(c[0].1, [DOMAIN_SELF.to_wire(), DOMAIN_WAIT as u64, 0, 0, 0, 0]);
        assert_eq!(c[2].1[2], 5, "the time is the one word");
    }

    /// A limit of 0 is no limit, and a refusal is not a Domain of zeros. Mutant `own-limit-zero-is-a-limit`.
    #[test]
    fn own_reads_its_words() {
        kernel(&[0]);
        set(|k| k.reply = Some([2, 40 | 100 << 32, 0, 0]));
        assert_eq!(domain::own(), Ok(domain::Own { members: 2, pages_used: 40, page_limit: Some(100) }));
        kernel(&[0]);
        set(|k| k.reply = Some([1, 7, 0, 0]));
        assert_eq!(domain::own().map(|o| (o.pages_used, o.page_limit)), Ok((7, None)));
        kernel(&[-(Status::Denied as isize)]);
        assert_eq!(domain::own(), Err(DomainError::Denied));
    }

    /// A refused module is an error the caller cannot use as a token, and each call sends the words the ABI names.
    #[test]
    fn a_refused_module_is_an_error_and_not_a_token() {
        use azos_abi::invoke::{DOMAIN_MODULE_MAP_X, DOMAIN_MODULE_STARTED, DOMAIN_MODULE_VERIFY};
        let (file, name) = ([0x7fu8; 9], b"INA219.AZ");
        let refused = -(Status::Refused as isize);
        kernel(&[refused, 0x1_4c58_0001, refused, 0, 0, 1, refused, isize::MIN]);
        assert_eq!(module::verify(&file, name), Err(Status::Refused));
        assert_eq!(module::verify(&file, name), Ok(0x1_4c58_0001));
        // SAFETY: this is a fake kernel, no page changes.
        let map_x = || unsafe { module::map_x(0x1_4c58_0001, 0x40_0000, 8192) };
        assert_eq!(map_x(), Err(Status::Refused));
        assert_eq!(map_x(), Ok(()));
        assert_eq!(module::started(0x40_0000), Ok(true), "the floor was kept");
        assert_eq!(module::started(0x40_0000), Ok(false), "it was not, and the module may run");
        assert_eq!(module::started(0x40_0000), Err(Status::Refused));
        assert_eq!(module::started(0x40_0000), Err(Status::Invalid), "a word that names no status is still a refusal");
        let c = calls();
        let own = DOMAIN_SELF.to_wire();
        assert_eq!(c[0].1, [own, DOMAIN_MODULE_VERIFY as u64, file.as_ptr() as u64, 9, name.as_ptr() as u64, 9]);
        assert_eq!(c[2].1, [own, DOMAIN_MODULE_MAP_X as u64, 0x1_4c58_0001, 0x40_0000, 8192, 0]);
        assert_eq!(c[4].1, [own, DOMAIN_MODULE_STARTED as u64, 0x40_0000, 0, 0, 0]);
    }

    #[test]
    fn a_pledge_answers_the_mask_in_force() {
        kernel(&[0x0100_0003, -(Status::Denied as isize)]);
        assert_eq!(domain::pledge(3), Ok(0x0100_0003));
        assert_eq!(domain::pledge(7), Err(DomainError::Denied));
        assert_eq!(calls()[0].1[1], DOMAIN_PLEDGE as u64);
    }

    /// The handle becomes the replacement. Closing the stale word would trap with `CapStale`. A failed revoke leaves it, and drop closes the replacement once.
    #[test]
    fn a_revoke_replaces_the_handle_without_closing_the_stale_word() {
        let (old, new) = (word::<targets::Endpoint>(1), word::<targets::Endpoint>(2));
        let mut h = Cap::<targets::Endpoint>::from_raw(old).unwrap();
        kernel(&[new as isize, -(Status::TableFull as isize)]);
        assert_eq!(caps::revoke(&mut h), Ok(caps::Revoked::Done));
        assert_eq!(h.raw(), new);
        assert!(closed().is_empty(), "the stale word is not closed");
        assert_eq!(caps::revoke(&mut h), Err(TableError::Cap(CapError::NoSpace)));
        assert_eq!(h.raw(), new, "a failed revoke keeps the handle");
        assert_eq!(calls().iter().map(|c| c.0).collect::<Vec<_>>(), vec![SYS_CAP_REVOKE; 2]);
        drop(h);
        assert_eq!(closed(), vec![new]);
    }

    /// A revoke the kernel could not confirm still stands: the replacement is installed, the answer says it is pending, and a second revoke of the replacement reaches the confirmed answer.
    ///
    /// **Canary.** `revoke-pending-keeps-stale-canary`: a pending answer is an error and the `Cap` keeps the stale word.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn pending_revoke_installs_new_handle() {
        let (old, new) = (word::<targets::Endpoint>(1), word::<targets::Endpoint>(2));
        let mut h = Cap::<targets::Endpoint>::from_raw(old).unwrap();
        kernel(&[new as isize, new as isize]);
        set(|k| k.reply = Some([azos_abi::syscall_nr::CAP_REVOKE_PENDING, 0, 0, 0]));
        assert_eq!(caps::revoke(&mut h), Ok(caps::Revoked::Pending));
        assert_eq!(h.raw(), new, "the replacement is the handle");
        assert!(closed().is_empty(), "the stale word is not closed");
        assert_eq!(caps::revoke(&mut h), Ok(caps::Revoked::Done));
        drop(h);
        assert_eq!(closed(), vec![new], "the replacement is closed once");
    }

    /// Whatever a kernel still owes, one this library does not name included, is not done. Mutant `libsys-revoke-owed-by-bit`.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn revoke_owing_nothing_is_done() {
        let (old, new) = (word::<targets::Endpoint>(1), word::<targets::Endpoint>(2));
        for (owed, want) in [
            (0, caps::Revoked::Done),
            (azos_abi::syscall_nr::CAP_REVOKE_PENDING, caps::Revoked::Pending),
            (azos_abi::reserved::CAP_REVOKE_REMOTE, caps::Revoked::Pending),
            (1 << 63, caps::Revoked::Pending),
        ] {
            let mut h = Cap::<targets::Endpoint>::from_raw(old).unwrap();
            kernel(&[new as isize]);
            set(|k| k.reply = Some([owed, 0, 0, 0]));
            assert_eq!(caps::revoke(&mut h), Ok(want), "{owed:#x}");
            core::mem::forget(h);
        }
    }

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
    fn narrow_asks_rights_and_classes() {
        let dom = Cap::<targets::Domain>::from_raw(word::<targets::Domain>(3)).unwrap();
        kernel(&[word::<targets::Domain>(8) as isize]);
        let copy = caps::narrow(dom.as_ref(), CapPerms::READ, 0b1011, 9).expect("narrowed");
        assert_eq!(copy.raw(), word::<targets::Domain>(8));
        assert_eq!(calls()[0], (SYS_CAP_DERIVE, [dom.raw() as u64, CapPerms::READ.bits() as u64, 0, 9, 0b1011, 0]));
    }

    /// A restricted copy is asked with the rights its type states, and a duplicate with the ones the source has.
    /// **Canary.** Ask `CapPerms::ALL` in `caps::restrict`: the first assertion goes red.
    #[test]
    fn copy_asks_its_stated_rights() {
        use azos_abi::cap::rights::Read;
        let dom = Cap::<targets::Domain>::from_raw(word::<targets::Domain>(3)).unwrap();
        let own = CapPerms::RW_DELEGATE;
        let described = targets::Domain::TYPE.raw() as isize | (own.bits() as isize) << 8;
        let (a, b, c) = (word::<targets::Domain>(8), word::<targets::Domain>(9), word::<targets::Domain>(10));
        kernel(&[a as isize, described, b as isize, c as isize, -(Status::CapPerms as isize)]);
        let read: Cap<targets::Domain, Read> = caps::restrict(dom.as_ref()).expect("restricted");
        let twin = caps::duplicate(dom.as_ref()).expect("duplicated");
        let again = caps::duplicate(read.as_ref()).expect("a restricted copy, duplicated");
        assert_eq!((read.raw(), twin.raw(), again.raw()), (a, b, c));
        assert_eq!(caps::duplicate(read.as_ref()).err(), Some(TableError::Cap(CapError::MissingPerms)));
        let asked: Vec<u64> = calls().iter().filter(|c| c.0 == SYS_CAP_DERIVE).map(|c| c.1[1]).collect();
        assert_eq!(asked, [CapPerms::READ, own, CapPerms::READ, CapPerms::READ].map(|p| p.bits() as u64));
        drop((read, twin, again, dom));
        assert_eq!(closed().len(), 4, "each copy closes its own slot");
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
    fn derive_asks_files_by_word() {
        let ep = Cap::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(3)).unwrap();
        kernel(&[word::<targets::Endpoint>(8) as isize, word::<targets::Endpoint>(9) as isize]);
        let rights = CapPerms::WRITE;
        let (plain, taking) = (caps::derive_with(&ep, rights, 7, 0, &[]), caps::derive_taking_files(&ep, rights, 7, 0, &[]));
        assert!(plain.is_ok() && taking.is_ok());
        let words = |c: &(u64, [u64; 6])| c.1[2];
        let c = calls();
        assert!(c.iter().all(|c| c.0 == SYS_INVOKE && c.1[1] == azos_abi::invoke::ENDPOINT_DERIVE as u64));
        assert_eq!(words(&c[0]), rights.bits() as u64 | 7 << 32, "a plain derive carries no files word");
        assert_eq!(words(&c[1]), rights.bits() as u64 | 7 << 32 | azos_abi::invoke::ENDPOINT_DERIVE_FILES);
        drop((plain, taking, ep));
    }

    /// A handle, a view and a bare word name the same slot to a call. A close takes the handle over, so nothing closes it twice.
    #[test]
    fn word_names_its_handle() {
        let w = word::<targets::Endpoint>(3);
        let ep = Cap::<targets::Endpoint>::from_raw(w).unwrap();
        kernel(&[-1, -1, -1, 0, -(Status::CapStale as isize)]);
        assert_eq!(caps::derive(&ep, CapPerms::WRITE, 1, 0).err(), Some(TableError::Refused));
        assert_eq!(caps::derive(ep.as_ref(), CapPerms::WRITE, 1, 0).err(), Some(TableError::Refused));
        assert_eq!(caps::derive(w, CapPerms::WRITE, 1, 0).err(), Some(TableError::Refused));
        assert_eq!(caps::close(ep), Ok(()));
        assert_eq!(caps::close(w), Err(TableError::Cap(CapError::Stale)));
        assert!(calls().iter().all(|c| c.1[0] == w as u64));
        assert!(closed().is_empty());
    }

    /// `find` keeps the table's slot open. `lookup_kind` answers the word of a type named at run time, and never an error's.
    /// **Canary.** Return `lookup(..)` itself from `find`: the slot closes with the first use.
    #[test]
    fn a_found_handle_stays_open() {
        let w = word::<targets::Endpoint>(3);
        kernel(&[w as isize, w as isize, -(Status::NotFound as isize), -(Status::Invalid as isize)]);
        assert_eq!(caps::find::<targets::Endpoint>(4).map(|h| h.raw()), Ok(w));
        assert!(closed().is_empty());
        assert_eq!(caps::lookup_kind(targets::Endpoint::TYPE.raw(), 4), Ok(w));
        assert_eq!(caps::find::<targets::Endpoint>(5).err(), Some(TableError::NotFound));
        assert_eq!(caps::lookup_kind(250, 0), Err(TableError::Invalid));
        let c = calls();
        assert_eq!(c[0], c[1], "the same question");
        assert_eq!((c[3].1[2], c[3].1[3]), (250, 0));
    }

    /// The copy's warrant is named by the one word a descriptor answer carries. An answer without it names none.
    #[test]
    fn derive_answers_the_copys_warrant() {
        let (src, new) = (word::<targets::Endpoint>(3), word::<targets::Endpoint>(4));
        kernel(&[new as isize, -(Status::CapPerms as isize)]);
        let (copy, warrant) = caps::derive_with_ref(src, CapPerms::WRITE, 1, 0, &[]).expect("derived");
        assert_eq!((copy.raw(), warrant), (new, 0), "the fake writes no reply word");
        assert_eq!(caps::derive_with_ref(src, CapPerms::WRITE, 1, 0, &[]).err(), Some(TableError::Cap(CapError::MissingPerms)));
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

    /// A deadline class passes its reservation and the warrant's word, on the caller (target 0). The QoS hint is a hint, not a class.
    #[test]
    fn a_class_is_set_on_the_caller_with_its_warrant() {
        let warrant = Cap::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(9)).unwrap();
        kernel(&[0, -(Status::Busy as isize), 0, 0]);
        let dl = sched::Class::Deadline { prio: 2, runtime_ns: 500_000, period_ns: 2_000_000, warrant: warrant.as_ref() };
        assert_eq!(sched::schedule(dl), Ok(()));
        assert_eq!(sched::schedule(sched::Class::Fair { prio: 1, warrant: None }), Err(SchedError::Busy));
        assert_eq!(sched::qos(sched::Qos::Background), Ok(()));
        assert_eq!(sched::schedule(sched::Class::Fair { prio: 1, warrant: Some(warrant.as_ref()) }), Ok(()));
        let c = calls();
        assert_eq!(c[0], (SYS_SCHEDCTL, [0, SCHEDCTL_CLASS_DL, 2, 500_000, 2_000_000, warrant.raw() as u64]));
        assert_eq!(c[1], (SYS_SCHEDCTL, [0, SCHEDCTL_CLASS_FAIR, 1, 0, 0, 0]));
        assert_eq!(c[2], (SYS_SCHEDCTL, [0, SCHEDCTL_HINT_QOS, QOS_BACKGROUND as u64, 0, 0, 0]));
        assert_eq!(c[3], (SYS_SCHEDCTL, [0, SCHEDCTL_CLASS_FAIR, 1, 0, 0, warrant.raw() as u64]));
        let _ = warrant.into_raw();
    }

    /// The source rides whole in its own register.
    #[test]
    fn snapshot_names_its_source_whole() {
        let (src, new) = (word::<targets::Shm>(1), word::<targets::Shm>(2));
        let src = Cap::<targets::Shm>::from_raw(src).unwrap();
        kernel(&[new as isize]);
        let snap = mem::snapshot(&src, 1).expect("a snapshot");
        assert_eq!(snap.raw(), new);
        assert_eq!(calls(), vec![(SYS_MO_CREATE, [0, 1 | SHM_CREATE_CLONE, src.raw() as u64, 0, 0, 0])]);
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

    /// A loan is mapped with its flag, ends by its address once, and leaves the handle to its owner. A lender that is gone maps nothing.
    #[test]
    fn loan_ends_by_its_address() {
        let shm = CapRef::<targets::Shm>::from_raw(word::<targets::Shm>(1)).unwrap();
        let rights = |p: CapPerms| (targets::Shm::TYPE.raw() as isize) | (p.bits() as isize) << 8;
        kernel(&[8, 0x5000_0000, rights(CapPerms::READ.union(CapPerms::MAP)), 0]);
        let loan = mem::borrow(shm).ok().expect("mapped");
        assert_eq!((loan.base(), loan.bytes(), loan.writable()), (0x5000_0000, 3 * page_size(), false), "the handle has no `WRITE`");
        let map = loan.leak().expect("a mapping");
        assert_eq!((map.base(), map.len()), (0x5000_0000, 3 * page_size()));
        assert_eq!(calls()[1], (SYS_MO_MAP, [shm.raw() as u64, SHM_MAP_LOAN, 0, 0, 0, 0]));
        // SAFETY: just leaked; the mapping is this test's fiction.
        drop(unsafe { mem::Loan::reclaim(map) });
        assert_eq!(calls(), [(SYS_MO_UNMAP, [0, 0x5000_0000, 3 * page_size() as u64, 0, 0, 0])]);
        assert!(closed().is_empty());
        kernel(&[8, -(Status::Busy as isize)]);
        assert_eq!(mem::borrow(shm).err(), Some(MemError::Busy));
        assert_eq!(calls().len(), 2, "nothing was mapped, nothing is unmapped");
    }

    /// The copy stops at the end of the mapping and reads nothing past it. Mutant `loan-read-past-end`.
    #[test]
    fn loan_read_stops_at_end() {
        let shm = CapRef::<targets::Shm>::from_raw(word::<targets::Shm>(1)).unwrap();
        // One page more than the loan: a read past the end finds these bytes, not a fault.
        let lent: &'static mut [u8] = Vec::leak((0..4 * page_size()).map(|i| (i % 251) as u8 + 1).collect());
        kernel(&[8, lent.as_ptr() as isize, (targets::Shm::TYPE.raw() as isize) | (CapPerms::READ.bits() as isize) << 8, 0]);
        let loan = mem::borrow(shm).ok().expect("mapped");
        let end = loan.bytes();
        assert_eq!(end, 3 * page_size());
        let mut got = [0u8; 100];
        assert_eq!(loan.read(5, &mut got), 100);
        assert_eq!(got[..], lent[5..105]);
        let mut got = [0u8; 100];
        assert_eq!(loan.read(end - 40, &mut got), 40, "only what the mapping holds");
        assert_eq!((&got[..40], got[40..].iter().all(|b| *b == 0)), (&lent[end - 40..end], true));
        for off in [end, end + 1, usize::MAX] {
            assert_eq!(loan.read(off, &mut got), 0, "{off:#x}");
        }
        assert_eq!(loan.read(0, &mut []), 0);
    }

    /// Zeroed, aligned as a mapping is, kept for good.
    fn two_pages() -> &'static mut [u8] {
        let v: &'static mut [u8] = Vec::leak(vec![0u8; 3 * page_size()]);
        let skip = v.as_ptr().align_offset(page_size());
        &mut v[skip..][..2 * page_size()]
    }

    /// Mutant `create-filled-short-pages`.
    #[test]
    fn create_filled_holds_the_bytes() {
        let shm = word::<targets::Shm>(1);
        for (len, pages) in [(0, 1u64), (1, 1), (page_size(), 1), (page_size() + 1, 2)] {
            let region = two_pages();
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8 + 1).collect();
            kernel(&[shm as isize, region.as_ptr() as isize]);
            let made = mem::create_filled(&data).expect("made");
            assert_eq!(made.into_raw(), shm);
            assert_eq!(calls()[0], (SYS_MO_CREATE, [pages, mem::SHM_RW, 0, 0, 0, 0]), "{len} bytes");
            assert!(region[..len] == data[..] && region[len..].iter().all(|b| *b == 0));
        }
    }

    /// Each socket call answers its value, or the family's error: a refusal is never a count of bytes.
    /// **Canary.** Answer `Ok(r as usize)` for every word in `net::count`: the error rows go red.
    #[test]
    fn socket_calls_answer_net_errors() {
        use azos_abi::call_error::NetError;
        use azos_abi::invoke::{NET_DGRAM, NET_CONNECT, NET_LISTEN, NET_ACCEPT};
        let auth = word::<targets::Net>(1);
        let port_word = word::<targets::NetDatagram>(2);
        let stream_word = word::<targets::NetStream>(3);
        let listener_word = word::<targets::NetListener>(4);
        let at = net::SockAddr::v4([10, 0, 2, 15], 7);
        let refused = |s: Status| -(s as isize);
        kernel(&[
            auth as isize, port_word as isize,
            auth as isize, stream_word as isize,
            auth as isize, listener_word as isize,
            5, 0, refused(Status::Again), refused(Status::Eof),
            auth as isize, refused(Status::Busy),
            auth as isize, refused(Status::TimedOut), -1,
        ]);
        let port = net::datagram(&at).expect("a datagram port");
        let stream = net::connect(&at, 9).expect("a stream");
        let listener = net::listen(&at, 0).expect("a listener");
        assert_eq!(port.raw(), port_word);
        assert_eq!(stream.raw(), stream_word);
        assert_eq!(listener.raw(), listener_word);
        assert_eq!(net::send(&stream, b"hello"), Ok(5));
        let mut buf = [0u8; 8];
        assert_eq!(net::recv(&stream, &mut buf), Ok(0));
        assert_eq!(net::recv_from(&port, &mut buf, None), Err(NetError::WouldBlock));
        assert_eq!(net::recv(&stream, &mut buf), Err(NetError::Eof));
        assert_eq!(net::datagram(&at).err(), Some(NetError::Busy));
        assert_eq!(net::connect(&at, 9).err(), Some(NetError::Timeout));
        assert_eq!(net::accept(&listener).err(), Some(NetError::Refused));
        let c = calls();
        for (i, op) in [(1, NET_DGRAM), (3, NET_CONNECT), (5, NET_LISTEN), (11, NET_DGRAM), (13, NET_CONNECT)] {
            assert_eq!((c[i].1[0], c[i].1[1]), (auth as u64, op as u64));
        }
        assert_eq!((c[14].1[0], c[14].1[1]), (listener_word as u64, NET_ACCEPT as u64));
        drop(port);
        drop(stream);
        drop(listener);
        assert_eq!(closed(), vec![port_word, stream_word, listener_word]);
    }

    /// The accept hands on the tag of the peer's network that the kernel replies.
    #[test]
    fn accept_hands_the_network() {
        use azos_abi::call_error::NetError;
        let stream_word = word::<targets::NetStream>(3);
        let listener = CapRef::<targets::NetListener>::from_raw(word::<targets::NetListener>(4)).expect("a handle");
        kernel(&[stream_word as isize, -(Status::Again as isize)]);
        set(|k| k.reply = Some([0x0a00_020f, 0, 0, 0]));
        let (stream, network) = net::accept_from(listener).expect("a stream");
        assert_eq!((stream.raw(), network), (stream_word, 0x0a00_020f));
        assert_eq!(net::accept_from(listener).err(), Some(NetError::WouldBlock));
    }

    /// A region that cannot be mapped is given back with its handle, once, and the caller learns why.
    /// **Canary.** Drop the `release` in `create_mapped`: the unmap is not recorded.
    #[test]
    fn unmapped_region_goes_back() {
        let w = word::<targets::Shm>(1);
        kernel(&[w as isize, -(Status::Busy as isize), 0]);
        assert_eq!(mem::create_mapped(3, 1).err(), Some(MemError::Busy));
        assert_eq!(calls(), vec![
            (SYS_MO_CREATE, [3, 1, 0, 0, 0, 0]),
            (SYS_MO_MAP, [w as u64, 0, 0, 0, 0, 0]),
            (SYS_MO_UNMAP, [w as u64, 0, 0, 0, 0, 0]),
        ]);
        assert!(closed().is_empty(), "the unmap takes the handle");
        kernel(&[w as isize, 0x5000_0000]);
        let (shm, base) = mem::create_mapped(3, 1).expect("made");
        assert_eq!((shm.raw(), base.as_ptr() as usize), (w, 0x5000_0000));
        assert_eq!(calls().len(), 2);
    }

    #[test]
    fn raw_unmap_requires_unsafe() {
        let src = include_str!("../../../../crates/core/libsys/src/mem.rs");
        assert!(src.contains("pub unsafe fn unmap_anon("));
        assert!(src.contains("pub unsafe fn protect("));
        assert!(include_str!("../../../../crates/core/stdrt/src/mem.rs").contains("pub unsafe fn unmap("));
        let at = core::ptr::NonNull::new(0x4000_0000usize as *mut u8).unwrap();
        kernel(&[0]);
        // SAFETY: this is a fake kernel, no mapping is used.
        assert_eq!(unsafe { mem::unmap_anon(at, 4096) }, Ok(()));
        assert_eq!(calls(), vec![(SYS_MO_UNMAP, [0, 0x4000_0000, 4096, 0, 0, 0])]);
    }

    /// What frees memory or runs a function takes it on its caller's word, and a region goes back with its owner only.
    /// Mutants `stdrt-free-safe`, `stdrt-spawn-safe`, `tls-registry-safe`, `map-whole-takes-any-view`.
    #[test]
    fn freeing_needs_owner_or_unsafe() {
        let heap = include_str!("../../../../crates/core/stdrt/src/alloc.rs");
        assert!(heap.contains("pub unsafe fn free(") && heap.contains("pub unsafe fn free_shared("));
        assert!(include_str!("../../../../crates/core/stdrt/src/thread.rs").contains("pub unsafe fn spawn("));
        assert!(include_str!("../../../../crates/core/stdrt/src/tls.rs").contains("pub const unsafe fn new("));
        let mem = include_str!("../../../../crates/core/libsys/src/mem.rs");
        assert!(mem.contains("pub fn release<R: Rights>(shm: Cap<Shm, R>)") && mem.contains("pub fn map_whole(shm: CapRef<'static, Shm>)"));
    }

    /// Mutants `raw-invoke-safe`, `map-x-safe`, `thread-pointer-safe`, `startup-word-made-by-anyone`.
    #[test]
    fn raw_invoke_requires_unsafe() {
        let trap = include_str!("../../../../crates/core/rt-core/src/trap.rs");
        assert!(trap.contains("pub unsafe fn invoke("));
        let lib = include_str!("../../../../crates/core/libsys/src/lib.rs");
        assert!(lib.contains("pub unsafe fn set_thread_pointer("));
        assert!(lib.contains("pub struct StartupWord(usize);"), "only the entry has one");
        assert!(include_str!("../../../../crates/core/libsys/src/module.rs").contains("pub unsafe fn map_x("));
    }

    /// A safe call builds with the memory the ABI says its op reads or writes, of that size, and with nothing else.
    /// Mutant `record-of-any-size`.
    #[test]
    fn op_takes_only_its_words() {
        use azos_abi::invoke::{Word::*, *};
        use azos_abi::syscall_nr::STAT_BYTES;
        use checked::fits;
        assert!(fits(NODE_STAT, &[&[Answer(STAT_BYTES)]]));
        assert!(!fits(NODE_STAT, &[&[Answer(STAT_BYTES - 1)]]), "a short record");
        assert!(!fits(NODE_STAT, &[&[Given(STAT_BYTES)]]), "a shared borrow, written");
        assert!(!fits(NODE_STAT, &[&[Answer(STAT_BYTES)], &[Value]]), "a word too many");
        assert!(!fits(NODE_STAT, &[]), "an address left out");
        assert!(fits(NODE_READDIR, &[&[Name], &[Value], &[Writes, Len]]));
        assert!(!fits(NODE_READDIR, &[&[Value], &[Value], &[Writes, Len]]), "a number for a name");
        assert!(fits(NODE_RENAMEAT, &[&[Name], &[Name]]), "values left out are 0");
        assert!(!fits(DOMAIN_MPROTECT, &[]) && !fits(DOMAIN_MPROTECT, &[&[Value], &[Len], &[Value]]));
        assert!(!fits(0xFFFF, &[]), "an op the ABI does not list");
    }

    /// Each futex call names its words where the kernel looks for them. Mutant `futex-requeue-words-swapped`.
    #[test]
    fn futex_words_in_their_places() {
        use core::sync::atomic::AtomicU32;
        let (from, to) = (AtomicU32::new(0), AtomicU32::new(0));
        let (a, b) = (from.as_ptr() as u64, to.as_ptr() as u64);
        kernel(&[0, 3, 2 << 32 | 1, 0, -(Status::Busy as isize), 0]);
        assert_eq!(pi_word::futex_wait_requeue_pi(&from, 7, 90, &to), Ok(true));
        assert_eq!(pi_word::futex_cmp_requeue_pi(&from, 5, &to, 7), Ok(3));
        assert_eq!(pi_word::futex_requeue(&from, 1, &to, 5, 7), Ok((1, 2)));
        assert_eq!(pi_word::futex_lock_pi(&from, 90), Ok(()));
        assert_eq!(pi_word::futex_trylock_pi(&from), Err(Status::Busy));
        assert_eq!(pi_word::futex_unlock_pi(&from), Ok(()));
        let want = [
            (SYS_FUTEX_WAIT, [a, futex_a1(FUTEX_OP_PI_WAIT_REQUEUE, 7), 90, b, 0, 0]),
            (SYS_FUTEX_WAKE, [a, futex_a1(FUTEX_OP_PI_REQUEUE, 5), b, 7, 0, 0]),
            (SYS_FUTEX_WAKE, [a, futex_a1(FUTEX_OP_REQUEUE, 1), b, 5, 7, 0]),
            (SYS_FUTEX_WAIT, [a, futex_a1(FUTEX_OP_PI_LOCK, 0), 90, 0, 0, 0]),
            (SYS_FUTEX_WAIT, [a, futex_a1(FUTEX_OP_PI_TRYLOCK, 0), 0, 0, 0, 0]),
            (SYS_FUTEX_WAKE, [a, futex_a1(FUTEX_OP_PI_UNLOCK, 0), 0, 0, 0, 0]),
        ];
        assert_eq!(calls(), want);
    }

    /// Mutant `absent-address-is-dangling`.
    #[test]
    fn absent_record_is_no_address() {
        use azos_abi::{invoke::NET_RECVFROM, net::SockAddr};
        let (mut buf, mut from) = ([0u8; 8], SockAddr::v4([0; 4], 0));
        kernel(&[0, 0]);
        assert_eq!(invoke_args::<NET_RECVFROM, _>(1, (&mut buf[..], Some(&mut from))).0, 0);
        assert_eq!(invoke_args::<NET_RECVFROM, _>(1, (&mut buf[..], None::<&mut SockAddr>)).0, 0);
        let c = calls();
        let at = [1, NET_RECVFROM as u64, buf.as_ptr() as u64, 8, core::ptr::from_ref(&from) as u64, 0];
        assert_eq!(c[0], (SYS_INVOKE, at));
        assert_eq!(c[1].1[4], 0);
    }

    /// A name without its NUL never reaches the kernel, which would read past it. Mutant `invoke-name-past-its-end`.
    #[test]
    fn unended_name_never_traps() {
        use azos_abi::invoke::NODE_UNLINKAT;
        kernel(&[0]);
        for name in [&b""[..], b"file"] {
            assert_eq!(invoke_name::<NODE_UNLINKAT>(1, name, 0, 0).0, -(Status::Invalid as isize));
        }
        assert!(calls().is_empty());
        let name = b"file\0";
        assert_eq!(invoke_name::<NODE_UNLINKAT>(1, name, 0, 0).0, 0);
        assert_eq!(calls(), vec![(SYS_INVOKE, [1, NODE_UNLINKAT as u64, name.as_ptr() as u64, 0, 0, 0])]);
    }

    /// The safe `pub fn`s of `src` that take a pointer, or an integer named as an address.
    fn safe_addresses(src: &str) -> Vec<String> {
        const NAMED: &[&str] = &["a1", "addr", "at", "base", "cond", "entry", "p", "pi", "ptr", "stack", "startup", "text", "va"];
        let code = src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
        let mut found = Vec::new();
        for (at, kw) in code.match_indices("pub fn ") {
            let rest = &code[at + kw.len()..];
            let open = rest.find('(').expect("a parameter list");
            let mut depth = 0;
            let len = rest[open..]
                .find(|c: char| {
                    depth += i32::from(c == '(') - i32::from(c == ')');
                    depth == 0
                })
                .expect("a closed parameter list");
            let address = rest[open + 1..open + len].split(',').filter_map(|p| p.split_once(':')).any(|(name, ty)| {
                let ty = ty.trim();
                ty.starts_with("*const ") || ty.starts_with("*mut ") || (matches!(ty, "usize" | "u64") && NAMED.contains(&name.trim()))
            });
            if address {
                found.push(rest[..open].split('<').next().unwrap().to_string());
            }
        }
        found
    }

    /// `started` only names a mapping in a kernel record; `startup_at` reads through the reader its caller brings. A futex word
    /// is an `impl Word`: the kernel compares it and writes nothing.
    #[test]
    fn no_safe_call_takes_address() {
        let mut found = Vec::new();
        for dir in ["libsys", "rt-core"] {
            let dir = format!("{}/../../../crates/core/{dir}/src", env!("CARGO_MANIFEST_DIR"));
            let files: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "rs")).collect();
            assert!(files.len() > 5, "{files:?}");
            found.extend(files.iter().flat_map(|f| safe_addresses(&std::fs::read_to_string(f).unwrap())));
        }
        found.sort_unstable();
        assert_eq!(found, ["started", "startup_at"]);
    }

    /// **Canary.** The scan sees each shape it looks for.
    #[test]
    fn a_safe_address_is_noticed() {
        assert_eq!(safe_addresses("pub fn map_x(token: u64, addr: u64) {}"), ["map_x"]);
        assert_eq!(safe_addresses("pub fn put<T>(from: *const T) {}"), ["put"]);
        assert!(safe_addresses("pub unsafe fn map_x(addr: u64) {}\npub fn wait(w: impl Word, len: usize) {}").is_empty());
    }

    #[test]
    fn scratch_ends_on_drop() {
        let shm = word::<targets::Shm>(1);
        let region = two_pages();
        kernel(&[shm as isize, region.as_ptr() as isize, 0]);
        let mut mem = mem::scratch(page_size() + 5).expect("made");
        assert_eq!(mem.as_mut().len(), page_size() + 5, "what was asked, not the whole pages");
        mem.as_mut()[page_size() + 4] = 7;
        let c = calls();
        assert_eq!(c[0], (SYS_MO_CREATE, [2, mem::SHM_RW, 0, 0, 0, 0]));
        assert_eq!(c.len(), 2, "held until the drop");
        drop(mem);
        assert_eq!(region[page_size() + 4], 7);
        assert_eq!(calls(), [(SYS_MO_UNMAP, [shm as u64, 0, 0, 0, 0, 0])]);
        // A refusal is the kernel's, before anything is mapped.
        kernel(&[-(Status::Quota as isize)]);
        assert!(mem::scratch(1).is_err_and(|e| e == MemError::Quota));
        assert_eq!(calls().len(), 1);
    }

    #[test]
    fn mapped_exchange_checks_bounds() {
        #[repr(align(64))]
        struct Storage([u32; 8]);
        let mut storage = Storage([0; 8]);
        kernel(&[word::<targets::Shm>(1) as isize, storage.0.as_mut_ptr() as isize, 0]);
        let mut mapping = mem::mapped(16).unwrap();
        assert!(mapping.write_words(&[1, 2, 3, 4]));
        assert!(!mapping.write_words(&[9; 5]));
        let mut words = [0; 4];
        assert!(mapping.read_words(&mut words));
        assert_eq!(words, [1, 2, 3, 4]);
        let mut bytes = [0; 4];
        assert!(mapping.read(12, &mut bytes));
        assert_eq!(bytes, 4u32.to_le_bytes());
        assert!(!mapping.read(13, &mut bytes));
        assert!(!mapping.read(usize::MAX, &mut bytes));
        drop(mapping);
        assert_eq!(storage.0[4], 0);
        assert_eq!(calls().last().unwrap().0, SYS_MO_UNMAP);
        // Kept for good: nothing unmaps it.
        let shm = word::<targets::Shm>(1);
        kernel(&[shm as isize, storage.0.as_mut_ptr() as isize]);
        let (cap, map) = mem::mapped(16).unwrap().leak();
        assert_eq!((cap.raw(), map.base(), map.len()), (shm, storage.0.as_ptr() as usize, 16));
        assert_eq!(calls().len(), 2);
    }

    /// All of a region the row grants, as large as the kernel says it is.
    #[test]
    fn whole_region_is_mapped() {
        let shm = CapRef::<targets::Shm>::from_raw(word::<targets::Shm>(1)).unwrap();
        kernel(&[0, 0x5000_0000, 0, -(Status::Busy as isize)]);
        let (region, map) = mem::map_whole(shm).expect("mapped");
        assert_eq!((region.pages, region.writable, map.base(), map.len()), (3, true, 0x5000_0000, 3 * page_size()));
        assert_eq!(mem::map_whole(shm).err(), Some(MemError::Busy));
    }

    /// `map_anon_at` passes the address with `EXACT`, given or not. `map_anon_with` passes `POPULATE` and `LOCKED`, and refuses `EXACT` and a file's bits.
    /// **Canary.** `anon-exact-dropped-canary`: the placed form leaves `EXACT` off, and the address it names is only a hint.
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
        for bad in [MapFlags::EXACT, MapFlags::GUARDS, MapFlags::SHARED, MapFlags::PRIVATE] {
            assert_eq!(mem::map_anon_with(4096, mem::Prot::READ, bad).err(), Some(MemError::Invalid));
        }
        assert_eq!(mem::map_anon_at(at, 4096, mem::Prot::READ, MapFlags::SHARED).err(), Some(MemError::Invalid));
        assert!(calls().is_empty(), "refused before the trap");
    }

    /// The guards are inside the one mapping made and unmapped, so its address is a page before the bytes the caller gets.
    #[test]
    fn guarded_map_goes_whole() {
        use azos_abi::mem::MapFlags;
        let page = page_size();
        kernel(&[0x6000_0000, 0, -(Status::Quota as isize)]);
        let at = mem::map_guarded(4 * page, mem::Prot::READ_WRITE).expect("mapped");
        assert_eq!(at.as_ptr() as usize, 0x6000_0000 + page);
        // SAFETY: the test kernel maps nothing.
        assert_eq!(unsafe { mem::unmap_guarded(at, 4 * page) }, Ok(()));
        assert_eq!(mem::map_guarded(page, mem::Prot::READ_WRITE).err(), Some(MemError::Quota));
        assert_eq!(mem::map_guarded(usize::MAX - page, mem::Prot::READ_WRITE).err(), Some(MemError::Invalid));
        let c = calls();
        assert_eq!(c.len(), 3);
        assert_eq!(c[0], (SYS_MO_MAP, [0, 0, 6 * page as u64, 3, MapFlags::GUARDS.bits(), 0]));
        assert_eq!(c[1].1[..3], [0, 0x6000_0000, 6 * page as u64]);
    }

    /// Swapping is two ops of the row's own handle, with no word; a lookup names the row by its bytes.
    #[test]
    fn swap_is_two_row_ops() {
        use azos_abi::call_error::SwapError;
        let h = word::<targets::Swap>(4);
        kernel(&[h as isize, -(Status::NotFound as isize), 4096, -(Status::Busy as isize), 0, -(Status::Again as isize)]);
        let cap = caps::swap(b"disk0").unwrap();
        assert_eq!(caps::swap(b"disk1").err(), Some(azos_abi::call_error::TableError::NotFound));
        assert_eq!(swap::on(&cap), Ok(4096));
        assert_eq!(swap::on(&cap), Err(SwapError::Busy));
        assert_eq!(swap::off(&cap), Ok(()));
        assert_eq!(swap::off(&cap), Err(SwapError::Again));
        let c = calls();
        assert_eq!((c[0].0, c[0].1[1], c[0].1[2]), (SYS_CAP_INFO, azos_abi::syscall_nr::CAP_INFO_SWAP, 5));
        assert_eq!(c[2].1[..2], [h as u64, u64::from(azos_abi::invoke::NODE_SWAP_ON)]);
        assert_eq!(c[4].1[..2], [h as u64, u64::from(azos_abi::invoke::NODE_SWAP_OFF)]);
        let _ = cap.into_raw();
    }

    /// A restore is an op of the region's own handle. A process that does not pin memory is refused.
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
        Cap::from_raw(word::<targets::Dir>(u32::from(slot))).unwrap()
    }

    /// One `NODE_OPENAT` on the directory's word. The answer is the `Cap<File>`, and its drop is the one close.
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

    /// A refused open decodes in the files' family and holds nothing. A name without its NUL never reaches the kernel.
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

    /// A directory the spawner lent is the root, and no lookup is made. Without one, the row's root is used.
    /// **Canary.** `startup-dir-ignored-canary`: the row's root wins.
    #[test]
    fn lent_directory_is_the_root() {
        let lent = azos_abi::cap::CapRef::<targets::Dir>::from_raw(word::<targets::Dir>(8)).unwrap();
        let row = azos_abi::cap::CapRef::<targets::Dir>::from_raw(word::<targets::Dir>(1)).unwrap();
        assert_eq!(fs::pick_root(Some(lent), || Ok(row)).map(|r| r.raw()), Ok(lent.raw()));
        assert_eq!(fs::pick_root(None, || Ok(row)).map(|r| r.raw()), Ok(row.raw()), "no directory lent");
        assert_eq!(fs::pick_root(None, || Err(FsError::NotFound)).err(), Some(FsError::NotFound));
    }

    /// The own directory is the one the row grants, or the sole reader among write trees. Two that write is never chosen.
    /// **Canary.** `own-dir-first-canary`: the first of several is taken.
    #[test]
    fn own_dir_names_the_tree() {
        let d = |slot: u32, w| azos_abi::cap::CapRef::<targets::Dir>::from_raw(word::<targets::Dir>(slot)).map(|d| (d, w));
        let pick = |v: Vec<Option<_>>| fs::sole_dir(v.into_iter()).map(|r| r.raw());
        assert_eq!(pick(vec![None, d(5, true), None]), Ok(word::<targets::Dir>(5)));
        assert_eq!(pick(vec![d(5, true), d(6, false)]), Ok(word::<targets::Dir>(6)), "the reader names");
        assert_eq!(pick(vec![d(5, true), None, d(6, true)]), Err(FsError::Invalid), "two write trees");
        assert_eq!(pick(vec![d(5, false), d(6, false)]), Err(FsError::Invalid), "two readers");
        assert_eq!(pick(vec![None, None]), Err(FsError::NotFound));
    }

    /// The first call looks up the `Dir` on `ROOT_DIR_RESOURCE`. Later calls reuse that word, and no view closes it.
    /// A path beneath it is the name without the leading `/`s (`.` for `/`).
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

    /// A path against the place is named beneath the directory (`/` is the directory itself). The place gives no authority. The handle does.
    /// **Canary.** `place-root-unnamed-canary`: `/` is named by the empty name, which the kernel refuses.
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

    /// The offset given is the word sent, and one past the largest is a word the kernel refuses, never the cursor or the end.
    /// **Canary.** Send `At(o)` as `o` in `Place::word`: the last read asks for the cursor.
    #[test]
    fn placed_calls_send_the_offset() {
        use azos_abi::fs::{Place, FILE_END, OFFSET_MAX};
        let f = Cap::<targets::File>::from_raw(word::<targets::File>(7)).unwrap();
        let mut buf = [0u8; 16];
        kernel(&[4, 4, 4, errno(azos_abi::error::Status::Invalid)]);
        assert_eq!(fs::read_at(f.as_ref(), 5 << 30, &mut buf), Ok(4));
        assert_eq!(fs::write_at(f.as_ref(), 0, b"abcd"), Ok(4));
        assert_eq!(fs::append(f.as_ref(), b"abcd"), Ok(4));
        assert_eq!(fs::read_at(f.as_ref(), u64::MAX, &mut buf), Err(IoError::Invalid));
        let places: Vec<u64> = calls().iter().map(|c| c.1[4]).collect();
        assert_eq!(places, [5 << 30, 0, FILE_END, OFFSET_MAX + 1]);
        assert_eq!(Place::from_word(places[3]), None);
        for p in [Place::At(0), Place::At(OFFSET_MAX), Place::End, Place::Cursor] {
            assert_eq!(Place::from_word(p.word()), Some(p));
        }
    }

    /// A listing asks once per buffer and goes on from the last record's cookie, once each entry, until the kernel says the end.
    /// **Canary.** Leave `cookie` where it was in `Listing::next`: the second buffer lists the first entries again.
    #[test]
    fn listing_asks_once_per_buffer() {
        use azos_abi::fs::{DirItem, NodeKind, DIR_BUF_MIN};
        let d = dir(2);
        let item = |next, name| DirItem { next, size: 1, kind: NodeKind::File, name };
        const LONG: &[u8] = &[b'n'; 200];
        let all = vec![item(3, b"a"), item(40, LONG), item(41, LONG), item(90, b"z")];
        kernel(&[2, 2, errno(azos_abi::error::Status::NotDir)]);
        set(|k| k.dir = all.clone());
        let mut list = fs::list::<DIR_BUF_MIN>(d.as_ref(), b".\0").expect("listed");
        for want in &all {
            assert_eq!(list.next(), Ok(Some(*want)));
        }
        assert_eq!(list.next(), Ok(None));
        assert_eq!(list.next(), Ok(None), "the end is not asked again");
        let c = calls();
        assert_eq!(c.iter().map(|c| c.1[3]).collect::<Vec<_>>(), [0, 40], "a cookie per buffer");
        assert!(c.iter().all(|c| c.1[1] == azos_abi::invoke::NODE_READDIR as u64 && c.1[5] == DIR_BUF_MIN as u64));
        assert_eq!(fs::list::<DIR_BUF_MIN>(d.as_ref(), b".\0").err(), Some(FsError::NotDir));
    }

    /// Counts are the kernel's, and a failure is the bytes' family.
    /// A directory's word is the same wire type `FILE`, so the kernel refuses it and that decodes to `Cap(WrongKind)`.
    #[test]
    fn a_file_reads_writes_and_syncs_through_its_handle() {
        use azos_abi::error::Status::*;
        use azos_abi::invoke::{NODE_FSYNC, NODE_READ, NODE_WRITE};
        let f = Cap::<targets::File>::from_raw(word::<targets::File>(7)).unwrap();
        let (mut buf, mut at) = ([0u8; 16], 100);
        kernel(&[5, 3, 0, errno(Interrupted), errno(Again), errno(Io)]);
        assert_eq!(fs::read_next(f.as_ref(), &mut at, &mut buf), Ok(5));
        assert_eq!(fs::write_next(f.as_ref(), &mut at, b"abc"), Ok(3));
        assert_eq!(fs::fsync(f.as_ref()), Ok(()));
        assert_eq!(fs::read_next(f.as_ref(), &mut at, &mut buf), Err(IoError::Interrupted));
        assert_eq!(fs::write_next(f.as_ref(), &mut at, b"abc"), Err(IoError::Again));
        assert_eq!(fs::fsync(f.as_ref()), Err(IoError::Io));
        let c = calls();
        let ops: Vec<u64> = c.iter().map(|c| c.1[1]).collect();
        assert_eq!(ops, [NODE_READ, NODE_WRITE, NODE_FSYNC, NODE_READ, NODE_WRITE, NODE_FSYNC].map(u64::from));
        assert!(c.iter().all(|c| c.1[0] == f.raw() as u64), "every op names the file");
        assert_eq!((c[0].1[3], c[1].1[3]), (16, 3), "the lengths given");
        assert_eq!((c[0].1[4], c[1].1[4], c[3].1[4], c[4].1[4]), (100, 105, 108, 108), "past the count, and not at all on a failure");

        let d = dir(2);
        let as_file = Cap::<targets::File>::from_raw(d.raw()).expect("the wire type is one");
        kernel(&[errno(CapKind)]);
        assert_eq!(fs::read_at(as_file.as_ref(), 0, &mut buf), Err(IoError::Cap(CapError::WrongKind)));
        let _ = (as_file.into_raw(), d.into_raw(), f.into_raw());
    }

    /// Stat, a directory entry and the changes each answer in the tree's family, one trap on the directory.
    #[test]
    fn the_ops_on_names_answer_the_trees_family() {
        use azos_abi::cap::{CapPerms, DirRights};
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

        // Rights go as the bits. The answer is the handle, and a refusal stays in the tree's family.
        let minted = word::<targets::Dir>(6);
        kernel(&[minted as isize, errno(Invalid), errno(azos_abi::error::Status::CapPerms), errno(Unsupported)]);
        let sub = fs::subdir(d.as_ref(), b"a/b\0", DirRights::READ).expect("minted");
        assert_eq!(sub.raw(), minted);
        assert_eq!(fs::subdir(d.as_ref(), b"..\0", DirRights::READ).err(), Some(FsError::Invalid));
        assert!(matches!(fs::subdir(d.as_ref(), b"a\0", DirRights::WORK).err(), Some(FsError::Cap(_))));
        assert_eq!(fs::subdir(d.as_ref(), b"a\0", DirRights::READ).err(), Some(FsError::Unsupported));
        let c = calls();
        let ops: Vec<(u64, u64)> = c.iter().map(|c| (c.1[1], c.1[3])).collect();
        assert_eq!(ops, [(NODE_SUBDIR as u64, 1), (NODE_SUBDIR as u64, 1), (NODE_SUBDIR as u64, 0x3C03), (NODE_SUBDIR as u64, 1)]);
        assert!(c.iter().all(|c| c.1[0] == d.raw() as u64), "named the directory");
        drop(sub);

        kernel(&[]);
        for r in [
            fs::subdir(d.as_ref(), b"a", DirRights::READ).err(),
            fs::stat_at(d.as_ref(), b"a").err(),
            fs::mkdir_at(d.as_ref(), b"a").err(),
            fs::rename_at(d.as_ref(), b"a\0", b"b").err(),
            fs::read_dir(d.as_ref(), b"a", 0, &mut [0; fs::DIR_BUF_MIN]).err(),
        ] {
            assert_eq!(r, Some(FsError::Invalid), "a name without its NUL");
        }
        assert!(calls().is_empty(), "refused before the trap");
        let _ = d.into_raw();
    }
}

/// `ring`, `port` and `ipc`, as shipped, over the same fake kernel and a ring page on the heap.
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

    fn word<T: CapTarget>(slot: u32) -> azos_abi::cap::HandleWord {
        CapHandle::pack_checked(T::TYPE, 3, (slot) as u32).expect("handle fields fit").to_word()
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

    fn closed() -> Vec<azos_abi::cap::HandleWord> {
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
            g.cq_entries, g.data_off, g.data_len, g.map_len, g.cq_handles_off,
        ];
        for (i, w) in words.iter().enumerate() {
            p.0[GEOMETRY + 4 * i..GEOMETRY + 4 * i + 4].copy_from_slice(&w.to_ne_bytes());
        }
    }

    fn ring_over(p: &mut Page) -> Ring<'static> {
        let cap = Cap::<targets::IoRing>::from_raw(word::<targets::IoRing>(1)).unwrap();
        Ring::adopt(cap, p.0.as_mut_ptr() as usize).expect("this layout")
    }

    /// SQ entry `i` as the kernel's `SqEntry`: opcode/flags at 0/2, param0..2 at 4/8/12, addr/reg at 16/18, the tag at 24.
    /// The third is the handle word: `param0`, and `param3` above it.
    fn entry(p: &Page, i: usize) -> (u16, u16, u64, u32, u32, u16, u16, u64) {
        let b = &p.0[SQ_ENTRIES + i * 32..SQ_ENTRIES + (i + 1) * 32];
        let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        (u16_at(0), u16_at(2), u64::from(u32_at(4)) | u64::from(u32_at(20)) << 32, u32_at(8), u32_at(12), u16_at(16), u16_at(18),
         u64::from_le_bytes(b[24..32].try_into().unwrap()))
    }

    fn word_at(p: &Page, at: usize) -> u64 {
        u64::from_ne_bytes(p.0[at..at + 8].try_into().unwrap())
    }

    fn complete(p: &mut Page, i: usize, tag: u64, result: i32, flags: u32) {
        let c = CQ_ENTRIES + i * 16;
        p.0[c..c + 8].copy_from_slice(&tag.to_ne_bytes());
        p.0[c + 8..c + 12].copy_from_slice(&result.to_ne_bytes());
        p.0[c + 12..c + 16].copy_from_slice(&flags.to_ne_bytes());
        p.0[CQ_TAIL..CQ_TAIL + 4].copy_from_slice(&(i as u32 + 1).to_ne_bytes());
    }

    /// The tag is the one its entry was queued with, whatever its place in the CQ. The word is a count or the entry's error, and the refusal flag reads back.
    /// **Canary** `cqe-tag-mismatch-canary`: the tag is the completion's index in the CQ, so the tags read 0 and 1 and the asserts fail.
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

    /// The 8 bytes at `DEADLINE`, and no neighbour (the geometry follows it).
    /// Canary: write at `HEADER` instead: the header is overwritten and the first assertion goes red.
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

    use ring::{CQE_F_QUEUED, CQE_F_REFUSED, OP_BUF_REGISTER, OP_BUF_UNREGISTER, OP_CALL, OP_FILE_READ, OP_FILE_WRITE, OP_NET_RECV, OP_NOP, OP_TIMER, SQE_F_FIXED};

    /// A connect names its `ConnectReq` window, an accept only the listener. The minted handle is all 32 bits, and no other completion carries one.
    #[test]
    fn a_ring_connects_and_accepts_and_the_handle_rides_in_the_completion() {
        use azos_abi::io_ring::CQ_HANDLES;
        use ring::{CQE_F_HANDLE, OP_NET_ACCEPT, OP_NET_CONNECT};
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        let sock = CapRef::<targets::Socket>::from_raw(word::<targets::Socket>(8)).unwrap();
        assert!(r.connect(sock, 64, 0xC1));
        assert!(r.accept(sock, 0xA1));
        let w = word::<targets::Socket>(8);
        assert_eq!(entry(&p, 0), (OP_NET_CONNECT, 0, w as u64, 64, azos_abi::net::CONNECT_REQ_LEN as u32, 0, 0, 0xC1));
        assert_eq!(entry(&p, 1), (OP_NET_ACCEPT, 0, w as u64, 0, 0, 0, 0, 0xA1));
        let new = word::<targets::Socket>(9);
        complete(&mut p, 0, 0xA1, 0, CQE_F_HANDLE);
        p.0[CQ_HANDLES..CQ_HANDLES + 8].copy_from_slice(&(new as u64).to_ne_bytes());
        p.0[CQ_HANDLES + 8..CQ_HANDLES + 16].copy_from_slice(&u64::MAX.to_ne_bytes());
        complete(&mut p, 1, 0xC1, 0, 0);
        let a = r.pop().unwrap();
        assert_eq!((a.tag(), a.accepted()), (0xA1, Some(new)));
        let c = r.pop().unwrap();
        assert_eq!((c.accepted(), c.result()), (None, Ok(0)), "a completion without the flag gives no handle");
        complete(&mut p, 2, 0xA2, 0, CQE_F_HANDLE);
        p.0[CQ_HANDLES + 16..CQ_HANDLES + 24].copy_from_slice(&(1u64 << 63 | new as u64).to_ne_bytes());
        assert_eq!(r.pop().unwrap().accepted(), None, "a word wider than a handle is refused, not cut");
    }

    /// A block entry spells its 64-bit sector in `addr`, `reg` and `param3`, low to high; a cancel names its target in `param0` and `param1`.
    /// Canary: build the sector from 32 bits (`param3` stays 0) and the first assertion goes red.
    #[test]
    fn sector_and_cancel_target_64() {
        use ring::{OP_BLOCK_READ, OP_CANCEL};
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        assert!(r.block(false, 1, 0, 512, 0x0007_0000_1111_2222, 0xB1));
        assert!(r.cancel(0x0000_0009_0000_0003, 0xC1));
        drop(r);
        assert_eq!(entry(&p, 0), (OP_BLOCK_READ, 0, 0x0007_0000_0000_0001, 0, 512, 0x2222, 0x1111, 0xB1));
        let b = &p.0[SQ_ENTRIES + 20..SQ_ENTRIES + 24];
        assert_eq!(u32::from_le_bytes(b.try_into().unwrap()), 0x0007_0000, "param3 is the sector's high word");
        assert_eq!(entry(&p, 1), (OP_CANCEL, 0, 3, 9, 0, 0, 0, 0xC1));
    }

    /// Once the ring has its list, a builder queues a listed handle's place with `SQE_F_SLOT` and any other handle as it is, for the kernel to refuse. A refused restriction leaves the builders as they were.
    #[test]
    fn listed_handles_queue_their_place() {
        use azos_abi::invoke::{QUEUE_RING_RESTRICT, RING_RESTRICT_F_SLOTS};
        use ring::{OP_BLOCK_WRITE, OP_DOMAIN_WAIT, OP_NET_SEND, SQE_F_SLOT};
        let mut p = page(IO_RING_VERSION);
        let mut r = ring_over(&mut p);
        let (s, other, e) = (word::<targets::Socket>(8), word::<targets::Socket>(9), word::<targets::Endpoint>(3));
        let sock = |w| CapRef::<targets::Socket>::from_raw(w).unwrap();
        let ep = CapRef::<targets::Endpoint>::from_raw(e).unwrap();
        let four = Buf::Data { off: 0, len: 4 };

        let (refused, listed, long) = ([s, e], [e, s], [other; 40]);
        kernel(&[-(Status::Busy as isize), 0, 0, -(Status::Invalid as isize)]);
        assert_eq!(ring::restrict_to(&mut r, 7, &refused), Err(RingError::Full));
        assert!(r.send(sock(s), four, 1));
        assert!(!r.block_on(true, ep, 0, 512, 5, 2), "no list to name it by");
        assert_eq!(ring::restrict_to(&mut r, 7, &listed), Ok(()));
        assert_eq!(ring::restrict(&r, 3), Ok(()));
        assert_eq!(ring::restrict_to(&mut r, 7, &long), Err(RingError::Invalid), "the kernel holds the limit");
        let c = calls();
        assert_eq!((c.len(), c[3].1[5]), (4, 40), "the whole list was asked for");
        assert_eq!(c[1].1[4], listed.as_ptr() as u64);
        assert_eq!((c[1].1[1] as u16, c[1].1[2], c[1].1[3], c[1].1[5]), (QUEUE_RING_RESTRICT, 7, RING_RESTRICT_F_SLOTS, 2));
        assert_eq!((c[2].1[2], c[2].1[3], c[2].1[4], c[2].1[5]), (3, 0, 0, 0));

        assert!(r.send(sock(s), four, 3));
        assert!(r.send(sock(other), four, 4));
        assert!(r.block_on(true, ep, 0, 512, 5, 5));
        let child = CapRef::<targets::Domain>::from_raw(word::<targets::Domain>(6)).unwrap();
        assert!(r.wait_child(child, 6));
        drop(r);
        let low = |w: azos_abi::cap::HandleWord| w as u64;
        assert_eq!(entry(&p, 0), (OP_NET_SEND, 0, low(s), 0, 4, 0, 0, 1));
        assert_eq!(entry(&p, 1), (OP_NET_SEND, SQE_F_SLOT, 1, 0, 4, 0, 0, 3));
        assert_eq!(entry(&p, 2), (OP_NET_SEND, 0, low(other), 0, 4, 0, 0, 4));
        assert_eq!(entry(&p, 3), (OP_BLOCK_WRITE, SQE_F_SLOT, 0, 0, 512, 5, 0, 5));
        assert_eq!(entry(&p, 4), (OP_DOMAIN_WAIT, 0, low(word::<targets::Domain>(6)), 0, 0, 0, 0, 6));
    }

    /// A child's note is read from the completion's word; a refused wait has none.
    #[test]
    fn child_completion_carries_its_note() {
        use azos_abi::exit_note::ExitNote;
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        complete(&mut p, 0, 1, 7, 0);
        complete(&mut p, 1, 2, -(Status::NotChild as i32), CQE_F_REFUSED);
        assert_eq!(r.pop().unwrap().exit_note(), Some(ExitNote::Exited(7)));
        assert_eq!(r.pop().unwrap().exit_note(), None);
    }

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

    /// **The size asked for is the setup's third word**, and the default asks for none.
    #[test]
    fn ring_size_is_asked() {
        let mut p = page(IO_RING_VERSION);
        let w = word::<targets::IoRing>(2);
        for want in [0u32, 256] {
            kernel(&[w as isize]);
            set(|k| k.ring_va = p.0.as_mut_ptr() as u64);
            let made = if want == 0 { ring::setup() } else { ring::setup_sized(want) };
            drop(made.expect("this layout"));
            assert_eq!(calls()[0].1[2] as u32, want);
        }
    }

    /// A newer minor with a longer layout is read. Ring 3 uses the fields it knows.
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

    /// Two old completions fill the queue: both are read before the second enter, which is the last.
    #[test]
    fn full_queue_drained_entered_again() {
        let full = -(Status::Busy as isize);
        for (answers, want, traps) in [
            (vec![full, 1], Ok(()), 2),
            (vec![full, full], Err(RingError::Full), 2),
            (vec![-(Status::BadHandle as isize)], Err(RingError::Closed), 1),
        ] {
            let mut p = page(IO_RING_VERSION);
            let r = ring_over(&mut p);
            complete(&mut p, 0, 0x51, 7, 0);
            complete(&mut p, 1, 0x52, 8, 0);
            kernel(&answers);
            let mut seen = Vec::new();
            assert_eq!(ring::enter_and_drain(&r, |c| seen.push(c.tag())), want);
            let read: &[u64] = if traps == 2 { &[0x51, 0x52] } else { &[] };
            assert_eq!(seen, read, "what the queue held");
            assert_eq!(calls().iter().filter(|c| c.0 == SYS_RING_ENTER).count(), traps);
        }
    }

    /// `enter` is the one trap of a batch: how many completed, or `Full`. Destroy closes once and the drop does not close again.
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

    /// A timer's deadline sits in `param0`/`param1`, a fixed buffer's slot in `reg` with `SQE_F_FIXED`, a data window in `param1`/`param2`, a registration's slot in `reg`.
    /// **Canary:** write the slot into `addr`: the `reg` lines go red.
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
        assert_eq!(entry(&p, 2), (OP_BUF_REGISTER, 0, shm.raw() as u64, 100, 512, 0, 2, 3));
        assert_eq!(entry(&p, 3), (OP_NET_RECV, SQE_F_FIXED, sock.raw() as u64, 8, 64, 0, 2, 4));
        assert_eq!(entry(&p, 4), (OP_NET_RECV, 0, sock.raw() as u64, 16, 32, 0, 0, 5));
        assert_eq!(entry(&p, 5), (OP_BUF_UNREGISTER, 0, 0, 0, 0, 0, 2, 6));
        let _ = r.cap();
    }

    /// A file entry names its place word beside the registered buffer's slot.
    /// **Canary:** drop the slot from `push_file`: `reg` is 0.
    #[test]
    fn file_entries_name_their_place() {
        use azos_abi::fs::{Place, OFFSET_MAX};
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        let f = CapRef::<targets::File>::from_raw(word::<targets::File>(4)).unwrap();
        assert_eq!(r.put_place(64, Place::At(OFFSET_MAX)), Some(64));
        for (at, place) in [(63, Place::At(0)), (u16::MAX - 7, Place::At(0)), (64, Place::At(OFFSET_MAX + 1)), (64, Place::Cursor)] {
            assert_eq!(r.put_place(at, place), None, "{at} {place:?}");
        }
        assert!(r.read(f, 64, Buf::Fixed { slot: 2, off: 8, len: 64 }, 1));
        assert!(r.write(f, 72, Buf::Data { off: 0, len: 16 }, 2));
        assert_eq!(p.0[azos_abi::io_ring::DATA + 64..][..8], OFFSET_MAX.to_le_bytes(), "a refused place overwrote the word");
        let file = f.raw() as u64;
        assert_eq!(entry(&p, 0), (OP_FILE_READ, SQE_F_FIXED, file, 8, 64, 64, 2, 1));
        assert_eq!(entry(&p, 1), (OP_FILE_WRITE, 0, file, 0, 16, 72, 0, 2));
    }

    /// `param3` (bytes 20..24) is zero even over a slot ring 3 left dirty. An opcode that does not read it is refused when it is not zero.
    /// Canary (by hand): store `addr_reg` as a `u32`.
    #[test]
    fn a_builder_zeroes_param3() {
        let mut p = page(IO_RING_VERSION);
        p.0[SQ_ENTRIES..SQ_ENTRIES + 32].fill(0xFF);
        let r = ring_over(&mut p);
        assert!(r.nop(9));
        assert_eq!(entry(&p, 0), (OP_NOP, 0, 0, 0, 0, 0, 0, 9));
        assert_eq!(p.0[SQ_ENTRIES + 20..SQ_ENTRIES + 24], [0; 4]);
    }

    /// The endpoint is `param0`, the window and the word count are `param1`/`param2`, and the request words sit where `reply` reads the answer.
    /// **Canary:** swap the count and the offset: the entry line goes red.
    #[test]
    fn a_call_entry_names_its_window_and_its_words() {
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        let ep = CapRef::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(4)).unwrap();
        assert!(r.call(ep, 128, &[0xAB_0001_0001, 30], 5));
        assert_eq!(entry(&p, 0), (OP_CALL, 0, ep.raw() as u64, 128, 2, 0, 0, 5));
        assert_eq!((word_at(&p, DATA + 128), word_at(&p, DATA + 136)), (0xAB_0001_0001, 30));
        p.0[DATA + 136..DATA + 144].copy_from_slice(&9u64.to_ne_bytes());
        assert_eq!(r.reply(128)[..2], [0xAB_0001_0001, 9]);
    }

    #[azos_idl::azos_interface(id = 0x5052_4F42, level = 1)]
    trait Probe {
        fn scale(&self, v: u32, by: u32) -> u32;
    }

    /// One `OP_CALL` in the slot's window, IDL header first, with the tag it was given. The reply is decoded from that window once the entry completed.
    /// **Canary** `call-slot-window-canary`: the call lands in the first window, where another call in flight has its own.
    #[test]
    fn a_ring_stub_queues_on_its_slot_and_decodes_the_window() {
        let mut p = page(IO_RING_VERSION);
        let r = ring_over(&mut p);
        let ep = CapRef::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(4)).unwrap();
        let slot = ring::CallSlot::new(&r, ep, 256);
        let stub = ProbeRing::new(slot);
        assert!(stub.scale(17, 6, 7));
        let hdr = azos_idl::header(ProbeIdl::ID, ProbeIdl::LEVEL, ProbeIdl::OP_SCALE);
        assert_eq!(entry(&p, 0), (OP_CALL, 0, ep.raw() as u64, 256, 3, 0, 0, 17));
        assert_eq!([word_at(&p, DATA + 256), word_at(&p, DATA + 264), word_at(&p, DATA + 272)], [hdr, 6, 7]);
        p.0[DATA + 256..DATA + 264].copy_from_slice(&azos_idl::STATUS_OK.to_ne_bytes());
        p.0[DATA + 264..DATA + 272].copy_from_slice(&42u64.to_ne_bytes());
        assert_eq!(stub.scale_reply(&slot.reply_words()), Ok(42));
    }

    /// No word, too many words, a misaligned window or one past the buffer is refused, and nothing is queued.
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

    /// Entries, completions and windows follow the page's geometry, not the constants. A geometry that does not fit is refused with the handle closed.
    /// Canary `ring-geometry-constant-canary`: the constants are used, and the SQ holds 32.
    #[test]
    fn a_page_geometry_is_obeyed() {
        let g = Geometry {
            sq_head_off: 64, sq_tail_off: 128, sq_off: 192, sq_entries: 16,
            cq_head_off: 704, cq_tail_off: 768, cq_off: 832, cq_entries: 64,
            data_off: 1856, data_len: 1024, map_len: 4096, cq_handles_off: 2880,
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
            Geometry { cq_handles_off: 0, ..g },
            Geometry { cq_handles_off: 3700, ..g },
        ] {
            let mut q = page(IO_RING_VERSION);
            put_geometry(&mut q, bad);
            kernel(&[w as isize]);
            set(|k| k.ring_va = q.0.as_mut_ptr() as u64);
            assert_eq!(ring::setup().err(), Some(RingError::Abi), "{bad:?}");
            assert_eq!(closed(), vec![w], "the handle of a ring it cannot use is closed");
        }
    }

    /// `room` is how many SQ entries a builder may still fill. A full SQ takes none. **Canary:** answer `SQ_SIZE` always: the full-SQ line goes red.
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

    /// Created on the caller's Domain. An unbind of nothing is `NoSource`. A refused bind of calls is `NotServer`.
    #[test]
    fn a_port_binds_its_sources_by_type_handle_and_key() {
        let pw = word::<targets::Port>(5);
        kernel(&[pw as isize, 0, 0, 0, -1, -(Status::NotFound as isize), 0, 0]);
        let port = port::create().expect("created");
        let ep = CapRef::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(6)).unwrap();
        let dom = CapRef::<targets::Domain>::from_raw(word::<targets::Domain>(7)).unwrap();
        assert_eq!(port::bind(port.as_ref(), port::Source::Calls(ep), 11), Ok(()));
        assert_eq!(port::bind(port.as_ref(), port::Source::Timer { deadline_ns: 99 }, 12), Ok(()));
        assert_eq!(port::bind(port.as_ref(), port::Source::Domain(dom), 13), Ok(()));
        assert_eq!(port::bind(port.as_ref(), port::Source::Calls(ep), 14), Err(PortError::NotServer));
        assert_eq!(port::unbind(port.as_ref(), port::Kind::Timer, 12), Err(PortError::NoSource));
        assert_eq!(port::destroy(port.as_ref()), Ok(()));
        assert_eq!(port::bind(port.as_ref(), port::Source::Senders(ep), 15), Ok(()));
        let c = calls();
        assert_eq!(c[7].1, [pw as u64, PORT_BIND as u64, PORT_SRC_ENDPOINT, ep.raw() as u64, 15, 0]);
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

    /// A timer on a clock puts the clock's kind and the flag in the type word and the interval in the fourth word.
    #[test]
    fn timer_word_encodes_clock() {
        use azos_abi::time::ClockId;
        let pw = word::<targets::Port>(5);
        kernel(&[pw as isize, 0, 0, 0, 0]);
        let port = port::create().expect("created");
        let on = |clock, interval_ns, cancel_on_step| port::Source::TimerOn { deadline_ns: 99, interval_ns, clock, cancel_on_step };
        assert_eq!(port::bind(port.as_ref(), on(ClockId::MONO, 0, false), 1), Ok(()));
        assert_eq!(port::bind(port.as_ref(), on(ClockId::REAL, 1_000_000, true), 2), Ok(()));
        assert_eq!(port::bind(port.as_ref(), on(ClockId::BOOT, 250_000, false), 3), Ok(()));
        assert_eq!(port::destroy(port.as_ref()), Ok(()));
        let c = calls();
        let kind = |k: u8| u64::from(k) << PORT_TIMER_CLOCK_SHIFT;
        assert_eq!(c[1].1, [pw as u64, PORT_BIND as u64, PORT_SRC_TIMER, 99, 1, 0]);
        assert_eq!(c[2].1, [pw as u64, PORT_BIND as u64, PORT_SRC_TIMER | kind(ClockId::KIND_REAL) | PORT_TIMER_F_CANCEL_ON_STEP, 99, 2, 1_000_000]);
        assert_eq!(c[3].1, [pw as u64, PORT_BIND as u64, PORT_SRC_TIMER | kind(ClockId::KIND_BOOT), 99, 3, 250_000]);
    }

    /// A key with the runtime library's bit is the library's: a program's bind, unbind or unobserve of one is `Denied` and
    /// makes no call. The bit below it is the program's. Mutant `libsys-port-library-key-taken`.
    #[test]
    fn the_library_keys_are_not_the_programs() {
        use azos_abi::reserved::PORT_KEY_LIBRARY;
        let pw = word::<targets::Port>(5);
        kernel(&[pw as isize, 0]);
        let port = port::create().expect("created");
        let dom = CapRef::<targets::Domain>::from_raw(word::<targets::Domain>(7)).unwrap();
        let timer = port::Source::Timer { deadline_ns: 99 };
        assert_eq!(port::bind(port.as_ref(), timer, PORT_KEY_LIBRARY | 1), Err(PortError::Denied));
        assert_eq!(port::unbind(port.as_ref(), port::Kind::Timer, PORT_KEY_LIBRARY), Err(PortError::Denied));
        assert_eq!(port::unobserve(port.as_ref(), dom, u64::MAX), Err(PortError::Denied));
        assert_eq!(calls().len(), 1, "only the create reached the kernel");
        assert_eq!(port::bind(port.as_ref(), timer, PORT_KEY_LIBRARY - 1), Ok(()));
        let _ = port.into_raw();
    }

    #[test]
    fn nothing_ready_is_none_and_a_refusal_is_named() {
        let port = Cap::<targets::Port>::from_raw(word::<targets::Port>(1)).unwrap();
        kernel(&[0, 24, -(Status::Again as isize), 24, -(Status::CapStale as isize), -(Status::TableFull as isize)]);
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

    /// The reply is four words of any value, or the refusal named. Creating the endpoint is an op of the caller's Domain.
    #[test]
    fn a_register_call_answers_the_reply_words() {
        let ew = word::<targets::Endpoint>(2);
        kernel(&[ew as isize, 0, -1, -(Status::PeerDied as isize)]);
        let forged = -(Status::PeerDied as i64) as u64;
        set(|k| k.regs = (0, [forged, 7, 8, 9], 0));
        let ep = ipc::create_endpoint().expect("created");
        assert_eq!(ipc::call(ep.as_ref(), [41, 0, 0, 0]), Ok([forged, 7, 8, 9]));
        assert_eq!(ipc::call(ep.as_ref(), [41, 0, 0, 0]), Err(IpcError::Refused));
        assert_eq!(ipc::call(ep.as_ref(), [41, 0, 0, 0]), Err(IpcError::PeerDied));
        let c = calls();
        assert_eq!(c[0].1[1], DOMAIN_CREATE_ENDPOINT as u64);
        assert_eq!(c[1], (SYS_IPC_CALL, [ew as u64, 0, 41, 0, 0, 0]));
        drop(ep);
        assert_eq!(closed(), vec![ew]);
    }

    /// A move that fails hands the handle back. One that succeeds gives the word up. Neither closes it.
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

    /// The kernel moved it and brought it back: the error carries the handle it has now, not the stale one.
    /// Mutant `libsys-moving-stale`.
    #[test]
    fn failed_move_hands_the_new_handle_back() {
        let ep = CapRef::<targets::Endpoint>::from_raw(word::<targets::Endpoint>(2)).unwrap();
        let shm = Cap::<targets::Shm>::from_raw(word::<targets::Shm>(9)).unwrap();
        let now = word::<targets::Shm>(10);
        kernel(&[-(Status::Deadline as isize)]);
        set(|k| k.came_back = Some(now as u64));
        let (e, back) = ipc::call_moving(ep, [1, 0, 0, 0], shm).expect_err("withdrawn");
        assert_eq!((e, back.raw()), (IpcError::Deadline, now));
        assert!(closed().is_empty(), "the stale word was closed");
        drop(back);
        assert_eq!(closed(), vec![now]);
    }

    /// `Over` means the exchange is gone. `NotOwner` is `NotHolder`.
    /// A reply-and-accept that delivered and found nothing is `Ok(None)`. An accept with nothing is `None`.
    #[test]
    fn the_replies_name_a_call_that_is_over_or_not_held() {
        kernel(&[0, -(Status::Over as isize), 0x40, -1, -(Status::NotOwner as isize), -1, 0x41]);
        set(|k| k.regs = (9 << 32 | 5, [1, 2, 3, 4], 0));
        assert_eq!(ipc::reply(0x40, [1, 0, 0, 0]), Ok(()));
        assert_eq!(ipc::reply(0x40, [1, 0, 0, 0]), Err(IpcError::Over));
        let next = ipc::reply_accept(0x40, [1, 0, 0, 0]).expect("delivered").expect("a request");
        assert_eq!((next.handle, next.endpoint, next.words, next.delivered), (0x40, 9 << 32 | 5, [1, 2, 3, 4], true));
        assert_eq!(ipc::reply_accept(0x40, [1, 0, 0, 0]).map(|r| r.is_none()), Ok(true));
        assert_eq!(ipc::reply_accept(0x40, [1, 0, 0, 0]).err(), Some(IpcError::NotHolder));
        assert!(ipc::accept().is_none());
        set(|k| k.regs = (0, [0; 4], 0));
        let r = ipc::accept().expect("a handle");
        assert_eq!((r.handle, r.slot, r.delivered), (0x41, 1, false));
    }

    /// `-1` (nothing in the blocking wait) and `Again` (nothing queued, polling) are no call, not errors.
    #[test]
    fn a_descriptor_accept_of_nothing_is_none() {
        kernel(&[5, -1, -(Status::Again as isize), -(Status::Fault as isize), 0, -(Status::Over as isize)]);
        let mut m = MsgDesc::default();
        assert_eq!(ipc::accept_msg(&mut m), Ok(Some(5)));
        assert_eq!(ipc::accept_msg(&mut m), Ok(None));
        assert_eq!(ipc::accept_msg_poll(&mut m), Ok(None));
        assert_eq!(ipc::accept_msg_poll(&mut m), Err(IpcError::Fault));
        assert_eq!(ipc::reply_msg(5, &mut m), Ok(()));
        let worker = word::<targets::Thread>(3);
        let worker = Cap::<targets::Thread>::from_raw(worker).expect("a Thread word");
        assert_eq!(ipc::reply_delegate(5, worker.as_ref()), Err(IpcError::Over));
        let c = calls();
        assert_eq!(c[2].1[1], IPC_ACCEPT_F_POLL);
        assert_eq!(c[5], (SYS_IPC_REPLY_DELEGATE, [5, worker.raw() as u64, 0, 0, 0, 0]), "the handle, not a number");
        drop(worker);
        assert_eq!(closed(), vec![word::<targets::Thread>(3)]);
    }

    /// The accept writes what the server takes into the descriptor: none unless it says so, whatever the last request left there.
    #[test]
    fn accept_declares_its_caps() {
        let mut m = MsgDesc { n_caps: 4, ..MsgDesc::default() };
        let mut seen = Vec::new();
        let ways: [fn(&mut MsgDesc) -> Result<Option<u64>, IpcError>; 4] =
            [ipc::accept_msg, ipc::accept_msg_poll, |m| ipc::accept_msg_taking(m, 3), |m| ipc::accept_msg_poll_taking(m, 2)];
        for f in ways {
            kernel(&[-1]);
            let _ = f(&mut m);
            seen.push(m.n_caps);
        }
        assert_eq!(seen, [0, 0, 3, 2]);
    }

    /// A server reuses its descriptor, and the kernel refuses an accept that sets what it does not take: nothing of the last
    /// request, nor of what the server left there, goes back in. Mutant `accept-keeps-last-request`.
    #[test]
    fn accept_clears_the_last_request() {
        let mut m = MsgDesc { n_words: 2, deadline: 9, endpoint: 7, badge: 5, words: [3; 8], ..MsgDesc::default() };
        m.caps[1].handle = 4;
        kernel(&[-1]);
        let _ = ipc::accept_msg_taking(&mut m, 3);
        assert_eq!(m, MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, n_caps: 3, ..MsgDesc::default() });
    }

    extern "C" fn no_entry(_: u64, _: u64, _: u64) -> ! {
        unreachable!()
    }

    /// The call's word, typed `Cap<Thread>`, closed once on drop. Mutant `thread-starts-at-base`. A failed create is its family's error and holds nothing.
    #[test]
    fn a_thread_create_holds_the_threads_handle() {
        use azos_abi::call_error::ThreadError;
        let h = word::<targets::Thread>(4);
        kernel(&[h as isize, -(Status::Again as isize), -(Status::TableFull as isize), -1]);
        let stack = || Box::leak(Box::new(thread::Stack::<4096>::new()));
        let own = stack();
        let top = &raw mut *own as u64 + 4096;
        assert_eq!(top % 16, 0);
        let t = thread::create(no_entry, own, 7).expect("started");
        assert_eq!(t.raw(), h);
        assert_eq!(thread::create(no_entry, stack(), 7).err(), Some(ThreadError::Again));
        assert_eq!(
            // SAFETY: the fake kernel starts no thread.
            unsafe { thread::create_with_tls(no_entry, 0x1000, 7, core::ptr::null_mut(), 0x50) }.err(),
            Some(ThreadError::Cap(CapError::NoSpace))
        );
        assert_eq!(thread::create(no_entry, stack(), 7).err(), Some(ThreadError::Refused));
        let c = calls();
        let entry: super::ThreadEntry = no_entry;
        assert_eq!(c[0], (SYS_THREAD_CREATE, [entry as usize as u64, top, 7, 0, 0, 0]), "the top of the stack it was given");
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
    use azos_rings::region::{Publish, SharedMap, SpscBytes};
    use device::{Ack, DmaDir};

    fn word<T: CapTarget>(slot: u32) -> azos_abi::cap::HandleWord {
        CapHandle::pack_checked(T::TYPE, 3, (slot) as u32).expect("handle fields fit").to_word()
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

    fn closed() -> Vec<azos_abi::cap::HandleWord> {
        K.with(|k| core::mem::take(&mut k.borrow_mut().closed))
    }

    fn ops() -> Vec<u64> {
        calls().iter().filter(|c| c.0 == SYS_INVOKE).map(|c| c.1[1]).collect()
    }

    /// Looked up by the bus handle as a view of its grant. The window maps through that grant.
    /// Dropping it closes nothing. The grant is the task's for its life.
    #[test]
    fn device_maps_through_its_grant() {
        let dw = word::<targets::Mmio>(4);
        kernel(&[dw as isize, 0, -(Status::CapPerms as isize), -(Status::NotFound as isize)]);
        reply([0x6000_0000, 0x1000, 0, 0]);
        let dev = device::open(0x21).expect("granted");
        assert_eq!(device::mmio_map(&dev, CapPerms::READ).map(|p| p.as_ptr() as usize), Ok(0x6000_0000));
        assert_eq!(device::mmio_map(&dev, CapPerms::RW).err(), Some(DeviceError::Cap(CapError::MissingPerms)));
        assert_eq!(device::open(0x22).err(), Some(DeviceError::NotFound));
        let c = calls();
        assert_eq!(c[0], (SYS_CAP_INFO, [0, CAP_INFO_LOOKUP, targets::Mmio::TYPE.raw() as u64, 0x21, 0, 0]));
        assert_eq!(c[1].1, [dw as u64, DEVICE_MMIO_MAP as u64, CapPerms::READ.bits() as u64, 0, 0, 0]);
        assert_eq!(c[2].1[2], CapPerms::RW.bits() as u64);
        assert_eq!(dev.cap().raw(), dw);
        kernel(&[0]);
        reply([0x6100_0000, 0x40, 0, 0]);
        let part = device::mmio_map_part(&dev, CapPerms::RW, 4, 0x3000, 0x40).map(|(p, n)| (p.as_ptr() as usize, n));
        assert_eq!(part, Ok((0x6100_0000, 0x40)));
        assert_eq!(calls()[0].1[2..], [CapPerms::RW.bits() as u64, 4, 0x3000, 0x40]);
        drop(dev);
        assert!(closed().is_empty(), "a grant is not closed");
    }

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

    /// Binds on the port by the line's handle, the key and the CPU (any when none is asked). The answer is the handle to acknowledge
    /// with, closed by its drop; 0 is none, so the line's.
    /// Mutant `irq-bind-handle-ignored`: a handle in the answer is dropped.
    #[test]
    fn message_bind_names_the_function() {
        use azos_abi::syscall_nr::PORT_SRC_MSI;
        let dw = word::<targets::Mmio>(5);
        let port = CapRef::<targets::Port>::from_raw(word::<targets::Port>(3)).unwrap();
        let handles = [word::<targets::Irq>(6), word::<targets::Irq>(7)];
        kernel(&[dw as isize, handles[0] as isize, handles[1] as isize, -(Status::Unsupported as isize), 0]);
        let dev = device::open(0x21).unwrap();
        let bound = [None, Some(2)].map(|cpu| device::msi_bind(&dev, if cpu.is_none() { 3 } else { 0 }, port, 7, cpu).unwrap());
        assert_eq!([bound[0].raw(), bound[1].raw()], handles);
        assert_eq!(device::msi_bind(&dev, 0, port, 7, None).err(), Some(DeviceError::Unsupported));
        assert_eq!(device::msi_unbind(&dev, 3, port), Ok(()));
        let c = calls();
        let words = |src, key, at| [port.raw() as u64, PORT_BIND as u64, src, dw as u64, key, at];
        assert_eq!(c[1].1, words(PORT_SRC_MSI, 7, 3 << 32 | 0xffff_ffff));
        assert_eq!(c[2].1, words(PORT_SRC_MSI, 7, 2));
        assert_eq!(c[4].1, words(PORT_SRC_MSI | PORT_BIND_F_REMOVE, 0, 3 << 32));
    }

    #[test]
    fn wired_bind_returns_ack_handle() {
        let line = CapRef::<targets::Irq>::from_raw(word::<targets::Irq>(2)).unwrap();
        let port = CapRef::<targets::Port>::from_raw(word::<targets::Port>(3)).unwrap();
        let own = word::<targets::Irq>(9);
        kernel(&[own as isize, -(Status::Busy as isize), -(Status::NoDevice as isize), 0, 0, 1, -(Status::CapStale as isize)]);
        let Ok(Some(ack)) = device::irq_bind(line, port, 7, None) else { panic!("the bind answered no handle") };
        assert!(matches!(device::irq_bind(line, port, 7, Some(2)), Err(DeviceError::Taken)));
        assert!(matches!(device::irq_bind(line, port, 7, None), Err(DeviceError::NoDevice)));
        assert_eq!(device::irq_unbind(line, port), Ok(()));
        assert_eq!(device::irq_ack(ack.as_ref()), Ok(Ack::Live));
        assert_eq!(device::irq_ack(ack.as_ref()), Ok(Ack::Held));
        assert_eq!(device::irq_ack(ack.as_ref()), Err(DeviceError::Cap(CapError::Stale)));
        let c = calls();
        assert_eq!(c[0].1, [port.raw() as u64, PORT_BIND as u64, PORT_SRC_IRQ, line.raw() as u64, 7, DEVICE_IRQ_CPU_ANY]);
        assert_eq!(c[1].1[5], 2);
        assert_eq!(c[3].1[2], PORT_SRC_IRQ | PORT_BIND_F_REMOVE);
        assert_eq!(c[4].1[..2], [own as u64, DEVICE_IRQ_ACK as u64]);
        assert!(closed().is_empty(), "a view closes nothing");
        drop(ack);
        assert_eq!(closed(), vec![own], "the binding's handle is the caller's");

        kernel(&[0, port.raw() as isize]);
        assert!(matches!(device::irq_bind(line, port, 7, None), Ok(None)));
        assert!(matches!(device::irq_bind(line, port, 7, None), Err(DeviceError::Invalid)), "a handle of another kind");
    }

    /// Answers the bus address, the length and the coherence. Unmapped once, by its drop or by an explicit unmap (which also says how it went).
    /// **Canary** `dma-unmapped-twice-canary`: the explicit unmap leaves the drop armed, and the binding is unmapped twice.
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

    /// One contiguous read-write object, mapped and bound. A device that does not snoop is refused and the object goes back (unbound, then released). A free does the same.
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

    /// Looked up by its range, then opened. An empty range never traps. Close is one trap, with no second on drop.
    /// A range that did not open keeps its grant (another thread may have it open).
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

    /// What a ring of [`SLOTS`] slots takes, in whole pages.
    const REGION: usize = 16384;
    const SLOTS: u32 = 4;
    #[repr(align(64))]
    struct Region([u8; REGION]);

    /// What the kernel's attach writes at `at`, a [`Region`] the test keeps.
    fn lay_ring(at: usize, cap: u32, slot_bytes: u32) {
        // SAFETY: the test's region, which only the rings touch.
        let map = unsafe { SharedMap::from_mapping(at, REGION) }.unwrap();
        SpscBytes::new(map, cap, slot_bytes).unwrap().init();
    }

    /// Attaches on two mapped rings whose geometry the kernel wrote, and answers the MAC, the frame size and the stamp.
    /// Detached before its rings close. The queue's grant stays.
    #[test]
    fn a_nic_queue_runs_on_its_rings_and_detaches_on_drop() {
        let (mut rx, mut tx) = (Box::new(Region([0; REGION])), Box::new(Region([0; REGION])));
        let (rx_at, tx_at) = (rx.0.as_mut_ptr() as usize, tx.0.as_mut_ptr() as usize);
        for at in [rx_at, tx_at] {
            lay_ring(at, 4, 128);
        }
        let q = CapRef::<targets::NicQueue>::from_raw(word::<targets::NicQueue>(1)).unwrap();
        let (rw, tw) = (word::<targets::Shm>(2), word::<targets::Shm>(3));
        kernel(&[rw as isize, rx_at as isize, tw as isize, tx_at as isize, 0, 3, -(Status::Busy as isize), 2, 0]);
        let mac = [2, 0, 0, 0, 0, 9];
        reply([azos_abi::nic_queue::mac_word(mac), azos_abi::nic_queue::geometry_word(100, 128), azos_abi::nic_queue::STAMP_HW as u64, 0]);
        let rings = device::nicq_attach(q, SLOTS).expect("attached");
        assert_eq!((rings.mac(), rings.frame_max(), rings.stamp()), (mac, 100, azos_abi::nic_queue::STAMP_HW));
        assert_eq!((rings.rx().base(), rings.tx().ring().base(), rings.rx().cap()), (rx_at, tx_at, 4));
        assert_eq!(device::nicq_kick(rings.queue()), Ok(3));
        assert_eq!(device::nicq_kick(rings.queue()), Err(DeviceError::Taken));
        assert_eq!(device::nicq_publish(&rings, Publish::Done), Ok(()), "no flag granted: every push kicks");
        drop(rings);
        let c = calls();
        let pages = azos_abi::nic_queue::ring_bytes(SLOTS).div_ceil(page_size());
        assert!(pages * page_size() <= REGION);
        assert_eq!(c[0], (SYS_MO_CREATE, [pages as u64, 1 | SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT, 0, 0, 0, 0]));
        assert_eq!(c[1], (SYS_MO_MAP, [rw as u64, 0, 0, 0, 0, 0]));
        assert_eq!(c[4].1, [word::<targets::NicQueue>(1) as u64, QUEUE_NICQ_ATTACH as u64, rw as u64, tw as u64, azos_abi::nic_queue::ATTACH_NEED_WAKEUP, 0]);
        assert_eq!(c[8].1[1], QUEUE_NICQ_DETACH as u64);
        assert_eq!(closed(), vec![rw, tw], "detached, then its rings closed, and the queue's grant kept");
    }

    /// With the ring left to the kernel's poller, a push it did not ask to be woken for is no call, and one that finds it at the
    /// ring already is no error. A refused call is made again at the next push, which the ring does not ask for.
    /// Mutants `nicq-publish-always-kicks` (each push is a call) and `libsys-kick-forgotten` (the refused one is not made again).
    #[test]
    fn publish_calls_only_when_asked() {
        let (mut rx, mut tx) = (Box::new(Region([0; REGION])), Box::new(Region([0; REGION])));
        let (rx_at, tx_at) = (rx.0.as_mut_ptr() as usize, tx.0.as_mut_ptr() as usize);
        for at in [rx_at, tx_at] {
            lay_ring(at, 4, 128);
        }
        let q = CapRef::<targets::NicQueue>::from_raw(word::<targets::NicQueue>(1)).unwrap();
        let (rw, tw) = (word::<targets::Shm>(2) as isize, word::<targets::Shm>(3) as isize);
        kernel(&[rw, rx_at as isize, tw, tx_at as isize, 0, 1, -(Status::Busy as isize), -(Status::Contained as isize), 2, 0]);
        use azos_abi::nic_queue::{geometry_word, grant_word, ATTACH_NEED_WAKEUP, STAMP_SW};
        reply([0, geometry_word(100, 128), grant_word(STAMP_SW, ATTACH_NEED_WAKEUP), 0]);
        let rings = device::nicq_attach(q, SLOTS).expect("attached");
        assert_eq!(rings.stamp(), STAMP_SW);
        assert_eq!(device::nicq_publish(&rings, Publish::Done), Ok(()));
        assert_eq!(ops(), vec![QUEUE_NICQ_ATTACH as u64], "the poller has the ring: no call");
        assert_eq!(device::nicq_publish(&rings, Publish::Wake), Ok(()));
        assert_eq!(device::nicq_publish(&rings, Publish::Wake), Ok(()), "another drain sees the push");
        assert!(device::nicq_publish(&rings, Publish::Wake).is_err(), "contained");
        assert_eq!(device::nicq_publish(&rings, Publish::Done), Ok(()));
        assert_eq!(ops().last(), Some(&(QUEUE_NICQ_KICK as u64)), "the frames wait for ever");
        assert_eq!(device::nicq_publish(&rings, Publish::Done), Ok(()));
        drop(rings);
    }

    /// A header whose slots are not the size the reply states is no ring of the kernel's: detached and refused.
    #[test]
    fn attach_checks_the_stride() {
        let (mut rx, mut tx) = (Box::new(Region([0; REGION])), Box::new(Region([0; REGION])));
        let (rx_at, tx_at) = (rx.0.as_mut_ptr() as usize, tx.0.as_mut_ptr() as usize);
        lay_ring(rx_at, 4, 128);
        lay_ring(tx_at, 2, 256);
        let q = CapRef::<targets::NicQueue>::from_raw(word::<targets::NicQueue>(1)).unwrap();
        let (rw, tw) = (word::<targets::Shm>(2) as isize, word::<targets::Shm>(3) as isize);
        kernel(&[rw, rx_at as isize, tw, tx_at as isize, 0, 0]);
        reply([0, azos_abi::nic_queue::geometry_word(100, 128), 0, 0]);
        assert_eq!(device::nicq_attach(q, SLOTS).err(), Some(DeviceError::Invalid));
        assert_eq!(ops(), vec![QUEUE_NICQ_ATTACH as u64, QUEUE_NICQ_DETACH as u64]);
    }

    /// Closes the regions, keeps the queue's grant and detaches nothing. A capability refusal is named.
    #[test]
    fn a_refused_attach_gives_everything_back() {
        let q = CapRef::<targets::NicQueue>::from_raw(word::<targets::NicQueue>(1)).unwrap();
        let (rw, tw) = (word::<targets::Shm>(2) as isize, word::<targets::Shm>(3) as isize);
        kernel(&[rw, 0x1000, tw, 0x2000, -(Status::CapPerms as isize)]);
        assert_eq!(device::nicq_attach(q, SLOTS).err(), Some(DeviceError::Cap(CapError::MissingPerms)));
        assert_eq!(ops(), vec![QUEUE_NICQ_ATTACH as u64]);
        assert_eq!(closed().len(), 2);
        // The second region is not made: the first goes back, and the queue is not asked.
        kernel(&[rw, 0x1000, -(Status::NoMemory as isize)]);
        assert_eq!(device::nicq_attach(q, SLOTS).err(), Some(DeviceError::NoMemory));
        assert!(ops().is_empty());
        assert_eq!(closed().len(), 1);
    }
}
