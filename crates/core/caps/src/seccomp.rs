// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One-way once installed, by the task (`DOMAIN_SET_FILTER`) or at exec from [`IMAGE_PROFILES`]. Devices are endpoint ops, so no role profile names them. An image's row is a syscall bitmap plus an `ifaces` word.

use crate::task::SyscallFilter;

// A number past the bitmap would still be filtered, but by the scan the bitmap removed. `filter.rs` cannot name `azos_abi`.
const _: () = assert!(
    azos_abi::syscall_nr::SYS_NR_RESERVED_UPPER
        < crate::filter::SYSCALL_FILTER_BITMAP_BITS as u64,
    "the ABI's syscall range outgrew the seccomp bitmap: raise SYSCALL_FILTER_BITMAP_BITS",
);

// `filter.rs` cannot name `azos_abi`: the kinds an op can name are checked against its `ops` array here.
const _: () = assert!(
    crate::filter::FILTER_OP_KINDS == azos_abi::invoke::OP_KINDS,
    "the filter's per-kind op classes must hold every kind an op can name",
);

/// The `azos_abi` call numbers under the native name of the task-identity call.
mod nr {
    pub use azos_abi::syscall_nr::*;
    pub const SYS_TASK_ID: u64 = SYS_GETPID;
}

// From `azos_abi`. This crate cannot import `azos_syscall` (that crate depends on this one). A literal here would whitelist a different call after a renumber.
const SYS_EXIT: u16 = azos_abi::syscall_nr::SYS_EXIT as u16;
const SYS_YIELD: u16 = azos_abi::syscall_nr::SYS_YIELD as u16;
const SYS_INVOKE: u16 = azos_abi::syscall_nr::SYS_INVOKE as u16;
const SYS_SLEEP_UNTIL: u16 = azos_abi::syscall_nr::SYS_SLEEP_UNTIL as u16;

// Seccomp itself (must be allowed to activate)

pub use azos_abi::invoke::{PROFILE_MINIMAL, PROFILE_UNRESTRICTED};

/// Common syscalls allowed in ALL restricted profiles.
const COMMON: &[u16] = &[
    SYS_EXIT, SYS_YIELD, SYS_SLEEP_UNTIL,
    SYS_INVOKE,
];

// A typed call takes its resource from the caller's own table, so a task with no such cap cannot express it. `SYS_CAP_INFO` is in no role profile: the filter is one-way (`SECCOMP_E_ALREADY`) and cannot be opened later to admit a lookup. Image profiles grant it to the binaries that call it, installed before the program runs.

/// `None` names no profile. `PROFILE_UNRESTRICTED` is a disabled filter, which a missing id must not become.
pub fn profile_to_filter(profile_id: u64) -> Option<SyscallFilter> {
    Some(match profile_id {
        PROFILE_UNRESTRICTED => SyscallFilter::disabled(),
        PROFILE_MINIMAL => build_filter(&[]),
        _ => return None,
    })
}

/// Build a filter from common + extra syscalls.
fn build_filter(extra: &[u16]) -> SyscallFilter {
    let mut filter = SyscallFilter::disabled();
    filter.enabled = true;
    for &o in CONSOLE_OPS {
        filter.allow_op(o);
    }
    for &s in COMMON {
        filter.allow(s);
    }
    for &s in extra {
        filter.allow(s);
    }
    filter
}

/// Error: the task already has a filter installed (one-way, no downgrade).
pub const SECCOMP_E_ALREADY: i64 = azos_abi::error::Status::Refused.to_syscall_ret();
/// Error: `profile_id` names no profile. Nothing was installed.
pub const SECCOMP_E_BADPROFILE: i64 = azos_abi::error::Status::NotFound.to_syscall_ret();

/// Activate a security profile on the current task (one-way).
///
/// Returns 0 on success, [`SECCOMP_E_ALREADY`] if a filter is already
/// installed, [`SECCOMP_E_BADPROFILE`] for an unknown profile id.
///
/// The unknown-id check happens BEFORE anything is installed. It used to
/// fall through to a disabled (= unrestricted) filter and still return 0:
/// a task that meant to sandbox itself but passed a typo'd id was told it
/// had succeeded and kept full syscall authority. A security mechanism
/// that reports success while installing nothing is worse than none at
/// all, because the caller stops looking.
///
/// Note for callers: `activate_profile(PROFILE_UNRESTRICTED)` is a
/// deliberate no-op that returns 0 — it installs a disabled filter, so
/// `enabled` stays false and the one-way gate above is NOT burned. That
/// is by design (it names "no sandbox"), but it means a 0 return does not
/// on its own prove the task is now confined.
pub fn activate_profile(profile_id: u64) -> i64 {
    // Reject the unknown id first — never touch the task's filter on a
    // request we could not honour.
    let filter = match profile_to_filter(profile_id) {
        Some(f) => f,
        None => return SECCOMP_E_BADPROFILE,
    };
    let current = crate::scheduler::current_syscall_filter();
    if current.enabled {
        return SECCOMP_E_ALREADY; // already filtered — one-way, can't change
    }
    crate::scheduler::set_current_syscall_filter(filter);
    0
}

// ════════════════════════════════════════════════════════════════════════════
//  IMAGE PROFILES — one per shipped ring-3 binary
// ════════════════════════════════════════════════════════════════════════════
//
// Every ring-3 binary the disk image ships runs under a profile of its own:
// exactly the syscalls that binary issues, nothing else. The kernel installs it
// at exec, from `IMAGE_PROFILES`, bound to the SHA-256 of the exact ELF the build
// copies onto the image. No shipped program runs an instruction unconfined,
// none has to cooperate for that to be true, and an image bound to no row does
// not run.
//
// BOUND TO THE BYTES, NOT THE NAME. A row keyed by
// file name followed whatever was copied under that name: another binary copied
// over ABITEST.ELF ran under ABITEST.ELF's row. So each row is bound to the
// SHA-256 of one ELF. `make $AZOS_OUT/build/image_hashes.rs` hashes the files the disk-image
// recipe copies (`userspace/image_hashes.py`) and this file `include!`s the result
// (`IMAGE_SHA256`): generated, never written by hand. Every kernel build target
// depends on it, a missing file fails this crate's build, and
// `tests/host/seccomp-tests` fails on a table that no longer matches $AZOS_OUT/build/*.elf.
// The exec sites (the autorun loader, the shell's `exec`) hash the bytes they
// read into their own static buffer and hand that same slice to `exec_user`, so
// the bytes checked are the bytes loaded. An image that matches no row is not
// exec'd, and `SAFETY_EXEC_REFUSED` is written durably. `SYS_SPAWN_EX` and the
// Linux `execve` refuse such an image too (`EACCES`, the same record through the
// capability denials' per-task bound): the table is a whitelist of user images
// on every path that starts one. Hashing at compile time
// instead was measured and rejected: const-evaluating SHA-256 over the eleven
// ELFs added 24 s to every compile of this crate.
//
// WHY THE KERNEL INSTALLS IT, AND NOT THE PROGRAM (a `DOMAIN_SET_FILTER` op at
// entry):
//
//   * The filter lives on the task slot, and nothing between exec and the
//     first user instruction resets it. `exec_user` (`process.rs`) never
//     touches `syscall_filter` and keeps the TID and the slot; `sys_fork_impl`
//     copies the parent's filter onto the child. A filter set on the loading
//     task between a successful `exec_user` and `sret_to_user` therefore
//     covers the program from its first instruction, and every child it forks.
//   * A program-installed filter leaves `_start` up to the install call
//     unconfined, and holds only for binaries that make the call and check it.
//     `userspace/tests/abitest` documents that it never calls `seccomp`.
//   * No ABI change: no new profile id, no new libsys constant. The role
//     profiles above remain the only thing DOMAIN_SET_FILTER can ask for.
//
// WHY A SECOND NAMESPACE AND NOT MORE PROFILE IDS. `profile_to_filter` is the
// id space ring 3 passes to DOMAIN_SET_FILTER. Putting per-binary profiles there
// would let any task ask for another binary's profile by number.
//
// ONE TABLE, WRITTEN IN NAMES. Each row lists `SYS_*` constants from
// `azos_abi::syscall_nr`. The move to one capability authority (the
// untyped twins retired, the ABI break landing before hardware bring-up)
// rewrote this table by renaming and deleting entries, and nothing else.
//
// WHERE EACH SET COMES FROM, AND WHAT KEEPS IT COMPLETE. The binary's source:
// the libsys wrappers it calls, followed transitively, plus the raw `ecall`s it
// writes out. `tests/host/seccomp-tests` (`mod image_profiles`) derives that set
// from the real sources on every run and requires each row to equal it, so a
// binary that starts issuing a new call without a row change fails on the
// host instead of being refused on the board. The rows name, in a comment,
// every place they differ from a plain derivation; the test holds the reasons.
//
// WHAT A CALL OUTSIDE A ROW DOES. The dispatcher (`crates/core/syscall/src/dispatch.rs`,
// `syscall_dispatch_out`) asks `scheduler::current_syscall_verdict`; `invoke`
// asks `scheduler::current_op_verdict` for the op's class. Refused, the task is
// KILLED: `seccomp_deny_kill` / `seccomp_deny_op_kill`
// (`crates/core/syscall/src/handlers.rs`) write
// `trace_event(TRACE_SYSCALL, num, 0xDEAD, ..)` into the trace ring (not
// durable), say so on the console and end the task with exit code 159. In a
// row marked `audit` (CAPTEST.ELF, ABITEST.ELF) the call goes through instead,
// and `SAFETY_SECCOMP_AUDIT` is recorded the way
// the capability denials are: into the ring, through their per-task bound and
// summary with a budget of its own, onto the disk with the watchdog's flush
// (`record_seccomp_audit` in
// `crates/core/syscall/src/handlers.rs`). A number past `u16::MAX` is refused by every
// filter in force, audit or not.
//
// COST. Every syscall of a filtered task pays the check: one bit of the row's
// bitmap (`SyscallFilter::bits`, built by `allow` alongside the list), read on
// the task slot in place, with no copy: the same few instructions whether the
// row lists 2 calls or 60. `LATBENCH.ELF` and `VSBENCH.ELF`
// measure syscall cost, so their numbers include it. Each exec from the autorun
// loader or the shell pays one SHA-256 pass over the image.

/// `SYS_*` names from `azos_abi::syscall_nr`, narrowed to the filter's
/// `u16` the same way as the constants at the top of this file.
macro_rules! sys_nrs {
    ($($(#[$m:meta])* $name:ident),* $(,)?) => {
        &[$($(#[$m])* (nr::$name as u16)),*]
    };
}

/// A ring-3 binary the disk image ships, and the only syscalls it may issue.
#[derive(Clone, Copy)]
pub struct ImageProfile {
    /// The name the build copies the binary under (`Makefile`,
    /// `mcopy -i $@ $(..) ::NAME`), which is also its key in `IMAGE_SHA256`.
    /// The row is bound to the SHA-256 of those bytes; the name an exec site
    /// opens is not consulted.
    pub image: &'static str,
    /// Every named syscall the binary issues.
    pub syscalls: &'static [u16],
    /// Allow-and-record: a syscall outside
    /// `syscalls` goes through and is written to the flight recorder as
    /// `SAFETY_SECCOMP_AUDIT`, bounded per task, instead of being refused.
    /// Only the two test binaries whose job is to probe the kernel with calls
    /// it must refuse on its own: their raw probes (`116`, the retired
    /// `SYS_CAP_GRANT`; `999`, unclaimed) reach the dispatcher arm under test,
    /// and nothing they issue outside their row goes unrecorded.
    pub audit: bool,
    /// The kernel-hosted endpoints (`azos_devif::key`) the binary calls: a
    /// device or a kernel service is an endpoint op, so the syscall list says
    /// "may call an endpoint" and this says which. Also the interfaces its
    /// autorun row's grants are kept to (an image's topology grant of an
    /// endpoint it does not list is withheld at seeding).
    pub ifaces: &'static [u16],
    /// The ops of `SYS_INVOKE` the binary issues (`azos_abi::invoke`), listed
    /// by `inv_ops!`. Each op lists its CLASS on its kind: the filter answers
    /// per (kind, class), so a row naming one op of a class grants the class.
    /// One such class is wider than it reads: (`Node`, `READ`) is a file's
    /// read and seek and also stat, readdir and statfs beneath a directory the
    /// row holds, so a row that may read an open file may also list the
    /// directories it holds; the directory capability, not the profile, bounds
    /// what it names.
    /// A Linux image lists none: the personality performs the op itself.
    pub ops: &'static [u16],
}

/// `SYS_INVOKE` op names for a row: the ops themselves, narrowed.
macro_rules! inv_ops {
    ($($name:ident),* $(,)?) => {
        &[$(azos_abi::invoke::$name),*]
    };
}

/// No `SYS_INVOKE` op: the row of a binary that issues none.
pub const NO_OPS: &[u16] = &[];
/// The row of a binary whose only `SYS_INVOKE` is its console output; also the
/// ops every restricted role profile allows.
const CONSOLE_OPS: &[u16] = inv_ops![LOG_CONSOLE_WRITE];

/// The ops of a Linux image hosted by the ring-3 runtime
/// (`azos_linux_rt::RUNTIME_OPS`): the runtime issues them for the program's
/// Linux calls, in the program's address space, so every Linux row lists them.
#[cfg(feature = "personality-linux")]
const LINUX_RT_OPS: &[u16] = inv_ops![
    LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, NODE_STATAT, NODE_READDIR, DOMAIN_UPTIME,
    DOMAIN_WAIT, MEMOBJ_ACQUIRE, MEMOBJ_END_DROP, NODE_SEEK, DOMAIN_MPROTECT,
    DOMAIN_CLEAR_THREAD_ON_EXIT, DOMAIN_CHILD_CAP, DOMAIN_LABEL,
];

/// No kernel-hosted endpoint: the row of a binary that calls none.
pub const NO_IFACES: &[u16] = &[];
const LINK_IFACES: &[u16] = &[azos_devif::key::ENTROPY, azos_devif::key::LINK_KEY];

/// One row per ELF the disk image ships, in `Makefile` copy order.
pub const IMAGE_PROFILES: &[ImageProfile] = &[
    // userspace/tests/hello/hello.S: one write, one exit. No image autoruns it; the
    // shell's `exec` does.
    ImageProfile {
        image: "HELLO.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO],
        audit: false,
        ops: CONSOLE_OPS,
        ifaces: NO_IFACES,
    },
    // userspace/tests/syscall_test/test.S.
    ImageProfile {
        image: "SYSTEST.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_TASK_ID, SYS_INVOKE, SYS_CAP_INFO, SYS_MO_MAP],
        audit: false,
        ops: CONSOLE_OPS,
        ifaces: NO_IFACES,
    },
    // The ring-3 GPIO device host: a thread (`SYS_THREAD_CREATE`, whose handle
    // it closes, `SYS_CAP_CLOSE`) accepts and
    // answers the `DevicePower` interface it serves on its endpoint (v2
    // accept and reply) and shares a lock with the idle clock (`SYS_FUTEX_*`);
    // the main thread sleeps until the clock is due. `DOMAIN_UPTIME`
    // is the clock the idle timeout and the wakelock deadlines run on (the
    // vDSO's fallback); `SYS_CAP_INFO` finds the console handle its lines are
    // written through.
    ImageProfile {
        image: "GPIODRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_SLEEP_UNTIL, SYS_INVOKE, SYS_CAP_INFO, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_THREAD_CREATE, SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME],
        ifaces: NO_IFACES,
    },
    // The ring-3 inference service (`userspace/services/infsrv`; the image keeps
    // the name it had as the ML service). It reads its model files and bundles
    // through `Cap<File>` (`NODE_OPENAT`, `NODE_READ`, `SYS_CAP_CLOSE`, the
    // directory scan `NODE_READDIR`) and, on its one thread, accepts and
    // answers the `Infer` interface on its endpoint (v2 accept and reply;
    // `SYS_YIELD` after a refused accept). A call's tensors are memory objects
    // lent to it: acquired (`MEMOBJ_ACQUIRE`), mapped for the run and released
    // (`SYS_MO_MAP`, `SYS_MO_UNMAP`); the verdict log is one it makes itself
    // (`SYS_MO_CREATE`) and lends, and so is the blob arena, a volatile object
    // it marks droppable between calls and held during one with the kernel's
    // `memctl` interface (`SYS_IPC_CALL`, the one interface of its row). One
    // port, made at start (`DOMAIN_CREATE_PORT`) and bound to the Domain's
    // memory pressure (`PORT_BIND`), is drained (`PORT_POLL`) where a call ends;
    // it is never destroyed, so no `PORT_DESTROY`. `DOMAIN_UPTIME` is the clock the
    // run is timed on (the vDSO's fallback).
    ImageProfile {
        image: "MLSRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_YIELD, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL,
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_READDIR, DOMAIN_UPTIME,
            MEMOBJ_ACQUIRE, DOMAIN_CREATE_PORT, PORT_BIND, PORT_POLL,
        ],
        ifaces: &[azos_devif::key::MEMCTL],
    },
    // Differs from its derivation: it also issues `SYS_IPC_CALL`,
    // outside this list on purpose, and requires the kill. That is the
    // runtime proof the `userspace: minimal Rust ELF` scenario and abitest's
    // `check_spawn` assert, through the native entries' IPC branch (Chain E
    // cut 7). It was `SYS_TASK_ID` until that branch existed: the branch is the
    // entry a filter check could be dropped from without any other runtime
    // test noticing.
    ImageProfile {
        image: "UHELLO.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO],
        audit: false,
        ops: CONSOLE_OPS,
        ifaces: NO_IFACES,
    },
    // The SERVER half of `endpoint.demo`.
    //
    // **Why this is not three more calls in UHELLO.ELF's row above.** A
    // ring-3 program's role on an endpoint is its capability PERMISSION
    // (`READ` serves, `WRITE` calls), and permissions come from the topology
    // row looked up by image name — so one image has one role, and an image
    // that is sometimes a server cannot exist. The first draft of this stage
    // gave `uhello` the serve loop and let it decide at runtime; it hung as
    // autorun, because `SYS_IPC_ACCEPT` blocks and no client was ever
    // going to wake it. See `userspace/tests/epsrv/src/main.rs`.
    //
    // No `SYS_YIELD` and no handle lookup in a loop: this image accepts
    // exactly once and never polls, and accept is addressed by TID, so it
    // needs no handle. The task-id call stays out of every ring-3 profile that has no
    // use for it.
    ImageProfile {
        image: "EPSRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY,
            // This image CLOSES the UDP port the
            // client moved to it. That close is the positive proof the
            // capability really crossed — it answers `CapStale` for a handle
            // the task does not hold, so it cannot succeed by accident.
            SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: CONSOLE_OPS,
        ifaces: NO_IFACES,
    },
    // The processes `abitest` starts to watch them live, die, be reaped and be
    // orphaned (`userspace/tests/abichild`): one image, the behaviour named by
    // `argv[1]`, so the row is the union of the modes. Its topology row
    // (`ipc-endpoint-canary` builds) holds the right to start itself, which
    // `SYS_SPAWN_EX` checks: a process tree needs it, and no other native image
    // but the shell and `vsbench` lists the call; and, on x86_64, the port
    // its `ioport` mode opens (`DEVICE_IOPORT_ENABLE`) and, in `revoked`,
    // closes again (`SYS_CAP_CLOSE`); its `receipt` mode maps its vDSO task
    // page, pledges and is refused `DOMAIN_UPTIME`. The process generator
    // calls its read-only Entropy endpoint when it needs a fresh key.
    ImageProfile {
        image: "ABICHILD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_CAP_INFO, SYS_IPC_CALL, SYS_SPAWN_EX, SYS_MO_MAP, SYS_MO_UNMAP, SYS_CAP_CLOSE,
            SYS_THREAD_CREATE, SYS_THREAD_EXIT, SYS_RING_SETUP, SYS_RING_ENTER,
            // `relay` copies its input to its output, both of them pipes.
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_FOREIGN_ENTRY, SYS_FOREIGN_RESUME,
            // `foreign-fork` copies itself and tries its parent's region and port in the copy.
            SYS_MO_CREATE,
            #[cfg(any(feature = "personality-foreign", feature = "native-profile-foreign-canary"))]
            SYS_FOREIGN_FORK,
        ],
        audit: false,
        ops: inv_ops![DOMAIN_TASKINFO, DOMAIN_CREATE_PORT, PORT_POLL, DOMAIN_CHILD_CAP, DOMAIN_LABEL, MEMOBJ_ACQUIRE, MEMOBJ_END_DROP, LOG_CONSOLE_WRITE, NODE_WRITE, NODE_OPENAT, NODE_READ, NET_DGRAM, NET_RECVFROM, NET_SENDTO, DOMAIN_WAIT, DEVICE_IOPORT_ENABLE, DOMAIN_VDSO_MAP, DOMAIN_PLEDGE, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // The benchmark's server, `endpoint.bench`.
    //
    // Same reasoning as the `EPSRV.ELF` row above, which states it in full:
    // the role is the capability PERMISSION, and the permission comes from
    // the topology row looked up by image name. This image exists at all
    // because `vsbench`'s peer used to be a forked copy of it, and a forked
    // child can never be addressed by capability.
    ImageProfile {
        image: "VSSRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_YIELD,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_REPLY_ACCEPT,
            // The ring lanes: map the page whose capability the client moved
            // here, sleep and wake on its index words (`SYS_FUTEX_*`), and
            // report the hart it ran on (`DOMAIN_TASKINFO` reads, through
            // `DOMAIN_UPTIME`'s class).
            SYS_MO_MAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            // The console capability's lookup, and the endpoint the port
            // lane binds.
            SYS_CAP_INFO,
            // `ipc-roundtrip-port`: the runtime on a port (`DOMAIN_CREATE_PORT`,
            // `PORT_BIND`), its wait and its back-off, and the close that
            // destroys the port when the lane ends.
            SYS_PORT_WAIT, SYS_SLEEP_UNTIL, SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME, DOMAIN_CREATE_PORT, PORT_BIND],
        ifaces: NO_IFACES,
    },
    // Reflex stops a wheel (`speed`, 0) and turns or backs up (`drive`) on the
    // `motor` endpoints, with the register-form call. A row granting a call
    // the binary does not issue is authority a compromised binary gets for
    // free (`no_image_profile_allows_a_call_its_binary_does_not_issue`), and
    // a row missing one it does issue is a crash at the first motor command
    // (seccomp denial KILLS the task, owner V1.8).
    ImageProfile {
        image: "REFLEX.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_SLEEP_UNTIL, SYS_INVOKE, SYS_CAP_INFO,
            SYS_IPC_CALL,
        ],
        audit: false,
        // DOMAIN_UPTIME: the clock a sensor sample's age is judged on.
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::MOTOR, azos_devif::key::SENSOR],
    },
    // companion_client: CONFIG.INI through a Cap<File>, the companion link on a
    // stream, sensors, motors, and the ring-3 e-stop (the `motor`
    // endpoints, register form). The sensors are read with one io_ring
    // submit of `OP_CALL` entries and a forward command is also submitted as
    // one `OP_CALL` per wheel, which the kernel runs only while the row lists
    // `SYS_IPC_CALL` and the interface; and the link is polled with one
    // io_ring `OP_NET_RECV` entry into a registered buffer: the page it is
    // made of (`SYS_MO_CREATE`, `SYS_MO_MAP`) and the registration entry,
    // which the kernel runs only while the row lists `MEMOBJ_ACQUIRE`.
    ImageProfile {
        image: "COMPCLI.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_SLEEP_UNTIL, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_CAP_CLOSE,
            SYS_RING_SETUP, SYS_RING_ENTER,
            SYS_MO_CREATE, SYS_MO_MAP,
            // `SYS_IPC_CALL` on two kernel-hosted endpoints: `link_key_init`
            // asks `linkkey` for Diffie-Hellman results, and each
            // Handshake draws the randomness for its ephemeral key and
            // record nonce seed from `entropy`. Without it the
            // encrypted link cannot start and the client refuses to run.
            SYS_IPC_CALL,
            // The inference call: a helper thread makes it (a blocked call has
            // no timeout) and the engine waits for it on a futex with one.
            SYS_THREAD_CREATE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            // The camera's frame buffer, a memory object like the io_ring's
            // page, is given back when it drops.
            SYS_MO_UNMAP,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NET_CONNECT, NET_SEND, NODE_READ, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY, azos_devif::key::LINK_KEY, azos_devif::key::MOTOR, azos_devif::key::SENSOR,
                  azos_devif::key::AUTHORITY, azos_devif::key::BEHAVIOR, azos_devif::key::INFER, azos_devif::key::FRAME],
    },
    // AUDIT MODE. captest issues capability calls it expects the kernel to
    // refuse, so every one of them is in the row and reaches the gate under
    // test. Its one call outside the row, number `116` (no longer assigned,
    // issued raw to watch the dispatcher refuse a number that does not
    // answer), goes through and is recorded as SAFETY_SECCOMP_AUDIT.
    ImageProfile {
        image: "CAPTEST.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_UNMAP, SYS_MO_CREATE,
            SYS_IPC_CALL,
            SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_REVOKE,
            // The ring-3 IRQ section, both ISAs (RTC alarm bound
            // to a port, polled with a sleep between tries, then ACKed; then
            // bound to the task itself and waited for), and the vDSO clock the
            // sensor stamps are checked against (SENSORTS).
            SYS_SLEEP_UNTIL,
            // The block and file checks go through a typed io_ring.
            SYS_MO_MAP, SYS_RING_SETUP, SYS_RING_ENTER,
            // The ABI cases shared with the micro kernel's captest
            // (`abi_cases.rs`): a fast call through a forged endpoint and a
            // reply to no exchange, both expected to be refused.
            SYS_IPC_REPLY,
        ],
        audit: true,
        ops: inv_ops![MEMOBJ_ACQUIRE, LOG_CONSOLE_WRITE, DOMAIN_CREATE_ENDPOINT, PORT_POLL, DOMAIN_UPTIME, NODE_OPENAT, NODE_MKDIRAT, NODE_UNLINKAT, NODE_RENAMEAT, NODE_READ, NODE_WRITE, NODE_MMAP, DEVICE_MMIO_MAP, PORT_BIND, DEVICE_IRQ_ACK],
        ifaces: &[
            azos_devif::key::GPIO, azos_devif::key::I2C, azos_devif::key::PWM,
            azos_devif::key::MOTOR, azos_devif::key::SENSOR,
            // Its setters through an endpoint that may only read.
            azos_devif::key::ENERGY_POLICY,
            // The partition block, issued only where the
            // topology grants a partition (the `disk-part-row` boot).
            azos_devif::key::BLOCK,
            // The camera's frames, a robot image's: the endpoint is granted
            // only there, and `frame_reads` returns where it is not.
            azos_devif::key::FRAME,
        ],
    },
    ImageProfile {
        image: "LATBENCH.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_TASK_ID, SYS_INVOKE, SYS_CAP_INFO,
            SYS_IPC_CALL,
        ],
        audit: false,
        // `DOMAIN_UPTIME`: the clock on x86_64 (libsys `uptime`), where the
        // vDSO says the counter is not native.
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::MOTOR, azos_devif::key::SENSOR],
    },
    // AUDIT MODE. abitest asserts the kernel's answer to wrong and missing
    // arguments, stubs and absent dispatch arms, so each such call is in the
    // row. `999`, unclaimed and issued raw to watch the default arm refuse it,
    // is outside the row, goes through and is recorded. The widest row is below
    // `SYSCALL_FILTER_MAX` (Kconfig).
    //
    // The processes it watches are `ABICHILD.ELF`'s, started with
    // `SYS_SPAWN_EX` (a launch grant on the image in the autorun row, QEMU
    // topologies only), UHELLO.ELF and EPSRV.ELF the same way.
    ImageProfile {
        image: "ABITEST.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_TASK_ID, SYS_YIELD, SYS_INVOKE, SYS_SLEEP_UNTIL,
            SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_DERIVE,
            // The CALL half only: `abitest` addresses `endpoint.demo` by
            // capability, both forms (the register form, and the descriptor
            // form of `check_entropy_read`, on the kernel-hosted
            // `entropy` endpoint).
            SYS_IPC_CALL,
            // The file a child moves to it by a call, and the child is gone.
            SYS_IPC_ACCEPT, SYS_IPC_REPLY,
            // `check_threads` and the FP-state checks (THREADS).
            SYS_THREAD_CREATE, SYS_IPC_REPLY_DELEGATE, SYS_THREAD_EXIT, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            // `check_mmap_prot` (security), `check_vdso_call_site`.
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
            // `check_tcp_accept_via_ring`: a connect and an accept on a ring.
            SYS_RING_SETUP, SYS_RING_ENTER,
        ],
        audit: true,
        ops: inv_ops![DOMAIN_LABEL, DOMAIN_TASKINFO, MEMOBJ_ACQUIRE, LOG_CONSOLE_WRITE, DOMAIN_ADOPT_ORPHANS, PORT_POLL, PORT_BIND, NODE_OPENAT, NODE_MKDIRAT, NODE_READ, NODE_WRITE, DOMAIN_WAIT, DEVICE_IRQ_ACK, DOMAIN_CREATE_PORT, DOMAIN_VDSO_MAP, DOMAIN_INFO, DOMAIN_SET_THREAD_POINTER, NET_CONNECT, NET_LISTEN, NET_DGRAM, NET_GETIP, NET_ACCEPT, DOMAIN_UPTIME, ENDPOINT_DERIVE],
        ifaces: &[azos_devif::key::ENTROPY, azos_devif::key::MOTOR],
    },
    // The native system from ring 3. Enforced, not audit: a check that needs a call the row does not list is killed,
    // so the row grows with the checks. Its children are copies of it started with `SYS_SPAWN_EX` (a launch grant on
    // the image in the autorun row, QEMU topologies only) and stopped with `SYS_STOP` when a check ends them.
    ImageProfile {
        image: "NTEST.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_DERIVE, SYS_CAP_REVOKE,
            SYS_SPAWN_EX, SYS_STOP,
            SYS_IPC_CALL, SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_REPLY_DELEGATE,
            SYS_THREAD_CREATE, SYS_THREAD_EXIT, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
            SYS_SCHEDCTL,
        ],
        audit: false,
        // `DOMAIN_UPTIME`: the clock on x86_64, where the vDSO says the counter is not native, and the read-class op
        // the pledge check drops.
        ops: inv_ops![
            LOG_CONSOLE_WRITE, DOMAIN_UPTIME, DOMAIN_CREATE_ENDPOINT, DOMAIN_WAIT, DOMAIN_LABEL, DOMAIN_INFO,
            DOMAIN_PLEDGE, DOMAIN_VDSO_MAP, MEMOBJ_RESTORE, MEMOBJ_DESCRIBE, DOMAIN_MEMORY,
            // The directory checks, on the row's own tree.
            NODE_OPENAT, NODE_SUBDIR, NODE_STATAT, NODE_READDIR, NODE_READ, NODE_WRITE,
            NODE_MKDIRAT, NODE_UNLINKAT, NODE_RENAMEAT, NODE_TRUNCATEAT, NODE_MMAP,
        ],
        // The `time` warrant of the scheduling checks.
        ifaces: &[azos_devif::key::TIME],
    },
    // The children of `NTEST.ELF`'s file and stream checks, and the autorun program of the power-cut rows. Two images, so that
    // the calls and the grants of the volume and the network reach no other check.
    ImageProfile {
        image: "NTFILES.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_YIELD, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_DERIVE,
            SYS_THREAD_CREATE, SYS_THREAD_EXIT, SYS_MO_MAP, SYS_MO_UNMAP,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, DOMAIN_UPTIME, NODE_OPENAT, NODE_READ, NODE_WRITE, NODE_STAT, NODE_STATAT, NODE_STATFS, NODE_FSYNC,
            NODE_UNLINKAT, NODE_RENAMEAT, NET_GETIP, NET_CONNECT, NET_LISTEN, NET_ACCEPT, NET_SEND, NET_RECV,
        ],
        ifaces: NO_IFACES,
    },
    // `SYS_FOREIGN_FORK` is issued as raw asm (`spawn`, the register canary),
    // not through libsys, after the foreign entry that allows it is registered.
    // The mailbox and phase C are typed now: the untyped
    // IPC/shm/port/io_ring/channel calls were retired with the move to generation-stamped handles.
    ImageProfile {
        image: "IPCTEST.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_SLEEP_UNTIL, SYS_INVOKE,
            // Its peers are this image started again, each lent a badged call right on the endpoint root serves.
            SYS_SPAWN_EX, SYS_CAP_DERIVE,
            SYS_IPC_CALL,
            SYS_IPC_REPLY, SYS_IPC_ACCEPT,
            SYS_IPC_REPLY_ACCEPT,
            SYS_PORT_WAIT,
            SYS_MO_CREATE, SYS_MO_MAP,
            SYS_MO_UNMAP,
            SYS_RING_SETUP, SYS_RING_ENTER, SYS_CAP_CLOSE,
            // Phase L takes back memory it lent to another process.
            SYS_CAP_REVOKE,
            // `cap_lookup` finds the endpoint handles the image holds.
            SYS_CAP_INFO,
            // Phase K: force-kill its own children blocked in the waits above.
            SYS_STOP,
            // D4/L6, phase R: the v2 call is how a `Cap<Shm>` is SHARED (a DUP
            // entry: the sender's capability needs `DUP` and `TRANSFER`) while
            // the sender keeps its mapping; a MOVE (it needs `TRANSFER`) through
            // the v1 call (phase H) takes the mapping with it.
            SYS_IPC_CALL, SYS_IPC_ACCEPT, SYS_IPC_REPLY,
            // Phases K and R: sleep and wake on a word of a shared region.
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            // Phase V: two threads serve one endpoint, by a derived copy that names the serve class.
            SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![DOMAIN_TASKINFO, LOG_CONSOLE_WRITE, DOMAIN_CREATE_PORT, DOMAIN_CREATE_ENDPOINT, DOMAIN_UPTIME, DOMAIN_WAIT, PORT_POLL, PORT_BIND, MEMOBJ_ACQUIRE, QUEUE_RING_RESTRICT, ENDPOINT_JOIN, ENDPOINT_DERIVE],
        ifaces: NO_IFACES,
    },
    // The reclaim rows' memory pressure driver: anonymous memory, a volatile
    // object it marks through `memctl`, its Domain's pressure on a Port, and the
    // free pages in the public introspection region.
    ImageProfile {
        image: "MEMPRESS.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_SLEEP_UNTIL, SYS_INVOKE, SYS_CAP_INFO,
            SYS_IPC_CALL, SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
            // The pressure port is a held handle: closed if the program
            // drops it.
            SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, MEMOBJ_ACQUIRE, DOMAIN_INFO, DOMAIN_CREATE_PORT, PORT_BIND, PORT_POLL, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::MEMCTL],
    },
    // The stress program: it starts, stops and reaps copies of itself, whose threads map memory and a file, serve and call an
    // endpoint, run rings and sleep on futexes.
    ImageProfile {
        image: "STRESS.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_YIELD, SYS_SLEEP_UNTIL, SYS_INVOKE,
            SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_REVOKE,
            SYS_SPAWN_EX, SYS_STOP, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
            SYS_IPC_CALL, SYS_IPC_ACCEPT, SYS_IPC_REPLY,
            SYS_RING_SETUP, SYS_RING_ENTER, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, MEMOBJ_ACQUIRE, DOMAIN_MPROTECT, DOMAIN_INFO, DOMAIN_WAIT, DOMAIN_CREATE_ENDPOINT, DOMAIN_UPTIME, QUEUE_RING_RESTRICT, NODE_OPENAT, NODE_WRITE, NODE_MMAP],
        ifaces: NO_IFACES,
    },
    // The accelerator example: a driver thread beside the client, doorbells
    // on futexes over its own rings, the clock, nothing else.
    ImageProfile {
        image: "ACCEL.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT, SYS_CAP_CLOSE],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME],
        ifaces: NO_IFACES,
    },
    // The `--features azos` build (the image never carries the Linux one).
    ImageProfile {
        image: "VSBENCH.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_TASK_ID, SYS_YIELD, SYS_INVOKE,
            // The lane addresses its peer
            // (`VSSRV.ELF`, started with `SYS_SPAWN_EX`) by CAPABILITY
            // (`SYS_IPC_CALL`), which it finds with `SYS_CAP_INFO`. The
            // client never serves, so the accept and reply calls are
            // `VSSRV.ELF`'s.
            SYS_IPC_CALL, SYS_CAP_INFO,
            SYS_MO_UNMAP,
            // `sensor-read-vdso` maps the task's own page, binds the encoder
            // it holds a `sensor` endpoint for, and reads the same sensor
            // through the v2 call for the comparison.
            SYS_IPC_CALL,
            // The ring lanes: one shm page, its capability MOVED to
            // `VSSRV.ELF` with the setup call, and futex sleep/wake on its index
            // words.
            SYS_MO_CREATE, SYS_MO_MAP,
            // The `ioring-batch` lane: the ring itself, and the op twin of
            // every entry it submits (a ring entry is checked against its
            // twin's row), so without them every entry would
            // complete refused.
            SYS_RING_SETUP, SYS_RING_ENTER, SYS_CAP_CLOSE,
            SYS_SLEEP_UNTIL, SYS_PORT_WAIT,
            // The shell lanes: `spawn+wait` (TOOLBOX.ELF as `--exit`,
            // reaped with `DOMAIN_WAIT`), `pipe-rw` and `pipe+close`.
            SYS_SPAWN_EX,
            // The thread lanes (`thread create+join`, `futex wake+wait rt`).
            SYS_THREAD_CREATE, SYS_THREAD_EXIT, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            // `cyclic-load` declares its threads real time; the row's `time`
            // warrant decides, the filter only lets the call reach it.
            SYS_SCHEDCTL,
            // The lanes whose peer is a copy of this process (`pipe-pingpong`,
            // `switch-loaded`, the fork lanes) register a foreign entry to be
            // allowed to fork (`SYS_FOREIGN_FORK`).
            #[cfg(any(feature = "personality-foreign", feature = "native-profile-foreign-canary"))]
            SYS_FOREIGN_ENTRY,
            #[cfg(any(feature = "personality-foreign", feature = "native-profile-foreign-canary"))]
            SYS_FOREIGN_FORK,
        ],
        audit: false,
        // `NODE_MKDIRAT`: the `tmp-ord` and `uaccess-read` lanes make their scratch directory when the tree has none.
        ops: inv_ops![DOMAIN_TASKINFO, LOG_CONSOLE_WRITE, DOMAIN_CREATE_PORT, PORT_BIND, DOMAIN_UPTIME, NODE_OPENAT, NODE_MKDIRAT, NET_CONNECT, NET_DGRAM, NET_GETIP, NET_RECVFROM, NODE_READ, NODE_WRITE, DOMAIN_WAIT, MEMOBJ_ACQUIRE, QUEUE_NICQ_ATTACH, QUEUE_NICQ_KICK],
        ifaces: &[azos_devif::key::ENTROPY, azos_devif::key::SENSOR],
    },
    // The ring-3 buzzer driver: the v2 accept and reply of the `Buzzer`
    // interface it serves on its endpoint, the register-form calls on its one
    // `pwm` endpoint, and a second thread for the timed steps of a sound
    // (created once, parked on a futex word the main thread bumps; a waiter of
    // the lock they share rests with `SYS_SLEEP_UNTIL` once asked to stop). On a PC
    // the channel is the speaker: each thread opens its I/O ports, and a
    // speaker whose counter does not tick gives them up (`SYS_CAP_CLOSE`).
    ImageProfile {
        image: "BUZZDRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_YIELD, SYS_SLEEP_UNTIL,
            SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY,
            SYS_IPC_CALL,
            SYS_THREAD_CREATE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME, DEVICE_IOPORT_ENABLE],
        ifaces: &[azos_devif::key::PWM],
    },
    // The ring-3 INA219 driver. The main thread samples, sleeping to the next
    // sample, with the v2 calls on its one `i2c` endpoint. A second thread
    // accepts and answers the `PowerMon` and `DevicePower` interfaces it serves
    // on its own endpoints (its handle is closed, `SYS_CAP_CLOSE`), and the two
    // threads share one lock (as `BUZZDRV.ELF`).
    //
    // With Kconfig AZ_MODULES it may also host the chip logic as the signed
    // module INA219.AZ (DRV_INA219_PLACEMENT_MODULE): it reads the file off
    // the boot volume (`NODE_OPENAT`, `NODE_READ`), maps the module's regions
    // in the module window (`SYS_MO_MAP`, `SYS_MO_UNMAP`) and asks the kernel
    // to verify it and make its text executable (the module pair). Without
    // AZ_MODULES the row lists none of that.
    ImageProfile {
        image: "INADRV.ELF",
        syscalls: if cfg!(feature = "az-modules") {
            sys_nrs![
                SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_YIELD,
                SYS_CAP_INFO,
                SYS_IPC_CALL, SYS_IPC_ACCEPT, SYS_IPC_REPLY,
                SYS_THREAD_CREATE, SYS_CAP_CLOSE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
                SYS_MO_MAP, SYS_MO_UNMAP,
            ]
        } else {
            sys_nrs![
                SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_YIELD,
                SYS_CAP_INFO,
                SYS_IPC_CALL, SYS_IPC_ACCEPT, SYS_IPC_REPLY,
                SYS_THREAD_CREATE, SYS_CAP_CLOSE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            ]
        },
        audit: false,
        ops: if cfg!(feature = "az-modules") {
            inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME, NODE_OPENAT, NODE_READ, DOMAIN_MODULE_VERIFY, DOMAIN_MODULE_MAP_X]
        } else {
            inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME]
        },
        ifaces: &[azos_devif::key::I2C],
    },
    // The ring-3 virtio-rng driver. Finds its device in the public
    // introspection region (`SYS_CAP_INFO` finds the region, the device and
    // the line; `MEMOBJ_ACQUIRE` and `SYS_MO_MAP` map it), maps the
    // registers (`DEVICE_MMIO_MAP`), makes and maps the queue's memory
    // (`SYS_MO_CREATE`, `SYS_MO_MAP`), binds it to the device
    // (`DEVICE_DMA_MAP`) and the line to a port (`DOMAIN_CREATE_PORT`,
    // `PORT_BIND`), waits on the port (`SYS_PORT_WAIT`), acknowledges the
    // line (`DEVICE_IRQ_ACK`), feeds the pool (`SYS_IPC_CALL` to the entropy
    // endpoint) and answers `DevicePower` until the next feed
    // (`SYS_IPC_ACCEPT`, `SYS_IPC_REPLY`; `DOMAIN_UPTIME`: the clock where the
    // kernel publishes no vDSO one).
    ImageProfile {
        image: "RNGDRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE,
            SYS_CAP_INFO,
            SYS_IPC_CALL, SYS_IPC_ACCEPT, SYS_IPC_REPLY,
            SYS_MO_CREATE, SYS_MO_MAP,
            SYS_PORT_WAIT,
            // The interrupt port is a held handle: closed if the driver drops it.
            SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, MEMOBJ_ACQUIRE, DOMAIN_UPTIME, DEVICE_MMIO_MAP, DEVICE_DMA_MAP, DOMAIN_CREATE_PORT, PORT_BIND, DEVICE_IRQ_ACK],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // The ring-3 RTC driver. Finds its chip in the public introspection
    // region (`SYS_CAP_INFO` finds the region and the device, `MEMOBJ_ACQUIRE`
    // and `SYS_MO_MAP` map it), maps the chip's registers (`DEVICE_MMIO_MAP`)
    // and serves the `RtcChip` interface on its endpoint (the v2 accept and
    // reply, `SYS_YIELD` while nothing arrives); its state is behind a
    // `sys::Lock` (`SYS_FUTEX_*`, `SYS_SLEEP_UNTIL`). No device interface of the
    // kernel's: the chip is read and written through its own registers.
    ImageProfile {
        image: "RTCDRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_YIELD, SYS_SLEEP_UNTIL,
            SYS_CAP_INFO, SYS_MO_MAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, MEMOBJ_ACQUIRE, DEVICE_MMIO_MAP],
        ifaces: NO_IFACES,
    },
    // The ring-3 USB HID driver. Maps the region the kernel shares with it
    // (`SYS_CAP_INFO` finds it, `MEMOBJ_ACQUIRE` reads its size, `SYS_MO_MAP`
    // maps it), sleeps on the region's door word and wakes the kernel's
    // (`SYS_FUTEX_WAIT`, `SYS_FUTEX_WAKE`), reads the clock the autorepeat and
    // the setup timeouts run on (the vDSO's, `DOMAIN_UPTIME` where the kernel
    // publishes none) and writes its start-up line. No device, no endpoint, no
    // file, no spawn: the controller is the kernel's.
    ImageProfile {
        image: "HIDDRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_MO_MAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, MEMOBJ_ACQUIRE, DOMAIN_UPTIME],
        ifaces: &[],
    },
    // The component manager. Reads its plan from its view region of the
    // introspection tree (`SYS_CAP_INFO` finds it and the console and domain
    // handles, `MEMOBJ_ACQUIRE` reads its size, `SYS_MO_MAP` maps it), starts the rows with `SYS_SPAWN_EX` (no request block, so no
    // descriptor is moved), reaps them with `DOMAIN_WAIT`, stops a dependent
    // of a restarted component with `SYS_STOP`, sleeps until the next restart
    // is due, writes one console line per start, restart or give-up, and
    // hands a give-up to the kernel (`DOMAIN_SUP_GIVE_UP`, which releases the
    // row's held endpoints and records it), and sleeps on a port the children's
    // Domain handles report their ends to (`DOMAIN_CREATE_PORT`, `PORT_BIND`,
    // `SYS_PORT_WAIT`) so an exit is seen when it happens, and makes and
    // empties each row's scratch (the `NODE_*` ops). Its tree is behind a
    // `sys::Lock` (`SYS_FUTEX_*`). No device, network or
    // console-input call; what a child may do is its own row.
    ImageProfile {
        image: "COMPMGR.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_MAP, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_SLEEP_UNTIL,
            SYS_SPAWN_EX, SYS_STOP, SYS_PORT_WAIT, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![
            MEMOBJ_ACQUIRE, LOG_CONSOLE_WRITE, DOMAIN_UPTIME, DOMAIN_WAIT, DOMAIN_SUP_GIVE_UP, DOMAIN_CREATE_PORT,
            PORT_BIND, NODE_READDIR, NODE_UNLINKAT, NODE_MKDIRAT
        ],
        ifaces: NO_IFACES,
    },
    // The user shell. The profile that lists
    // `SYS_SPAWN_EX` and `SYS_STOP` besides the test images that start or
    // stop processes (`tests/host/seccomp-tests` holds the list). Since the
    // Terminal object it does NOT list the console `WAIT` op: console input is
    // the terminal server's (`TERMD.ELF`), and the shell asks it for lines and
    // typed events through `SYS_IPC_CALL` on the `endpoint.term` capability
    // the name server lends it (it asks the name server, through the
    // `endpoint.names` capability its `imports` become, for `term`;
    // `SYS_CAP_INFO` finds that one; `SYS_SLEEP_UNTIL` is the pause while the
    // servers start). No hardware or network call, no way to replace its own
    // image: what it runs is authorised by the CHILD's row. The file ops serve
    // its builtins (`ls`, `cat`) and the redirections it opens
    // and moves to a child; `DOMAIN_WAIT` reaps its jobs. Its clock reads
    // the vDSO page's uptime, falling back to `DOMAIN_UPTIME` when needed.
    // Its `stat`/`readdir` are `Node` ops beneath its root directory.
    ImageProfile {
        image: "SH.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL,
            // Its state is behind a `sys::Lock`.
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_CAP_CLOSE,
            // `take %JOB`: a folder it lent to a job, back.
            SYS_CAP_REVOKE,
            SYS_CAP_INFO,
            SYS_SPAWN_EX, SYS_STOP, SYS_IPC_CALL,
            // A pipe is a byte ring in a shared region (`azos_bytepipe`): the
            // shell makes the region and maps it, shares it with the stages
            // in the move list, and gives its own ends up (`MEMOBJ_END_DROP`,
            // below; the kernel wakes the stage that sleeps on the last of
            // one). It moves no bytes through it, so it never sleeps on it.
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_SUBDIR, NODE_READ, NODE_WRITE, DOMAIN_WAIT, MEMOBJ_END_DROP, DOMAIN_UPTIME],
        ifaces: NO_IFACES,
    },
    // The Terminal object's server. The ONLY profile that lists the console
    // `WAIT` op (console input) and the v2 accept/reply of the endpoint it
    // serves: no file, spawn, kill or device call. It writes the console only
    // for the prompt and the echo (and the one byte that has the overlay
    // redrawn). `SYS_CAP_INFO` finds its two kernel-owned regions (the input
    // event ring and the console screen), `MEMOBJ_ACQUIRE` reads their size
    // and `SYS_MO_MAP` maps them; from then on keys and the mouse are loads
    // and stores. `DOMAIN_UPTIME` is the clock where the vDSO has no counter
    // (the double-click time and the wait deadlines).
    //
    // Behind a console login (Kconfig CONSOLE_LOGIN) it also calls the login
    // service (`SYS_IPC_CALL` through the `endpoint.login` capability its
    // row grants, found by `SYS_CAP_INFO`): the secure-attention prompt's
    // credential goes to it, and the end of the session is asked of it. It
    // starts and stops nothing itself.
    //
    // A job's terminal (`Terminal::lend_job`): it derives a call right badged
    // with the job from its own (`ENDPOINT_DERIVE`), lends it in a reply, and
    // when the job loses the focus revokes it wherever it sits
    // (`SYS_CAP_REVOKE`) and drops the handles (`SYS_CAP_CLOSE`).
    ImageProfile {
        image: "TERMD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_YIELD,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL, SYS_MO_MAP,
            SYS_CAP_REVOKE, SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, LOG_CONSOLE_WAIT, DOMAIN_UPTIME, MEMOBJ_ACQUIRE, ENDPOINT_DERIVE],
        ifaces: NO_IFACES,
    },
    // The Names object's server. Serves `endpoint.names` (accept, reply) and
    // looks up the handles of the endpoints its row lends (`SYS_CAP_INFO`);
    // it reads the signed topology's view from its view region (found by
    // `SYS_CAP_INFO`, sized by `MEMOBJ_ACQUIRE`, mapped by `SYS_MO_MAP`; the
    // kernel writes it where it changes, so there is no wait) and writes the
    // console for its refusal record. Its state is behind a `sys::Lock`
    // (`SYS_FUTEX_*`, `SYS_SLEEP_UNTIL`). No spawn, kill, device, network or console-input
    // call: it lends what its row holds and nothing it is not asked for. The
    // lent capability itself travels in the reply of `SYS_IPC_REPLY`;
    // there is no call that creates authority.
    ImageProfile {
        image: "NAMESD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_MAP, SYS_YIELD, SYS_SLEEP_UNTIL,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_CAP_INFO, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![MEMOBJ_ACQUIRE, LOG_CONSOLE_WRITE, DOMAIN_UPTIME],
        ifaces: NO_IFACES,
    },
    // The shell's multicall tool image. Reads and writes
    // the fds it was moved (`NODE_READ` and `NODE_WRITE` on a `Cap<File>`,
    // `SYS_CAP_CLOSE`), opens files read-only, lists directories,
    // sleeps. `inspect` (Kconfig INSPECT) reads the kernel's introspection
    // regions: `SYS_CAP_INFO` finds the `Cap<Shm>` its row grants,
    // `MEMOBJ_ACQUIRE` reads its geometry (`READ`) and `SYS_MO_MAP` maps it
    // read-only (its row grants `READ|MAP`). `host` and `ntp` call the kernel's
    // `net` interface (and `ntp` the `clock` one, for the discipline's state)
    // through the endpoints its row grants with `READ`: `SYS_CAP_INFO` finds
    // them, `SYS_IPC_CALL` calls them; `fsck` calls the `volume` one the
    // same way (`WRITE`). `vm` (Kconfig HV) asks the name
    // server for the monitor's endpoint and calls it (`SYS_IPC_CALL`), then
    // maps the console ring the monitor lends (`SYS_MO_MAP`) and sleeps
    // between looks at it. `beep` (Kconfig DRV_VIRTIO_SND) makes the three
    // memory objects of a playback stream (`SYS_MO_CREATE`: two queues and a
    // contiguous arena), maps them, opens the stream on the kernel's `sound`
    // interface (`SYS_IPC_CALL`, the endpoint its row grants with
    // `READ|WRITE`) and sleeps on the `done` queue's doorbell (the futex pair
    // below). `input` (Kconfig INPUTD) is the same shape: it finds the call
    // right its row grants on the input server (`SYS_CAP_INFO`), calls it, maps
    // the event ring the server lends and sleeps between looks (an absolute
    // deadline: the clock is `DOMAIN_UPTIME` where ring 3 may not read the
    // counter, and the sleep reports a stop request). `swapon` and `swapoff` look
    // up the swap capability its row grants (`SYS_CAP_INFO`) and invoke it.
    ImageProfile {
        image: "TOOLBOX.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_SLEEP_UNTIL,
            SYS_CAP_CLOSE, SYS_MO_CREATE, SYS_MO_MAP, SYS_IPC_CALL,
            // `beep` derives the badged copy of the audio server's endpoint
            // that tells its stream from another's (the row holds `DUP`).
            SYS_CAP_DERIVE,
            // The pipe on its stdin or stdout is a shared byte ring: mapped
            // (above; `MEMOBJ_ACQUIRE` reads its size), slept on and woken,
            // its lock named by the process id, its end given up with the op.
            SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![DOMAIN_LABEL, LOG_CONSOLE_WRITE, DOMAIN_UPTIME, NODE_OPENAT, NODE_READ, NODE_WRITE, MEMOBJ_ACQUIRE, NODE_SWAP_ON, NODE_SWAP_OFF, DOMAIN_INFO],
        ifaces: &[azos_devif::key::NET, azos_devif::key::CLOCK, azos_devif::key::SOUND, azos_devif::key::VOLUME, azos_devif::key::SENSOR],
    },
    // The basic utilities' image (`azos_coreutils`): files and text only. It
    // opens, reads, lists and stats beneath its root directory and, in the
    // `/fat` and `/tmp` trees its row grants for writing, creates, renames and
    // removes; `df` asks the filesystem. The sort and tail buffer is a memory
    // object of its own (`SYS_MO_CREATE`, `SYS_MO_MAP`); the pipe on its
    // stdin or stdout is the toolbox's (see above). No endpoint, no interface:
    // the tools that look at the system are `TOOLBOX.ELF`'s.
    ImageProfile {
        image: "COREUTIL.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_MO_CREATE, SYS_MO_MAP,
            SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![
            DOMAIN_LABEL, LOG_CONSOLE_WRITE, DOMAIN_UPTIME, NODE_OPENAT, NODE_READ, NODE_WRITE, MEMOBJ_ACQUIRE,
            NODE_STATAT, NODE_READDIR, NODE_STATFS, NODE_MKDIRAT, NODE_UNLINKAT, NODE_RENAMEAT, NODE_SETTIMESAT,
        ],
        ifaces: NO_IFACES,
    },
    // The ring-3 ext4 server (Kconfig FS_EXT4_RING3): it parses an untrusted
    // image, so it may do little. It reads its one partition through the
    // io_ring's block entries (`SYS_RING_SETUP`, `SYS_RING_ENTER`, the
    // partition's length by a `block` interface call), waits for a
    // completion (`SYS_SLEEP_UNTIL`), maps the region it shares with the
    // kernel (`SYS_CAP_INFO`, `MEMOBJ_ACQUIRE`, `SYS_MO_MAP`), serves
    // `endpoint.ext4` (accept, reply) and lends each open file a right it
    // derives (`ENDPOINT_DERIVE`) and revokes when the slot is reused
    // (`SYS_CAP_REVOKE`, `SYS_CAP_CLOSE`), reads the clock its open sequence
    // starts from (`DOMAIN_UPTIME` where ring 3 may not read the counter), and
    // writes its start-up line. Its state is behind a `sys::Lock` (`SYS_FUTEX_*`). No
    // spawn, no file, no network, no other device.
    ImageProfile {
        image: "EXT4D.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_REVOKE, SYS_YIELD,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL, SYS_MO_MAP, SYS_RING_SETUP, SYS_RING_ENTER,
            SYS_SLEEP_UNTIL, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, MEMOBJ_ACQUIRE, ENDPOINT_DERIVE, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::BLOCK],
    },
    // The shell's power tool, the first privileged family with a
    // ring-3 form. The ONLY profile whose interfaces list `power` and `energypolicy`;
    // `SYS_CAP_INFO` finds the endpoint its row grants and `SYS_IPC_CALL`
    // calls it (every refusal is recorded by the op). `NODE_WRITE` is libsys
    // `write` on an fd the shell moved to it (a redirected stdout).
    // `sensor`: the serve loop reads the power monitor (`sensor.9`) for the
    // battery model; the right is the row's grant of that endpoint.
    // `SYS_SLEEP_UNTIL`: the policy server's serve loop waits between
    // evaluations. `SYS_SCHEDCTL`: it says `QOS_BACKGROUND` before that loop
    // (the QoS hint form, which needs no warrant), so its period may slip to
    // share another sleeper's wake-up.
    ImageProfile {
        image: "POWER.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_SLEEP_UNTIL, SYS_SCHEDCTL,
            // A pipe on its stdout is a byte ring in a shared region
            // (`azos_bytepipe`): mapped, slept on and woken, its lock named by
            // the process id; `MEMOBJ_ACQUIRE` reads its size.
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![DOMAIN_LABEL, LOG_CONSOLE_WRITE, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::POWER, azos_devif::key::ENERGY_POLICY, azos_devif::key::SENSOR],
    },
    // The other privileged families' tools, the POWER.ELF shape:
    // each the ONLY profile whose interfaces list its family's endpoint,
    // `SYS_CAP_INFO` for the capability its row grants, `SYS_IPC_CALL` to
    // call it, and `NODE_WRITE` for a redirected stdout.
    ImageProfile {
        image: "FLIGHT.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            // The pipe on its stdout (see POWER.ELF).
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![DOMAIN_LABEL, LOG_CONSOLE_WRITE, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::FLIGHT],
    },
    ImageProfile {
        image: "BEHAVIOR.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            // The pipe on its stdout (see POWER.ELF).
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![DOMAIN_LABEL, LOG_CONSOLE_WRITE, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::BEHAVIOR],
    },
    ImageProfile {
        image: "CONFIG.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            // The pipe on its stdout (see POWER.ELF).
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![DOMAIN_LABEL, LOG_CONSOLE_WRITE, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::CONFIG],
    },
    ImageProfile {
        image: "OTA.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            // The pipe on its stdout (see POWER.ELF).
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![DOMAIN_LABEL, LOG_CONSOLE_WRITE, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::OTA],
    },
    // The tracer's reader, the POWER.ELF shape. The ONLY
    // profile that lists the tracer's ops (`LOG_TRACE_*`); `SYS_CAP_INFO` finds
    // the `Cap<Trace>` its row grants; `SYS_SLEEP_UNTIL` between drains (the
    // rings are polled: the producer rings no doorbell); `NODE_OPENAT`,
    // `NODE_WRITE` and `SYS_CAP_CLOSE` for `-o FILE` (and `NODE_WRITE` for a
    // redirected stdout). `tracectl profile` reads the kernel and user ELFs it
    // resolves symbols from with `NODE_READ`.
    ImageProfile {
        image: "TRACECTL.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_CAP_INFO,
            SYS_CAP_CLOSE,
            // The pipe on its stdout (see POWER.ELF).
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![DOMAIN_LABEL, LOG_CONSOLE_WRITE, LOG_TRACE_INFO, LOG_TRACE_MAP, LOG_TRACE_SET_MASK, NODE_OPENAT, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: NO_IFACES,
    },
    // The Decisions object's server. Serves `endpoint.decisions` (the v2
    // accept/reply), reads the decision records from the admin introspection
    // region (mapped once: `SYS_CAP_INFO`, `MEMOBJ_ACQUIRE`, `SYS_MO_MAP`; the
    // kernel writes a record there where it is made, so no request waits), writes its one
    // start-up line to the console. Its state is behind a `sys::Lock`
    // (`SYS_FUTEX_*`, `SYS_SLEEP_UNTIL`). No spawn,
    // no kill, no device, no console input.
    ImageProfile {
        image: "DECISD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_MAP, SYS_CAP_INFO, SYS_YIELD, SYS_SLEEP_UNTIL,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![MEMOBJ_ACQUIRE, LOG_CONSOLE_WRITE],
        ifaces: NO_IFACES,
    },
    // The ACPI service (Kconfig X86_ACPI_SERVICE), which runs the firmware's
    // AML: one thread on one port (`DOMAIN_CREATE_PORT`, `PORT_BIND` for the
    // calls on `endpoint.acpi` and for the events' line, `SYS_PORT_WAIT`), the
    // poll accept and the reply. Finds what its row grants (`SYS_CAP_INFO`),
    // maps the tables (`MEMOBJ_ACQUIRE`, `SYS_MO_MAP`) and the firmware's
    // memory (`DEVICE_MMIO_MAP`), opens ports (`DEVICE_IOPORT_ENABLE`; the
    // handles close with `SYS_CAP_CLOSE`), gives the line back
    // (`DEVICE_IRQ_ACK`), sleeps when AML does and after a refused wait
    // (`SYS_SLEEP_UNTIL`), and links the allocator (`SYS_MO_MAP`,
    // `SYS_MO_UNMAP`; its lock sleeps on `SYS_FUTEX_WAIT`, its heap key comes
    // from `entropy` by `SYS_IPC_CALL`). No spawn, no file, no network, no call
    // to another service.
    ImageProfile {
        image: "ACPID.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_IPC_CALL, SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_PORT_WAIT,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, MEMOBJ_ACQUIRE, DOMAIN_UPTIME, DOMAIN_CREATE_PORT, PORT_BIND,
            DEVICE_MMIO_MAP, DEVICE_IOPORT_ENABLE, DEVICE_IRQ_ACK,
        ],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // The Input object's server (Kconfig INPUTD): one thread on one port
    // (`azos_srv`: `DOMAIN_CREATE_PORT`, `PORT_BIND` for the calls on
    // `endpoint.input` and for the doorbell of the drivers' stream,
    // `SYS_PORT_WAIT`), the poll accept and the reply of the calls; finds the
    // capabilities its row grants (`SYS_CAP_INFO`: the drivers' region, the
    // endpoint it derives warrants from), maps the drivers' region
    // (`SYS_MO_MAP`, `MEMOBJ_ACQUIRE` reads its size), makes a region per
    // focus grant and one for the trusted-path page (`SYS_MO_CREATE`, mapped
    // with `SYS_MO_MAP`, given back with `SYS_MO_UNMAP`), derives a warrant
    // (`ENDPOINT_DERIVE`) and revokes it (`SYS_CAP_REVOKE`, `SYS_CAP_CLOSE`
    // for the replacement handle), backs off after a refused wait
    // (`SYS_SLEEP_UNTIL`) and writes its start-up and focus lines on the
    // console; the clock is `DOMAIN_UPTIME` where ring 3 may not read the
    // counter. No spawn, no file, no device, no console input, no network.
    ImageProfile {
        image: "INPUTD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_REVOKE,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_PORT_WAIT,
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, ENDPOINT_DERIVE, MEMOBJ_ACQUIRE, DOMAIN_UPTIME, DOMAIN_CREATE_PORT, PORT_BIND],
        ifaces: NO_IFACES,
    },
    // The compositor (Kconfig COMPOSITOR): the sole holder of the kernel's
    // `Display` interface (`azos_devif::key::DISPLAY`) and the trusted surface of
    // the Secure Attention Key. Three threads: the main one accepts and answers
    // the `Compositor` object on its endpoint (v2 accept and reply), the painter
    // claims the screen and presents, calling the kernel's Display and the input
    // server (`SYS_IPC_CALL`), and the why thread asks the decision server.
    // Bands and clients' windows are memory objects: made (`SYS_MO_CREATE`), sized
    // (`MEMOBJ_ACQUIRE`), mapped and given back (`SYS_MO_MAP`, `SYS_MO_UNMAP`);
    // a window's call right is derived from its endpoint (`ENDPOINT_DERIVE`) and
    // revoked with the window (`SYS_CAP_REVOKE`). The threads wait on timers
    // (`SYS_SLEEP_UNTIL`) and share a lock (`SYS_FUTEX_*`). No spawn, no file, no
    // device, no console input, no network.
    ImageProfile {
        image: "COMPSRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_REVOKE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL,
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_THREAD_CREATE, SYS_SLEEP_UNTIL,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, ENDPOINT_DERIVE, MEMOBJ_ACQUIRE, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::DISPLAY],
    },
    // The kernel log's sink (Kconfig KLOG). Maps the ring its row grants
    // (`SYS_CAP_INFO` finds it, `MEMOBJ_ACQUIRE` reads its size, `SYS_MO_MAP`
    // maps it read-only), sleeps between polls (`SYS_SLEEP_UNTIL`), and
    // writes its files beneath the root directory (`NODE_OPENAT`, read the
    // newest file's tail to resume, append, `NODE_FSYNC`, `SYS_CAP_CLOSE`),
    // plus its one start-up line on the console; the clock is `DOMAIN_UPTIME`
    // where ring 3 may not read the counter. No spawn, no endpoint, no
    // device, no console input.
    ImageProfile {
        image: "LOGD.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_SLEEP_UNTIL, SYS_MO_MAP],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, NODE_FSYNC, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: NO_IFACES,
    },
    // The decision query tool: one call into the endpoint its row grants
    // (`SYS_CAP_INFO` finds it), its answer on the console and, for a
    // redirected stdout, `NODE_WRITE`. No spawn: what it prints is what the
    // server answered; `why crash` is the one thing that opens files, the
    // crash dumps beneath the directories its row holds (`NODE_OPENAT`, read
    // them, `SYS_CAP_CLOSE`). It is a `std` program (the SDK), so its row
    // also carries what the std port layer (`crates/core/stdrt`) can reach
    // whatever the program does: the allocator's mappings and its draw on the
    // entropy pool (`ifaces`), threads and futexes, the clock (`SYS_SLEEP_UNTIL`,
    // `SYS_YIELD`, `DOMAIN_UPTIME` where ring 3 may not read the counter), the
    // console and a redirected stdin (`NODE_READ`; the console itself has no
    // read, console input being the terminal server's alone).
    // `tests/host/seccomp-tests` derives this from the sources (`STDRT`).
    ImageProfile {
        image: "WHY.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // The ported search and find tools (Kconfig USERSPACE_RG, USERSPACE_FD:
    // ripgrep and fd, `third_party/ports`). Std programs reading a tree: the
    // names beneath the root directory their row grants are opened, listed,
    // stat'ed and read (`NODE_OPENAT`, `NODE_READDIR`, `NODE_STATAT`,
    // `NODE_READ`, `SYS_CAP_CLOSE`), the output goes to the console or a
    // redirected stdout (`NODE_WRITE`). Both run worker threads (futexes and
    // `SYS_THREAD_CREATE`). The file layer (`stdrt/src/fs.rs`) can also create,
    // remove and rename, and std can reach it whatever the program says; these
    // read-only tools leave the mutating class out of the row (the test's
    // `AUDITED_OPS` names the departure), so a call to one kills them at the call:
    // the filter is a second layer beside the read-only root their topology row
    // holds. No spawn, no network, no device.
    // `tests/host/seccomp-tests` derives these from the sources (`STDRT`,
    // `STDRT_FS`).
    ImageProfile {
        image: "RG.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    ImageProfile {
        image: "FD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // The ported editor (Kconfig USERSPACE_KIBI: kibi, `third_party/ports`). A
    // std program that reads and writes the file it edits beneath the trees its
    // row grants (it saves in place: no entry is removed or renamed), and reads
    // its keys and sets raw mode through the terminal its shell lent the job
    // (`SYS_IPC_CALL` on the badged capability it was handed as fd 0,
    // `azos_stdrt::terminal`). No spawn, no network, no device.
    ImageProfile {
        image: "KIBI.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // The commands built from uutils (`third_party/ports/uutils`): what `std` reaches whatever a program does, and the pipe
    // ends of a stage. Only the images that hold `cat` may open a file; none may change one.
    ImageProfile {
        image: "CAT.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    ImageProfile {
        image: "TRUE.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    ImageProfile {
        image: "FALSE.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    ImageProfile {
        image: "PWD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    ImageProfile {
        image: "BASENAME.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    ImageProfile {
        image: "DIRNAME.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    ImageProfile {
        image: "UUTILS.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // The installer (Kconfig USERSPACE_INSTALL): it asks the kernel for a disk
    // and reads and writes sectors through the io_ring's block entries, as
    // EXT4D.ELF reads them; the disk's names come from `entropy`. `NODE_WRITE`
    // and the region calls are a redirected or piped stdout, as POWER.ELF's.
    // No spawn, no file, no network.
    ImageProfile {
        image: "INSTALL.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_RING_SETUP, SYS_RING_ENTER, SYS_SLEEP_UNTIL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_WRITE, MEMOBJ_ACQUIRE, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::BLOCK, azos_devif::key::ENTROPY],
    },
    // The package installer. Serves `endpoint.packages` (the v2 accept/reply),
    // copies the package out of the memory object a client hands it (acquire,
    // map, release), reads the volume (open, stat, readdir, read of typed files: the signed
    // topology, the staged packages) and writes only where its tree grant on
    // `/fat/PKG` lets it (a staged package, the journal: open for write,
    // unlink), and `fsync` on the journal it appends to: on the native volume
    // that commit is what makes a staged package and its record durable
    // together (`userspace/services/pkgd/src/stage.rs`). One call into the
    // kernel-hosted `ota` endpoint, `status` only
    // (READ), to learn which slot is the inactive one for a whole-system
    // update; the switch is not its. No spawn, no kill, no device, no console
    // input.
    //
    // A std program (the SDK), because `Packages::fetch` gets a package from a
    // pinned HTTPS server (`userspace/lib/tls`, rustls): one TCP socket it dials
    // (create, connect, send, receive; the address is the source rows'), and
    // the draw on `entropy` for the handshake's keys and the allocator's seed.
    // Like every std program its row also carries what the port layer
    // (`crates/core/stdrt`) can reach whatever the program does (the allocator's
    // mappings, the clock, the console, threads and futexes) and the socket
    // layer's other ops, which a `std::net` program can reach (UDP, multicast).
    // Each request works in a region of its own (create, map, unmap).
    // `tests/host/seccomp-tests` derives this from the sources (`STDRT`,
    // `STDRT_NET`). Which objects a program may make is its row's grant.
    ImageProfile {
        image: "PKGD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_YIELD,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL,
            SYS_CAP_CLOSE, SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, NODE_OPENAT, DOMAIN_UPTIME, NODE_READDIR, NODE_UNLINKAT, NODE_READ, NODE_WRITE, NODE_FSYNC,
            MEMOBJ_ACQUIRE, DOMAIN_UPTIME,
            NET_CONNECT, NET_LISTEN, NET_DGRAM, NET_GETIP, NET_ACCEPT,
        ],
        // `POWER_ASSERT`: one system power assertion per request served.
        ifaces: &[azos_devif::key::OTA, azos_devif::key::ENTROPY, azos_devif::key::POWER_ASSERT],
    },
    // The package tool: reads the package file it is told to (stat, open,
    // read) into a new memory object (create, map) that goes to the installer
    // in the call, which releases it; one call into the endpoint its row grants
    // (`SYS_CAP_INFO` finds it), its answer on the console and, for a
    // redirected stdout, `NODE_WRITE`. No spawn, no console input: what it
    // prints is what the installer answered. Its stat is a `Node` op beneath
    // its root directory, so it lists no Domain `READ` op.
    ImageProfile {
        image: "AZPKG.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_CAP_CLOSE, SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
            // A pipe on its stdin or stdout (see POWER.ELF; the region
            // calls above serve it too).
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![DOMAIN_LABEL, LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: NO_IFACES,
    },
    // The RPC server (transparent RPC, Phase 9 step 1). Serves the proxy
    // endpoints (accept, reply), calls the endpoints it exports through the
    // warrants it derives for a peer, with the caveats of the peer's token
    // (`SYS_IPC_CALL`, the `ENDPOINT_DERIVE` op),
    // closes what it minted (`SYS_CAP_CLOSE`: a warrant, a re-minted object),
    // finds its handles (`SYS_CAP_INFO`) and moves MemObj pages across
    // (`SYS_MO_CREATE`, `SYS_MO_MAP`, the acquire op for a size; a region goes
    // back with `SYS_CAP_CLOSE`). The boot epoch of its Hellos and the
    // Noise handshake's ephemeral keys are drawn from the `entropy` interface
    // and derives the node's static key from the `linkkey` one (both calls are
    // `SYS_IPC_CALL` on the endpoints its row grants).
    // Two threads (`SYS_THREAD_CREATE`: the local calls and the link) over one lock (`SYS_FUTEX_*`). The link
    // is one UDP socket (create, bind, sendto, recvfrom) at the stack's
    // address; its view region is mapped (`MEMOBJ_ACQUIRE`, `SYS_MO_MAP`) and
    // read, and the console written for
    // its refusals. No spawn, kill, device or file-write call, and no
    // authority a topology row does not give it: what it may lend is its row's
    // `export`, and the call right on the endpoint behind each.
    ImageProfile {
        image: "RPCSRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_YIELD, SYS_SLEEP_UNTIL,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL,
            SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
            SYS_THREAD_CREATE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, DOMAIN_UPTIME,
            NET_DGRAM, NET_GETIP, NET_SENDTO,
            MEMOBJ_ACQUIRE, ENDPOINT_DERIVE,
        ],
        // The handshake's two secrets: the entropy pool (ephemeral keys) and
        // the board key the node's static key is derived from.
        ifaces: LINK_IFACES,
    },
    // The Zenoh gateway (Kconfig ZENOH_GW). One thread, one TCP socket to the
    // router (create, connect, send, receive) and the console written; no
    // file is opened (its configuration is Kconfig). Each query is one warrant it asks the
    // kernel for (`ENDPOINT_DERIVE`) and one call through it
    // (`SYS_IPC_CALL`), dropped after (`SYS_CAP_CLOSE`); the same call
    // reaches the `Decisions` endpoint for the receipts and the topics.
    // `SYS_CAP_INFO` finds its handles, `DOMAIN_TASKINFO` the subject its decisions
    // are written under, `SYS_SLEEP_UNTIL` is the idle wait and the redial
    // wait, with the clock read (`DOMAIN_UPTIME` where the vDSO has no counter).
    // The heap is the hardened allocator (`azos_ualloc`: `SYS_MO_MAP`,
    // `SYS_MO_UNMAP`, and the `entropy` interface that also gives the
    // ZenohID). No spawn, thread, device, file-write or lend call: it holds
    // what its row lists and passes none of it on (the warrant transport
    // between nodes is `RPCSRV.ELF`'s).
    ImageProfile {
        image: "ZENOHD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL,
            SYS_IPC_CALL, SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_MO_MAP, SYS_MO_UNMAP,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![
            DOMAIN_TASKINFO, LOG_CONSOLE_WRITE, DOMAIN_UPTIME, DOMAIN_PLEDGE,
            NET_CONNECT, NET_SEND, ENDPOINT_DERIVE,
        ],
        ifaces: LINK_IFACES,
    },
    // The PTP daemon (Kconfig PTPD). One thread. Its view region is mapped
    // (`MEMOBJ_ACQUIRE`, `SYS_MO_MAP`) for its domain, the console written. Two UDP ports (make,
    // join the PTP group, send, receive; `NET_GETIP` for the
    // address its clock identity is made of), or the NIC queue its row grants:
    // the two ring regions it makes (`SYS_MO_CREATE`, `SYS_MO_MAP`; closed
    // with the queue, `SYS_CAP_CLOSE`), the attach, its PTP group (`QUEUE_NICQ_FILTER`), the transmit kick, the
    // detach when it lets the queue go, and the wait on the receive ring
    // (`SYS_FUTEX_WAIT`). Each measurement is one call on the kernel's
    // `clock` interface (`SYS_IPC_CALL` through the endpoint `SYS_CAP_INFO`
    // finds), `SYS_SLEEP_UNTIL` the idle wait, the clock read `DOMAIN_UPTIME`
    // where the vDSO has no counter. No heap, no spawn, no thread, no file
    // write: it holds the right to move time and passes none of it on.
    ImageProfile {
        image: "PTPD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_CREATE, SYS_MO_MAP, SYS_SLEEP_UNTIL, SYS_FUTEX_WAIT,
            SYS_IPC_CALL, SYS_CAP_INFO, SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: inv_ops![MEMOBJ_ACQUIRE, 
            LOG_CONSOLE_WRITE, DOMAIN_UPTIME, DOMAIN_PLEDGE,
            NET_DGRAM, NET_GETIP, NET_SENDTO,
            QUEUE_NICQ_ATTACH, QUEUE_NICQ_KICK, QUEUE_NICQ_FILTER, QUEUE_NICQ_DETACH,
        ],
        ifaces: &[azos_devif::key::CLOCK],
    },
    // The NTP daemon (Kconfig NTPD). One thread, no heap. One UDP port (make, send, receive; `NET_GETIP` waits for the
    // node's address), the console written, the random numbers of its requests (the process's own generator, which
    // looks the entropy endpoint up only to rekey) and one call on the kernel's `clock` interface per round
    // (`SYS_IPC_CALL` through the endpoint `SYS_CAP_INFO` finds). `SYS_SLEEP_UNTIL` the wait between rounds. It
    // holds the right to offer a measurement and passes none of it on.
    ImageProfile {
        image: "NTPD.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_IPC_CALL, SYS_CAP_INFO],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME, DOMAIN_PLEDGE, NET_DGRAM, NET_GETIP, NET_SENDTO],
        ifaces: &[azos_devif::key::CLOCK, azos_devif::key::ENTROPY],
    },
    // The audio server (Kconfig AUDIOD): the v2 accept and reply of the `Sound`
    // interface it serves on `endpoint.audio` (one event port on `azos_srv`:
    // `DOMAIN_CREATE_PORT`, `PORT_BIND` for the calls and for the end of each
    // stream's client, `SYS_PORT_WAIT`), the endpoint it makes for each stream,
    // whose send right only that client holds (`DOMAIN_CREATE_ENDPOINT`), the v2 call on the kernel's
    // `sound.0` (the one device stream it holds: the `sound` interface), the
    // clients' memory objects it maps and lets go of (`SYS_MO_MAP`,
    // `SYS_MO_UNMAP`; `MEMOBJ_ACQUIRE` reads a size) and the three it makes for
    // the device stream (`SYS_MO_CREATE`), a second thread for the pump
    // (`SYS_THREAD_CREATE`, parked on a futex word the main thread bumps; the
    // ring doorbells are woken with `SYS_FUTEX_WAKE`) and the clock it paces
    // the pump with (`SYS_SLEEP_UNTIL`), and the pump's own deadline
    // reservation (`SYS_SCHEDCTL`, on the row's `time` warrant, which it holds
    // as a `Cap` and so may close: `SYS_CAP_CLOSE`). The two threads
    // share one lock, a futex word the one that finds it held sleeps on: no
    // `SYS_YIELD`, so no spin. No file, no network, no spawn, no console input.
    ImageProfile {
        image: "AUDIOD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL,
            SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL, SYS_PORT_WAIT,
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
            SYS_THREAD_CREATE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_SCHEDCTL,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE, DOMAIN_CREATE_PORT, DOMAIN_CREATE_ENDPOINT, PORT_BIND],
        // `time` is never called (it serves no op): it is the warrant the
        // pump presents to `SYS_SCHEDCTL`, and a row's grant of an interface
        // the profile does not list is withheld.
        ifaces: &[azos_devif::key::SOUND, azos_devif::key::TIME],
    },
    // The relay of the QUIC link (Kconfig RPC_QUIC): a std program (the SDK) that
    // holds the QUIC state machine and its TLS so `RPCSRV.ELF` does not. Two UDP
    // sockets (create, bind, sendto, recvfrom) at the stack's address: the one
    // `rpcsrv` talks to and the QUIC endpoint; the stack's address is read to name
    // the first (`NET_GETIP`), and a closed port goes back with `SYS_CAP_CLOSE`. Two
    // threads (the loopback reader and the connection), so futexes and
    // `SYS_THREAD_*`. Like every std program its row also carries what the port layer
    // (`crates/core/stdrt`) can reach whatever the program does (the allocator's
    // mappings and its draw on the entropy pool, the clock, the console, a pipe
    // handed over as its input or output: `MEMOBJ_ACQUIRE`), and the
    // socket layer's other ops, which a `std::net` program can reach (TCP, multicast).
    // `tests/host/seccomp-tests` derives this from the sources (`STDRT`,
    // `STDRT_NET`). No spawn, file, device, lend or endpoint call but the draw on
    // `entropy`: the network is all the authority it has.
    ImageProfile {
        image: "RPCQUIC.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, NODE_READ, NODE_WRITE, MEMOBJ_ACQUIRE, DOMAIN_UPTIME,
            NET_CONNECT, NET_LISTEN, NET_DGRAM, NET_GETIP, NET_ACCEPT,
        ],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // The MCP bridge (Kconfig MCP_BRIDGE). One thread, one TCP socket it dials
    // out (create, connect, send, receive); its view region is mapped
    // (`MEMOBJ_ACQUIRE`, `SYS_MO_MAP`) and read, and
    // the console written, with the operator's warrant and its refusals. Each
    // tool call is one warrant it asks the kernel for (`ENDPOINT_DERIVE`: a
    // one-use copy of the endpoint with the caveats the bridge sets) and one
    // call through it (`SYS_IPC_CALL`), dropped after (`SYS_CAP_CLOSE`); the
    // same call reaches the `Decisions` endpoint for the receipts.
    // `SYS_CAP_INFO` finds its handles, `DOMAIN_TASKINFO` the subject its decisions
    // are written under, `SYS_SLEEP_UNTIL` is the idle wait and the redial
    // wait. The heap is the hardened allocator (`azos_ualloc`: `SYS_MO_MAP`,
    // `SYS_MO_UNMAP`, and the `entropy` interface that also gives the boot
    // epoch); `linkkey` gives the service's node key, which with a boot nonce
    // makes the root of the warrants it signs. No spawn, thread, device, file-write or lend call: it holds what
    // its row lists and passes none of it on.
    ImageProfile {
        image: "MCPD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL,
            SYS_IPC_CALL, SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_MO_MAP, SYS_MO_UNMAP,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![DOMAIN_TASKINFO, MEMOBJ_ACQUIRE,
            LOG_CONSOLE_WRITE, DOMAIN_UPTIME,
            NET_CONNECT, NET_SEND,
            ENDPOINT_DERIVE,
        ],
        ifaces: LINK_IFACES,
    },
    // The SSH server (Kconfig SSHD). A std program (the SDK) with a thread for each connection. It listens and accepts
    // (`NET_LISTEN`, `NET_ACCEPT`) and moves the connection's bytes with
    // `NET_SEND` and `NET_RECV`; reads and writes its files beneath its tree (`NODE_OPENAT`,
    // `NODE_READ`, `NODE_WRITE`: the log of its decisions) and the console
    // (`LOG_CONSOLE_WRITE`), and maps the logins of the signed topology (its
    // view region: `MEMOBJ_ACQUIRE`). A command is
    // `SYS_SPAWN_EX` with the ends of two pipes in the move list (a pipe is a
    // byte ring in a shared region: `SYS_MO_CREATE`, `SYS_MO_MAP`,
    // `SYS_MO_UNMAP`, its ends given up with `MEMOBJ_END_DROP`, the doorbell
    // `SYS_FUTEX_WAKE`/`SYS_FUTEX_WAIT`), reaped with `DOMAIN_WAIT` and stopped
    // with `SYS_STOP`. `SYS_CAP_INFO` finds the entropy endpoint and
    // `SYS_IPC_CALL` draws from it (the ephemeral keys, the allocator's
    // seed) and the same call asks the `keys` endpoint to open the host key
    // and for its public part, and to sign each key exchange's hash: the
    // message goes in a one-page memory object made for the call
    // (`SYS_MO_CREATE`, `SYS_MO_MAP`, `SYS_MO_UNMAP`; `azos_libsys::dev::keys_sign`).
    // `DOMAIN_LABEL` is the pipes' lock owner. `SYS_SLEEP_UNTIL`
    // is the loop's pause. One port, made at start (`DOMAIN_CREATE_PORT`) and
    // bound to the Domain's memory pressure (`PORT_BIND`), is drained
    // (`PORT_POLL`) where the allocator is about to map a block, to give its
    // quarantine back first; it is never destroyed. `SYS_THREAD_CREATE` and
    // `SYS_THREAD_EXIT` are the std port layer's (`crates/core/stdrt`), in every std
    // program's row. No device, lend or file-removal call; the images it may start are its row's
    // launch grants.
    ImageProfile {
        image: "SSHD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_IPC_CALL,
            SYS_SPAWN_EX, SYS_STOP,
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![DOMAIN_LABEL, MEMOBJ_ACQUIRE,
            LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE,
            NET_LISTEN, NET_ACCEPT,
            DOMAIN_WAIT, MEMOBJ_END_DROP,
            DOMAIN_CREATE_PORT, PORT_BIND, PORT_POLL, DOMAIN_UPTIME,
        ],
        ifaces: &[azos_devif::key::ENTROPY, azos_devif::key::KEYS],
    },
    // The login service (Kconfig CONSOLE_LOGIN). Serves `endpoint.login`
    // (`SYS_IPC_ACCEPT`, `SYS_IPC_REPLY`); asks the kernel's `keys`
    // interface to verify a credential (`SYS_IPC_CALL`, the one interface in
    // its row, found by `SYS_CAP_INFO`); starts the user's shell
    // (`SYS_SPAWN_EX`) and stops it with its jobs (`SYS_STOP` on the Domain handle
    // the spawn returned, closed with `SYS_CAP_CLOSE` once the shell is reaped), reaping it
    // (`DOMAIN_WAIT`) between sleeps (`SYS_SLEEP_UNTIL`, and `DOMAIN_UPTIME` for the
    // deadline where the time register is not readable: a forced stop takes
    // effect when the shell next runs, which on a busy machine is not within
    // a count of yields); maps its logins view to see whether anybody is
    // enrolled (`MEMOBJ_ACQUIRE`, `SYS_MO_MAP`); its state is behind a `sys::Lock`
    // (`SYS_FUTEX_*`). No file write, no device,
    // no socket, no memory object: what the shell may do is its own row.
    ImageProfile {
        image: "LOGIND.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_MAP, SYS_CAP_INFO, SYS_YIELD, SYS_SLEEP_UNTIL,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL,
            SYS_SPAWN_EX, SYS_STOP, SYS_CAP_CLOSE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![MEMOBJ_ACQUIRE, LOG_CONSOLE_WRITE, DOMAIN_WAIT, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::KEYS],
    },
    // The reference auditor (Kconfig USERSPACE_AUDREF): logd's shape over the
    // security ring alone. Maps the ring its row grants (`SYS_CAP_INFO`,
    // `MEMOBJ_ACQUIRE`, `SYS_MO_MAP` read-only), sleeps between periods
    // (`SYS_SLEEP_UNTIL`), and writes its files beneath the root directory
    // (`NODE_OPENAT`, read the newest file's tail to resume, append,
    // `NODE_FSYNC`, `SYS_CAP_CLOSE`), plus its start-up lines on the console;
    // the clock is `DOMAIN_UPTIME` where ring 3 may not read the counter; its
    // batch is behind a `sys::Lock`, whose waiter sleeps
    // (`SYS_FUTEX_*`). No spawn, no endpoint, no device, no network.
    ImageProfile {
        image: "AUDREF.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_SLEEP_UNTIL, SYS_MO_MAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, NODE_FSYNC, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: NO_IFACES,
    },
    // The pressure service (Kconfig USERSPACE_PRESSD): finds the Domains its
    // topology row lists (`SYS_CAP_INFO`, `CAP_INFO_VICTIM`), makes the port it
    // sleeps on (`DOMAIN_CREATE_PORT`, `SYS_PORT_WAIT`), observes their pressure
    // (`PORT_BIND`), asks one to shrink (`DOMAIN_TRIM`) and ends it (`SYS_STOP`);
    // the port is a held handle, closed if the service drops it
    // (`SYS_CAP_CLOSE`); its start-up line goes to the console and the clock is
    // `DOMAIN_UPTIME` where ring 3 may not read the counter. No file, no endpoint, no spawn,
    // no device, no network.
    ImageProfile {
        image: "PRESSD.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_PORT_WAIT, SYS_STOP],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_CREATE_PORT, PORT_BIND, DOMAIN_TRIM, DOMAIN_UPTIME],
        ifaces: NO_IFACES,
    },
    // Hypervisor H1: the virtual-machine monitor. It calls the kernel's `vm`
    // and `vcpu` interfaces (`SYS_IPC_CALL`: create the VM, attach its RAM,
    // trap page and NIC ring, register its device windows, start the vCPU,
    // wake and interrupt it), finds its handles (`SYS_CAP_INFO`), makes the
    // guest's RAM (a memory object at a time), the page of the trap rings, the
    // region of the guest NIC's ring pair and the console ring a tool drains
    // (`SYS_MO_CREATE`, `SYS_MO_MAP`; `SYS_MO_UNMAP` gives them back when the
    // guest is over; the console ring a tool held is revoked first,
    // `SYS_CAP_REVOKE`, so the tool's copy stops pinning its frames), and the
    // event port the kernel signals when a guest access needs a device model
    // (`DOMAIN_CREATE_PORT`); it sleeps on that
    // port, with a deadline for the devices' host side (`SYS_PORT_WAIT`). The
    // guest's disk and boot image are files it opens beneath the root
    // directory and reads and writes through the tree its row grants
    // (`NODE_*`, `SYS_CAP_CLOSE`); its console is the task's own.
    //
    // It serves `VmCtl` on `endpoint.vmctl` (`SYS_IPC_ACCEPT`,
    // `SYS_IPC_REPLY`) from ONE extra thread (`SYS_THREAD_CREATE`) that
    // does nothing but accept a call, hand it to the loop through a mailbox
    // and reply (`SYS_FUTEX_WAIT`/`SYS_FUTEX_WAKE` between the two threads,
    // `SYS_SLEEP_UNTIL` when an accept returns with nothing, and a timer
    // event on the loop's own port, `PORT_BIND`, to wake the loop for the
    // call). No spawn, no device, no socket: a guest reaches the world
    // through these handles and no other.
    ImageProfile {
        image: "VMMD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_IPC_CALL, SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_CAP_REVOKE,
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_PORT_WAIT, SYS_THREAD_CREATE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_SLEEP_UNTIL,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, NODE_FSYNC, DOMAIN_UPTIME, DOMAIN_CREATE_PORT, PORT_BIND,
        ],
        ifaces: &[azos_devif::key::VM, azos_devif::key::VCPU],
    },
    // The Linux personality's test binary, a static
    // Linux ELF (`userspace/tests/lxhello/lxhello.c`). It traps with LINUX
    // numbers; seccomp runs after translation, so this row lists the NATIVE
    // calls its Linux calls reach (`azos_linux_abi::TABLE`), derived from
    // the source by `tests/host/seccomp-tests`. No spawn, no hardware.
    #[cfg(feature = "personality-linux")]
    ImageProfile {
        image: "LXHELLO.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL,
            SYS_CAP_CLOSE,
            // Stage 3: `clone` in the fork shape (`SYS_FOREIGN_FORK`) and
            // `execve` of itself.
            SYS_FOREIGN_FORK,
            // `kill` of a child (the stop call's ancestry), and
            // `read` of a console lent to it.
            SYS_STOP,
            // `clone` also reaches the thread create (derived from
            // the personality's table: LXHELLO itself forks only).
            SYS_THREAD_CREATE,
            // C2-11: the runtime ends a thread (`exit`) and starts an image
            // for `execve`.
            SYS_THREAD_EXIT, SYS_SPAWN_EX,
            // `futex` (a robust lock's waiter, a parked thread).
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            // The ring-3 runtime's own calls (Kconfig PERSONALITY_LINUX_RUNTIME,
            // `azos_linux_rt::RUNTIME_NATIVE`).
            SYS_FOREIGN_ENTRY, SYS_FOREIGN_RESUME, SYS_TASK_ID, SYS_CAP_INFO,
        ],
        audit: false,
        ops: LINUX_RT_OPS,
        ifaces: NO_IFACES,
    },
    // The SDK's own test (`userspace/tests/sdktest`), the autorun program of the
    // gate's `<isa>: sdktest boots` rows: a `std` program that tests the port
    // from inside, so its row is the port layer's whole reach (`STDRT`,
    // `STDRT_NET`: it opens sockets; `STDRT_FS`: it names `std::fs`; `STD_PROCESS`: it starts ABICHILD.ELF) and the console write of the TAP lines.
    // `tests/host/seccomp-tests` derives this from the sources.
    ImageProfile {
        image: "SDKTEST.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_YIELD, SYS_IPC_CALL,
            SYS_CAP_CLOSE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
            // `std::process` and `std::io::pipe`.
            SYS_SPAWN_EX, SYS_STOP, SYS_MO_CREATE,
        ],
        audit: false,
        ops: inv_ops![
            DOMAIN_WAIT, DOMAIN_LABEL, MEMOBJ_ACQUIRE, MEMOBJ_END_DROP, NODE_SUBDIR,
            LOG_CONSOLE_WRITE, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, DOMAIN_VDSO_MAP, NODE_OPENAT, NODE_MKDIRAT, NODE_UNLINKAT, NODE_RENAMEAT,
            NET_CONNECT, NET_LISTEN, NET_DGRAM, NET_GETIP, NET_ACCEPT,
        ],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    ImageProfile {
        image: "SDKDIR.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
];

// `IMAGE_SHA256: &[(&str, [u8; 32])]`: the name each shipped ELF is copied
// under on the image, and the SHA-256 of the bytes copied. Generated by
// `userspace/image_hashes.py` from the ELFs the Makefile copies
// (`make $AZOS_OUT/build/image_hashes.rs`, a prerequisite of every kernel build target).
// A missing file fails this crate's build, and rustc's error prints the line
// below, comment included; a stale one fails `tests/host/seccomp-tests`, which
// re-hashes $AZOS_OUT/build/*.elf against it.
//
// **Two tables, one per ISA, cfg-selected — not one merged table.** This
// crate is compiled separately for each `target_arch`, and `image_for_digest`
// matches by DIGEST (the name is only used afterwards, to look up
// `IMAGE_PROFILES`), so a merged table would have worked functionally: a row
// for `HELLO.ELF`'s riscv64 bytes never matches an aarch64 boot's digest and
// vice versa. It is kept split anyway so `IMAGE_ELFS`/`IMAGE_HASHES` in the
// Makefile — order-checked against the riscv64 disk-image recipe by
// `tests/host/seccomp-tests` — never gains a row that recipe does not itself
// copy; see that Makefile variable's own comment on the invariant.
//
// **Board builds bind their own table**. The board volume
// carries its own ML service (named key, no `dev-key`), so a kernel built by
// `make vf2`/`k1`/`build-fleet` passes `--features board-image` and binds
// `$AZOS_OUT/build/board/image_hashes.rs`, whose MLSRV.ELF row is that service's digest;
// every other kernel binds `$AZOS_OUT/build/image_hashes.rs` (the QEMU disks' table). The
// feature predicate sits inside a bare-metal riscv64 module for the reason the
// aarch64 granule predicate does below: host crates that `#[path]`-pull this
// file declare no such feature.
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
mod riscv64_image_table {
    #[cfg(not(feature = "board-image"))]
    include!(concat!(env!("AZOS_OUT"), "/build/image_hashes.rs")); // missing? run `make $AZOS_OUT/build/image_hashes.rs` in the repo root
    #[cfg(feature = "board-image")]
    include!(concat!(env!("AZOS_OUT"), "/build/board/image_hashes.rs")); // missing? run `make $AZOS_OUT/build/board/image_hashes.rs TOPOLOGY_PUBKEY_PATH=<fleet key>`
}
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
pub use riscv64_image_table::{COMPMGR_LAYOUT, IMAGE_SHA256};
#[cfg(all(target_arch = "riscv64", target_os = "none", feature = "sysimage"))]
use riscv64_image_table::{STDIMAGE_SHA256, SYSIMAGE_SHA256};
#[cfg(not(all(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64"), target_os = "none")))]
include!(concat!(env!("AZOS_OUT"), "/build/image_hashes.rs")); // host builds: the riscv64 (QEMU) table
// Host builds (`cargo test` on aarch64-apple-darwin, `target_arch =
// "aarch64"` but `target_os != "none"`) fall through to the riscv64 table
// above, NOT an empty one — this crate's seccomp lookups ARE exercised on
// the host: `tests/host/syscall-tests`' `exec_binding` suite (`shims/sched`
// pulls this exact file in by `#[path]`) execs the real `$AZOS_OUT/build/uhello.elf`
// (RISC-V bytes) through the real loader and expects its digest to be
// found. An empty table here broke that test — it is not "never
// exercised", the same mistake `process.rs`'s `EXPECTED_MACHINE` host arm
// made for the same reason; see that constant's own comment. This
// preserves the ENTIRE pre-existing host behavior (the `include!` was
// unconditional before this task).
//
// **One aarch64 table per translation granule.** One user image runs on every
// granule, but the kernel binds the images of its own configuration, and a
// 16/64 KiB build is another one: `make AARCH64_PAGE_SIZE=16384|65536`, into
// its own directory and table.
//
// The granule selection sits inside a module that only exists on bare-metal
// aarch64, so the host crates that `#[path]`-pull this file (and declare no
// `page-*` features) never evaluate a `feature = "page-16k"` predicate.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod aarch64_image_table {
    #[cfg(not(any(feature = "page-16k", feature = "page-64k")))]
    include!(concat!(env!("AZOS_OUT"), "/build/image_hashes_aarch64.rs")); // missing? run `make $AZOS_OUT/build/image_hashes_aarch64.rs`
    #[cfg(feature = "page-16k")]
    include!(concat!(env!("AZOS_OUT"), "/build/image_hashes_aarch64_16k.rs")); // missing? run `make AARCH64_PAGE_SIZE=16384 $AZOS_OUT/build/image_hashes_aarch64_16k.rs`
    #[cfg(feature = "page-64k")]
    include!(concat!(env!("AZOS_OUT"), "/build/image_hashes_aarch64_64k.rs")); // missing? run `make AARCH64_PAGE_SIZE=65536 $AZOS_OUT/build/image_hashes_aarch64_64k.rs`
}
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use aarch64_image_table::{COMPMGR_LAYOUT, IMAGE_SHA256};
#[cfg(all(target_arch = "aarch64", target_os = "none", feature = "sysimage"))]
use aarch64_image_table::{STDIMAGE_SHA256, SYSIMAGE_SHA256};

// **x86_64: its own table** (`make $AZOS_OUT/build/image_hashes_x86_64.rs`, from the
// `$AZOS_OUT/build/x86_64/*.elf` the x86_64 disk images carry), for the same reason the
// aarch64 one exists: an x86_64 kernel binds the digests of x86_64 images, so
// an image built for another ISA, or rebuilt after the table, is refused by
// digest. One 4 KiB page size, so one table.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod x86_64_image_table {
    include!(concat!(env!("AZOS_OUT"), "/build/image_hashes_x86_64.rs")); // missing? run `make $AZOS_OUT/build/image_hashes_x86_64.rs`
}
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use x86_64_image_table::{COMPMGR_LAYOUT, IMAGE_SHA256};
#[cfg(all(target_arch = "x86_64", target_os = "none", feature = "sysimage"))]
use x86_64_image_table::{STDIMAGE_SHA256, SYSIMAGE_SHA256};

// ── Third-party images (`make lxthreads`) ────────────────────────────────────
//
// Built by an external toolchain, never part of the base image and never in
// `IMAGE_ELFS`: their digests are in a table of their own,
// `$AZOS_OUT/build/thirdparty_hashes{,_aarch64}.rs`, which is EMPTY
// unless the program was built (the Makefile writes it with every image-hash
// table). An image is still bound by its digest to its row in
// `THIRDPARTY_PROFILES`; a binary that is not the one the build hashed is
// refused like any other. x86_64 has no such image, so no table.
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
mod riscv64_thirdparty_table {
    include!(concat!(env!("AZOS_OUT"), "/build/thirdparty_hashes.rs")); // missing? run `make $AZOS_OUT/build/image_hashes.rs`
}
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
use riscv64_thirdparty_table::THIRDPARTY_SHA256;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod aarch64_thirdparty_table {
    // The third-party build is for the 4 KiB granule only.
    #[cfg(not(any(feature = "page-16k", feature = "page-64k")))]
    include!(concat!(env!("AZOS_OUT"), "/build/thirdparty_hashes_aarch64.rs")); // missing? run `make $AZOS_OUT/build/image_hashes_aarch64.rs`
    #[cfg(any(feature = "page-16k", feature = "page-64k"))]
    pub const THIRDPARTY_SHA256: &[(&str, [u8; 32])] = &[];
}
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use aarch64_thirdparty_table::THIRDPARTY_SHA256;
#[cfg(not(all(any(target_arch = "riscv64", target_arch = "aarch64"), target_os = "none")))]
const THIRDPARTY_SHA256: &[(&str, [u8; 32])] = &[];

/// The rows of the third-party Linux images. Each lists the NATIVE
/// numbers its Linux calls reach through the personality, as a Linux image's
/// row does (seccomp after translation); `tests/host/seccomp-tests` holds every
/// number to one the personality's table can reach. Without the program built
/// the row binds nothing (its digest table is empty).
pub const THIRDPARTY_PROFILES: &[ImageProfile] = &[
    // `LXTHR.ELF` (`make lxthreads`), our own C linked
    // statically with musl by zig cc, built only beside the third-party
    // images for the same reason (an external toolchain). pthreads: `clone`
    // (thread shape), `futex`, `mmap`/`munmap` for the stacks, a `/tmp` file
    // two threads write.
    #[cfg(feature = "personality-linux")]
    ImageProfile {
        image: "LXTHR.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_YIELD,
            SYS_CAP_CLOSE,
            SYS_THREAD_CREATE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            // Sleeps between steps (SIGNALS), and a threaded child (fork,
            // wait) ended by a signal (`SYS_FOREIGN_FORK`).
            SYS_SLEEP_UNTIL,
            SYS_FOREIGN_FORK,
            // The ring-3 runtime's own calls (`azos_linux_rt::RUNTIME_NATIVE`).
            SYS_FOREIGN_ENTRY, SYS_FOREIGN_RESUME, SYS_TASK_ID, SYS_CAP_INFO,
        ],
        audit: false,
        ops: LINUX_RT_OPS,
        ifaces: NO_IFACES,
    },
];

// The SHA-256 of `crates/core/crypto`, the one implementation the kernel links.
use azos_crypto::sha256;

/// The filter a row describes: its syscalls, each once, and its audit mode.
///
/// Each number is added once because `SyscallFilter::allow` appends without
/// looking and drops past `SYSCALL_FILTER_MAX` in silence; a repeated entry
/// would spend a slot a later call needed.
pub fn image_filter(p: &ImageProfile) -> SyscallFilter {
    let mut filter = SyscallFilter::disabled();
    filter.enabled = true;
    filter.audit = p.audit;
    for &n in p.syscalls {
        if !filter.is_allowed(n) {
            filter.allow(n);
        }
    }
    for &k in p.ifaces {
        filter.allow_iface(k);
    }
    for &o in p.ops {
        filter.allow_op(o);
    }
    filter
}

/// Does the profile list `SYS_FOREIGN_FORK`, the one native call that copies
/// the caller's address space? A Linux image lists it (its `clone` reaches it,
/// in the personality or in the ring-3 runtime), and so do the two test images
/// whose peers are copies of them, in a build with the personality.
const fn lists_fork(p: &ImageProfile) -> bool {
    let mut i = 0;
    while i < p.syscalls.len() {
        if p.syscalls[i] as u64 == azos_abi::syscall_nr::SYS_FOREIGN_FORK {
            return true;
        }
        i += 1;
    }
    false
}

/// May an image run under a `mem = "locked"` topology row?
///
/// P2 (a locked task must take no page fault, and a fork puts every
/// page under copy-on-write): its profile does not list `SYS_FOREIGN_FORK`, and
/// it is not in audit mode -- an audit-mode profile lets an unlisted call
/// through, so it cannot promise the absence of anything. The loaders refuse a
/// locked row whose image fails this.
pub fn locked_compatible(p: &ImageProfile) -> bool {
    !p.audit && !lists_fork(p)
}

/// Can an image with this profile fork? It lists
/// `SYS_FOREIGN_FORK`, or it is in audit mode, which lets an unlisted call
/// through. Memory admission counts a row whose image can fork twice (one COW
/// copy per instance) and a row whose image cannot, once.
pub fn profile_can_fork(p: &ImageProfile) -> bool {
    p.audit || lists_fork(p)
}

/// The image profile named `image` (the name the build copied the bytes
/// under), if the build ships one.
pub fn profile_named(image: &[u8]) -> Option<&'static ImageProfile> {
    IMAGE_PROFILES.iter().chain(THIRDPARTY_PROFILES).find(|p| p.image.as_bytes() == image)
}

/// An incremental SHA-256 over an image read in pieces (images larger than
/// the exec bounce buffer). `finalize` equals
/// [`image_digest`] over the same bytes.
#[allow(unused_imports, reason = "host crates that #[path]-include this file never stream an image")]
pub use sha256::Sha256 as ImageHasher;

/// The SHA-256 of an image, computed by an exec site over the bytes it is about
/// to hand to `exec_user`. One pass over the image, once per exec; never on the
/// syscall path.
pub fn image_digest(elf: &[u8]) -> [u8; 32] {
    sha256::sha256(elf)
}

/// The SHA-256 the build compiled in for SYSIMG.ELF and STDIMG.ELF, the sealed
/// system images (Kconfig SHARED_SYSIMAGE); `None` for one the build has not.
/// Never a program's digest: no exec site finds a profile for it.
/// Only a `sysimage` build reads the table's constants: a table made before them
/// still builds every other kernel.
pub fn sysimage_digests() -> [Option<[u8; 32]>; 2] {
    #[cfg(all(feature = "sysimage", target_os = "none"))]
    let digests = [SYSIMAGE_SHA256, STDIMAGE_SHA256];
    #[cfg(not(all(feature = "sysimage", target_os = "none")))]
    let digests = [None, None];
    digests
}

/// The profile of the image whose bytes have SHA-256 `digest`, or `None` when
/// no shipped ELF and no applied package's image has those bytes.
///
/// Found by digest, then by the name the BUILD copied those bytes under
/// (`IMAGE_SHA256`); the name a file is opened under plays no part. A shipped
/// binary copied over another binary's name keeps its own profile. A binary
/// that differs from every shipped one, and from every image of an applied
/// package, by a single byte has none, and the exec sites refuse to run it
/// (`SAFETY_EXEC_REFUSED`).
pub fn image_for_digest(digest: &[u8; 32]) -> Option<&'static ImageProfile> {
    if let Some((name, _)) = IMAGE_SHA256.iter().find(|(_, d)| d == digest) {
        return IMAGE_PROFILES.iter().find(|p| p.image == *name);
    }
    if let Some((name, _)) = THIRDPARTY_SHA256.iter().find(|(_, d)| d == digest) {
        return THIRDPARTY_PROFILES.iter().find(|p| p.image == *name);
    }
    package_image(digest)
}

// ── Package images (plan D14, `azos_pkg`) ───────────────────────────────────
//
// A program an applied package carries is not in the build's tables: its bytes
// are not known when the kernel is built. The boot-time apply
// (`crates/core/ota/src/pkg_apply.rs`) verifies the package's signature and each
// image's SHA-256 against the signed metadata, merges the package's rows into
// the signed topology, and then hands the kernel's table the digest of every
// image it admitted, bound to the row it runs under (`register_package_images`):
// its own, or the one the image that leads its set brought.
// From then on a package image is bound exactly as a shipped one is: by the
// digest of the bytes about to be loaded, whatever file they were read from.
// `APPS/` is a directory the installer's volume lets pkgd write, so this is
// also what keeps the load honest: a program swapped there after the apply has
// a digest nobody registered, and the exec sites refuse it
// (`SAFETY_EXEC_REFUSED`) like any other unbound image.
//
// WHAT THE PROFILE IS. The row a package's program is admitted under
// (`[task.NAME]`: its capability grants, scheduling budgets and memory ceiling,
// all held to its signer's warrants) bounds what it can reach. The profile is
// one ceiling for every package image (`azos_abi::package`), which the signed
// metadata may lower for a program beside its digest and never raise: a package
// that names a call past it is refused at the admission. Its `ifaces` are the kernel-hosted
// interfaces its row grants an endpoint of: the row is the only source.
// A shipped digest wins over a package's (`image_for_digest` asks the build's
// tables first), so a package cannot take a shipped image's place.

/// The profile of the package image `image` (its row's name) whose row grants
/// endpoints of the kernel-hosted interfaces `ifaces`. `syscalls` and `ops` are
/// what the package's signed metadata left of the ceiling
/// (`azos_abi::package::syscalls`, `ops`); one past it makes no profile.
pub fn package_profile(
    image: &'static str, ifaces: &'static [u16], syscalls: &'static [u16], ops: &'static [u16],
) -> Option<ImageProfile> {
    use azos_abi::package::{OPS, SYSCALLS};
    let within = syscalls.iter().all(|n| SYSCALLS.contains(n)) && ops.iter().all(|o| OPS.contains(o));
    within.then_some(ImageProfile { image, syscalls, audit: false, ifaces, ops })
}

/// One image an applied package carries: the SHA-256 of its bytes, the
/// package that carries it and the profile (`package_profile`) its row gives
/// it.
#[derive(Clone, Copy)]
pub struct PackageImage {
    /// The SHA-256 of the program, as the package's signed metadata states it.
    pub digest: [u8; 32],
    /// The id of the package that carries it (`azos_pkg::Package::id`): what a
    /// launch grant on the package names.
    pub package: [u8; 32],
    /// Who the program's service belongs to across versions (`azos_pkg::service_owner`): the signing key and the package's name, never the package id, which changes with every version.
    pub owner: [u8; 32],
    /// The package is below its security floor (`azos_pkg::index`) and the
    /// build enforces floors (Kconfig `PKG_SEC_FLOOR_ENFORCE`): the exec check
    /// refuses to start the program.
    pub below_floor: bool,
    /// The row it runs under.
    pub profile: ImageProfile,
}

static PACKAGE_IMAGES: azos_common::cell::SetOnce<&'static [PackageImage]> = azos_common::cell::SetOnce::new();

/// Bind the images the boot-time apply admitted to their rows. Once per boot,
/// before anything is started; `false` (and nothing bound) when a table was
/// registered already, or when one digest is in it twice: bytes have one row.
/// The table is put in digest order, so an exec asks it in a few compares
/// whatever the sets hold (`PKG_MAX_STAGED` x `PKG_MAX_IMAGES` entries at most).
pub fn register_package_images(images: &'static mut [PackageImage]) -> bool {
    images.sort_unstable_by(|a, b| a.digest.cmp(&b.digest));
    if images.windows(2).any(|w| matches!(w, [a, b] if a.digest == b.digest)) {
        return false;
    }
    PACKAGE_IMAGES.try_put(images).is_ok()
}

fn package_entry(digest: &[u8; 32]) -> Option<&'static PackageImage> {
    let all = PACKAGE_IMAGES.get()?;
    all.binary_search_by(|p| p.digest.cmp(digest)).ok().and_then(|i| all.get(i))
}

fn package_image(digest: &[u8; 32]) -> Option<&'static ImageProfile> {
    package_entry(digest).map(|p| &p.profile)
}

/// Whether `digest` is a shipped program's (a build-time table entry), whether or
/// not a package table is registered: a package's program is never shipped.
pub fn is_shipped_digest(digest: &[u8; 32]) -> bool {
    IMAGE_SHA256.iter().chain(THIRDPARTY_SHA256.iter()).any(|(_, d)| d == digest)
}

fn applied_package_entry(digest: &[u8; 32]) -> Option<&'static PackageImage> {
    if is_shipped_digest(digest) {
        return None;
    }
    package_entry(digest)
}

/// The id of the applied package that carries the program whose bytes hash to
/// `digest`; `None` for a shipped program or one no package carries.
pub fn package_of_digest(digest: &[u8; 32]) -> Option<[u8; 32]> {
    applied_package_entry(digest).map(|p| p.package)
}

/// The owner of the service the applied package program with SHA-256 `digest`
/// belongs to; `None` for a shipped program or one no package carries.
pub fn package_owner(digest: &[u8; 32]) -> Option<[u8; 32]> {
    applied_package_entry(digest).map(|p| p.owner)
}

/// Does the program whose bytes hash to `digest` belong to an applied package
/// that is below its security floor? `false` for a shipped program.
pub fn package_below_floor(digest: &[u8; 32]) -> bool {
    applied_package_entry(digest).is_some_and(|p| p.below_floor)
}

/// The SHA-256 of the shipped image the build copied under `name` (ASCII case
/// aside), or `None` for a name neither table holds: the key of that build's
/// symbol file in a crash dump (`kernel/src/trap/crash.rs`).
pub fn digest_named(name: &[u8]) -> Option<[u8; 32]> {
    IMAGE_SHA256
        .iter()
        .chain(THIRDPARTY_SHA256.iter())
        .find(|(n, _)| n.as_bytes().eq_ignore_ascii_case(name))
        .map(|(_, d)| *d)
}

/// Install `p` on the current task (one-way).
///
/// Called by the kernel's exec sites (the autorun loader, the shell's `exec`)
/// with the row [`image_for_digest`] returned for the bytes they load, after
/// `exec_user` has succeeded and before `sret_to_user`. After, because a failed
/// exec leaves the loader running as a kernel task, and a filter installed for
/// an image that never ran would stay behind for the next one.
///
/// **One-way here**: with a filter already in force this returns
/// [`SECCOMP_E_ALREADY`] and installs nothing. A Linux `execve` does not come
/// here: after it replaces the image it installs the executed image's own
/// filter directly (`azos_syscall::linux`), so the task runs under the row
/// bound to the image it now is, not the one it was. That filter can be wider
/// than the caller's when the caller holds a launch grant for the image.
///
/// Returns 0 when the row's filter is installed.
pub fn install_image_profile(p: &ImageProfile) -> i64 {
    if crate::scheduler::current_syscall_filter().enabled {
        return SECCOMP_E_ALREADY;
    }
    crate::scheduler::set_current_syscall_filter(image_filter(p));
    0
}

/// The current task goes on as the program of `p` under the row it already has: an exec that asks no launch grant. The programs of
/// a package's set share a row and may each have given up other calls; it keeps the calls its filter and `p` both list.
pub fn narrow_to_image(p: &ImageProfile) {
    let held = crate::scheduler::current_syscall_filter();
    crate::scheduler::set_current_syscall_filter(image_filter(p).narrowed(&held));
}
