// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Syscall filter profiles: one whitelist per task role, and one per shipped
//! ring-3 binary. Once installed (`DOMAIN_SET_FILTER`, or the kernel at exec
//! from [`IMAGE_PROFILES`]) the filter cannot be removed or replaced.
//!
//! `PROFILE_UNRESTRICTED` allows every syscall. `PROFILE_MINIMAL` allows
//! [`COMMON`] only. Devices are endpoint ops, not syscall numbers, so a role
//! cannot name them; an image's `ifaces` word does.

use crate::task::SyscallFilter;

// Every ABI syscall number must fit the bitmap. A wider number would still
// be filtered, but by the list scan the bitmap exists to avoid. `filter.rs`
// cannot name `azos_abi`, so the bound is checked here.
const _: () = assert!(
    azos_abi::syscall_nr::SYS_NR_RESERVED_UPPER
        < crate::filter::SYSCALL_FILTER_BITMAP_BITS as u64,
    "the ABI's syscall range outgrew the seccomp bitmap: raise SYSCALL_FILTER_BITMAP_BITS",
);

// Same reason: the kinds an op can name are checked against `ops` here.
const _: () = assert!(
    crate::filter::FILTER_OP_KINDS == azos_abi::invoke::OP_KINDS,
    "the filter's per-kind op classes must hold every kind an op can name",
);

// From `azos_abi`, not literals: `azos_syscall` depends on this crate, and a
// restated number would whitelist a different call after a renumber. The
// `as u16` is safe: assigned numbers stay inside the frozen range, below
// `u16::MAX`.
const SYS_EXIT: u16 = azos_abi::syscall_nr::SYS_EXIT as u16;
const SYS_GETPID: u16 = azos_abi::syscall_nr::SYS_GETPID as u16;
const SYS_YIELD: u16 = azos_abi::syscall_nr::SYS_YIELD as u16;
const SYS_INVOKE: u16 = azos_abi::syscall_nr::SYS_INVOKE as u16;
const SYS_SLEEP_UNTIL: u16 = azos_abi::syscall_nr::SYS_SLEEP_UNTIL as u16;

/// Profile IDs (the argument of `DOMAIN_SET_FILTER`).
pub const PROFILE_UNRESTRICTED: u64 = 0;
pub const PROFILE_MINIMAL: u64 = 2;

/// Common syscalls allowed in ALL restricted profiles.
const COMMON: &[u16] = &[
    SYS_EXIT, SYS_GETPID, SYS_YIELD, SYS_SLEEP_UNTIL,
    SYS_INVOKE,
];

// A cap-typed call takes its resource from the caller's own table, so a task
// holding no such cap cannot express it. Devices have no syscall number; the
// image row's `ifaces` word is the gate. `SYS_CAP_INFO` is absent from every
// role profile: the sandbox is one-way, so a self-confined task must look
// handles up before `DOMAIN_SET_FILTER`. Image rows grant it only to binaries
// that call it, and it names what the task already holds.

/// Filter for a profile id. `None` names no profile.
///
/// `PROFILE_UNRESTRICTED` is a disabled filter, so `Option` is what separates
/// "no sandbox" from "no such sandbox". An unknown id must not become
/// unrestricted.
pub fn profile_to_filter(profile_id: u64) -> Option<SyscallFilter> {
    Some(match profile_id {
        PROFILE_UNRESTRICTED => SyscallFilter::disabled(),
        PROFILE_MINIMAL => build_filter(&[]),
        _ => return None, // unknown id is not unrestricted
    })
}

/// Enabled filter of [`COMMON`], console ops, and `extra`.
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

/// Install a profile on the current task (one-way).
///
/// Returns 0, [`SECCOMP_E_ALREADY`], or [`SECCOMP_E_BADPROFILE`]. The unknown
/// id is refused before the task's filter is touched: success must not mean
/// "nothing installed". `PROFILE_UNRESTRICTED` returns 0 and leaves `enabled`
/// false, so a 0 return does not prove the task is confined.
pub fn activate_profile(profile_id: u64) -> i64 {
    // Unknown id first: never touch the task's filter for a request we refuse.
    let filter = match profile_to_filter(profile_id) {
        Some(f) => f,
        None => return SECCOMP_E_BADPROFILE,
    };
    let current = crate::scheduler::current_syscall_filter();
    if current.enabled {
        return SECCOMP_E_ALREADY; // one-way: an enabled filter is not replaced
    }
    crate::scheduler::set_current_syscall_filter(filter);
    0
}

// One profile per shipped ring-3 ELF, installed by the kernel at exec and
// bound to the SHA-256 of those bytes (`IMAGE_SHA256`, generated), not the
// file name: a name-keyed row followed whatever was copied over the ELF.
// An image with no row is not exec'd (`SAFETY_EXEC_REFUSED`, `EACCES` on
// `SYS_SPAWN_EX` and Linux `execve`). Const-eval SHA-256 was rejected: it
// added 24 s to every compile of this crate.
//
// The kernel installs the filter between `exec_user` and `sret_to_user`.
// Nothing in between clears `syscall_filter`, and fork copies the parent's,
// so the program is covered from its first instruction. A program-installed
// filter would leave `_start` unconfined. These rows are not profile ids:
// `profile_to_filter` is what ring 3 passes to `DOMAIN_SET_FILTER`, and a
// task must not be able to ask for another binary's profile by number.
//
// A call outside the row kills the task (exit 159). `audit` rows
// (CAPTEST, ABITEST) let it through and record `SAFETY_SECCOMP_AUDIT`.
// A number past `u16::MAX` is refused by every filter, audit or not.

/// `SYS_*` names from `azos_abi::syscall_nr`, narrowed to `u16`.
macro_rules! sys_nrs {
    ($($name:ident),* $(,)?) => {
        &[$(azos_abi::syscall_nr::$name as u16),*]
    };
}

/// A ring-3 binary the disk image ships, and the only syscalls it may issue.
#[derive(Clone, Copy)]
pub struct ImageProfile {
    /// Copy name, and the key in `IMAGE_SHA256`. The row is bound to the hash.
    pub image: &'static str,
    /// Every named syscall the binary issues.
    pub syscalls: &'static [u16],
    /// A syscall outside `syscalls` is recorded as `SAFETY_SECCOMP_AUDIT` and
    /// allowed, instead of killing the task. Only the probe binaries.
    pub audit: bool,
    /// Endpoints (`azos_devif::key`) the binary may call. A topology grant of
    /// an unlisted endpoint is withheld at seeding.
    pub ifaces: &'static [u16],
    /// `SYS_INVOKE` ops. The filter answers per (kind, class), so one op grants
    /// its class. (`Node`, `READ`) also covers stat, readdir and statfs; the
    /// directory capability bounds the names. A Linux image lists none.
    pub ops: &'static [u16],
}

/// `SYS_INVOKE` op names for a row.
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

/// Ops the ring-3 Linux runtime issues for the program (`RUNTIME_OPS`).
/// Every Linux row lists them.
const LINUX_RT_OPS: &[u16] = inv_ops![
    LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, NODE_STATAT, NODE_READDIR, DOMAIN_UPTIME,
    DOMAIN_WAIT, MEMOBJ_ACQUIRE, MEMOBJ_END_DROP, NODE_SEEK, DOMAIN_MPROTECT,
    DOMAIN_SET_CLEAR_TID, DOMAIN_CHILD_CAP,
];

/// No kernel-hosted endpoint: the row of a binary that calls none.
pub const NO_IFACES: &[u16] = &[];

/// One row per ELF the disk image ships, in `Makefile` copy order.
pub const IMAGE_PROFILES: &[ImageProfile] = &[
    ImageProfile {
        image: "HELLO.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO],
        audit: false,
        ops: CONSOLE_OPS,
        ifaces: NO_IFACES,
    },
    ImageProfile {
        image: "SYSTEST.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_GETPID, SYS_INVOKE, SYS_CAP_INFO, SYS_MO_MAP],
        audit: false,
        ops: CONSOLE_OPS,
        ifaces: NO_IFACES,
    },
    ImageProfile {
        image: "GPIODRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_SLEEP_UNTIL, SYS_INVOKE, SYS_CAP_INFO, SYS_YIELD,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_THREAD_CREATE, SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME],
        ifaces: NO_IFACES,
    },
    // No `PORT_DESTROY`: the pressure port is drained, never destroyed.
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
    // Issues `SYS_IPC_CALL` on purpose and is killed for it: the check that a
    // dropped filter would not be noticed by any other runtime test.
    ImageProfile {
        image: "UHELLO.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO],
        audit: false,
        ops: CONSOLE_OPS,
        ifaces: NO_IFACES,
    },
    // Its own image: endpoint role is the capability permission, and that
    // comes from the topology row looked up by image name. Accept is by TID,
    // once, so there is no yield and no handle lookup.
    ImageProfile {
        image: "EPSRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY,
            // Close of the moved `Cap<Socket>`: `CapStale` if it never arrived.
            SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: CONSOLE_OPS,
        ifaces: NO_IFACES,
    },
    // One image, mode named by `argv[1]`, so the row is the union. Canary
    // `ipc-endpoint-canary`: the topology row holds only the right to start
    // itself, which `SYS_SPAWN_EX` checks.
    ImageProfile {
        image: "ABICHILD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_YIELD, SYS_GETPID, 
            SYS_CAP_INFO, SYS_SPAWN_EX, SYS_MO_MAP, SYS_CAP_CLOSE,
            SYS_THREAD_CREATE, SYS_THREAD_EXIT,
            SYS_FOREIGN_ENTRY, SYS_FOREIGN_RESUME,
        ],
        audit: false,
        ops: inv_ops![MEMOBJ_ACQUIRE, NODE_OPENAT, NODE_READ, DOMAIN_SUBREAPER, DOMAIN_SOCKET, NODE_RECVFROM, NODE_SENDTO, DOMAIN_WAIT, DEVICE_IOPORT_ENABLE],
        ifaces: NO_IFACES,
    },
    // Separate image: a forked child cannot be addressed by capability.
    ImageProfile {
        image: "VSSRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_YIELD,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_REPLY_ACCEPT,
            SYS_MO_MAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_CAP_INFO,
            // Close destroys the port when the lane ends.
            SYS_PORT_WAIT, SYS_SLEEP_UNTIL, SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME, DOMAIN_CREATE_PORT, PORT_BIND],
        ifaces: NO_IFACES,
    },
    // A call the binary does not issue is authority a compromised binary gets
    // for free; a missing one kills the task at the first motor command.
    ImageProfile {
        image: "REFLEX.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_SLEEP_UNTIL, SYS_INVOKE, SYS_CAP_INFO,
            SYS_IPC_CALL,
        ],
        audit: false,
        // Clock a sensor sample's age is judged on.
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::MOTOR, azos_devif::key::SENSOR],
    },
    // A ring entry is checked against its twin's row: without `SYS_IPC_CALL`
    // and `MEMOBJ_ACQUIRE` every submitted entry completes refused.
    ImageProfile {
        image: "COMPCLI.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_SLEEP_UNTIL, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_CAP_CLOSE,
            SYS_RING_SETUP, SYS_RING_ENTER,
            SYS_MO_CREATE, SYS_MO_MAP,
            // `linkkey` and `entropy`: without them the encrypted link cannot start.
            SYS_IPC_CALL,
            // Inference has no timeout, so a helper thread makes the call.
            SYS_THREAD_CREATE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_MO_UNMAP,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, DOMAIN_SOCKET, NODE_READ, NODE_SEND, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY, azos_devif::key::LINK_KEY, azos_devif::key::MOTOR, azos_devif::key::SENSOR,
                  azos_devif::key::AUTHORITY, azos_devif::key::BEHAVIOR, azos_devif::key::INFER, azos_devif::key::FRAME],
    },
    // Audit: refused capability calls must reach the gate. Raw `116` is
    // outside the row, goes through, and is recorded.
    ImageProfile {
        image: "CAPTEST.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_UNMAP, SYS_MO_CREATE,
            SYS_IPC_CALL,
            SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_SLEEP_UNTIL,
            SYS_MO_MAP, SYS_RING_SETUP, SYS_RING_ENTER,
            // Forged endpoint and a reply to no exchange, both expected refused.
            SYS_IPC_REPLY,
        ],
        audit: true,
        ops: inv_ops![MEMOBJ_ACQUIRE, LOG_CONSOLE_WRITE, DOMAIN_CREATE_ENDPOINT, PORT_POLL, DOMAIN_UPTIME, NODE_OPENAT, NODE_MKDIRAT, NODE_READ, NODE_WRITE, DOMAIN_MMIO_MAP, PORT_BIND, DEVICE_IRQ_ACK],
        ifaces: &[
            azos_devif::key::GPIO, azos_devif::key::I2C, azos_devif::key::PWM,
            azos_devif::key::MOTOR, azos_devif::key::SENSOR,
            // Only where the topology grants `block.part.1`.
            azos_devif::key::BLOCK,
            // Granted only on a robot image; `frame_reads` returns where it is not.
            azos_devif::key::FRAME,
        ],
    },
    ImageProfile {
        image: "LATBENCH.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_GETPID, SYS_INVOKE, SYS_CAP_INFO,
            SYS_IPC_CALL,
        ],
        audit: false,
        // `DOMAIN_UPTIME`: the clock on x86_64 (libsys `uptime`), where the
        // vDSO says the counter is not native.
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::MOTOR, azos_devif::key::SENSOR],
    },
    // Audit. Raw `999` is outside the row, goes through, and is recorded.
    // The widest row stays under `SYSCALL_FILTER_MAX`.
    ImageProfile {
        image: "ABITEST.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_GETPID, SYS_YIELD, SYS_INVOKE, SYS_SLEEP_UNTIL,
            SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_IPC_CALL,
            SYS_THREAD_CREATE, SYS_IPC_REPLY_DELEGATE, SYS_THREAD_EXIT, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_MO_MAP,
            SYS_RING_SETUP, SYS_RING_ENTER,
        ],
        audit: true,
        ops: inv_ops![MEMOBJ_ACQUIRE, LOG_CONSOLE_WRITE, DOMAIN_EXIT_STATS, DOMAIN_SUBREAPER, PORT_POLL, PORT_BIND, NODE_OPENAT, NODE_MKDIRAT, DOMAIN_SOCKET, NODE_READ, NODE_WRITE, NODE_SEND, DOMAIN_WAIT, DEVICE_IRQ_ACK, DOMAIN_CREATE_PORT],
        ifaces: &[azos_devif::key::ENTROPY, azos_devif::key::MOTOR],
    },
    // `SYS_FOREIGN_FORK` is raw asm (`spawn`, the register canary), after the
    // foreign entry that allows it is registered.
    ImageProfile {
        image: "IPCTEST.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_GETPID, SYS_SLEEP_UNTIL, SYS_INVOKE,
            // Server creates the endpoint before the fork, so the child inherits
            // a capability to an object its parent owns.
            SYS_IPC_CALL,
            SYS_IPC_REPLY, SYS_IPC_ACCEPT,
            SYS_IPC_REPLY_ACCEPT,
            SYS_PORT_WAIT,
            SYS_MO_CREATE, SYS_MO_MAP,
            SYS_MO_UNMAP,
            SYS_RING_SETUP, SYS_RING_ENTER, SYS_CAP_CLOSE,
            SYS_CAP_INFO,
            SYS_STOP,
            // v2 DUP shares a `Cap<Shm>` and keeps the sender's mapping; a MOVE
            // takes the mapping with it.
            SYS_IPC_CALL, SYS_IPC_ACCEPT, SYS_IPC_REPLY,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_FOREIGN_ENTRY, SYS_FOREIGN_FORK,
        ],
        audit: false,
        // `DOMAIN_CHILD_CAP` is `ADMIN`: it acts on another task.
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_CREATE_PORT, DOMAIN_CREATE_ENDPOINT, DOMAIN_UPTIME, DOMAIN_WAIT, PORT_POLL, PORT_BIND, MEMOBJ_ACQUIRE, DOMAIN_CHILD_CAP],
        ifaces: NO_IFACES,
    },

    ImageProfile {
        image: "MEMPRESS.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_SLEEP_UNTIL, SYS_INVOKE, SYS_CAP_INFO,
            SYS_IPC_CALL, SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
            SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_MEMINFO, DOMAIN_CREATE_PORT, PORT_BIND, PORT_POLL],
        ifaces: &[azos_devif::key::MEMCTL],
    },
    ImageProfile {
        image: "VSBENCH.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_GETPID, SYS_YIELD, SYS_INVOKE,
            SYS_IPC_CALL, SYS_CAP_INFO,
            SYS_MO_UNMAP,
            SYS_IPC_CALL,
            SYS_MO_CREATE, SYS_MO_MAP,
            // A ring entry is checked against its twin's row.
            SYS_RING_SETUP, SYS_RING_ENTER, SYS_CAP_CLOSE,
            SYS_SLEEP_UNTIL,
            SYS_SPAWN_EX,
            SYS_THREAD_CREATE, SYS_THREAD_EXIT, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_FOREIGN_ENTRY, SYS_FOREIGN_FORK,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_CREATE_PORT, DOMAIN_UPTIME, NODE_OPENAT, DOMAIN_SOCKET, NODE_READ, NODE_WRITE, NODE_SEND, DOMAIN_WAIT, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::SENSOR],
    },
    ImageProfile {
        image: "BUZZDRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_YIELD,
            SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY,
            SYS_IPC_CALL,
            SYS_THREAD_CREATE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME, DEVICE_IOPORT_ENABLE],
        ifaces: &[azos_devif::key::PWM],
    },
    // `az-modules`: also load INA219.AZ (verify, then map executable). Without
    // the feature the row lists none of that.
    ImageProfile {
        image: "INADRV.ELF",
        syscalls: if cfg!(feature = "az-modules") {
            sys_nrs![
                SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_YIELD,
                SYS_CAP_INFO,
                SYS_IPC_CALL, SYS_IPC_ACCEPT, SYS_IPC_REPLY,
                SYS_THREAD_CREATE, SYS_CAP_CLOSE,
                SYS_MO_MAP, SYS_MO_UNMAP,
            ]
        } else {
            sys_nrs![
                SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_YIELD,
                SYS_CAP_INFO,
                SYS_IPC_CALL, SYS_IPC_ACCEPT, SYS_IPC_REPLY,
                SYS_THREAD_CREATE, SYS_CAP_CLOSE,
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
    // `DOMAIN_UPTIME`: the clock where the kernel publishes no vDSO one.
    ImageProfile {
        image: "RNGDRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL,
            SYS_CAP_INFO,
            SYS_IPC_CALL,
            SYS_MO_CREATE, SYS_MO_MAP,
            SYS_PORT_WAIT,
            SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, MEMOBJ_ACQUIRE, DOMAIN_UPTIME, DOMAIN_MMIO_MAP, DEVICE_DMA_MAP, DOMAIN_CREATE_PORT, PORT_BIND, DEVICE_IRQ_ACK],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // No kernel device interface: the chip is read through its own registers.
    ImageProfile {
        image: "RTCDRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_YIELD,
            SYS_CAP_INFO, SYS_MO_MAP,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, MEMOBJ_ACQUIRE, DOMAIN_MMIO_MAP],
        ifaces: NO_IFACES,
    },
    // The controller is the kernel's: no device, endpoint, file, or spawn.
    ImageProfile {
        image: "HIDDRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_MO_MAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, MEMOBJ_ACQUIRE, DOMAIN_UPTIME],
        ifaces: &[],
    },
    // Holds no capability of its own; what a child may do is its own row.
    // `DOMAIN_SUP_GIVE_UP` releases the row's held endpoints.
    ImageProfile {
        image: "COMPMGR.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_MAP, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_SLEEP_UNTIL,
            SYS_SPAWN_EX, SYS_STOP, SYS_YIELD, SYS_PORT_WAIT,
        ],
        audit: false,
        ops: inv_ops![
            MEMOBJ_ACQUIRE, LOG_CONSOLE_WRITE, DOMAIN_UPTIME, DOMAIN_WAIT, DOMAIN_SUP_GIVE_UP, DOMAIN_CREATE_PORT,
            PORT_BIND
        ],
        ifaces: NO_IFACES,
    },
    // Does not list console `WAIT`: input is `TERMD.ELF`'s. What it runs is
    // authorised by the child's row. No Domain `READ`: the clock is the vDSO.
    ImageProfile {
        image: "SH.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_CAP_CLOSE,
            SYS_CAP_INFO,
            SYS_SPAWN_EX, SYS_STOP, SYS_IPC_CALL,
            // Pipe region, shared in the move list. It never sleeps on it.
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_SUBREAPER, NODE_OPENAT, NODE_SUBDIR, NODE_READ, NODE_WRITE, DOMAIN_WAIT, MEMOBJ_END_DROP],
        ifaces: NO_IFACES,
    },
    // The only profile that lists console `WAIT`. A job's terminal is a
    // badged derive, revoked wherever it sits when the job loses focus.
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
    // Lends what its row holds. The capability travels in the reply; no call
    // here creates authority. The view region is written by the kernel.
    ImageProfile {
        image: "NAMESD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_MAP, SYS_YIELD,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_CAP_INFO,
                    ],
        audit: false,
        ops: inv_ops![MEMOBJ_ACQUIRE, LOG_CONSOLE_WRITE, DOMAIN_UPTIME],
        ifaces: NO_IFACES,
    },
    // `DOMAIN_UPTIME` where ring 3 may not read the counter. `beep` sleeps on
    // the `done` queue's doorbell; `input`'s sleep reports a stop request.
    ImageProfile {
        image: "TOOLBOX.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_SLEEP_UNTIL,
            SYS_CAP_CLOSE, SYS_MO_CREATE, SYS_MO_MAP, SYS_IPC_CALL,
            // Badged copy of the audio endpoint: tells one stream from another.
            SYS_CAP_DERIVE,
            SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME, NODE_OPENAT, NODE_READ, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::NET, azos_devif::key::CLOCK, azos_devif::key::SOUND, azos_devif::key::VOLUME],
    },
    // Files and text only. No endpoint: the tools that look at the system
    // are `TOOLBOX.ELF`'s.
    ImageProfile {
        image: "COREUTIL.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_MO_CREATE, SYS_MO_MAP,
            SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, DOMAIN_UPTIME, NODE_OPENAT, NODE_READ, NODE_WRITE, MEMOBJ_ACQUIRE,
            NODE_STATAT, NODE_READDIR, NODE_STATFS, NODE_MKDIRAT, NODE_UNLINKAT, NODE_RENAMEAT,
        ],
        ifaces: NO_IFACES,
    },
    // Parses an untrusted image, so the row is small. A derived file right
    // is revoked when its slot is reused.
    ImageProfile {
        image: "EXT4D.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_REVOKE, SYS_YIELD,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL, SYS_MO_MAP, SYS_RING_SETUP, SYS_RING_ENTER,
            SYS_SLEEP_UNTIL,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, MEMOBJ_ACQUIRE, ENDPOINT_DERIVE, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::BLOCK],
    },
    // The only profile listing `power`. `SYS_SCHEDCTL` is the QoS hint form,
    // which needs no warrant, so the serve loop may share another wake-up.
    ImageProfile {
        image: "POWER.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_SLEEP_UNTIL, SYS_SCHEDCTL,
            // Stdout pipe: mapped, slept on, woken. Lock named by pid.
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::POWER, azos_devif::key::SENSOR],
    },
    // Each of the next four is the only profile listing its family's endpoint.
    ImageProfile {
        image: "FLIGHT.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::FLIGHT],
    },
    ImageProfile {
        image: "BEHAVIOR.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::BEHAVIOR],
    },
    ImageProfile {
        image: "CONFIG.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::CONFIG],
    },
    ImageProfile {
        image: "OTA.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::OTA],
    },
    // The only profile listing `LOG_TRACE_*`. Polled: the producer rings no
    // doorbell, so it sleeps between drains.
    ImageProfile {
        image: "TRACECTL.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_CAP_INFO,
            SYS_CAP_CLOSE,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, LOG_TRACE_INFO, LOG_TRACE_MAP, LOG_TRACE_SET_MASK, NODE_OPENAT, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: NO_IFACES,
    },
    // The kernel writes each record into the mapped region, so no request waits.
    ImageProfile {
        image: "DECISD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_MAP, SYS_CAP_INFO, SYS_YIELD,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY,
                    ],
        audit: false,
        ops: inv_ops![MEMOBJ_ACQUIRE, LOG_CONSOLE_WRITE],
        ifaces: NO_IFACES,
    },
    // A focus warrant is revoked, not left live, when it is replaced.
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
    // Sole holder of `Display`. A window's call right is revoked with the window.
    ImageProfile {
        image: "COMPSRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_REVOKE, SYS_YIELD,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL,
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_THREAD_CREATE, SYS_SLEEP_UNTIL,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, ENDPOINT_DERIVE, MEMOBJ_ACQUIRE, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::DISPLAY],
    },
    // Polled ring, mapped read-only. No endpoint.
    ImageProfile {
        image: "LOGD.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_SLEEP_UNTIL, SYS_MO_MAP],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, NODE_FSYNC, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: NO_IFACES,
    },
    // A `std` program: the row also lists what `stdrt` can reach whatever the
    // program does. Console input stays `TERMD.ELF`'s; there is no console read.
    ImageProfile {
        image: "WHY.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_GETPID, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // Read-only on purpose: `stdrt` can mutate, but that class is left out, so
    // a create, remove, or rename kills the task. The filter is a second layer
    // beside the read-only root. `FD.ELF` is the same row.
    ImageProfile {
        image: "RG.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_GETPID, SYS_SLEEP_UNTIL, SYS_YIELD,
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
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_GETPID, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // Keys and raw mode go through the badged terminal handed in as fd 0.
    ImageProfile {
        image: "KIBI.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_GETPID, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, NODE_MKDIRAT, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // Journal `fsync` is what makes a staged package and its record durable
    // together. `ota` is `status` only (READ); the switch is not this row's.
    // Network authority is the profile, not a topology row: `std::net` can
    // reach UDP and multicast, so those ops are listed too.
    ImageProfile {
        image: "PKGD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_YIELD,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL,
            SYS_CAP_CLOSE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_GETPID, SYS_SLEEP_UNTIL,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, NODE_OPENAT, DOMAIN_UPTIME, NODE_READDIR, NODE_UNLINKAT, NODE_READ, NODE_WRITE, NODE_FSYNC,
            MEMOBJ_ACQUIRE, DOMAIN_UPTIME,
            DOMAIN_SOCKET, DOMAIN_NET_GETIP, NODE_BIND, NODE_CONNECT,
            NODE_SEND, NODE_SENDTO, NODE_RECV, NODE_RECVFROM, NODE_MCAST_JOIN, NODE_MCAST_LEAVE,
        ],
        // One system power assertion per request served.
        ifaces: &[azos_devif::key::OTA, azos_devif::key::ENTROPY, azos_devif::key::POWER_ASSERT],
    },
    // Stat is a `Node` op, so the row lists no Domain `READ`.
    ImageProfile {
        image: "PKG.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_IPC_CALL,
            SYS_CAP_CLOSE, SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, MEMOBJ_ACQUIRE],
        ifaces: NO_IFACES,
    },
    // What it may lend is its row's `export`, plus the call right behind each.
    // A derived warrant carries the peer token's caveats.
    ImageProfile {
        image: "RPCSRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_YIELD, SYS_SLEEP_UNTIL,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL,
            SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_MO_CREATE, SYS_MO_MAP,
            SYS_THREAD_CREATE,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, 
            DOMAIN_SOCKET, DOMAIN_NET_GETIP, NODE_BIND, NODE_SENDTO, NODE_RECVFROM,
            MEMOBJ_ACQUIRE, ENDPOINT_DERIVE,
        ],
        // Ephemeral keys, and the board key the node's static key comes from.
        ifaces: &[azos_devif::key::ENTROPY, azos_devif::key::LINK_KEY],
    },
    // Passes nothing on: the warrant transport between nodes is `RPCSRV.ELF`'s.
    // Configuration is Kconfig, so no file is opened.
    ImageProfile {
        image: "ZENOHD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL,
            SYS_IPC_CALL, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_DERIVE,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_GETPID,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, DOMAIN_UPTIME, DOMAIN_PLEDGE,
            DOMAIN_SOCKET, NODE_CONNECT, NODE_SEND, NODE_RECV,
        ],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // Holds the right to move time and passes none of it on. The NIC queue's
    // rings are closed with the queue.
    ImageProfile {
        image: "PTPD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_CREATE, SYS_MO_MAP, SYS_SLEEP_UNTIL, SYS_FUTEX_WAIT,
            SYS_IPC_CALL, SYS_CAP_INFO, SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: inv_ops![MEMOBJ_ACQUIRE, 
            LOG_CONSOLE_WRITE, DOMAIN_UPTIME, DOMAIN_PLEDGE,
            DOMAIN_SOCKET, DOMAIN_NET_GETIP, NODE_BIND, NODE_MCAST_JOIN, NODE_SENDTO, NODE_RECVFROM,
            QUEUE_NICQ_ATTACH, QUEUE_NICQ_KICK, QUEUE_NICQ_DETACH,
        ],
        ifaces: &[azos_devif::key::CLOCK],
    },
    // The shared lock is a futex, so the row has no `SYS_YIELD` to spin on.
    // `SYS_SCHEDCTL` presents the row's `time` warrant.
    ImageProfile {
        image: "AUDIOD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL,
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
            SYS_THREAD_CREATE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_SCHEDCTL,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        // Not called: the warrant `SYS_SCHEDCTL` presents. An unlisted interface
        // grant is withheld.
        ifaces: &[azos_devif::key::SOUND, azos_devif::key::TIME],
    },
    // Holds the QUIC state so `RPCSRV.ELF` does not. `NODE_CONNECT` exists only
    // to learn the stack address. `std::net` can reach TCP and multicast.
    ImageProfile {
        image: "RPCQUIC.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_IPC_CALL,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_GETPID, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, NODE_READ, NODE_WRITE, DOMAIN_UPTIME,
            DOMAIN_SOCKET, DOMAIN_NET_GETIP, NODE_BIND, NODE_CONNECT,
            NODE_SEND, NODE_SENDTO, NODE_RECV, NODE_RECVFROM, NODE_MCAST_JOIN, NODE_MCAST_LEAVE,
        ],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // Each tool call is a one-use derive with the bridge's caveats, dropped
    // after. `linkkey` is the DICE root of the warrants it signs. Passes nothing on.
    ImageProfile {
        image: "MCPD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL,
            SYS_IPC_CALL, SYS_CAP_INFO, SYS_CAP_CLOSE,
            SYS_MO_MAP, SYS_MO_UNMAP, SYS_GETPID,
        ],
        audit: false,
        ops: inv_ops![MEMOBJ_ACQUIRE, 
            LOG_CONSOLE_WRITE, DOMAIN_UPTIME,
            DOMAIN_SOCKET, NODE_CONNECT, NODE_SEND, NODE_RECV,
            ENDPOINT_DERIVE,
        ],
        ifaces: &[azos_devif::key::ENTROPY, azos_devif::key::LINK_KEY],
    },
    // The images it may start are its row's launch grants. The pressure port
    // is drained, never destroyed, so the allocator can return quarantine
    // before a map. Key-exchange hashes travel in a one-page object.
    ImageProfile {
        image: "SSHD.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_SLEEP_UNTIL,
            SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_IPC_CALL,
            SYS_SPAWN_EX, SYS_STOP,
            SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID,
        ],
        audit: false,
        ops: inv_ops![MEMOBJ_ACQUIRE, 
            LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE,
            DOMAIN_SOCKET, NODE_BIND, NODE_LISTEN, NODE_ACCEPT, NODE_SEND, NODE_RECV,
            DOMAIN_WAIT, MEMOBJ_END_DROP,
            DOMAIN_CREATE_PORT, PORT_BIND, PORT_POLL,
        ],
        ifaces: &[azos_devif::key::ENTROPY, azos_devif::key::KEYS],
    },
    // A forced stop takes effect when the shell next runs, so the deadline is
    // `DOMAIN_UPTIME` where the time register is not readable. What the shell
    // may do is its own row.
    ImageProfile {
        image: "LOGIND.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_MAP, SYS_CAP_INFO, SYS_YIELD, SYS_SLEEP_UNTIL,
            SYS_IPC_ACCEPT, SYS_IPC_REPLY, SYS_IPC_CALL,
            SYS_SPAWN_EX, SYS_STOP, SYS_CAP_CLOSE,
        ],
        audit: false,
        ops: inv_ops![MEMOBJ_ACQUIRE, LOG_CONSOLE_WRITE, DOMAIN_WAIT, DOMAIN_UPTIME],
        ifaces: &[azos_devif::key::KEYS],
    },
    // Logd's shape over the security ring. The batch lock yields while held.
    ImageProfile {
        image: "AUDREF.ELF",
        syscalls: sys_nrs![SYS_EXIT, SYS_YIELD, SYS_INVOKE, SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_SLEEP_UNTIL, SYS_MO_MAP],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, NODE_WRITE, NODE_FSYNC, DOMAIN_UPTIME, MEMOBJ_ACQUIRE],
        ifaces: NO_IFACES,
    },
    // The console ring a tool holds is revoked before unmap, so the tool's
    // copy stops pinning the frames. A guest reaches the world only through
    // these handles. The accept thread does nothing but hand a call to the loop.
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
    // The only profile that lists the module pair (and `INADRV.ELF` when
    // `az-modules`). Those ops exist only with `lx-loader`; elsewhere the row
    // is never started. No actuator.
    ImageProfile {
        image: "LXSRV.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_SLEEP_UNTIL, SYS_MO_MAP, SYS_MO_UNMAP,
            SYS_IPC_CALL,
            SYS_CAP_CLOSE,
            // The loaded-module table's lock yields when contended.
            SYS_YIELD,
        ],
        audit: false,
        ops: inv_ops![LOG_CONSOLE_WRITE, NODE_OPENAT, NODE_READ, DOMAIN_UPTIME, DOMAIN_MODULE_VERIFY],
        ifaces: &[azos_devif::key::ENTROPY],
    },
    // Seccomp runs after translation, so the row lists the native calls the
    // Linux numbers reach.
    ImageProfile {
        image: "LXHELLO.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL,
            SYS_CAP_CLOSE,
            SYS_FOREIGN_FORK,
            SYS_STOP,
            // `clone` also reaches thread create; this image itself only forks.
            SYS_THREAD_CREATE,
            SYS_THREAD_EXIT, SYS_SPAWN_EX,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            // The ring-3 runtime's own calls (`RUNTIME_NATIVE`).
            SYS_FOREIGN_ENTRY, SYS_FOREIGN_RESUME, SYS_GETPID, SYS_CAP_INFO,
        ],
        audit: false,
        ops: LINUX_RT_OPS,
        ifaces: NO_IFACES,
    },
    // The port layer's whole reach: it tests `std` from inside.
    ImageProfile {
        image: "SDKTEST.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_CAP_INFO, SYS_YIELD, SYS_IPC_CALL,
            SYS_CAP_CLOSE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_GETPID, SYS_SLEEP_UNTIL,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
        ],
        audit: false,
        ops: inv_ops![
            LOG_CONSOLE_WRITE, NODE_READ, NODE_WRITE, DOMAIN_UPTIME, NODE_OPENAT, NODE_MKDIRAT,
            DOMAIN_SOCKET, DOMAIN_NET_GETIP, NODE_BIND, NODE_CONNECT,
            NODE_SEND, NODE_SENDTO, NODE_RECV, NODE_RECVFROM, NODE_MCAST_JOIN, NODE_MCAST_LEAVE,
        ],
        ifaces: &[azos_devif::key::ENTROPY],
    },
];

// Generated digest table, one per ISA. A merged table would match by digest
// too, but a split table keeps `IMAGE_ELFS` from gaining a row the disk-image
// recipe does not copy. Board builds (`board-image`) bind the fleet ML
// service's digest. The feature predicates sit in bare-metal modules: host
// crates that `#[path]`-pull this file declare none of them.
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
mod riscv64_image_table {
    #[cfg(not(feature = "board-image"))]
    include!(concat!(env!("AZOS_OUT"), "/build/image_hashes.rs")); // missing? run `make $AZOS_OUT/build/image_hashes.rs` in the repo root
    #[cfg(feature = "board-image")]
    include!(concat!(env!("AZOS_OUT"), "/build/board/image_hashes.rs")); // missing? run `make $AZOS_OUT/build/board/image_hashes.rs TOPOLOGY_PUBKEY_PATH=<fleet key>`
}
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
use riscv64_image_table::IMAGE_SHA256;
#[cfg(not(all(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64"), target_os = "none")))]
include!(concat!(env!("AZOS_OUT"), "/build/image_hashes.rs")); // host builds: the riscv64 (QEMU) table
// Host builds use the riscv64 table, not an empty one: host exec tests load
// real RISC-V `uhello.elf` and expect its digest. An aarch64 image is linked
// for one granule; the kernel binds that granule's table, so a mismatched
// page size is refused by digest rather than loaded off its pages.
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
use aarch64_image_table::IMAGE_SHA256;

// x86_64 binds its own digests. One 4 KiB page size, so one table.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod x86_64_image_table {
    include!(concat!(env!("AZOS_OUT"), "/build/image_hashes_x86_64.rs")); // missing? run `make $AZOS_OUT/build/image_hashes_x86_64.rs`
}
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use x86_64_image_table::IMAGE_SHA256;

// Third-party digests, empty unless `make busybox` ran. Still bound by digest.
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
mod riscv64_thirdparty_table {
    include!(concat!(env!("AZOS_OUT"), "/build/thirdparty_hashes.rs")); // missing? run `make $AZOS_OUT/build/image_hashes.rs`
}
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
use riscv64_thirdparty_table::THIRDPARTY_SHA256;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod aarch64_thirdparty_table {
    // Third-party builds are 4 KiB only.
    #[cfg(not(any(feature = "page-16k", feature = "page-64k")))]
    include!(concat!(env!("AZOS_OUT"), "/build/thirdparty_hashes_aarch64.rs")); // missing? run `make $AZOS_OUT/build/image_hashes_aarch64.rs`
    #[cfg(any(feature = "page-16k", feature = "page-64k"))]
    pub const THIRDPARTY_SHA256: &[(&str, [u8; 32])] = &[];
}
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use aarch64_thirdparty_table::THIRDPARTY_SHA256;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod x86_64_thirdparty_table {
    include!(concat!(env!("AZOS_OUT"), "/build/thirdparty_hashes_x86_64.rs")); // missing? run `make $AZOS_OUT/build/image_hashes_x86_64.rs`
}
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use x86_64_thirdparty_table::THIRDPARTY_SHA256;
#[cfg(not(all(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64"), target_os = "none")))]
const THIRDPARTY_SHA256: &[(&str, [u8; 32])] = &[];

/// Third-party rows. Native numbers after translation, as a Linux image.
/// An empty digest table binds nothing.
pub const THIRDPARTY_PROFILES: &[ImageProfile] = &[
    // ash, applets in a forked child, and `execve` of itself.
    ImageProfile {
        image: "BUSYBOX.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_SLEEP_UNTIL, SYS_YIELD,
            SYS_CAP_CLOSE,
            SYS_FOREIGN_FORK,
            SYS_STOP,
            // musl sets TLS with `arch_prctl`, answered by a thread started
            // with the base.
            SYS_THREAD_CREATE,
            SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_FOREIGN_ENTRY, SYS_FOREIGN_RESUME, SYS_GETPID, SYS_CAP_INFO,
        ],
        audit: false,
        ops: LINUX_RT_OPS,
        ifaces: NO_IFACES,
    },
    // pthreads via the personality: `clone`, `futex`, stacks. Built only
    // beside the third-party images (external toolchain).
    ImageProfile {
        image: "LXTHR.ELF",
        syscalls: sys_nrs![
            SYS_EXIT, SYS_INVOKE, SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP, SYS_YIELD,
            SYS_CAP_CLOSE,
            SYS_THREAD_CREATE, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
            SYS_SLEEP_UNTIL,
            SYS_FOREIGN_FORK,
            SYS_FOREIGN_ENTRY, SYS_FOREIGN_RESUME, SYS_GETPID, SYS_CAP_INFO,
        ],
        audit: false,
        ops: LINUX_RT_OPS,
        ifaces: NO_IFACES,
    },
];

// The SHA-256 of `crates/core/crypto`, the one implementation the kernel links.
use azos_crypto::sha256;

/// The filter a row describes. Each number once: `allow` appends without
/// looking and drops past `SYSCALL_FILTER_MAX` in silence.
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

/// Does the profile list `SYS_FOREIGN_FORK`, the call that copies the
/// caller's address space? Linux `clone` reaches it.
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

/// May the image run `mem = "locked"`? A locked task must not fault, and a
/// fork puts every page under copy-on-write. Audit mode lets an unlisted
/// call through, so it cannot promise the absence of either.
pub fn locked_compatible(p: &ImageProfile) -> bool {
    !p.audit && !lists_fork(p)
}

/// Can this image fork? Audit mode lets the unlisted call through. Memory
/// admission then counts the row twice (one COW copy per instance).
pub fn profile_can_fork(p: &ImageProfile) -> bool {
    p.audit || lists_fork(p)
}

/// The image profile named `image` (the name the build copied the bytes
/// under), if the build ships one.
pub fn profile_named(image: &[u8]) -> Option<&'static ImageProfile> {
    IMAGE_PROFILES.iter().chain(THIRDPARTY_PROFILES).find(|p| p.image.as_bytes() == image)
}

/// Incremental SHA-256 over an image read in pieces. `finalize` equals
/// [`image_digest`] over the same bytes.
// Host crates that `#[path]`-pull this file never stream an image.
#[allow(unused_imports)]
pub use azos_crypto::sha256::Sha256 as ImageHasher;

/// SHA-256 of the bytes about to be handed to `exec_user`. Once per exec,
/// never on the syscall path.
pub fn image_digest(elf: &[u8]) -> [u8; 32] {
    sha256::sha256(elf)
}

/// Profile for `digest`, or `None`. Matched by digest, then by the name the
/// build copied those bytes under. The name a file is opened under plays no
/// part. One changed byte is refused (`SAFETY_EXEC_REFUSED`).
pub fn image_for_digest(digest: &[u8; 32]) -> Option<&'static ImageProfile> {
    if let Some((name, _)) = IMAGE_SHA256.iter().find(|(_, d)| d == digest) {
        return IMAGE_PROFILES.iter().find(|p| p.image == *name);
    }
    if let Some((name, _)) = THIRDPARTY_SHA256.iter().find(|(_, d)| d == digest) {
        return THIRDPARTY_PROFILES.iter().find(|p| p.image == *name);
    }
    package_image(digest)
}

// A package image is not in the build's tables. Boot apply verifies it, then
// [`register_package_images`] binds each digest to the image's own row. A
// program swapped into `APPS/` after that has a digest nobody registered.
//
// A package states no syscall list. Every package image gets the same native
// service profile: no spawn, stop, schedctl, or `SYS_FOREIGN_*`. `ifaces`
// come only from the image's own row. A shipped digest wins, so a package
// cannot take a shipped image's place.

/// The native calls of a package image.
const PACKAGE_SYSCALLS: &[u16] = sys_nrs![
    SYS_EXIT, SYS_GETPID, SYS_YIELD, SYS_SLEEP_UNTIL, SYS_INVOKE,
    SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP,
    SYS_IPC_CALL, SYS_IPC_REPLY, SYS_IPC_ACCEPT, SYS_IPC_REPLY_ACCEPT,
    SYS_IPC_CALL, SYS_IPC_ACCEPT, SYS_IPC_REPLY,
    SYS_RING_SETUP, SYS_RING_ENTER, SYS_PORT_WAIT,
    SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
    SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_DERIVE, SYS_CAP_REVOKE,
];

/// `SYS_INVOKE` ops every package image gets.
const PACKAGE_OPS: &[u16] = inv_ops![
    LOG_CONSOLE_WRITE, PORT_POLL, MEMOBJ_ACQUIRE, DOMAIN_UPTIME,
    DOMAIN_CREATE_PORT, DOMAIN_CREATE_ENDPOINT, NODE_READ, NODE_WRITE,
];

/// Profile for package image `image`, whose row grants `ifaces`.
pub fn package_profile(image: &'static str, ifaces: &'static [u16]) -> ImageProfile {
    ImageProfile { image, syscalls: PACKAGE_SYSCALLS, audit: false, ifaces, ops: PACKAGE_OPS }
}

/// One image an applied package carries.
#[derive(Clone, Copy)]
pub struct PackageImage {
    /// The SHA-256 of the program, as the package's signed metadata states it.
    pub digest: [u8; 32],
    /// Package id (`azos_pkg::Package::id`): what a launch grant names.
    pub package: [u8; 32],
    /// Below its security floor with `PKG_SEC_FLOOR_ENFORCE`: exec refuses it.
    pub below_floor: bool,
    /// The row it runs under.
    pub profile: ImageProfile,
}

/// Leaked slice, published once.
static PACKAGE_IMAGES: core::sync::atomic::AtomicPtr<PackageImage> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
static PACKAGE_IMAGES_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static PACKAGE_IMAGES_SET: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Bind admitted package images. Once per boot, before anything starts.
/// `false` when a table was registered already.
pub fn register_package_images(images: &'static [PackageImage]) -> bool {
    use core::sync::atomic::Ordering;
    if PACKAGE_IMAGES_SET.swap(true, Ordering::AcqRel) {
        return false;
    }
    PACKAGE_IMAGES.store(images.as_ptr().cast_mut(), Ordering::Release);
    PACKAGE_IMAGES_LEN.store(images.len(), Ordering::Release);
    true
}

fn package_entry(digest: &[u8; 32]) -> Option<&'static PackageImage> {
    use core::sync::atomic::Ordering;
    let len = PACKAGE_IMAGES_LEN.load(Ordering::Acquire);
    if len == 0 {
        return None;
    }
    // SAFETY: `len != 0` was stored after the pointer, from a `'static` slice
    // of that length that is never written again.
    let all = unsafe { core::slice::from_raw_parts(PACKAGE_IMAGES.load(Ordering::Acquire), len) };
    all.iter().find(|p| p.digest == *digest)
}

fn package_image(digest: &[u8; 32]) -> Option<&'static ImageProfile> {
    package_entry(digest).map(|p| &p.profile)
}

/// Package id for `digest`. `None` for a shipped program or an unknown one.
pub fn package_of_digest(digest: &[u8; 32]) -> Option<[u8; 32]> {
    if IMAGE_SHA256.iter().chain(THIRDPARTY_SHA256.iter()).any(|(_, d)| d == digest) {
        return None;
    }
    package_entry(digest).map(|p| p.package)
}

/// Is `digest` an applied package image below its security floor?
pub fn package_below_floor(digest: &[u8; 32]) -> bool {
    package_of_digest(digest).is_some() && package_entry(digest).is_some_and(|p| p.below_floor)
}

/// SHA-256 of the shipped image copied under `name`, ASCII case aside.
/// `None` if neither table holds it. Key of the symbol file in a crash dump.
pub fn digest_named(name: &[u8]) -> Option<[u8; 32]> {
    IMAGE_SHA256
        .iter()
        .chain(THIRDPARTY_SHA256.iter())
        .find(|(n, _)| n.as_bytes().eq_ignore_ascii_case(name))
        .map(|(_, d)| *d)
}

/// Install `p` on the current task, after `exec_user` and before
/// `sret_to_user`. After, because a failed exec leaves the loader running and
/// a filter for an image that never ran would stay. Returns
/// [`SECCOMP_E_ALREADY`] if one is already in force. Linux `execve` installs
/// the new image's filter itself, which may be wider when the caller holds
/// a launch grant.
pub fn install_image_profile(p: &ImageProfile) -> i64 {
    if crate::scheduler::current_syscall_filter().enabled {
        return SECCOMP_E_ALREADY;
    }
    crate::scheduler::set_current_syscall_filter(image_filter(p));
    0
}
