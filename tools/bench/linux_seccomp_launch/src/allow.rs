// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Syscalls the Linux+seccomp column of vsbench may issue.
//!
//! `bpf.rs` generates the filter from this list, and `host-tests` fails if
//! it drifts from what `userspace/bench/vsbench` issues when built with
//! `--features linux`.
//!
//! Numbers are the RISC-V generic ABI (`asm-generic/unistd.h`), the same ones
//! `userspace/bench/vsbench/src/abi_linux.rs` spells out. Names are that
//! file's constant names, so the host test can match entry by entry. Each
//! entry also carries the x86-64 number (`syscall_64.tbl`), the second
//! argument of `nr(generic, x86_64)`, so the list stays exact for every ISA
//! the Linux build targets. BPF uses the generic number.
//!
//! With `--features linux`, `main.rs` compiles `bench_core.rs` (no `ecall`,
//! only `rdtime`) and `abi_linux.rs`, whose seven `syscallN` helpers are the
//! only `ecall` sites. Every helper call names a `SYS_*` constant, and the
//! constants below are those names. The Linux build also links `azos_libsys`
//! for its ring core (`SpscRing` and friends) and calls none of its wrappers.
//! In the built ELF each `ecall` is preceded in its block by `li a7,<n>`,
//! and `<n>` is one of the vsbench numbers here, never an `azos_libsys` number.
//!
//! The vDSO clock, CPU and random functions can enter the kernel. Their
//! syscalls are listed here.
//!
//! No libc, no allocator, a naked `_start`, a `loop {}` panic handler, and
//! `exit` (93) at the end. Nothing runs before or after `main` that issues a
//! syscall. No signal handler is installed, so there is no `rt_sigreturn`
//! (139) and no `restart_syscall` (128). The calls that do block (`futex`
//! wait, `clock_nanosleep`, `io_uring_enter` waiting for completions) are
//! restarted that way only after a signal handler or a stop, and there is
//! neither. The process exits with `exit`, not `exit_group` (94).
//!
//! An SQE's `IORING_OP_READ` / `WRITE` / `TIMEOUT` is executed by the ring,
//! not issued as a syscall. Seccomp filters `io_uring_setup` /
//! `io_uring_enter` and nothing the ring then does. The `ioring-*` lanes are
//! not filtered per operation.
//!
//! The launcher's own call after install is `execve`. The filter is already
//! in place, so `execve` has to pass. vsbench issues `execve` too
//! (`spawn+wait` starts itself with `--exit`), so the entry is listed as
//! vsbench's and is still reachable after launch.

/// Who issues the call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum By {
    /// `userspace/bench/vsbench` built with `--features linux`.
    Vsbench,
    /// Launcher call after the filter is installed, for something vsbench
    /// does not issue. None today: `execve` is vsbench's too.
    #[allow(dead_code, reason = "The launcher reserves this owner tag for future calls and cfg(test) checks that none use it")]
    Launcher,
}

#[derive(Clone, Copy, Debug)]
pub struct Syscall {
    /// Generic number (`asm-generic/unistd.h`): riscv64, aarch64, and the
    /// value BPF compares.
    pub nr: u32,
    /// x86-64 number (`syscall_64.tbl`). vsbench's x86_64 Linux build issues
    /// it via `nr(generic, x86_64)` in `abi_linux.rs`. `host-tests` checks
    /// that source. The launcher filters riscv64 only.
    pub x86_64: u32,
    pub name: &'static str,
    pub by: By,
}

const fn v(nr: u32, x86_64: u32, name: &'static str) -> Syscall {
    Syscall { nr, x86_64, name, by: By::Vsbench }
}

/// Ascending by number. BPF compares in this order, the same linear scan as
/// `SyscallFilter::is_allowed` (`crates/core/sched/src/filter.rs`).
pub const ALLOWED: [Syscall; 45] = [
    // `ipc-roundtrip-port`'s Linux twin: an epoll set on the request pipe.
    v(20, 291, "SYS_EPOLL_CREATE1"),
    v(21, 233, "SYS_EPOLL_CTL"),
    v(22, 281, "SYS_EPOLL_PWAIT"),
    v(23, 32, "SYS_DUP"),
    // `cap-lookup`'s Linux twin, `fcntl(fd, F_GETFD)`.
    v(25, 72, "SYS_FCNTL"),
    v(29, 16, "SYS_IOCTL"),
    // `disk` lanes: mount the vfat disk at /mnt, then fsync.
    v(34, 258, "SYS_MKDIRAT"),
    v(40, 165, "SYS_MOUNT"),
    v(56, 257, "SYS_OPENAT"),
    v(57, 3, "SYS_CLOSE"),
    v(59, 293, "SYS_PIPE2"),
    v(63, 0, "SYS_READ"),
    v(64, 1, "SYS_WRITE"),
    // `file-read-1m`: from the start of the file, the descriptor kept open.
    v(67, 17, "SYS_PREAD64"),
    // uaccess lanes (`stat`: the kernel copies the path string in).
    v(79, 262, "SYS_NEWFSTATAT"),
    v(82, 74, "SYS_FSYNC"),
    // `periodic-1khz`'s Linux twin: a timerfd the kernel re-arms.
    v(85, 283, "SYS_TIMERFD_CREATE"),
    v(86, 286, "SYS_TIMERFD_SETTIME"),
    v(93, 60, "SYS_EXIT"),
    v(98, 202, "SYS_FUTEX"),
    v(113, 228, "SYS_CLOCK_GETTIME"),
    v(115, 230, "SYS_CLOCK_NANOSLEEP"),
    v(124, 24, "SYS_SCHED_YIELD"),
    v(165, 98, "SYS_GETRUSAGE"),
    v(167, 157, "SYS_PRCTL"),
    v(168, 309, "SYS_GETCPU"),
    v(172, 39, "SYS_GETPID"),
    v(198, 41, "SYS_SOCKET"),
    v(200, 49, "SYS_BIND"),
    v(203, 42, "SYS_CONNECT"),
    v(206, 44, "SYS_SENDTO"),
    v(207, 45, "SYS_RECVFROM"),
    // `nic-egress`: SO_BROADCAST / SO_BINDTODEVICE.
    v(208, 54, "SYS_SETSOCKOPT"),
    // `nicq-*`: the AF_XDP rings' offsets, and the program that fills them.
    v(209, 55, "SYS_GETSOCKOPT"),
    v(214, 12, "SYS_BRK"),
    v(215, 11, "SYS_MUNMAP"),
    v(220, 56, "SYS_CLONE"),
    // Launcher's one call after install, and vsbench's too
    // (`spawn+wait`: `posix_spawn` of itself).
    v(221, 59, "SYS_EXECVE"),
    v(222, 9, "SYS_MMAP"),
    v(260, 61, "SYS_WAIT4"),
    // `ipc-call-v2-dl`'s Linux pair: the pinger enters `SCHED_DEADLINE`.
    v(274, 314, "SYS_SCHED_SETATTR"),
    v(278, 318, "SYS_GETRANDOM"),
    v(280, 321, "SYS_BPF"),
    v(425, 425, "SYS_IO_URING_SETUP"),
    v(426, 426, "SYS_IO_URING_ENTER"),
];

/// vDSO functions vsbench calls and their asm-generic fallback numbers.
pub const VDSO_FALLBACKS: [(&str, u32); 5] = [
    ("__kernel_clock_gettime", 113),
    ("__kernel_getrandom", 278),
    ("__vdso_clock_gettime", 113),
    ("__vdso_getcpu", 168),
    ("__vdso_getrandom", 278),
];
