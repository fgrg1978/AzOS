// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Linux backend: raw `ecall` / `svc 0` / `syscall`, no libc, so the comparison is kernel against kernel.
//! Numbers go through `nr` (`asm-generic/unistd.h` on riscv64 and aarch64, `syscall_64.tbl` on x86_64). A wrong number still builds and measures a different syscall.

// x86_64 `syscall`: number in rax, args in rdi rsi rdx r10 r8 r9, rcx and r11 clobbered. `clone`'s last two arguments are swapped (`syscall7`).
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("vsbench: riscv64, aarch64 and x86_64 only");

/// A Linux syscall number: generic `asm-generic/unistd.h` (riscv64, aarch64) or x86-64's own (`syscall_64.tbl`, Linux 6.12).
const fn nr(generic: usize, x86_64: usize) -> usize {
    if cfg!(target_arch = "x86_64") { x86_64 } else { generic }
}

use super::bench_core::{
    Abi, Ipc, Mem, Net, Proc, Role, Shell, Vdso, Random, IPC_SENTINEL, NET_PAYLOAD, NET_POLL_BUDGET,
    SPAWN_NAP_NS,
};
use crate::fail_line;

pub const SYS_WRITE: usize = nr(64, 1);
pub const SYS_EXIT: usize = nr(93, 60);
pub const SYS_GETPID: usize = nr(172, 39);
pub const SYS_SCHED_YIELD: usize = nr(124, 24);
/// `getrusage` (RISC-V generic ABI), not `/proc/self/status`: one syscall and a binary struct, the same shape as AzOS `SYS_TASKINFO`.
pub const SYS_GETRUSAGE: usize = nr(165, 98);

/// `RUSAGE_SELF`.
const RUSAGE_SELF: usize = 0;
/// `ru_nvcsw` / `ru_nivcsw` on LP64: two `timeval`s (16 B each) then the 13th and 14th `long`.
const RUSAGE_NVCSW_OFF:  usize = 2 * 16 + 12 * 8;
const RUSAGE_NIVCSW_OFF: usize = 2 * 16 + 13 * 8;
/// `sizeof(struct rusage)` on LP64.
const RUSAGE_BYTES: usize = 2 * 16 + 14 * 8;

/// Appends one `in(reg) arg` operand per argument, in ABI order, then emits the trap.
macro_rules! syscall_regs {
    ($insn:literal; [$($ops:tt)*]; [$r:tt $($rr:tt)*]; [$a:ident $($aa:ident)*]) => {
        syscall_regs!($insn; [$($ops)* in($r) $a,]; [$($rr)*]; [$($aa)*])
    };
    ($insn:literal; [$($ops:tt)*]; [$($rr:tt)*]; []) => {
        core::arch::asm!($insn, $($ops)* options(nostack))
    };
}

#[cfg(target_arch = "riscv64")]
macro_rules! syscall_asm {
    ($nr:ident, $ret:ident;) => {
        core::arch::asm!("ecall", in("a7") $nr, lateout("a0") $ret, options(nostack))
    };
    ($nr:ident, $ret:ident; $a0:ident $($a:ident)*) => {
        syscall_regs!("ecall"; [in("a7") $nr, inlateout("a0") $a0 => $ret,]; ["a1" "a2" "a3" "a4" "a5"]; [$($a)*])
    };
}
#[cfg(target_arch = "aarch64")]
macro_rules! syscall_asm {
    ($nr:ident, $ret:ident;) => {
        core::arch::asm!("svc 0", in("x8") $nr, lateout("x0") $ret, options(nostack))
    };
    ($nr:ident, $ret:ident; $a0:ident $($a:ident)*) => {
        syscall_regs!("svc 0"; [in("x8") $nr, inlateout("x0") $a0 => $ret,]; ["x1" "x2" "x3" "x4" "x5"]; [$($a)*])
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! syscall_asm {
    ($nr:ident, $ret:ident; $($a:ident)*) => {
        syscall_regs!(
            "syscall";
            [inlateout("rax") $nr => $ret, lateout("rcx") _, lateout("r11") _,];
            ["rdi" "rsi" "rdx" "r10" "r8" "r9"];
            [$($a)*]
        )
    };
}

macro_rules! syscall_fn {
    ($name:ident $(, $a:ident)*) => {
        #[inline(always)]
        unsafe fn $name(nr: usize $(, $a: usize)*) -> isize {
            let ret: isize;
            unsafe { syscall_asm!(nr, ret; $($a)*) };
            ret
        }
    };
}

syscall_fn!(syscall0);
syscall_fn!(syscall1, a0);
syscall_fn!(syscall2, a0, a1);
syscall_fn!(syscall3, a0, a1, a2);
syscall_fn!(syscall4, a0, a1, a2, a3);
syscall_fn!(syscall5, a0, a1, a2, a3, a4);
syscall_fn!(syscall6, a0, a1, a2, a3, a4, a5);

pub struct LinuxAbi;

const FUTEX_WAIT_PRIVATE: usize = 128;
const FUTEX_WAKE_PRIVATE: usize = 129;
/// `CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID`: musl `pthread_create` without `CLONE_SETTLS`/`CLONE_DETACHED` (no TLS).
const THREAD_FLAGS: usize = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000 | 0x100000 | 0x200000;

impl super::bench_core::Threads for LinuxAbi {
    const AGAIN: i64 = -11;
    fn thread_spawn(entry: extern "C" fn() -> !, stack_top: usize, ctid: &'static core::sync::atomic::AtomicU32) -> i64 {
        // `clone(flags, stack, ptid, tls, ctid)`: parent TID store and child clear both name `ctid`. Child resumes with a0 == 0 and jumps to `entry`.
        ctid.store(u32::MAX, core::sync::atomic::Ordering::Release);
        let p = ctid.as_ptr() as usize;
        let ret = unsafe { syscall7(SYS_CLONE, THREAD_FLAGS, stack_top, p, 0, p, entry as usize) };
        ret as i64
    }
    fn thread_exit() -> ! {
        loop { unsafe { syscall1(SYS_EXIT, 0); } }
    }
    fn futex_wait(w: &core::sync::atomic::AtomicU32, val: u32) -> i64 {
        unsafe { syscall4(SYS_FUTEX, w.as_ptr() as usize, FUTEX_WAIT_PRIVATE, val as usize, 0) as i64 }
    }
    fn futex_wake(w: &core::sync::atomic::AtomicU32, n: u32) -> i64 {
        unsafe { syscall3(SYS_FUTEX, w.as_ptr() as usize, FUTEX_WAKE_PRIVATE, n as usize) as i64 }
    }
    fn join_wait(w: &core::sync::atomic::AtomicU32, val: u32) -> i64 {
        // `FUTEX_WAIT` (0), shared: `CLONE_CHILD_CLEARTID`'s wake is shared.
        unsafe { syscall4(SYS_FUTEX, w.as_ptr() as usize, 0, val as usize, 0) as i64 }
    }
    fn thread_yield() { unsafe { core::hint::black_box(syscall0(SYS_SCHED_YIELD)); } }
}

impl super::bench_core::Sched for LinuxAbi {
    fn now_ns() -> u64 {
        let a = LinuxAbi;
        if super::bench_core::Vdso::vdso_ready(&a) {
            super::bench_core::Vdso::clock_vdso(&a)
        } else {
            super::bench_core::Vdso::clock_syscall(&a)
        }
    }
    fn sleep_until_ns(deadline_ns: u64) { sleep_until_abs_ns(deadline_ns) }
    fn declare_rt(prio: u32) -> Result<(), i64> { set_fifo(prio) }
    fn fd_read(fd: u64, buf: &mut [u8]) -> isize { super::bench_core::Shell::fd_read(&LinuxAbi, fd, buf) }
    fn fd_write(fd: u64, buf: &[u8]) -> isize { super::bench_core::Shell::fd_write(&LinuxAbi, fd, buf) }
    fn fd_close(fd: u64) { super::bench_core::Shell::fd_close(&LinuxAbi, fd) }
}

/// `FUTEX_WAIT` / `FUTEX_WAKE` without `FUTEX_PRIVATE_FLAG`: shared key, the scale lanes' words on a `MAP_SHARED` page.
const FUTEX_WAIT_SHARED: usize = 0;
const FUTEX_WAKE_SHARED: usize = 1;

impl super::bench_core::Scale for LinuxAbi {
    fn shared_page() -> Result<usize, i64> {
        let va = unsafe {
            syscall6(SYS_MMAP, 0, super::bench_core::PAGE as usize, PROT_READ_WRITE, MAP_SHARED_ANONYMOUS, usize::MAX, 0)
        };
        if va < 0 { return Err(va as i64); }
        // SAFETY: first word of the page just mapped read-write. The store gives it its shmem page, as AzOS's region has its frame from creation.
        unsafe { core::ptr::write_volatile(va as *mut u32, 0) };
        Ok(va as usize)
    }
    fn shared_wake(w: &core::sync::atomic::AtomicU32, n: u32) -> i64 {
        unsafe { syscall3(SYS_FUTEX, w.as_ptr() as usize, FUTEX_WAKE_SHARED, n as usize) as i64 }
    }
    fn shared_wait(w: &core::sync::atomic::AtomicU32, val: u32) -> i64 {
        unsafe { syscall4(SYS_FUTEX, w.as_ptr() as usize, FUTEX_WAIT_SHARED, val as usize, 0) as i64 }
    }
    fn map_cycle() -> i64 {
        let va = unsafe {
            syscall6(SYS_MMAP, 0, super::bench_core::PAGE as usize, PROT_READ_WRITE, MAP_SHARED_ANONYMOUS, usize::MAX, 0)
        };
        if va < 0 { return va as i64; }
        // SAFETY: as in `shared_page`.
        unsafe { core::ptr::write_volatile(va as *mut u32, 1) };
        let r = unsafe { syscall2(SYS_MUNMAP, va as usize, super::bench_core::PAGE as usize) };
        if r < 0 { r as i64 } else { 0 }
    }
    fn cpu_now() -> Option<u64> { LinuxAbi.current_cpu() }
    fn floor_call() { LinuxAbi.null_syscall() }
}

/// `fcntl`. `F_GETFD` is 1.
pub const SYS_FCNTL: usize = nr(25, 72);
const F_GETFD: usize = 1;

impl super::bench_core::Handles for LinuxAbi {
    /// A held read-only descriptor on `/init` (`Shell::file_hold`'s file).
    fn handle_setup(&self) -> Result<u64, i64> {
        let fd = open_ro(b"/init\0");
        if fd < 0 { Err(fd as i64) } else { Ok(fd as u64) }
    }
    #[inline(always)]
    fn handle_lookup(&self, fd: u64) -> i64 {
        unsafe { syscall3(SYS_FCNTL, fd as usize, F_GETFD, 0) as i64 }
    }
    fn handle_release(&self, fd: u64) {
        unsafe { syscall1(SYS_CLOSE, fd as usize) };
    }
}

impl Abi for LinuxAbi {
    #[inline(always)]
    fn ctx_switches(&self) -> Option<(u64, u64)> {
        let mut ru = [0u8; RUSAGE_BYTES];
        let rc = unsafe {
            syscall2(SYS_GETRUSAGE, RUSAGE_SELF, ru.as_mut_ptr() as usize)
        };
        if rc < 0 { return None; }
        let g = |off: usize| u64::from_le_bytes(ru[off..off + 8].try_into().unwrap());
        Some((g(RUSAGE_NVCSW_OFF), g(RUSAGE_NIVCSW_OFF)))
    }

    fn current_cpu(&self) -> Option<u64> {
        let (mut cpu, mut node) = (0u32, 0u32);
        let rc = unsafe {
            syscall3(SYS_GETCPU, &mut cpu as *mut u32 as usize,
                     &mut node as *mut u32 as usize, 0)
        };
        if rc < 0 { return None; }
        Some(cpu as u64)
    }

    fn null_syscall(&self) {
        unsafe { core::hint::black_box(syscall0(SYS_GETPID)); }
    }

    #[inline(always)]
    fn yield_now(&self) {
        unsafe { core::hint::black_box(syscall0(SYS_SCHED_YIELD)); }
    }

    fn write(&self, bytes: &[u8]) {
        // fd 2 (stderr) is unbuffered on both sides, so a flush cannot swallow the report at exit.
        unsafe { syscall3(SYS_WRITE, 2, bytes.as_ptr() as usize, bytes.len()); }
    }

    fn timer_irqs(&self) -> Option<u64> { proc_timer_irqs() }

    /// `VSBENCH_LANES=` from the environment: a kernel command-line word handed to init.
    fn lanes(&self) -> super::bench_core::Lanes {
        let p = LANES_ENV.load(core::sync::atomic::Ordering::Relaxed);
        if p == 0 { return super::bench_core::Lanes::all(); }
        let mut buf = [0u8; super::bench_core::LANES_MAX];
        let mut n = 0usize;
        while n < buf.len() {
            let b = unsafe { core::ptr::read((p + n) as *const u8) };
            if b == 0 { break; }
            buf[n] = b;
            n += 1;
        }
        super::bench_core::Lanes::from_bytes(&buf[..n])
    }
}

/// Address of the value of `VSBENCH_LANES=` in init's environment, or 0.
static LANES_ENV: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
const LANES_KEY: &[u8] = b"VSBENCH_LANES=";
/// Address of `VSBENCH_TCP_PORT=` (the TCP pass's host peer), or 0.
static TCP_PORT_ENV: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
const TCP_PORT_KEY: &[u8] = b"VSBENCH_TCP_PORT=";

/// `TCSBRK` with a non-zero argument is `tcdrain`: return once the terminal has transmitted everything written.
const TCSBRK: usize = 0x5409;

/// Wait until fd 2 has transmitted everything written to it.
/// PID 1 (`/init`) must call this before exit. Linux panics on killing init and drops what the serial driver still held (`-accel tcg,thread=single -icount` lost lanes and `side=linux done`). A failed `ioctl` changes nothing.
pub fn drain_console() {
    unsafe { syscall3(SYS_IOCTL, 2, TCSBRK, 1); }
}

pub fn exit(code: usize) -> ! {
    unsafe { syscall1(SYS_EXIT, code); }
    // `exit` does not return; the loop is only here to satisfy `!`.
    loop {}
}

// Generic ABI, no legacy aliases: no `fork` (`clone` with `SIGCHLD`) and no `pipe` (`pipe2`). A guessed x86-64 number still builds and calls something else. A negative return aborts the measurement.
pub const SYS_READ: usize = nr(63, 0);
pub const SYS_PIPE2: usize = nr(59, 293);
pub const SYS_CLONE: usize = nr(220, 56);

/// `clone` as `fork`: new address space (no `CLONE_VM`). The child signals the parent on exit.
const SIGCHLD: usize = 17;

/// The four pipe ends: `[p2c_r, p2c_w, c2p_r, c2p_w]`.
/// Written before `clone`, so both sides see them. After the fork, copy-on-write hides a later write. `UnsafeCell` avoids `static_mut_refs`.
struct Fds(core::cell::UnsafeCell<[i32; 4]>);
unsafe impl Sync for Fds {}
static FDS: Fds = Fds(core::cell::UnsafeCell::new([-1; 4]));

#[inline(always)]
fn fds() -> [i32; 4] {
    unsafe { *FDS.0.get() }
}

impl Ipc for LinuxAbi {
    fn spawn_peer(&self) -> Option<Role> {
        let mut p2c = [0i32; 2];
        let mut c2p = [0i32; 2];
        unsafe {
            if syscall2(SYS_PIPE2, p2c.as_mut_ptr() as usize, 0) < 0 { return None; }
            if syscall2(SYS_PIPE2, c2p.as_mut_ptr() as usize, 0) < 0 { return None; }
            // Published before the fork so the child sees the fds (see `FDS`).
            *FDS.0.get() = [p2c[0], p2c[1], c2p[0], c2p[1]];
            match syscall5(SYS_CLONE, SIGCHLD, 0, 0, 0, 0) {
                0 => Some(Role::Server),
                n if n > 0 => Some(Role::Client(n as u64)),
                _ => None,
            }
        }
    }

    /// Two syscalls: a pipe has no combined send-and-wait. That is the cheapest synchronous IPC of this shape.
    #[inline(always)]
    fn round_trip(&self, _peer: u64, val: u64) -> Result<u64, i64> {
        let f = fds();
        let out = val.to_ne_bytes();
        let mut inp = [0u8; 8];
        unsafe {
            let w = syscall3(SYS_WRITE, f[1] as usize, out.as_ptr() as usize, 8);
            if w != 8 { return Err(w as i64); }
            let r = syscall3(SYS_READ, f[2] as usize, inp.as_mut_ptr() as usize, 8);
            if r != 8 { return Err(r as i64); }
        }
        Ok(u64::from_ne_bytes(inp))
    }

    fn serve(&self, bound: u64) -> ! {
        let f = fds();
        let mut served = 0u64;
        // `ipc-roundtrip-port`: epoll on the request pipe, waited before each read while it is open.
        let mut ep = -1isize;
        while served < bound {
            let mut inp = [0u8; 8];
            unsafe {
                if ep >= 0 {
                    let mut ev = [0u64; 2];
                    if syscall6(SYS_EPOLL_PWAIT, ep as usize, ev.as_mut_ptr() as usize, 1, usize::MAX, 0, 8) != 1 { break; }
                }
                if syscall3(SYS_READ, f[0] as usize, inp.as_mut_ptr() as usize, 8) != 8 { break; }
                let v = u64::from_ne_bytes(inp);
                let out = v.wrapping_add(1).to_ne_bytes();
                if syscall3(SYS_WRITE, f[3] as usize, out.as_ptr() as usize, 8) != 8 { break; }
                if v == IPC_SENTINEL { break; }
                if v == super::ipc_proto::port::PORT_SETUP && ep < 0 {
                    ep = syscall1(SYS_EPOLL_CREATE1, 0);
                    // EPOLLIN, the data word unused.
                    let ev = [1u64, 0u64];
                    if ep >= 0 && syscall4(SYS_EPOLL_CTL, ep as usize, EPOLL_CTL_ADD, f[0] as usize, ev.as_ptr() as usize) < 0 {
                        syscall1(SYS_CLOSE, ep as usize);
                        ep = -1;
                    }
                } else if v == super::ipc_proto::port::PORT_END && ep >= 0 {
                    syscall1(SYS_CLOSE, ep as usize);
                    ep = -1;
                }
            }
            served += 1;
        }
        exit(0)
    }
}

/// `ipc-roundtrip-port`'s server: `epoll_create1`, `epoll_ctl`, `epoll_pwait` (x86-64: 291, 233, 281).
const SYS_EPOLL_CREATE1: usize = nr(20, 291);
const SYS_EPOLL_CTL: usize = nr(21, 233);
const SYS_EPOLL_PWAIT: usize = nr(22, 281);
const EPOLL_CTL_ADD: usize = 1;

pub const SYS_MUNMAP: usize = nr(215, 11);
pub const SYS_MMAP: usize = nr(222, 9);

const PROT_READ_WRITE: usize = 0x3;
/// `MAP_PRIVATE | MAP_ANONYMOUS`: anonymous so no filesystem, private so the fault lane is ordinary demand paging.
const MAP_PRIVATE_ANONYMOUS: usize = 0x22;

impl Mem for LinuxAbi {
    fn map(&self, len: u64) -> Result<u64, i64> {
        let r = unsafe {
            syscall6(SYS_MMAP, 0, len as usize, PROT_READ_WRITE,
                     MAP_PRIVATE_ANONYMOUS, usize::MAX, 0)
        };
        if r < 0 { Err(r as i64) } else { Ok(r as u64) }
    }

    fn unmap(&self, base: u64, len: u64) -> Result<(), i64> {
        let r = unsafe { syscall2(SYS_MUNMAP, base as usize, len as usize) };
        if r < 0 { Err(r as i64) } else { Ok(()) }
    }
}

// Generic ABI: there is no `waitpid` (`wait4` instead).
pub const SYS_BRK: usize = nr(214, 12);
pub const SYS_PRCTL: usize = nr(167, 157);
const PR_SET_SPECULATION_CTRL: usize = 53;
const PR_SPEC_INDIRECT_BRANCH: usize = 1;
const PR_SPEC_L1D_FLUSH: usize = 2;
const PR_SPEC_ENABLE: usize = 1 << 1;
const PR_SPEC_DISABLE: usize = 1 << 2;
pub const SYS_WAIT4: usize = nr(260, 61);

impl Proc for LinuxAbi {
    fn time_protect_self(&self, on: bool) -> Result<(), i64> {
        // Disabling indirect-branch speculation is IBPB on the task's switches. The L1D flush needs `l1d_flush=on`.
        let (ib, l1d) = if on { (PR_SPEC_DISABLE, PR_SPEC_ENABLE) } else { (PR_SPEC_ENABLE, PR_SPEC_DISABLE) };
        for (which, how) in [(PR_SPEC_INDIRECT_BRANCH, ib), (PR_SPEC_L1D_FLUSH, l1d)] {
            let rc = unsafe { syscall5(SYS_PRCTL, PR_SET_SPECULATION_CTRL, which, how, 0, 0) };
            if rc < 0 {
                return Err(rc as i64);
            }
        }
        Ok(())
    }

    fn brk_grow(&self, delta: u64) -> Result<u64, i64> {
        // `brk(0)` returns the current break, also when the argument is invalid. The AzOS side uses the same query.
        let cur = unsafe { syscall1(SYS_BRK, 0) };
        if cur < 0 { return Err(cur as i64); }
        let want = cur as usize + delta as usize;
        let got = unsafe { syscall1(SYS_BRK, want) };
        // Linux does not return a negative: if it cannot move the break, it returns the current one.
        if (got as usize) < want { return Err(got as i64); }
        Ok(got as u64)
    }

    fn spawn_peer_raw(&self) -> Option<bool> {
        match fork() {
            0 => Some(true),
            pid if pid > 0 => Some(false),
            _ => None,
        }
    }

    fn exit_child(&self) -> ! { exit(0) }

    fn fork_exit(&self) -> Result<(), i64> {
        // The full cycle: the child's exit is inside the caller's window (`Proc::fork_exit`).
        self.fork_exit_wait()
    }

    fn fork_exit_wait(&self) -> Result<(), i64> {
        let pid = unsafe { syscall5(SYS_CLONE, SIGCHLD, 0, 0, 0, 0) };
        if pid < 0 { return Err(pid as i64); }
        if pid == 0 { exit(0); }

        // `WNOHANG`, not a blocking `wait4`. AzOS cannot block in `wait`, so a block here would time a sleep against a spin.
        // Returns the pid when reaped, 0 while the child is alive, negative on error. AzOS's "not yet" is `-1`, so the two cannot share a "not positive" test.
        for _ in 0..POLL_BOUND {
            let r = unsafe { syscall4(SYS_WAIT4, pid as usize, 0, WNOHANG, 0) };
            if r == pid { return Ok(()); }
            if r < 0 { return Err(r as i64); }
            unsafe { syscall0(SYS_SCHED_YIELD); }
        }
        Err(-2002)
    }
}

/// `WNOHANG` from `<sys/wait.h>`.
const WNOHANG: usize = 1;

/// `execve`: the second half of `posix_spawn`.
pub const SYS_EXECVE: usize = nr(221, 59);
/// glibc `posix_spawn`: `CLONE_VM` shares the address space (no page-table copy, as `SYS_SPAWN_EX` makes none) and `CLONE_VFORK` suspends the parent until the child has exec'd or exited.
const CLONE_VM: usize = 0x100;
const CLONE_VFORK: usize = 0x4000;
/// The argument that makes this binary exit at once.
const EXIT_ARG: &[u8] = b"--exit";

/// This binary's path and `--exit`, the spawned child's argv, plus an empty environment. [`init_args`] writes it once from the initial stack before anything is measured (argv[0] is `/init` booted directly, `/vsbench` under the seccomp launcher).
struct SpawnArgs(core::cell::UnsafeCell<[usize; 3]>);
unsafe impl Sync for SpawnArgs {}
static SPAWN_ARGV: SpawnArgs = SpawnArgs(core::cell::UnsafeCell::new([0; 3]));
static SPAWN_ENVP: [usize; 1] = [0];
static EXIT_ARG_Z: [u8; 7] = *b"--exit\0";

fn c_str_eq(p: usize, want: &[u8]) -> bool {
    for (i, &b) in want.iter().enumerate() {
        if unsafe { core::ptr::read((p + i) as *const u8) } != b {
            return false;
        }
    }
    unsafe { core::ptr::read((p + want.len()) as *const u8) == 0 }
}

/// From the initial stack (`sp` at `argc`): record argv[0] for the spawn lane. Returns whether argv[1] is `--exit` (this process is that lane's child and exits at once).
pub fn init_args(sp: usize) -> bool {
    let argc = unsafe { core::ptr::read(sp as *const usize) };
    let argv = sp + 8;
    let arg = |i: usize| unsafe { core::ptr::read((argv + 8 * i) as *const usize) };
    if argc >= 2 && arg(1) != 0 && c_str_eq(arg(1), EXIT_ARG) {
        return true;
    }
    if argc >= 1 {
        unsafe { *SPAWN_ARGV.0.get() = [arg(0), EXIT_ARG_Z.as_ptr() as usize, 0] };
    }
    // envp follows argv's NULL.
    let mut e = argc + 1;
    loop {
        let p = arg(e);
        if p == 0 { break; }
        let starts = |key: &[u8]| key.iter().enumerate()
            .all(|(i, &k)| unsafe { core::ptr::read((p + i) as *const u8) } == k);
        if starts(LANES_KEY) {
            LANES_ENV.store(p + LANES_KEY.len(), core::sync::atomic::Ordering::Relaxed);
        } else if starts(TCP_PORT_KEY) {
            TCP_PORT_ENV.store(p + TCP_PORT_KEY.len(), core::sync::atomic::Ordering::Relaxed);
        }
        e += 1;
    }
    false
}

/// `posix_spawn` of this binary with `--exit`: `clone(CLONE_VM|CLONE_VFORK)` then `execve` in the child.
/// The child runs on this frame's stack until exec, so the child path stores nothing and the parent returns only after the child is gone.
#[inline(never)]
fn vfork_exec(path: usize, argv: usize, envp: usize) -> isize {
    let pid = unsafe { syscall5(SYS_CLONE, CLONE_VM | CLONE_VFORK | SIGCHLD, 0, 0, 0, 0) };
    if pid == 0 {
        unsafe { syscall3(SYS_EXECVE, path, argv, envp) };
        exit(127);
    }
    pid
}

impl Shell for LinuxAbi {
    fn spawn_wait(&self) -> Result<(), i64> {
        let argv = unsafe { &*SPAWN_ARGV.0.get() };
        if argv[0] == 0 {
            return Err(-2006);
        }
        let pid = vfork_exec(argv[0], argv.as_ptr() as usize, SPAWN_ENVP.as_ptr() as usize);
        if pid < 0 { return Err(pid as i64); }
        // WNOHANG polls with a `SPAWN_NAP_NS` sleep between them, as AzOS.
        let nap = Timespec { tv_sec: 0, tv_nsec: SPAWN_NAP_NS as i64 };
        let mut status = 0u32;
        for _ in 0..POLL_BOUND {
            let r = unsafe { syscall4(SYS_WAIT4, pid as usize, &mut status as *mut u32 as usize, WNOHANG, 0) };
            if r == pid {
                // `status == 0` is a normal exit of 0. 127 is a failed exec.
                return if status == 0 { Ok(()) } else { Err(-2005) };
            }
            if r < 0 { return Err(r as i64); }
            unsafe {
                syscall4(SYS_CLOCK_NANOSLEEP, CLOCK_MONOTONIC as usize, 0,
                         &nap as *const Timespec as usize, 0);
            }
        }
        Err(-2002)
    }

    fn pipe_open(&self) -> Result<(u64, u64), i64> {
        let mut fds = [-1i32; 2];
        let r = unsafe { syscall2(SYS_PIPE2, fds.as_mut_ptr() as usize, 0) };
        if r < 0 { return Err(r as i64); }
        Ok((fds[0] as u64, fds[1] as u64))
    }

    fn pipe_rw(&self, r: u64, w: u64, buf: &mut [u8]) -> Result<(), i64> {
        let n = unsafe { syscall3(SYS_WRITE, w as usize, buf.as_ptr() as usize, buf.len()) };
        if n != buf.len() as isize { return Err(n as i64); }
        let m = unsafe { syscall3(SYS_READ, r as usize, buf.as_mut_ptr() as usize, buf.len()) };
        if m != buf.len() as isize { return Err(m as i64); }
        Ok(())
    }

    fn pipe_close(&self, r: u64, w: u64) {
        unsafe {
            syscall1(SYS_CLOSE, r as usize);
            syscall1(SYS_CLOSE, w as usize);
        }
    }

    fn fd_read(&self, fd: u64, buf: &mut [u8]) -> isize {
        fill_buf(Some(fd as usize), buf)
    }

    fn fd_write(&self, fd: u64, buf: &[u8]) -> isize {
        unsafe { syscall3(SYS_WRITE, fd as usize, buf.as_ptr() as usize, buf.len()) }
    }

    fn fd_close(&self, fd: u64) { unsafe { syscall1(SYS_CLOSE, fd as usize) }; }

    fn file_open_read_close(&self, buf: &mut [u8]) -> Result<(), i64> {
        let fd = unsafe { syscall4(SYS_OPENAT, AT_FDCWD as usize, b"/init\0".as_ptr() as usize, 0, 0) };
        if fd < 0 {
            return Err(fd as i64);
        }
        let n = unsafe { syscall3(SYS_READ, fd as usize, buf.as_mut_ptr() as usize, buf.len()) };
        unsafe { syscall1(SYS_CLOSE, fd as usize) };
        if n != buf.len() as isize {
            return Err(n as i64);
        }
        Ok(())
    }

    fn file_dup_close(&self, fd: u64) -> Option<Result<(), i64>> {
        let d = unsafe { syscall1(SYS_DUP, fd as usize) };
        if d < 0 {
            return Some(Err(d as i64));
        }
        unsafe { syscall1(SYS_CLOSE, d as usize) };
        Some(Ok(()))
    }

    fn file_hold(&self) -> Result<u64, i64> {
        let fd = open_ro(b"/init\0");
        if fd < 0 { Err(fd as i64) } else { Ok(fd as u64) }
    }

    fn file_release(&self, fd: u64) {
        unsafe { syscall1(SYS_CLOSE, fd as usize) };
    }

    fn tmp_setup(&self) -> Result<(), i64> {
        // O_RDWR | O_CREAT | O_TRUNC, 0644: the initramfs root is RAM.
        let fd = unsafe {
            syscall4(SYS_OPENAT, AT_FDCWD as usize, TMP_PATH.as_ptr() as usize, 0o1102, 0o644)
        };
        if fd < 0 {
            return Err(fd as i64);
        }
        let n = unsafe { syscall3(SYS_WRITE, fd as usize, [0x5Au8; 64].as_ptr() as usize, 64) };
        unsafe { syscall1(SYS_CLOSE, fd as usize) };
        if n != 64 {
            return Err(n as i64);
        }
        Ok(())
    }

    fn disk_setup(&self) -> Result<(), i64> {
        // /dev from devtmpfs (the initramfs has none), then the disk.
        let r = mount_at(b"devtmpfs\0", b"/dev\0", b"devtmpfs\0", b"");
        if r < 0 && r != -16 { return Err(r as i64); } // EBUSY: already there
        // The reference kernel has no iso8859-1 NLS (vfat's default iocharset): ask for utf8, else `msdos` (same FAT driver and write path; this file is 8.3).
        let mut r = mount_at(b"/dev/vda\0", b"/mnt\0", b"vfat\0", b"iocharset=utf8\0");
        if r < 0 {
            r = mount_at(b"/dev/vda\0", b"/mnt\0", b"msdos\0", b"");
        }
        if r < 0 { return Err(r as i64); }
        Ok(())
    }

    fn disk_write_close(&self, data: &[u8], fsync: bool) -> Result<(), i64> {
        // O_RDWR | O_CREAT | O_TRUNC, 0644.
        let fd = unsafe {
            syscall4(SYS_OPENAT, AT_FDCWD as usize, DISK_PATH.as_ptr() as usize, 0o1102, 0o644)
        };
        if fd < 0 {
            return Err(fd as i64);
        }
        let n = unsafe { syscall3(SYS_WRITE, fd as usize, data.as_ptr() as usize, data.len()) };
        let s = if fsync { unsafe { syscall1(SYS_FSYNC, fd as usize) } } else { 0 };
        let c = unsafe { syscall1(SYS_CLOSE, fd as usize) };
        if n != data.len() as isize { return Err(n as i64); }
        if s != 0 { return Err(s as i64); }
        if c != 0 { return Err(c as i64); }
        Ok(())
    }

    fn tmp_open_read_close(&self, buf: &mut [u8]) -> Result<(), i64> {
        let fd = unsafe { syscall4(SYS_OPENAT, AT_FDCWD as usize, TMP_PATH.as_ptr() as usize, 0, 0) };
        if fd < 0 {
            return Err(fd as i64);
        }
        let n = unsafe { syscall3(SYS_READ, fd as usize, buf.as_mut_ptr() as usize, buf.len()) };
        unsafe { syscall1(SYS_CLOSE, fd as usize) };
        if n != buf.len() as isize {
            return Err(n as i64);
        }
        Ok(())
    }
}

pub const SYS_OPENAT: usize = nr(56, 257);
const SYS_MKDIRAT: usize = nr(34, 258);
const SYS_MOUNT: usize = nr(40, 165);
const SYS_FSYNC: usize = nr(82, 74);

/// `openat(AT_FDCWD, path, O_RDONLY)`; `path` ends in NUL.
#[inline(always)]
fn open_ro(path: &[u8]) -> isize {
    debug_assert_eq!(path.last(), Some(&0));
    // SAFETY: a NUL-terminated path the kernel only reads.
    unsafe { syscall4(SYS_OPENAT, AT_FDCWD as usize, path.as_ptr() as usize, 0, 0) }
}

/// `mkdirat(dir)`, then `mount(src, dir, fstype, 0, data)`, returning `mount`'s result. Every argument ends in NUL; an empty `data` is none.
fn mount_at(src: &[u8], dir: &[u8], fstype: &[u8], data: &[u8]) -> isize {
    let data = if data.is_empty() { 0 } else { data.as_ptr() as usize };
    // SAFETY: NUL-terminated strings the kernel only reads.
    unsafe {
        syscall3(SYS_MKDIRAT, AT_FDCWD as usize, dir.as_ptr() as usize, 0o755);
        syscall5(SYS_MOUNT, src.as_ptr() as usize, dir.as_ptr() as usize, fstype.as_ptr() as usize, 0, data)
    }
}

/// Longest `/proc/interrupts` read whole: a few dozen rows of a few CPUs each fill a few KiB.
const PROC_INTERRUPTS_MAX: usize = 16 * 1024;

/// [`Abi::timer_irqs`]: [`super::idle::timer_irqs`] of one whole read of `/proc/interrupts`, `/proc` mounted first when the initramfs has none.
fn proc_timer_irqs() -> Option<u64> {
    let mut fd = open_ro(b"/proc/interrupts\0");
    if fd < 0 {
        mount_at(b"proc\0", b"/proc\0", b"proc\0", b"");
        fd = open_ro(b"/proc/interrupts\0");
    }
    if fd < 0 { return None; }
    let mut buf = [0u8; PROC_INTERRUPTS_MAX];
    let mut n = 0;
    let whole = loop {
        if n == buf.len() { break false; }
        match fill_buf(Some(fd as usize), &mut buf[n..]) {
            0 => break true,
            r if r > 0 => n += r as usize,
            _ => break false,
        }
    };
    Shell::fd_close(&LinuxAbi, fd as u64);
    if whole { super::idle::timer_irqs(&buf[..n]) } else { None }
}

/// `file-write`: a file on the vfat disk `disk_setup` mounts.
const DISK_PATH: &[u8] = b"/mnt/vsbw.dat\0";
pub const SYS_DUP: usize = nr(23, 32);
/// `AT_FDCWD`.
const AT_FDCWD: isize = -100;
/// `tmp-ord`'s file, in the initramfs root (RAM, as AzOS's `/tmp`).
const TMP_PATH: &[u8] = b"/vsb.tmp\0";
/// `uaccess-read-*`'s file, beside it.
const UA_PATH: &[u8] = b"/vsbua.tmp\0";
/// `file-read-1m`'s file, beside it.
const UA_BIG_PATH: &[u8] = b"/vsb1m.tmp\0";
/// `O_RDWR | O_CREAT | O_TRUNC`.
const O_REWRITE: usize = 0o1102;
pub const SYS_PREAD64: usize = nr(67, 17);
const SYS_NEWFSTATAT: usize = nr(79, 262);

impl super::bench_core::Uaccess for LinuxAbi {
    const UA_AGAIN: i64 = -11;
    const UA_NOT_FOUND: i64 = -2;
    fn ua_get(&self, w: &core::sync::atomic::AtomicU32, wrong: u32) -> i64 {
        unsafe { syscall4(SYS_FUTEX, w.as_ptr() as usize, FUTEX_WAIT_PRIVATE, wrong as usize, 0) as i64 }
    }

    fn ua_cstr(&self, path: &[u8]) -> i64 {
        // `struct stat` is 128 bytes on riscv64 and aarch64, 144 on x86-64.
        let mut st = [0u8; 144];
        unsafe { syscall4(SYS_NEWFSTATAT, AT_FDCWD as usize, path.as_ptr() as usize, st.as_mut_ptr() as usize, 0) as i64 }
    }

    fn ua_file_setup(&self) -> Result<(), i64> {
        // O_RDWR | O_CREAT | O_TRUNC, 0644: the initramfs root is RAM.
        let fd = unsafe { syscall4(SYS_OPENAT, AT_FDCWD as usize, UA_PATH.as_ptr() as usize, 0o1102, 0o644) };
        if fd < 0 {
            return Err(fd as i64);
        }
        let chunk = [0x5Au8; 4096];
        let mut done = 0;
        while done < super::bench_core::UA_FILE_BYTES {
            let n = unsafe { syscall3(SYS_WRITE, fd as usize, chunk.as_ptr() as usize, chunk.len()) };
            if n != chunk.len() as isize {
                unsafe { syscall1(SYS_CLOSE, fd as usize) };
                return Err(n as i64);
            }
            done += chunk.len();
        }
        unsafe { syscall1(SYS_CLOSE, fd as usize) };
        Ok(())
    }

    fn ua_read(&self, buf: &mut [u8]) -> Result<(), i64> {
        let fd = unsafe { syscall4(SYS_OPENAT, AT_FDCWD as usize, UA_PATH.as_ptr() as usize, 0, 0) };
        if fd < 0 {
            return Err(fd as i64);
        }
        let n = unsafe { syscall3(SYS_READ, fd as usize, buf.as_mut_ptr() as usize, buf.len()) };
        unsafe { syscall1(SYS_CLOSE, fd as usize) };
        if n != buf.len() as isize {
            return Err(n as i64);
        }
        Ok(())
    }

    fn ua_big_open(&self, data: &[u8]) -> Result<u64, i64> {
        let fd = unsafe { syscall4(SYS_OPENAT, AT_FDCWD as usize, UA_BIG_PATH.as_ptr() as usize, O_REWRITE, 0o644) };
        if fd < 0 {
            return Err(fd as i64);
        }
        let mut done = 0;
        while done < data.len() {
            let left = &data[done..];
            let n = unsafe { syscall3(SYS_WRITE, fd as usize, left.as_ptr() as usize, left.len()) };
            if n <= 0 {
                unsafe { syscall1(SYS_CLOSE, fd as usize) };
                return Err(if n < 0 { n as i64 } else { -5 });
            }
            done += n as usize;
        }
        Ok(fd as u64)
    }

    fn ua_big_read(&self, h: u64, buf: &mut [u8]) -> Result<(), i64> {
        let mut done = 0;
        while done < buf.len() {
            let left = &mut buf[done..];
            let n = unsafe { syscall4(SYS_PREAD64, h as usize, left.as_mut_ptr() as usize, left.len(), done) };
            if n <= 0 {
                return Err(if n < 0 { n as i64 } else { -5 });
            }
            done += n as usize;
        }
        Ok(())
    }

    fn ua_big_close(&self, h: u64) {
        unsafe { syscall1(SYS_CLOSE, h as usize) };
        let fd = unsafe { syscall4(SYS_OPENAT, AT_FDCWD as usize, UA_BIG_PATH.as_ptr() as usize, O_REWRITE, 0o644) };
        if fd >= 0 {
            unsafe { syscall1(SYS_CLOSE, fd as usize) };
        }
    }
}

/// Poll attempts before `fork_exit_wait` gives up. Same bound as the AzOS lane, so neither side is allowed to try longer.
const POLL_BOUND: u32 = 100_000;

/// Thread `clone`: five arguments plus `entry`. The child resumes with a0 == 0 on its new stack and jumps to `entry` (callee-saved, kept in the child's register file).
/// No Rust may run in the child before it leaves this frame. The parent gets the TID.
#[inline(always)]
unsafe fn syscall7(nr: usize, a0: usize, a1: usize, a2: usize, a3: usize, a4: usize, entry: usize) -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!(
            "ecall",
            "bnez a0, 2f",
            "jalr s2",
            "2:",
            in("a7") nr,
            inlateout("a0") a0 => ret,
            in("a1") a1,
            in("a2") a2,
            in("a3") a3,
            in("a4") a4,
            in("s2") entry,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!(
            "svc 0",
            "cbnz x0, 2f",
            "blr x20",
            "2:",
            in("x8") nr,
            inlateout("x0") a0 => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x20") entry,
            options(nostack),
        );
        // x86_64 clone is `(flags, stack, parent_tid, child_tid, tls)`: last two swapped vs generic, so tls (a3) is r8 and child_tid (a4) is r10. Child (rax == 0) aligns rsp (stacks are byte arrays) then `call`s r12, the callee-saved entry.
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "syscall",
            "test rax, rax",
            "jnz 2f",
            "and rsp, -16",
            "call r12",
            "2:",
            inlateout("rax") nr => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r8") a3,
            in("r10") a4,
            in("r12") entry,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

// No dynamic linker here. If resolution fails, `vdso_ready()` is false and the lane reports no number. Never fall back to the `clock_gettime` syscall: that would time a trap and label it vDSO.

const AT_NULL: usize = 0;
const AT_SYSINFO_EHDR: usize = 33;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_NULL: u64 = 0;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const CLOCK_MONOTONIC: i32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timespec { tv_sec: i64, tv_nsec: i64 }

type ClockGettimeFn = unsafe extern "C" fn(i32, *mut Timespec) -> i32;
type GetCpuFn = unsafe extern "C" fn(*mut u32, *mut u32, usize) -> i32;
type GetRandomFn = unsafe extern "C" fn(*mut u8, usize, u32, *mut u8, usize) -> isize;

#[repr(C)]
#[derive(Default)]
struct GetRandomParams {
    size: u32,
    prot: u32,
    flags: u32,
    reserved: [u32; 13],
}

pub const SYS_CLOCK_GETTIME: usize = nr(113, 228);
pub const SYS_GETCPU: usize = nr(168, 309);
const SYS_GETRANDOM: usize = nr(278, 318);

/// A syscall the kernel answers by filling `buf`: `read(fd, buf, len)` with `fd`, else `getrandom(buf, len, flags)`.
fn fill_buf(fd: Option<usize>, buf: &mut [u8]) -> isize {
    let (p, n) = (buf.as_mut_ptr() as usize, buf.len());
    // SAFETY: both syscalls receive a writable buffer of n bytes.
    unsafe {
        match fd {
            Some(fd) => syscall3(SYS_READ, fd, p, n),
            None => syscall3(SYS_GETRANDOM, p, n, 0),
        }
    }
}

struct VdsoSlot(core::cell::UnsafeCell<usize>);
unsafe impl Sync for VdsoSlot {}
/// Address of `__vdso_clock_gettime`, or 0 if it could not be resolved.
static VDSO_FN: VdsoSlot = VdsoSlot(core::cell::UnsafeCell::new(0));
/// Same for `__vdso_getcpu`.
static VDSO_CPU: VdsoSlot = VdsoSlot(core::cell::UnsafeCell::new(0));
static VDSO_RANDOM: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[inline(always)]
unsafe fn rd_u64(p: usize) -> u64 { unsafe { core::ptr::read_unaligned(p as *const u64) } }
#[inline(always)]
unsafe fn rd_u32(p: usize) -> u32 { unsafe { core::ptr::read_unaligned(p as *const u32) } }
#[inline(always)]
unsafe fn rd_u16(p: usize) -> u16 { unsafe { core::ptr::read_unaligned(p as *const u16) } }

unsafe fn name_eq(p: usize, want: &[u8]) -> bool {
    for (i, w) in want.iter().enumerate() {
        if unsafe { *((p + i) as *const u8) } != *w { return false; }
    }
    unsafe { *((p + want.len()) as *const u8) == 0 }
}

/// Resolve the vDSO symbols. Call once, with the `sp` the kernel handed the process.
pub fn vdso_init(sp: usize) {
    unsafe {
        // Initial stack: argc, argv[], NULL, envp[], NULL, then auxv pairs to `AT_NULL`.
        let argc = rd_u64(sp) as usize;
        let mut p = sp + 8 + argc * 8 + 8;
        while rd_u64(p) != 0 { p += 8; }
        p += 8;
        let mut base = 0usize;
        loop {
            let tag = rd_u64(p) as usize;
            if tag == AT_NULL { break; }
            if tag == AT_SYSINFO_EHDR { base = rd_u64(p + 8) as usize; }
            p += 16;
        }
        if base == 0 { return; }

        // ELF64 header: e_phoff at 32, e_phentsize at 54, e_phnum at 56.
        let phoff = rd_u64(base + 32) as usize;
        let phentsize = rd_u16(base + 54) as usize;
        let phnum = rd_u16(base + 56) as usize;

        // Load bias: the vDSO's link base may not be 0, so dynamic addresses need real_base minus the vaddr of the first PT_LOAD.
        let mut load_off = base;
        let mut dyn_addr = 0usize;
        for i in 0..phnum {
            let ph = base + phoff + i * phentsize;
            match rd_u32(ph) {
                PT_LOAD if load_off == base => {
                    load_off = base.wrapping_sub(rd_u64(ph + 16) as usize);
                }
                PT_DYNAMIC => dyn_addr = rd_u64(ph + 16) as usize,
                _ => {}
            }
        }
        if dyn_addr == 0 { return; }
        let dyn_addr = load_off.wrapping_add(dyn_addr);

        let (mut symtab, mut strtab, mut hash) = (0usize, 0usize, 0usize);
        let mut d = dyn_addr;
        loop {
            let tag = rd_u64(d);
            if tag == DT_NULL { break; }
            let val = rd_u64(d + 8) as usize;
            match tag {
                DT_SYMTAB => symtab = load_off.wrapping_add(val),
                DT_STRTAB => strtab = load_off.wrapping_add(val),
                DT_HASH   => hash   = load_off.wrapping_add(val),
                _ => {}
            }
            d += 16;
        }
        if symtab == 0 || strtab == 0 || hash == 0 { return; }

        // DT_HASH: [nbucket, nchain, ...]. `nchain` IS the symbol count.
        let nchain = rd_u32(hash + 4) as usize;
        for i in 0..nchain {
            let sym = symtab + i * 24;           // Elf64_Sym is 24 bytes
            let st_name = rd_u32(sym) as usize;
            if st_name == 0 { continue; }
            let st_value = rd_u64(sym + 8) as usize;
            if st_value == 0 { continue; }
            let addr = load_off.wrapping_add(st_value);
            // Walk the whole table: returning on the first hit would leave the other symbol unresolved.
            // arm64 names its vDSO entry points `__kernel_*` and has no `getcpu` (riscv64: `__vdso_*`, both).
            #[cfg(any(target_arch = "riscv64", target_arch = "x86_64"))]
            const CLOCK_GETTIME: &[u8] = b"__vdso_clock_gettime";
            #[cfg(target_arch = "aarch64")]
            const CLOCK_GETTIME: &[u8] = b"__kernel_clock_gettime";
            #[cfg(target_arch = "aarch64")]
            const GETRANDOM: &[u8] = b"__kernel_getrandom";
            #[cfg(not(target_arch = "aarch64"))]
            const GETRANDOM: &[u8] = b"__vdso_getrandom";
            if name_eq(strtab + st_name, CLOCK_GETTIME) {
                *VDSO_FN.0.get() = addr;
            } else if name_eq(strtab + st_name, b"__vdso_getcpu") {
                *VDSO_CPU.0.get() = addr;
            } else if name_eq(strtab + st_name, GETRANDOM) {
                VDSO_RANDOM.store(addr, core::sync::atomic::Ordering::Relaxed);
            }
        }
    }
}

impl Random for LinuxAbi {
    fn random_open(&self) -> bool { true }

    #[inline(always)]
    fn random(&self, buf: &mut [u8]) -> bool {
        let want = buf.len() as isize;
        fill_buf(None, buf) == want
    }
}

pub(crate) fn vgetrandom_lanes(abi: &impl Abi, floor_ns: u64) {
    let addr = VDSO_RANDOM.load(core::sync::atomic::Ordering::Relaxed);
    if addr == 0 {
        abi.write(b"[VSBENCH] vgetrandom: unavailable (Linux vDSO symbol missing)\n");
        return;
    }

    // SAFETY: addr names the kernel's getrandom vDSO entry. The ABI query receives a
    // writable params struct. mmap supplies one page-aligned state used only by this
    // thread, and each draw receives a writable buffer of the supplied length.
    unsafe {
        let draw: GetRandomFn = core::mem::transmute(addr);
        let mut params = GetRandomParams::default();
        let rc = draw(core::ptr::null_mut(), 0, 0,
                      core::ptr::addr_of_mut!(params).cast(), usize::MAX);
        let size = params.size as usize;
        if rc != 0 || size == 0 || size > super::bench_core::PAGE as usize {
            fail_line(abi, b"vgetrandom state query", rc as i64);
            return;
        }
        let state = syscall6(SYS_MMAP, 0, size, params.prot as usize,
                             params.flags as usize, usize::MAX, 0);
        if state < 0 {
            fail_line(abi, b"vgetrandom state mmap", state as i64);
            return;
        }
        crate::vdso::measure_random(abi, floor_ns, [b"vgetrandom-16", b"vgetrandom-4k"], |buf| {
            draw(buf.as_mut_ptr(), buf.len(), 0, state as *mut u8, size) == buf.len() as isize
        });
        let rc = syscall2(SYS_MUNMAP, state as usize, size);
        if rc != 0 {
            fail_line(abi, b"vgetrandom state munmap", rc as i64);
        }
    }
}

impl Vdso for LinuxAbi {
    fn vdso_ready(&self) -> bool {
        unsafe { *VDSO_FN.0.get() != 0 }
    }

    #[inline(always)]
    fn clock_vdso(&self) -> u64 {
        let f = unsafe { *VDSO_FN.0.get() };
        if f == 0 { return 0; }
        let mut ts = Timespec::default();
        let g: ClockGettimeFn = unsafe { core::mem::transmute(f) };
        unsafe { g(CLOCK_MONOTONIC, &mut ts) };
        (ts.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(ts.tv_nsec as u64)
    }

    #[inline(always)]
    fn clock_syscall(&self) -> u64 {
        // The same operation, forced through the trap. The pair that gives the vDSO number its meaning.
        let mut ts = Timespec::default();
        unsafe {
            syscall2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC as usize,
                     &mut ts as *mut Timespec as usize);
        }
        (ts.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(ts.tv_nsec as u64)
    }

    #[inline(always)]
    fn cpu_vdso(&self) -> Option<u64> {
        let f = unsafe { *VDSO_CPU.0.get() };
        if f == 0 { return None; }
        let (mut cpu, mut node) = (0u32, 0u32);
        let g: GetCpuFn = unsafe { core::mem::transmute(f) };
        unsafe { g(&mut cpu, &mut node, 0) };
        Some(cpu as u64)
    }

    #[inline(always)]
    fn cpu_syscall(&self) -> Option<u64> {
        let (mut cpu, mut node) = (0u32, 0u32);
        unsafe {
            syscall3(SYS_GETCPU, &mut cpu as *mut u32 as usize,
                     &mut node as *mut u32 as usize, 0);
        }
        Some(cpu as u64)
    }
}

// No bare `send`/`recv` in this ABI: `sendto`/`recvfrom` with a null address on a connected socket.
pub const SYS_SOCKET: usize = nr(198, 41);
pub const SYS_BIND: usize = nr(200, 49);
pub const SYS_CONNECT: usize = nr(203, 42);
pub const SYS_SENDTO: usize = nr(206, 44);
pub const SYS_RECVFROM: usize = nr(207, 45);
/// Do not block in `recvfrom`.
const MSG_DONTWAIT: usize = 0x40;
/// No `SIGPIPE` from a send on a closed stream: an error return instead.
const MSG_NOSIGNAL: usize = 0x4000;
pub const SYS_IOCTL: usize = nr(29, 16);
/// `SIOCSIFFLAGS`: set an interface's flags.
const SIOCSIFFLAGS: usize = 0x8914;
/// `IFF_UP | IFF_RUNNING`.
const IFF_UP_RUNNING: u16 = 0x41;

/// Bring `lo` up. A minimal initramfs leaves it down, and bind to `127.0.0.1` then fails with `EADDRNOTAVAIL`.
/// `struct ifreq` is 40 bytes: name in the first 16, flags as a `short` at offset 16.
fn bring_lo_up() -> bool {
    let fd = unsafe { syscall3(SYS_SOCKET, 2, 2, 0) };
    if fd < 0 { return false; }
    let mut ifr = [0u8; 40];
    ifr[0] = b'l';
    ifr[1] = b'o';
    ifr[16..18].copy_from_slice(&IFF_UP_RUNNING.to_ne_bytes());
    let rc = unsafe {
        syscall3(SYS_IOCTL, fd as usize, SIOCSIFFLAGS, ifr.as_ptr() as usize)
    };
    rc >= 0
}

/// A 16-byte `sockaddr_in`: family, port in network order, IPv4, padding.
fn sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&2u16.to_le_bytes());   // AF_INET
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip);
    sa
}

struct NetSlot(core::cell::UnsafeCell<(isize, bool)>);
unsafe impl Sync for NetSlot {}
static NET: NetSlot = NetSlot(core::cell::UnsafeCell::new((-1isize, false)));
/// The TCP bulk lanes' stream (`tcp_open`).
static TCP: NetSlot = NetSlot(core::cell::UnsafeCell::new((-1isize, false)));

impl Net for LinuxAbi {
    fn net_ready(&self) -> bool { true }

    fn net_setup(&self, local_port: u16, peer_port: u16) -> Result<(), i64> {
        // `127.0.0.1` here, the node's own address on AzOS: both are delivered inside the node.
        // `lo` starts down. The child brings it up too, and that is harmless.
        bring_lo_up();

        let fd = unsafe { syscall3(SYS_SOCKET, 2, 2, 0) };   // AF_INET, SOCK_DGRAM
        if fd < 0 { return Err(-2000 + fd as i64); }
        let local = sockaddr_in([127, 0, 0, 1], local_port);
        let peer = sockaddr_in([127, 0, 0, 1], peer_port);
        unsafe {
            let rb = syscall3(SYS_BIND, fd as usize, local.as_ptr() as usize, 16);
            if rb < 0 { return Err(-3000 + rb as i64); }
            let rc = syscall3(SYS_CONNECT, fd as usize, peer.as_ptr() as usize, 16);
            if rc < 0 { return Err(-4000 + rc as i64); }
            *NET.0.get() = (fd, true);
        }
        Ok(())
    }

    #[inline(always)]
    fn net_round_trip(&self) -> Option<usize> {
        let (fd, ok) = unsafe { *NET.0.get() };
        if !ok { return None; }
        let out = [0xA5u8; NET_PAYLOAD];
        unsafe {
            if syscall6(SYS_SENDTO, fd as usize, out.as_ptr() as usize, NET_PAYLOAD, 0, 0, 0)
                != NET_PAYLOAD as isize { return None; }
        }
        // `MSG_DONTWAIT`: Linux would otherwise block. AzOS `recv` cannot, so a blocking call would time sleep against poll. Both poll with yield.
        let mut buf = [0u8; NET_PAYLOAD];
        for _ in 0..NET_POLL_BUDGET {
            let n = unsafe {
                syscall6(SYS_RECVFROM, fd as usize, buf.as_mut_ptr() as usize,
                         NET_PAYLOAD, MSG_DONTWAIT, 0, 0)
            };
            if n > 0 { return Some(n as usize); }
            unsafe { syscall0(SYS_SCHED_YIELD) };
        }
        None
    }

    fn net_stop_echo(&self) {
        let (fd, ok) = unsafe { *NET.0.get() };
        if !ok { return; }
        let out = [super::bench_core::NET_STOP; NET_PAYLOAD];
        unsafe { syscall6(SYS_SENDTO, fd as usize, out.as_ptr() as usize, NET_PAYLOAD, 0, 0, 0); }
    }

    /// `VSBENCH_TCP_PORT=` from init's environment (a kernel command-line word, as `VSBENCH_LANES`). The TCP pass also passes `ip=`, so `eth0` is configured before init.
    fn tcp_peer_port(&self) -> Option<u16> {
        let p = TCP_PORT_ENV.load(core::sync::atomic::Ordering::Relaxed);
        if p == 0 { return None; }
        let mut buf = [0u8; 8];
        let mut n = 0usize;
        while n < buf.len() {
            let b = unsafe { core::ptr::read((p + n) as *const u8) };
            if b == 0 { break; }
            buf[n] = b;
            n += 1;
        }
        super::bench_core::parse_port(&buf[..n])
    }

    fn tcp_open(&self, port: u16) -> Result<(), i64> {
        let fd = unsafe { syscall3(SYS_SOCKET, 2, 1, 0) };   // AF_INET, SOCK_STREAM
        if fd < 0 { return Err(-2000 + fd as i64); }
        let peer = sockaddr_in(super::bench_core::TCP_HOST_IP, port);
        // Blocking connect, as AzOS's.
        let rc = unsafe { syscall3(SYS_CONNECT, fd as usize, peer.as_ptr() as usize, 16) };
        if rc < 0 {
            unsafe { syscall1(SYS_CLOSE, fd as usize) };
            return Err(-4000 + rc as i64);
        }
        unsafe { *TCP.0.get() = (fd, true) };
        Ok(())
    }

    /// `MSG_DONTWAIT`, as the AzOS call (which cannot block): `EAGAIN` is 0.
    #[inline(always)]
    fn tcp_send(&self, buf: &[u8]) -> isize {
        let (fd, ok) = unsafe { *TCP.0.get() };
        if !ok { return -1; }
        let r = unsafe {
            syscall6(SYS_SENDTO, fd as usize, buf.as_ptr() as usize, buf.len(),
                     MSG_DONTWAIT | MSG_NOSIGNAL, 0, 0)
        };
        if r == EAGAIN { 0 } else { r }
    }

    /// `MSG_DONTWAIT`: `EAGAIN` is 0, end of stream is -1 (AzOS's answer).
    #[inline(always)]
    fn tcp_recv(&self, buf: &mut [u8]) -> isize {
        let (fd, ok) = unsafe { *TCP.0.get() };
        if !ok { return -1; }
        let r = unsafe {
            syscall6(SYS_RECVFROM, fd as usize, buf.as_mut_ptr() as usize, buf.len(),
                     MSG_DONTWAIT, 0, 0)
        };
        match r {
            EAGAIN => 0,
            0 => -1,
            r => r,
        }
    }

    fn tcp_close(&self) {
        let (fd, ok) = unsafe { *TCP.0.get() };
        if !ok { return; }
        unsafe { syscall1(SYS_CLOSE, fd as usize) };
        unsafe { *TCP.0.get() = (-1, false) };
    }

    fn net_echo(&self, n: u64) {
        let (fd, ok) = unsafe { *NET.0.get() };
        if !ok { return; }
        let mut buf = [0u8; NET_PAYLOAD];
        let mut served = 0u64;
        while served < n {
            let got = unsafe {
                syscall6(SYS_RECVFROM, fd as usize, buf.as_mut_ptr() as usize,
                         NET_PAYLOAD, MSG_DONTWAIT, 0, 0)
            };
            if got > 0 && buf[0] == super::bench_core::NET_STOP { return; }
            if got > 0 {
                unsafe {
                    syscall6(SYS_SENDTO, fd as usize, buf.as_ptr() as usize,
                             got as usize, 0, 0, 0);
                }
                served += 1;
            } else {
                unsafe { syscall0(SYS_SCHED_YIELD) };
            }
        }
    }

    /// AzOS twin: UDP to `255.255.255.255:9` through the NIC. No init, so `eth0` is brought up as 10.0.2.15 (QEMU user net, AzOS's address) and bound with `SO_BINDTODEVICE` (limited broadcast needs a device when there is no default route).
    /// `SO_BROADCAST` is required to send there. No NIC: the first ioctl fails and the lane prints no number.
    fn egress_setup(&self) -> Result<(), i64> {
        let fd = unsafe { syscall3(SYS_SOCKET, 2, 2, 0) };   // AF_INET, SOCK_DGRAM
        if fd < 0 { return Err(-2000 + fd as i64); }
        let mut ifr = [0u8; 40];
        ifr[..4].copy_from_slice(b"eth0");
        ifr[16..32].copy_from_slice(&sockaddr_in([10, 0, 2, 15], 0));
        let ra = unsafe { syscall3(SYS_IOCTL, fd as usize, SIOCSIFADDR, ifr.as_ptr() as usize) };
        if ra < 0 { return Err(-5000 + ra as i64); }
        let mut ifr = [0u8; 40];
        ifr[..4].copy_from_slice(b"eth0");
        ifr[16..18].copy_from_slice(&IFF_UP_RUNNING.to_ne_bytes());
        let ru = unsafe { syscall3(SYS_IOCTL, fd as usize, SIOCSIFFLAGS, ifr.as_ptr() as usize) };
        if ru < 0 { return Err(-6000 + ru as i64); }
        let one: i32 = 1;
        let dev = *b"eth0\0";
        unsafe {
            let rb = syscall5(SYS_SETSOCKOPT, fd as usize, SOL_SOCKET, SO_BROADCAST,
                              &one as *const i32 as usize, 4);
            if rb < 0 { return Err(-7000 + rb as i64); }
            let rd = syscall5(SYS_SETSOCKOPT, fd as usize, SOL_SOCKET, SO_BINDTODEVICE,
                              dev.as_ptr() as usize, dev.len());
            if rd < 0 { return Err(-8000 + rd as i64); }
            let peer = sockaddr_in([255, 255, 255, 255], 9);
            let rc = syscall3(SYS_CONNECT, fd as usize, peer.as_ptr() as usize, 16);
            if rc < 0 { return Err(-4000 + rc as i64); }
            *EGRESS.0.get() = (fd, true);
        }
        Ok(())
    }

    #[inline(always)]
    fn egress_send(&self) -> bool {
        let (fd, ok) = unsafe { *EGRESS.0.get() };
        if !ok { return false; }
        let out = [0x5Au8; NET_PAYLOAD];
        unsafe {
            syscall6(SYS_SENDTO, fd as usize, out.as_ptr() as usize, NET_PAYLOAD, 0, 0, 0)
                == NET_PAYLOAD as isize
        }
    }

    /// `eth1`. Errors: -1 no such interface, -2xxx and -3xxx the sockets, -4xxx a mapping, -5xxx an option (a kernel without
    /// `XDP_SOCKETS` already failed at -3xxx), -6xxx `bpf`, -7xxx bind.
    fn nicq_open(&self) -> Result<[u8; 6], i64> {
        let (x, mac) = Xsk::open()?;
        // SAFETY: one thread runs the lanes, and no other reference to the slot is alive.
        unsafe { *XSK.0.get() = Some(x) };
        Ok(mac)
    }

    #[inline(always)]
    fn nicq_push(&self, frame: &[u8]) -> bool {
        xsk().is_some_and(|x| x.push(frame))
    }

    #[inline(always)]
    fn nicq_flush(&self) {
        if let Some(x) = xsk().filter(|x| x.tx.wants_call()) {
            // SAFETY: no buffer; the socket stays open.
            unsafe { syscall6(SYS_SENDTO, x.fd, 0, 0, MSG_DONTWAIT, 0, 0) };
        }
    }

    /// A frame comes back once its driver has freed it, which is later than AzOS's "handed to the NIC"; the difference is one ring of
    /// frames at the end of the lane.
    #[inline(always)]
    fn nicq_all_sent(&self) -> bool {
        xsk().is_some_and(|x| {
            x.reap();
            x.n_free == super::bench_core::NICQ_SLOTS
        })
    }

    #[inline(always)]
    fn nicq_pop(&self, buf: &mut [u8; super::bench_core::NICQ_BUF]) -> Option<(usize, usize)> {
        xsk()?.pop(buf)
    }

    /// `MSG_DONTWAIT`: AzOS refuses a full ring, so a blocking send would be another algorithm under one label.
    #[inline(always)]
    fn egress_send_len(&self, len: usize) -> bool {
        // SAFETY: one thread runs the lanes, and no other reference to the slot is alive.
        let (fd, ok) = unsafe { *EGRESS.0.get() };
        let data = &super::bench_core::PPS_DATA[..len];
        // SAFETY: `data` lives past the call and `len` is its length.
        ok && unsafe { syscall6(SYS_SENDTO, fd as usize, data.as_ptr() as usize, len, MSG_DONTWAIT, 0, 0) == len as isize }
    }
}

// AF_XDP (include/uapi/linux/if_xdp.h, bpf.h, if_link.h).
pub const SYS_BPF: usize = nr(280, 321);
pub const SYS_GETSOCKOPT: usize = nr(209, 55);
const AF_XDP: usize = 44;
const SOCK_RAW: usize = 3;
const SOL_XDP: usize = 283;
const XDP_MMAP_OFFSETS: usize = 1;
const XDP_RX_RING: usize = 2;
const XDP_TX_RING: usize = 3;
const XDP_UMEM_REG: usize = 4;
const XDP_UMEM_FILL_RING: usize = 5;
const XDP_UMEM_COMPLETION_RING: usize = 6;
/// Where each ring is mapped from, in the order of `struct xdp_mmap_offsets`: rx, tx, fill, completion.
const XDP_PGOFF: [usize; 4] = [0, 0x8000_0000, 0x1_0000_0000, 0x1_8000_0000];
/// `XDP_COPY | XDP_USE_NEED_WAKEUP`: the kernel copies, as AzOS does, and says when it wants a call.
const XDP_BIND: u16 = 1 << 1 | 1 << 3;
const XDP_RING_NEED_WAKEUP: u32 = 1;
const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
const BPF_MAP_CREATE: usize = 0;
const BPF_MAP_UPDATE_ELEM: usize = 2;
const BPF_PROG_LOAD: usize = 5;
const BPF_LINK_CREATE: usize = 28;
const BPF_MAP_TYPE_XSKMAP: u64 = 17;
const BPF_PROG_TYPE_XDP: u64 = 6;
const BPF_XDP: u64 = 37;
const SIOCGIFHWADDR: usize = 0x8927;
const SIOCGIFINDEX: usize = 0x8933;
/// Bytes of a frame of the umem. The first [`NICQ_SLOTS`] are for receive, the rest for transmit.
const UMEM_FRAME: usize = 2048;

/// One ring of the socket: its index words, its flags and its entries.
#[derive(Clone, Copy)]
struct XskRing {
    prod: usize,
    cons: usize,
    flags: usize,
    ring: usize,
}

impl XskRing {
    #[inline(always)]
    fn word(at: usize) -> &'static core::sync::atomic::AtomicU32 {
        // SAFETY: an aligned word of a ring mapped for the life of the process.
        unsafe { &*(at as *const core::sync::atomic::AtomicU32) }
    }
    /// The next entry to read, if the kernel produced one.
    #[inline(always)]
    fn front(&self) -> Option<u32> {
        use core::sync::atomic::Ordering::{Acquire, Relaxed};
        let c = Self::word(self.cons).load(Relaxed);
        (Self::word(self.prod).load(Acquire) != c).then_some(c)
    }
    /// Move this side's word past entry `i`.
    #[inline(always)]
    fn pass(word: usize, i: u32) {
        Self::word(word).store(i.wrapping_add(1), core::sync::atomic::Ordering::Release);
    }
    /// Entry `i`, `size` bytes each.
    #[inline(always)]
    fn entry(&self, i: u32, size: usize) -> *mut u64 {
        (self.ring + (i as usize % super::bench_core::NICQ_SLOTS) * size) as *mut u64
    }
    #[inline(always)]
    fn wants_call(&self) -> bool {
        Self::word(self.flags).load(core::sync::atomic::Ordering::Relaxed) & XDP_RING_NEED_WAKEUP != 0
    }
}

/// `struct xdp_desc`: address, then length and options.
const XDP_DESC: usize = 16;

struct Xsk {
    fd: usize,
    umem: usize,
    rx: XskRing,
    tx: XskRing,
    fill: XskRing,
    done: XskRing,
    /// Transmit frames of the umem nobody has.
    free: [u64; super::bench_core::NICQ_SLOTS],
    n_free: usize,
}

struct XskSlot(core::cell::UnsafeCell<Option<Xsk>>);
// SAFETY: only the thread that runs the lanes touches the slot.
unsafe impl Sync for XskSlot {}
static XSK: XskSlot = XskSlot(core::cell::UnsafeCell::new(None));

/// Single-threaded: the only reference while a lane calls.
#[allow(clippy::mut_from_ref)]
fn xsk() -> Option<&'static mut Xsk> {
    // SAFETY: one thread runs the lanes, and no other reference to the slot is alive.
    unsafe { (*XSK.0.get()).as_mut() }
}

/// `bpf(cmd, attr)`; the words `attr` leaves out are zero.
fn bpf(cmd: usize, attr: &[u64]) -> Result<u64, i64> {
    let mut a = [0u64; 16];
    a[..attr.len()].copy_from_slice(attr);
    // SAFETY: `a` and what its words point at live past the call.
    match unsafe { syscall3(SYS_BPF, cmd, a.as_ptr() as usize, core::mem::size_of_val(&a)) } {
        r if r < 0 => Err(-6000 + r as i64),
        r => Ok(r as u64),
    }
}

/// Send what arrives on queue 0 of `ifindex` to the socket: `bpf_redirect_map(&map, ctx->rx_queue_index, XDP_PASS)`, attached in the
/// generic mode, which every driver has.
fn xdp_attach(ifindex: u32, fd: usize) -> Result<(), i64> {
    let map = bpf(BPF_MAP_CREATE, &[BPF_MAP_TYPE_XSKMAP | 4 << 32, 4 | 1 << 32])?;
    let (key, value) = (0u32, fd as u32);
    bpf(BPF_MAP_UPDATE_ELEM, &[map, &key as *const u32 as u64, &value as *const u32 as u64])?;
    let insn = |code: u8, regs: u8, off: u16, imm: u32| code as u64 | (regs as u64) << 8 | (off as u64) << 16 | (imm as u64) << 32;
    let prog = [
        insn(0x61, 0x12, 16, 0),         // r2 = *(u32 *)(r1 + 16)
        insn(0x18, 0x11, 0, map as u32), // r1 = map
        insn(0, 0, 0, 0),
        insn(0xb7, 0x03, 0, 2),          // r3 = XDP_PASS
        insn(0x85, 0, 0, 51),            // call bpf_redirect_map
        insn(0x95, 0, 0, 0),             // exit
    ];
    let license = b"Dual MIT/GPL\0";
    let prog = bpf(BPF_PROG_LOAD, &[BPF_PROG_TYPE_XDP | (prog.len() as u64) << 32, prog.as_ptr() as u64, license.as_ptr() as u64])?;
    bpf(BPF_LINK_CREATE, &[prog | (ifindex as u64) << 32, BPF_XDP | (XDP_FLAGS_SKB_MODE as u64) << 32]).map(|_| ())
}

impl Xsk {
    fn open() -> Result<(Xsk, [u8; 6]), i64> {
        use super::bench_core::NICQ_SLOTS as N;
        let step = |code: i64, r: isize| if r < 0 { Err(code + r as i64) } else { Ok(r as usize) };
        // The socket's own ioctls do not reach the device.
        // SAFETY: no memory is passed.
        let ctl = step(-2000, unsafe { syscall3(SYS_SOCKET, 2, 2, 0) })?;
        let ask = |request: usize, flags: u16| {
            let mut ifr = [0u8; 40];
            ifr[..4].copy_from_slice(b"eth1");
            ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
            // SAFETY: `ifr` is a whole `struct ifreq`, written in place.
            let r = unsafe { syscall3(SYS_IOCTL, ctl, request, ifr.as_mut_ptr() as usize) };
            // No such interface, first of all.
            if r < 0 { Err(-1i64) } else { Ok(ifr) }
        };
        let index = ask(SIOCGIFINDEX, 0)?;
        let ifindex = u32::from_ne_bytes([index[16], index[17], index[18], index[19]]);
        let hw = ask(SIOCGIFHWADDR, 0)?;
        let mac = [hw[18], hw[19], hw[20], hw[21], hw[22], hw[23]];
        ask(SIOCSIFFLAGS, IFF_UP_RUNNING)?;

        // SAFETY: no memory is passed.
        let fd = step(-3000, unsafe { syscall3(SYS_SOCKET, AF_XDP, SOCK_RAW, 0) })?;
        let len = 2 * N * UMEM_FRAME;
        // SAFETY: a new mapping where the kernel chooses.
        let umem = step(-4000, unsafe { syscall6(SYS_MMAP, 0, len, PROT_READ_WRITE, MAP_PRIVATE_ANONYMOUS, usize::MAX, 0) })?;
        // SAFETY: every caller passes a live value and its size.
        let set = |what: usize, at: usize, size: usize| step(-5000, unsafe { syscall5(SYS_SETSOCKOPT, fd, SOL_XDP, what, at, size) });
        // `struct xdp_umem_reg`: address, length, then chunk size and three zeros.
        let reg = [umem as u64, len as u64, UMEM_FRAME as u64, 0];
        set(XDP_UMEM_REG, reg.as_ptr() as usize, 32)?;
        let slots = N as u32;
        for ring in [XDP_UMEM_FILL_RING, XDP_UMEM_COMPLETION_RING, XDP_RX_RING, XDP_TX_RING] {
            set(ring, &slots as *const u32 as usize, 4)?;
        }
        // `struct xdp_mmap_offsets`: producer, consumer, entries and flags of each ring.
        let mut off = [[0u64; 4]; 4];
        let mut size = 128u32;
        // SAFETY: `off` has the 128 bytes `size` says; both live past the call.
        step(-5000, unsafe {
            syscall5(SYS_GETSOCKOPT, fd, SOL_XDP, XDP_MMAP_OFFSETS, off.as_mut_ptr() as usize, &mut size as *mut u32 as usize)
        })?;
        let ring = |i: usize, entry: usize| {
            let o = off[i].map(|v| v as usize);
            // SAFETY: a new mapping where the kernel chooses.
            let at = step(-4000, unsafe {
                syscall6(SYS_MMAP, 0, o[2] + N * entry, PROT_READ_WRITE, MAP_SHARED_POPULATE, fd, XDP_PGOFF[i])
            })?;
            Ok::<_, i64>(XskRing { prod: at + o[0], cons: at + o[1], ring: at + o[2], flags: at + o[3] })
        };
        let (rx, tx, fill, done) = (ring(0, XDP_DESC)?, ring(1, XDP_DESC)?, ring(2, 8)?, ring(3, 8)?);
        for i in 0..N as u32 {
            // SAFETY: the ring has `N` entries, all still this side's.
            unsafe { *fill.entry(i, 8) = i as u64 * UMEM_FRAME as u64 };
            XskRing::pass(fill.prod, i);
        }
        // `struct sockaddr_xdp`: family and flags, interface, queue 0, no shared umem.
        let sa = [AF_XDP as u32 | (XDP_BIND as u32) << 16, ifindex, 0, 0];
        // SAFETY: `sa` is a whole `struct sockaddr_xdp`.
        step(-7000, unsafe { syscall3(SYS_BIND, fd, sa.as_ptr() as usize, 16) })?;
        xdp_attach(ifindex, fd)?;
        let free = core::array::from_fn(|i| ((N + i) * UMEM_FRAME) as u64);
        Ok((Xsk { fd, umem, rx, tx, fill, done, free, n_free: N }, mac))
    }

    /// Take back the frames the NIC is done with.
    #[inline(always)]
    fn reap(&mut self) {
        while let Some(i) = self.done.front() {
            // SAFETY: `front` says the kernel wrote this entry and waits for `pass`.
            self.free[self.n_free] = unsafe { *self.done.entry(i, 8) };
            self.n_free += 1;
            XskRing::pass(self.done.cons, i);
        }
    }

    #[inline(always)]
    fn push(&mut self, frame: &[u8]) -> bool {
        if self.n_free == 0 { self.reap(); }
        if self.n_free == 0 { return false; }
        self.n_free -= 1;
        let addr = self.free[self.n_free];
        // As many entries as frames: a free frame has a free entry.
        let i = XskRing::word(self.tx.prod).load(core::sync::atomic::Ordering::Relaxed);
        // SAFETY: `addr` is a chunk nobody else has, longer than a frame, and the entry is this side's until `pass`.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), (self.umem + addr as usize) as *mut u8, frame.len());
            let d = self.tx.entry(i, XDP_DESC);
            *d = addr;
            *d.add(1) = frame.len() as u64;
        }
        XskRing::pass(self.tx.prod, i);
        true
    }

    #[inline(always)]
    fn pop(&mut self, buf: &mut [u8]) -> Option<(usize, usize)> {
        let Some(i) = self.rx.front() else {
            if self.fill.wants_call() {
                // SAFETY: no buffer; the socket stays open.
                unsafe { syscall6(SYS_RECVFROM, self.fd, 0, 0, MSG_DONTWAIT, 0, 0) };
            }
            return None;
        };
        let d = self.rx.entry(i, XDP_DESC);
        // SAFETY: `front` says the kernel wrote this entry, two words, and waits for `pass`.
        let (addr, len) = unsafe { (*d, (*d.add(1) as u32 as usize).min(buf.len())) };
        // SAFETY: the chunk is this side's until it goes back below, and `len` fits both.
        unsafe { core::ptr::copy_nonoverlapping((self.umem + addr as usize) as *const u8, buf.as_mut_ptr(), len) };
        XskRing::pass(self.rx.cons, i);
        let j = XskRing::word(self.fill.prod).load(core::sync::atomic::Ordering::Relaxed);
        // SAFETY: as many entries as receive chunks: a chunk in hand has a free entry.
        unsafe { *self.fill.entry(j, 8) = addr & !(UMEM_FRAME as u64 - 1) };
        XskRing::pass(self.fill.prod, j);
        Some((0, len))
    }
}

/// The egress lane's socket (`egress_setup`).
static EGRESS: NetSlot = NetSlot(core::cell::UnsafeCell::new((-1isize, false)));
/// `setsockopt`, `SOL_SOCKET`, `SO_BROADCAST`, `SO_BINDTODEVICE`. `SIOCSIFADDR` sets an interface's IPv4 address.
pub const SYS_SETSOCKOPT: usize = nr(208, 54);
const SOL_SOCKET: usize = 1;
const SO_BROADCAST: usize = 6;
const SO_BINDTODEVICE: usize = 25;
const SIOCSIFADDR: usize = 0x8916;

// Twins of `main.rs` `ring_lanes` and `ioring_lanes`. Counts, batch sizes and labels are `main.rs`'s, so the two sides count the same work.
pub const SYS_CLOSE: usize = nr(57, 3);
pub const SYS_FUTEX: usize = nr(98, 202);
pub const SYS_CLOCK_NANOSLEEP: usize = nr(115, 230);
pub const SYS_IO_URING_SETUP: usize = nr(425, 425);
pub const SYS_IO_URING_ENTER: usize = nr(426, 426);

/// `FUTEX_WAIT` / `FUTEX_WAKE` without `FUTEX_PRIVATE_FLAG`: the ring page is shared with a forked child (another `mm`), and a private futex is keyed by address space. The shared key (inode + offset) matches AzOS notify's (region, offset).
const FUTEX_WAIT: usize = 0;
const FUTEX_WAKE: usize = 1;
const EAGAIN: isize = -11;
const EFAULT: isize = -14;
const ETIME: i32 = -62;
const ETIMEDOUT: isize = -110;
/// `MAP_SHARED | MAP_ANONYMOUS`: the ring page, inherited by the fork.
const MAP_SHARED_ANONYMOUS: usize = 0x21;
const TIMER_ABSTIME: usize = 1;
/// An absolute `CLOCK_MONOTONIC` time already past: AzOS's `sleep_until_ns(0)` and `OP_TIMER` with deadline 0.
static TS_ZERO: Timespec = Timespec { tv_sec: 0, tv_nsec: 0 };
/// `azos_libsys::RING_WAIT_NS` (lost-wake backstop) as a relative `timespec`, so both sides give up after the same wait.
static RING_WAIT_TS: Timespec = Timespec {
    tv_sec: (azos_libsys::RING_WAIT_NS / 1_000_000_000) as i64,
    tv_nsec: (azos_libsys::RING_WAIT_NS % 1_000_000_000) as i64,
};

#[inline(always)]
fn futex_wake(addr: usize, n: u32) -> isize {
    unsafe { syscall3(SYS_FUTEX, addr, FUTEX_WAKE, n as usize) }
}

/// `timeout` null = no limit, as AzOS's `SYS_FUTEX_WAIT` with `WAIT_FOREVER`.
#[inline(always)]
fn futex_wait(addr: usize, expected: u32, timeout: *const Timespec) -> isize {
    unsafe { syscall4(SYS_FUTEX, addr, FUTEX_WAIT, expected as usize, timeout as usize) }
}

use azos_libsys::{RingSleep, RingStats, RingStep, SharedMap, SpscRing};

/// `azos_libsys::ring_sleep`, with `futex` where AzOS has notify.
fn ring_sleep(s: RingSleep, woke: impl FnOnce(), stats: &mut RingStats) {
    if let RingSleep::Wait { addr, expected } = s {
        stats.waits += 1;
        if futex_wait(addr, expected, &RING_WAIT_TS) == ETIMEDOUT {
            stats.timeouts += 1;
        }
        woke();
    }
}

/// `azos_libsys::ring_push`: same decisions (the shared pure core), Linux kernel entry.
fn ring_push(r: &SpscRing, v: u64, stats: &mut RingStats) {
    loop {
        match r.try_push(v) {
            #[cfg(feature = "ring-stream-canary")]
            RingStep::Done => {
                stats.wakes += 1;
                let _ = futex_wake(r.base(), 1);
                return;
            }
            #[cfg(not(feature = "ring-stream-canary"))]
            RingStep::Done => return,
            RingStep::DoneWake { addr } => {
                stats.wakes += 1;
                let _ = futex_wake(addr, 1);
                return;
            }
            RingStep::Blocked => ring_sleep(r.producer_sleep(), || r.producer_woke(), stats),
        }
    }
}

/// `azos_libsys::ring_pop`, likewise.
fn ring_pop(r: &SpscRing, stats: &mut RingStats) -> u64 {
    loop {
        match r.try_pop() {
            (RingStep::Done, v) => return v,
            (RingStep::DoneWake { addr }, v) => {
                stats.wakes += 1;
                let _ = futex_wake(addr, 1);
                return v;
            }
            (RingStep::Blocked, _) => ring_sleep(r.consumer_sleep(), || r.consumer_woke(), stats),
        }
    }
}

/// Server half, `serve.rs`'s `ring_serve`: pop, answer per tag, return on `TAG_STOP`.
fn ring_serve(abi: &impl Abi, req: &SpscRing<'_>, resp: &SpscRing<'_>) {
    use super::ipc_proto::ring;
    let mut st = RingStats::default();
    let (mut items, mut ops0) = (0u64, 0u64);
    loop {
        let v = ring_pop(req, &mut st);
        match v >> 56 {
            ring::TAG_PING => ring_push(resp, v.wrapping_add(1), &mut st),
            ring::TAG_STREAM => {
                if items == 0 { ops0 = st.waits + st.wakes; }
                items += 1;
            }
            ring::TAG_STREAM_END => {
                let ops = (st.waits + st.wakes).saturating_sub(ops0);
                ring_push(resp, (items << 32) | (ops & 0xFFFF_FFFF), &mut st);
                ring_push(resp, abi.current_cpu().unwrap_or(u64::MAX), &mut st);
                items = 0;
            }
            ring::TAG_STOP => {
                ring_push(resp, ring::RING_STOP_ACK, &mut st);
                return;
            }
            _ => {}
        }
    }
}

/// What `make` finds in `len` zeroed bytes that a forked child shares, or the refusal's `errno`.
fn shared<T>(len: usize, make: fn(SharedMap<'static>) -> Option<T>) -> Result<T, isize> {
    // SAFETY: a new mapping where the kernel chooses.
    let va = unsafe { syscall6(SYS_MMAP, 0, len, PROT_READ_WRITE, MAP_SHARED_ANONYMOUS, usize::MAX, 0) };
    if va < 0 { return Err(va); }
    // SAFETY: the pages just mapped, which nothing unmaps, and only the two sides' rings touch them.
    unsafe { SharedMap::from_mapping(va as usize, len) }.and_then(make).ok_or(-1)
}

/// 0 in the child, its pid here, or an `errno`.
fn fork() -> isize {
    // SAFETY: no stack and no thread pointer are given: the child runs on its own copy of this single thread's memory.
    unsafe { syscall5(SYS_CLONE, SIGCHLD, 0, 0, 0, 0) }
}

/// Twin of `main.rs` `ring_lanes` (`notify-wake-empty`, `notify-wait-eagain`, `ring-pingpong`, `ring-stream`): same pure ring, protocol, counts and canary. Notify on the head word before any peer (holds 0, expected 1): wake 0, wait `-EAGAIN`, unmapped wake `-EFAULT` (-14).
/// AzOS's server is `VSSRV.ELF` and receives `Cap<Shm>` by fast IPC. Linux forks a child after `MAP_SHARED | MAP_ANONYMOUS`. That setup is outside every measured batch.
pub fn ring_lanes(abi: &impl Abi, floor_ns: u64) {
    use super::bench_core::{batch, N_VDSO, PAGE};
    use super::ipc_proto::ring::*;
    use super::{fail_line, ipc::{N_RING, N_RING_STREAM, N_RING_WARM, RING_CANARY_DIVISOR}, put_u, report};

    let Ok((req, resp)) = shared(PAGE as usize, ring_pair).map_err(|e| fail_line(abi, b"ring mmap shared", e as i64)) else { return };
    req.init();
    resp.init();

    let w0 = req.base();
    let t_wk = batch(N_VDSO, || { core::hint::black_box(futex_wake(w0, 1)); });
    let t_wt = batch(N_VDSO, || { core::hint::black_box(futex_wait(w0, 1, core::ptr::null())); });
    if futex_wake(w0, 1) != 0 || futex_wait(w0, 1, core::ptr::null()) != EAGAIN {
        fail_line(abi, b"notify empty-path answers", -1);
    } else {
        report(abi, b"notify-wake-empty", t_wk, N_VDSO, floor_ns);
        report(abi, b"notify-wait-eagain", t_wt, N_VDSO, floor_ns);
    }
    if futex_wake(0x1000, 1) != EFAULT {
        fail_line(abi, b"notify on an unmapped address", futex_wake(0x1000, 1) as i64);
    }

    match fork() {
        0 => { ring_serve(abi, &req, &resp); exit(0) }
        pid if pid > 0 => {}
        rc => { fail_line(abi, b"ring server fork", rc as i64); return; }
    }

    let mut st = RingStats::default();
    let mut bad = 0u64;
    for i in 0..N_RING_WARM {
        ring_push(&req, ring_tag(TAG_PING, i), &mut st);
        if ring_pop(&resp, &mut st) != ring_tag(TAG_PING, i) + 1 { bad += 1; }
    }
    let mut st = RingStats::default();
    let sw0 = abi.ctx_switches();
    let mut i = 0u64;
    let t_pp = batch(N_RING, || {
        ring_push(&req, ring_tag(TAG_PING, i), &mut st);
        if ring_pop(&resp, &mut st) != ring_tag(TAG_PING, i) + 1 { bad += 1; }
        i += 1;
    });
    let sw1 = abi.ctx_switches();
    if bad != 0 || st.timeouts != 0 {
        fail_line(abi, b"ring-pingpong wrong answers or lost wakes", -((bad + st.timeouts) as i64));
    } else {
        report(abi, b"ring-pingpong", t_pp, N_RING, floor_ns);
        abi.write(b"[VSBENCH] ring-pingpong client entries: waits=");
        put_u(abi, st.waits);
        abi.write(b" wakes=");
        put_u(abi, st.wakes);
        if let (Some((v0, i0)), Some((v1, i1))) = (sw0, sw1) {
            abi.write(b" switches=");
            put_u(abi, (v1 - v0) + (i1 - i0));
        }
        abi.write(b" over ");
        put_u(abi, N_RING);
        abi.write(b" round trips\n");
    }

    let mut st = RingStats::default();
    let mut peer_entries = 0u64;
    let mut peer_hart = u64::MAX;
    let sw_st0 = abi.ctx_switches();
    let t_st = batch(1, || {
        for i in 0..N_RING_STREAM {
            ring_push(&req, ring_tag(TAG_STREAM, i), &mut st);
        }
        ring_push(&req, ring_tag(TAG_STREAM_END, 0), &mut st);
        peer_entries = ring_pop(&resp, &mut st);
        peer_hart = ring_pop(&resp, &mut st);
    });
    let sw_st1 = abi.ctx_switches();
    let (peer_count, peer_ops) = (peer_entries >> 32, peer_entries & 0xFFFF_FFFF);
    let my_hart = abi.current_cpu().unwrap_or(u64::MAX - 1);
    let client_ops = st.waits + st.wakes;
    if peer_count != N_RING_STREAM || st.timeouts != 0 {
        fail_line(abi, b"ring-stream lost items or wakes", -(st.timeouts as i64) - 1);
    } else {
        report(abi, b"ring-stream", t_st, N_RING_STREAM, floor_ns);
    }
    abi.write(b"[VSBENCH] ring-stream kernel entries: client=");
    put_u(abi, client_ops);
    abi.write(b" server=");
    put_u(abi, peer_ops);
    abi.write(b" over ");
    put_u(abi, N_RING_STREAM);
    abi.write(b" items, client hart=");
    put_u(abi, my_hart);
    abi.write(b" server hart=");
    put_u(abi, peer_hart);
    // The client's own context switches over the stream window (`getrusage`).
    let sw = match (sw_st0, sw_st1) {
        (Some((v0, i0)), Some((v1, i1))) => Some((v1 - v0) + (i1 - i0)),
        _ => None,
    };
    if let Some(n) = sw {
        abi.write(b" client switches=");
        put_u(abi, n);
    }
    abi.write(b"\n");
    // The canary. AzOS's bound (`main.rs`) assumes the two sides alternate in whole ring-fulls on one hart. Linux preempts a waker, and its tick preempts mid-ring, so the consumer drains a partial ring and sleeps on EMPTY. Those entries are legitimate (the core enters only on `Blocked` or `DoneWake` after a sleep) but count the scheduler: 571 against a bound of 512 at `-smp 1` under `-icount`.
    // A broken ring enters without a switch behind it (a wake on every push, a spurious `Blocked` that returns at once). On one hart each side runs only while the other is switched out, and one run enters at most twice, so each side stays within 2 x (client switches + 1). Fail only when the ring-full bound is exceeded in total and either side exceeds that. Measured: a correct ring 290 + 287 against 522 per side; `ring-stream-canary` (a wake on every push) 4119 + 1323 against 2608.
    let ops = client_ops + peer_ops;
    let side_bound = sw.map(|n| 2 * (n + 1)).unwrap_or(0);
    if my_hart == peer_hart && ops * RING_CANARY_DIVISOR > N_RING_STREAM
        && (client_ops > side_bound || peer_ops > side_bound)
    {
        fail_line(abi, b"ring-stream entered the kernel while neither empty nor full", ops as i64);
    }

    ring_push(&req, ring_tag(TAG_STOP, 0), &mut st);
    if ring_pop(&resp, &mut st) != RING_STOP_ACK {
        fail_line(abi, b"ring stop", -5);
    }
}

/// Twin of `main.rs` `frame_lanes`: same `SpscBytes` / `BytesProducer` / `frame_consume`, forked child producing, `futex` for notify, `MAP_SHARED | MAP_ANONYMOUS` of the same size.
pub fn frame_lanes(abi: &impl Abi, floor_ns: u64) {
    use super::bench_core::batch;
    use super::ipc_proto::frame::*;
    use super::{fail_line, ipc::{frame_consume, frame_report, FrameRun, N_FRAMES}};
    use azos_libsys::{BytesProducer, Publish};
    let Ok(r) = shared(FRAME_RING_BYTES, frame_ring).map_err(|e| fail_line(abi, b"frame mmap shared", e as i64)) else { return };
    // Producer side is set up before the fork, as VSSRV does before answering the setup call.
    let mut p = BytesProducer::new(r);
    match fork() {
        0 => {
            let mut st = RingStats::default();
            let mut i = 0u64;
            while i <= N_FRAMES {
                if p.is_full() {
                    if let RingSleep::Wait { addr, expected } = p.producer_sleep() {
                        st.waits += 1;
                        let _ = futex_wait(addr, expected, &RING_WAIT_TS);
                        p.producer_woke();
                    }
                    continue;
                }
                let pr = if i < N_FRAMES {
                    p.push_with(0, |dst, room| frame_fill(dst, room, i))
                } else {
                    let mut s = [0u8; FRAME_STATS_BYTES];
                    s[..8].copy_from_slice(&st.waits.to_le_bytes());
                    s[8..].copy_from_slice(&st.wakes.to_le_bytes());
                    p.push(0, &s)
                };
                if pr == Publish::Wake {
                    st.wakes += 1;
                    let _ = futex_wake(r.base(), 1);
                }
                i += 1;
            }
            exit(0)
        }
        pid if pid > 0 => {}
        rc => { fail_line(abi, b"frame producer fork", rc as i64); return; }
    }
    let mut run = FrameRun::default();
    let t = batch(1, || {
        run = frame_consume(&r, N_FRAMES,
            |a, e| futex_wait(a, e, &RING_WAIT_TS) == ETIMEDOUT,
            |a| { let _ = futex_wake(a, 1); });
    });
    frame_report(abi, t, &run, floor_ns);
}

// The `io_uring` ABI (`include/uapi/linux/io_uring.h`) by hand, no liburing, for the same reason there is no libc.

const IORING_OFF_SQ_RING: usize = 0;
const IORING_OFF_CQ_RING: usize = 0x800_0000;
const IORING_OFF_SQES: usize = 0x1000_0000;
const IORING_ENTER_GETEVENTS: usize = 1;
const IORING_OP_NOP: u8 = 0;
const IORING_OP_TIMEOUT: u8 = 11;
const IORING_OP_READ: u8 = 22;
const IORING_OP_WRITE: u8 = 23;
const IORING_OP_RECV: u8 = 27;
const IORING_TIMEOUT_ABS: u32 = 1;
/// `MAP_SHARED | MAP_POPULATE`, what liburing maps the rings with.
const MAP_SHARED_POPULATE: usize = 0x01 | 0x8000;
/// AzOS's ring holds 32 entries (`RING_SQ_SIZE`); the largest batch is 32.
const URING_ENTRIES: u32 = 32;
const SQE_BYTES: usize = 64;
const CQE_BYTES: usize = 16;
/// `struct io_uring_params` as 30 `u32`s: 10 of header, then `io_sqring_offsets` (10..20) and `io_cqring_offsets` (20..30).
const P_SQ_ENTRIES: usize = 0;
const P_CQ_ENTRIES: usize = 1;
const P_SQ_HEAD: usize = 10;
const P_SQ_TAIL: usize = 11;
const P_SQ_MASK: usize = 12;
const P_SQ_ARRAY: usize = 16;
const P_CQ_HEAD: usize = 20;
const P_CQ_TAIL: usize = 21;
const P_CQ_MASK: usize = 22;
const P_CQES: usize = 25;

struct Uring {
    fd: usize,
    sq: usize,
    sq_len: usize,
    cq: usize,
    cq_len: usize,
    sqes: usize,
    sqes_len: usize,
    p: [u32; 30],
}

impl Uring {
    fn setup() -> Result<Uring, isize> {
        Self::setup_sized(URING_ENTRIES)
    }

    fn setup_sized(entries: u32) -> Result<Uring, isize> {
        let mut p = [0u32; 30];
        let fd = unsafe { syscall2(SYS_IO_URING_SETUP, entries as usize, p.as_mut_ptr() as usize) };
        if fd < 0 { return Err(fd); }
        let fd = fd as usize;
        let sq_len = p[P_SQ_ARRAY] as usize + p[P_SQ_ENTRIES] as usize * 4;
        let cq_len = p[P_CQES] as usize + p[P_CQ_ENTRIES] as usize * CQE_BYTES;
        let sqes_len = p[P_SQ_ENTRIES] as usize * SQE_BYTES;
        let map = |len: usize, off: usize| unsafe {
            syscall6(SYS_MMAP, 0, len, PROT_READ_WRITE, MAP_SHARED_POPULATE, fd, off)
        };
        let sq = map(sq_len, IORING_OFF_SQ_RING);
        let cq = map(cq_len, IORING_OFF_CQ_RING);
        let sqes = map(sqes_len, IORING_OFF_SQES);
        for m in [sq, cq, sqes] {
            if m < 0 { return Err(m); }
        }
        Ok(Uring { fd, sq: sq as usize, sq_len, cq: cq as usize, cq_len, sqes: sqes as usize, sqes_len, p })
    }

    #[inline(always)]
    fn word(&self, base: usize, off_idx: usize) -> &core::sync::atomic::AtomicU32 {
        unsafe { &*((base + self.p[off_idx] as usize) as *const core::sync::atomic::AtomicU32) }
    }

    /// One SQE, whole (liburing's `io_uring_prep_rw` writes every field too).
    #[inline(always)]
    fn push(&self, op: u8, fd: i32, addr: usize, len: u32, off: u64, op_flags: u32, user: u64) -> bool {
        use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
        let tail = self.word(self.sq, P_SQ_TAIL).load(Relaxed);
        let head = self.word(self.sq, P_SQ_HEAD).load(Acquire);
        if tail.wrapping_sub(head) >= self.p[P_SQ_ENTRIES] { return false; }
        let mask = unsafe { *((self.sq + self.p[P_SQ_MASK] as usize) as *const u32) };
        let idx = tail & mask;
        let sqe = self.sqes + idx as usize * SQE_BYTES;
        unsafe {
            core::ptr::write_bytes(sqe as *mut u8, 0, SQE_BYTES);
            core::ptr::write(sqe as *mut u8, op);
            core::ptr::write((sqe + 4) as *mut i32, fd);
            core::ptr::write((sqe + 8) as *mut u64, off);
            core::ptr::write((sqe + 16) as *mut u64, addr as u64);
            core::ptr::write((sqe + 24) as *mut u32, len);
            core::ptr::write((sqe + 28) as *mut u32, op_flags);
            core::ptr::write((sqe + 32) as *mut u64, user);
            core::ptr::write((self.sq + self.p[P_SQ_ARRAY] as usize + idx as usize * 4) as *mut u32, idx);
        }
        self.word(self.sq, P_SQ_TAIL).store(tail.wrapping_add(1), Release);
        true
    }

    /// Submit `n` and wait until `n` complete. AzOS's submit returns with completions posted, and an io_uring timer completes from its hrtimer, so the wait makes the batches the same unit.
    #[inline(always)]
    fn submit_and_wait(&self, n: u32) -> isize {
        unsafe {
            syscall6(SYS_IO_URING_ENTER, self.fd, n as usize, n as usize,
                     IORING_ENTER_GETEVENTS, 0, 0)
        }
    }

    #[inline(always)]
    fn pop(&self) -> Option<(u64, i32)> {
        use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
        let head = self.word(self.cq, P_CQ_HEAD).load(Relaxed);
        let tail = self.word(self.cq, P_CQ_TAIL).load(Acquire);
        if head == tail { return None; }
        let mask = unsafe { *((self.cq + self.p[P_CQ_MASK] as usize) as *const u32) };
        let cqe = self.cq + self.p[P_CQES] as usize + (head & mask) as usize * CQE_BYTES;
        let (user, res) = unsafe {
            (core::ptr::read(cqe as *const u64), core::ptr::read((cqe + 8) as *const i32))
        };
        self.word(self.cq, P_CQ_HEAD).store(head.wrapping_add(1), Release);
        Some((user, res))
    }

    fn destroy(&self) {
        unsafe {
            syscall2(SYS_MUNMAP, self.sqes, self.sqes_len);
            syscall2(SYS_MUNMAP, self.cq, self.cq_len);
            syscall2(SYS_MUNMAP, self.sq, self.sq_len);
            syscall1(SYS_CLOSE, self.fd);
        }
    }
}

/// Twin of `main.rs` `ioring_lanes`: `chan-call`, `sleep-until0`, and `ioring-{nop,chan,tmr} xN` for the same N, over real `io_uring`.
/// `nop`: `IORING_OP_NOP` against AzOS's NOP, completes 0. `chan`: a pipe in one process (AzOS's channel is one task), `IORING_OP_WRITE` of 8 then `IORING_OP_READ` of 8, pairs in one batch, both complete 8. Twin `chan-call` is `write`+`read` on that pipe, quoted per operation (one pair = two).
/// `tmr`: `IORING_OP_TIMEOUT` with an absolute deadline of 0 on `CLOCK_MONOTONIC`, already past, completes `-ETIME`. Twin `sleep-until0` is `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, 0)`. Not AzOS's mechanism: AzOS completes a past deadline in the submit. Linux arms an hrtimer that has already expired and completes it from the timer interrupt, so this batch includes that wait. The number says so.
/// Each batch submits N and waits for N (`io_uring_enter(fd, N, N, GETEVENTS)`, one call). Every completion is checked, as on AzOS. A wrong one prints `FAIL rc=`. The CQ drain is inside the measurement.
pub fn ioring_lanes(abi: &impl Abi, floor_ns: u64) {
    use super::bench_core::{batch, ns_per_op};
    use super::ioring::{label_n, IORING_BATCHES, N_IORING_OPS};
    use super::{put_i, put_u, report};

    let ring = match Uring::setup() {
        Ok(r) => r,
        Err(rc) => {
            abi.write(b"[VSBENCH] ioring-batch: FAIL rc=");
            put_i(abi, rc as i64);
            abi.write(b" (create)\n");
            return;
        }
    };
    let mut pipe = [0i32; 2];
    let rc = unsafe { syscall2(SYS_PIPE2, pipe.as_mut_ptr() as usize, 0) };
    if rc < 0 {
        abi.write(b"[VSBENCH] ioring-batch: FAIL rc=");
        put_i(abi, rc as i64);
        abi.write(b" (channel create)\n");
        ring.destroy();
        return;
    }
    let (rd, wr) = (pipe[0], pipe[1]);
    // The message at offset 0; receives land at 64, as on AzOS.
    let mut data = [0u8; 72];
    data[..8].copy_from_slice(b"vsbench!");
    let msg = data.as_ptr() as usize;
    let inbox = msg + 64;

    let drain = |n: u32, want: &dyn Fn(u32) -> i32, bad: &mut u32, last: &mut i64| {
        let mut i = 0;
        while let Some((_, result)) = ring.pop() {
            if result != want(i) {
                *bad += 1;
                *last = result as i64;
            }
            i += 1;
        }
        if i != n { *bad += 1; }
    };
    let fail = |what: &[u8], bad: u32, last: i64| {
        abi.write(b"[VSBENCH] ioring-batch ");
        abi.write(what);
        abi.write(b": FAIL rc=");
        put_i(abi, last);
        abi.write(b" in ");
        put_u(abi, bad as u64);
        abi.write(b" batches\n");
    };

    // Syscall twins, per operation.
    let chan_pairs = N_IORING_OPS / 2;
    let mut buf = [0u8; 8];
    let mut twin_bad = 0u32;
    let t_chan = batch(chan_pairs, || {
        if unsafe { syscall3(SYS_WRITE, wr as usize, msg, 8) } != 8 { twin_bad += 1; }
        if unsafe { syscall3(SYS_READ, rd as usize, buf.as_mut_ptr() as usize, 8) } != 8 { twin_bad += 1; }
    });
    let t_tmr = batch(N_IORING_OPS, || {
        let rc = unsafe {
            syscall4(SYS_CLOCK_NANOSLEEP, CLOCK_MONOTONIC as usize, TIMER_ABSTIME,
                     &TS_ZERO as *const Timespec as usize, 0)
        };
        if rc != 0 { twin_bad += 1; }
    });
    if twin_bad != 0 {
        fail(b"twins", twin_bad, -1);
        return;
    }
    report(abi, b"chan-call       ", t_chan, N_IORING_OPS, floor_ns);
    report(abi, b"sleep-until0    ", t_tmr, N_IORING_OPS, floor_ns);
    let chan_call_ns = ns_per_op(t_chan, N_IORING_OPS);
    let tmr_call_ns = ns_per_op(t_tmr, N_IORING_OPS);

    let ts0 = &TS_ZERO as *const Timespec as usize;
    let mut be = [0u32; 3];
    for &n in IORING_BATCHES.iter() {
        let iters = N_IORING_OPS / n as u64;
        for (k, prefix) in [&b"ioring-nop  x"[..], b"ioring-chan x", b"ioring-tmr  x"].iter().enumerate() {
            if k == 1 && n < 2 { continue; }
            let (mut bad, mut last) = (0u32, 0i64);
            let t = batch(iters, || {
                for i in 0..n {
                    let ok = match k {
                        0 => ring.push(IORING_OP_NOP, -1, 0, 0, 0, 0, i as u64),
                        1 if i % 2 == 0 => ring.push(IORING_OP_WRITE, wr, msg, 8, u64::MAX, 0, i as u64),
                        1 => ring.push(IORING_OP_READ, rd, inbox, 8, u64::MAX, 0, i as u64),
                        _ => ring.push(IORING_OP_TIMEOUT, -1, ts0, 1, 0, IORING_TIMEOUT_ABS, i as u64),
                    };
                    if !ok { bad += 1; }
                }
                let rc = ring.submit_and_wait(n);
                if rc != n as isize { bad += 1; last = rc as i64; }
                match k {
                    0 => drain(n, &|_| 0, &mut bad, &mut last),
                    1 => drain(n, &|_| 8, &mut bad, &mut last),
                    _ => drain(n, &|_| ETIME, &mut bad, &mut last),
                }
            });
            if bad != 0 {
                fail(prefix, bad, last);
                continue;
            }
            let (label, len) = label_n(prefix, n);
            report(abi, &label[..len], t, iters * n as u64, floor_ns);
            let per_op = ns_per_op(t, iters * n as u64);
            let twin = [floor_ns, chan_call_ns, tmr_call_ns][k];
            if be[k] == 0 && per_op <= twin { be[k] = n; }
        }
    }
    abi.write(b"[VSBENCH] ioring-batch break-even N (0 = never): nop=");
    put_u(abi, be[0] as u64);
    abi.write(b" chan=");
    put_u(abi, be[1] as u64);
    abi.write(b" tmr=");
    put_u(abi, be[2] as u64);
    abi.write(b"\n");

    unsafe {
        syscall1(SYS_CLOSE, rd as usize);
        syscall1(SYS_CLOSE, wr as usize);
    }
    ring.destroy();
}

/// Twin of `ring_setup_lanes`: `io_uring_setup`, its three `mmap`s, their `munmap`s and the `close`. The kernel frees the ring's pages from a work item, after the `close` returned: that part is not in the number.
pub fn ring_setup_lanes(abi: &impl Abi, floor_ns: u64) {
    use super::bench_core::batch;
    use super::ioring::{label_n, N_RING_SETUPS, RING_SETUP_SIZES};
    use super::{put_i, report};

    for &n in RING_SETUP_SIZES.iter() {
        let mut bad = 0i64;
        let t = batch(N_RING_SETUPS, || match Uring::setup_sized(n) {
            Ok(ring) => ring.destroy(),
            Err(rc) => bad = rc as i64,
        });
        if bad != 0 {
            abi.write(b"[VSBENCH] ring-setup: FAIL rc=");
            put_i(abi, bad);
            abi.write(b" (create)\n");
            continue;
        }
        let (label, len) = label_n(b"ring-setup x", n);
        report(abi, &label[..len], t, N_RING_SETUPS, floor_ns);
    }
}

/// Twin of `ioring_deep_lanes`: `ioring-deep xN`, NOP batches on one io_uring of 1024 submission entries (and its default 2048 completions).
pub fn ioring_deep_lanes(abi: &impl Abi, floor_ns: u64) {
    use super::bench_core::batch;
    use super::ioring::{label_n, DEEP_BATCHES, N_DEEP_OPS};
    use super::{put_i, put_u, report};

    let ring = match Uring::setup_sized(1024) {
        Ok(r) => r,
        Err(rc) => {
            abi.write(b"[VSBENCH] ioring-deep: FAIL rc=");
            put_i(abi, rc as i64);
            abi.write(b" (create)\n");
            return;
        }
    };
    for &n in DEEP_BATCHES.iter() {
        let (mut bad, mut last) = (0u32, 0i64);
        let iters = N_DEEP_OPS / n as u64;
        let t = batch(iters, || {
            for i in 0..n {
                if !ring.push(IORING_OP_NOP, -1, 0, 0, 0, 0, i as u64) { bad += 1; }
            }
            let rc = ring.submit_and_wait(n);
            if rc != n as isize { bad += 1; last = rc as i64; }
            let mut got = 0;
            while let Some((_, result)) = ring.pop() {
                if result != 0 { bad += 1; last = result as i64; }
                got += 1;
            }
            if got != n { bad += 1; }
        });
        if bad != 0 {
            abi.write(b"[VSBENCH] ioring-deep: FAIL rc=");
            put_i(abi, last);
            abi.write(b" in ");
            put_u(abi, bad as u64);
            abi.write(b" batches\n");
            continue;
        }
        let (label, len) = label_n(b"ioring-deep x", n);
        report(abi, &label[..len], t, N_DEEP_OPS, floor_ns);
    }
    ring.destroy();
}

/// `ioring-recv` (`ioring_recv_lanes` in `main.rs`): `companion_client`'s receive poll, on a quiet bound datagram socket, as `recv-call` and as N `IORING_OP_RECV` in one `io_uring_enter` (`ioring-recv xN`).
/// Both use `MSG_DONTWAIT`, so the receive returns `-EAGAIN` at once (AzOS answers `0`: nothing queued) instead of arming a poll. Linux has no registered-buffer socket receive, so AzOS's `ioring-rfix` has no counterpart.
pub fn ioring_recv_lanes(abi: &impl Abi, floor_ns: u64) {
    use super::bench_core::batch;
    use super::ioring::{label_n, IORING_BATCHES, N_IORING_OPS, RECV_LANE_BYTES, RECV_LANE_PORT};
    use super::{put_i, put_u, report};

    const EAGAIN: i32 = -11;
    let fail = |what: &[u8], rc: i64| {
        abi.write(b"[VSBENCH] ioring-recv ");
        abi.write(what);
        abi.write(b": FAIL rc=");
        put_i(abi, rc);
        abi.write(b"\n");
    };
    bring_lo_up();
    let fd = unsafe { syscall3(SYS_SOCKET, 2, 2, 0) }; // AF_INET, SOCK_DGRAM
    if fd < 0 {
        return fail(b"(socket)", fd as i64);
    }
    let local = sockaddr_in([127, 0, 0, 1], RECV_LANE_PORT);
    let rb = unsafe { syscall3(SYS_BIND, fd as usize, local.as_ptr() as usize, 16) };
    if rb < 0 {
        unsafe { syscall1(SYS_CLOSE, fd as usize) };
        return fail(b"(bind)", rb as i64);
    }
    let ring = match Uring::setup() {
        Ok(r) => r,
        Err(rc) => {
            unsafe { syscall1(SYS_CLOSE, fd as usize) };
            return fail(b"(create)", rc as i64);
        }
    };
    let mut buf = [0u8; RECV_LANE_BYTES];
    let at = buf.as_mut_ptr() as usize;

    let mut twin_bad = 0u32;
    let t_call = batch(N_IORING_OPS, || {
        let n = unsafe { syscall6(SYS_RECVFROM, fd as usize, at, RECV_LANE_BYTES, MSG_DONTWAIT, 0, 0) };
        if n != EAGAIN as isize { twin_bad += 1; }
    });
    if twin_bad != 0 {
        fail(b"twin", -1);
    } else {
        report(abi, b"recv-call       ", t_call, N_IORING_OPS, floor_ns);
        for &n in IORING_BATCHES.iter() {
            let iters = N_IORING_OPS / n as u64;
            let (mut bad, mut last) = (0u32, 0i64);
            let t = batch(iters, || {
                for i in 0..n {
                    if !ring.push(IORING_OP_RECV, fd as i32, at, RECV_LANE_BYTES as u32, 0, MSG_DONTWAIT as u32, i as u64) {
                        bad += 1;
                    }
                }
                let rc = ring.submit_and_wait(n);
                if rc != n as isize { bad += 1; last = rc as i64; }
                let mut got = 0;
                while let Some((_, result)) = ring.pop() {
                    if result != EAGAIN { bad += 1; last = result as i64; }
                    got += 1;
                }
                if got != n { bad += 1; }
            });
            if bad != 0 {
                abi.write(b"[VSBENCH] ioring-recv x: FAIL rc=");
                put_i(abi, last);
                abi.write(b" in ");
                put_u(abi, bad as u64);
                abi.write(b" batches\n");
                continue;
            }
            let (label, len) = label_n(b"ioring-recv x", n);
            report(abi, &label[..len], t, iters * n as u64, floor_ns);
        }
    }
    unsafe { syscall1(SYS_CLOSE, fd as usize) };
    ring.destroy();
}

/// `timer-periodic`'s sleep: `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, deadline)`, restarted on `EINTR`.
pub fn sleep_until_abs_ns(deadline_ns: u64) {
    let ts = Timespec {
        tv_sec: (deadline_ns / 1_000_000_000) as i64,
        tv_nsec: (deadline_ns % 1_000_000_000) as i64,
    };
    loop {
        let rc = unsafe {
            syscall4(SYS_CLOCK_NANOSLEEP, CLOCK_MONOTONIC as usize, TIMER_ABSTIME,
                     &ts as *const Timespec as usize, 0)
        };
        if rc != -4 {
            return;
        }
    }
}

pub const SYS_TIMERFD_CREATE: usize = nr(85, 283);
pub const SYS_TIMERFD_SETTIME: usize = nr(86, 286);

#[repr(C)]
struct Itimerspec { it_interval: Timespec, it_value: Timespec }

/// `periodic-1khz`'s source: a `CLOCK_MONOTONIC` timerfd whose first expiry is the absolute `first_ns` and which repeats every `period_ns`. The descriptor, or a negative errno.
pub fn timerfd_periodic(first_ns: u64, period_ns: u64) -> i64 {
    let fd = unsafe { syscall2(SYS_TIMERFD_CREATE, CLOCK_MONOTONIC as usize, 0) };
    if fd < 0 {
        return fd as i64;
    }
    let spec = Itimerspec {
        it_interval: Timespec { tv_sec: (period_ns / 1_000_000_000) as i64, tv_nsec: (period_ns % 1_000_000_000) as i64 },
        it_value: Timespec { tv_sec: (first_ns / 1_000_000_000) as i64, tv_nsec: (first_ns % 1_000_000_000) as i64 },
    };
    let rc = unsafe { syscall4(SYS_TIMERFD_SETTIME, fd as usize, TIMER_ABSTIME, &spec as *const Itimerspec as usize, 0) };
    if rc < 0 {
        unsafe { syscall1(SYS_CLOSE, fd as usize) };
        return rc as i64;
    }
    fd as i64
}

/// Block until the timerfd has expired since the last read; the number of expiries it stands for, `None` on an error other than `EINTR`.
pub fn timerfd_wait(fd: i64) -> Option<u64> {
    let mut count = 0u64;
    loop {
        let rc = unsafe { syscall3(SYS_READ, fd as usize, &mut count as *mut u64 as usize, 8) };
        if rc == 8 {
            return Some(count);
        }
        if rc != -4 {
            return None;
        }
    }
}

pub fn timerfd_close(fd: i64) {
    unsafe { syscall1(SYS_CLOSE, fd as usize) };
}

/// `sched_setattr`: the only way into `SCHED_DEADLINE` (glibc has no wrapper). Needs `CAP_SYS_NICE`. Admission can refuse with `EBUSY`.
pub const SYS_SCHED_SETATTR: usize = nr(274, 314);

/// `SCHED_DEADLINE`, `linux/sched.h`.
const SCHED_DEADLINE: u64 = 6;

/// Put the caller under `SCHED_DEADLINE`: `runtime_ns` of budget per `period_ns`, relative deadline `deadline_ns`.
/// `struct sched_attr` version 0, 48 bytes, six little-endian words: `size`, `sched_policy`, `sched_flags`, `sched_nice`, `sched_priority`, `sched_runtime`, `sched_deadline`, `sched_period`. `Err` is the kernel's negative errno.
pub fn set_deadline(runtime_ns: u64, deadline_ns: u64, period_ns: u64) -> Result<(), i64> {
    let attr: [u64; 6] = [48 | SCHED_DEADLINE << 32, 0, 0, runtime_ns, deadline_ns, period_ns];
    // SAFETY: `attr` is the 48-byte `sched_attr` the call reads; pid 0 is the caller, flags 0.
    match unsafe { syscall3(SYS_SCHED_SETATTR, 0, attr.as_ptr() as usize, 0) } {
        0 => Ok(()),
        e => Err(e as i64),
    }
}

/// Linux pair of the descriptor-form lanes, same labels AzOS uses (`vsbench_compare.sh` pairs by label). `ipc-call-v2` is `pipe-pingpong` (8 bytes to a forked child and the answer back). `ipc-call-v2-dl` is the same with the pinger in `SCHED_DEADLINE` (90 ms budget, 100 ms period and deadline, so a batch is not throttled).
/// The deadline is the policy's own: nothing carries it to the answering child, which is the point. Refusal (no `CAP_SYS_NICE`, or admission) prints `could not set the scheduling policy rc=` and no number. Policy returns to `SCHED_OTHER` after.
pub fn dl_lanes(abi: &(impl Abi + Proc + Shell), floor_ns: u64) {
    super::proc::pipe_pingpong_with(abi, floor_ns, b"ipc-call-v2", || Ok(()));
    super::proc::pipe_pingpong_with(abi, floor_ns, b"ipc-call-v2-dl", || set_deadline(90_000_000, 100_000_000, 100_000_000));
    set_other();
}

/// `SCHED_FIFO`, `linux/sched.h`.
const SCHED_FIFO: u64 = 1;

/// Put the calling thread under `SCHED_FIFO` at `prio` (1..99), through `sched_setattr`: `sched_nice` and `sched_priority` share the third word. Needs `CAP_SYS_NICE`; `Err` is the kernel's negative errno.
pub fn set_fifo(prio: u32) -> Result<(), i64> {
    let attr: [u64; 6] = [48 | SCHED_FIFO << 32, 0, (prio as u64) << 32, 0, 0, 0];
    // SAFETY: `attr` is the 48-byte `sched_attr` the call reads; pid 0 is the calling thread, flags 0.
    match unsafe { syscall3(SYS_SCHED_SETATTR, 0, attr.as_ptr() as usize, 0) } {
        0 => Ok(()),
        e => Err(e as i64),
    }
}

/// What a parity claim states about the Linux it is made against: the files that say, read when the initramfs has them mounted, `unavailable` when it has not. The tick rate (`CONFIG_HZ`) is in no file that is always there and is not read.
const TWIN_ITEMS: [(&[u8], &[u8]); 8] = [
    (b"kernel", b"/proc/sys/kernel/osrelease\0"),
    (b"cmdline", b"/proc/cmdline\0"),
    (b"preempt", b"/sys/kernel/debug/sched/preempt\0"),
    (b"cpuidle-driver", b"/sys/devices/system/cpu/cpuidle/current_driver\0"),
    (b"cpuidle-governor", b"/sys/devices/system/cpu/cpuidle/current_governor\0"),
    (b"haltpoll", b"/sys/module/haltpoll/parameters/guest_halt_poll_ns\0"),
    (b"meltdown", b"/sys/devices/system/cpu/vulnerabilities/meltdown\0"),
    (b"spectre_v2", b"/sys/devices/system/cpu/vulnerabilities/spectre_v2\0"),
];

/// `[VSBENCH] linux twin <key>=<value>` for each of [`TWIN_ITEMS`], before the scheduler lanes.
pub fn twin_config(abi: &impl Abi) {
    let mut buf = [0u8; 96];
    for (key, path) in TWIN_ITEMS {
        let mut n = 0usize;
        // SAFETY: `path` is NUL-terminated and `buf` is the buffer the read is given with its length.
        unsafe {
            let fd = syscall4(SYS_OPENAT, AT_FDCWD as usize, path.as_ptr() as usize, 0, 0);
            if fd >= 0 {
                let r = syscall3(SYS_READ, fd as usize, buf.as_mut_ptr() as usize, buf.len());
                syscall1(SYS_CLOSE, fd as usize);
                if r > 0 {
                    n = r as usize;
                }
            }
        }
        abi.write(b"[VSBENCH] linux twin ");
        abi.write(key);
        abi.write(b"=");
        if n == 0 {
            abi.write(b"unavailable");
        } else {
            for b in buf[..n].iter_mut() {
                if *b == b'\n' || *b == b'\r' {
                    *b = b' ';
                }
            }
            abi.write(buf[..n].trim_ascii_end());
        }
        abi.write(b"\n");
    }
    abi.write(b"[VSBENCH] linux twin hz=not read\n");
}

/// Back to `SCHED_OTHER`, nice 0: `sched_attr` with policy 0.
pub fn set_other() {
    let other: [u64; 6] = [48, 0, 0, 0, 0, 0];
    // SAFETY: `other` is the 48-byte `sched_attr` the call reads.
    let _ = unsafe { syscall3(SYS_SCHED_SETATTR, 0, other.as_ptr() as usize, 0) };
}

const CGROUP_DIR: &[u8] = b"/sys/fs/cgroup";
/// `cpu.max` period, microseconds: `cap_pct` percent of one CPU is `cap_pct * 1000` of it.
const CPU_MAX_PERIOD_US: u32 = 100_000;
const O_WRONLY: usize = 1;
const EEXIST: isize = -17;
const EBUSY: isize = -16;
const AT_CLKTCK: u64 = 17;

fn append(buf: &mut [u8], at: &mut usize, s: &[u8]) {
    buf[*at..*at + s.len()].copy_from_slice(s);
    *at += s.len();
}

fn append_dec(buf: &mut [u8], at: &mut usize, mut v: u64) {
    let mut d = [0u8; 20];
    let mut i = d.len();
    loop {
        i -= 1;
        d[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 { break; }
    }
    append(buf, at, &d[i..]);
}

/// `/sys/fs/cgroup[/vsb<g>][/<file>]`, NUL-terminated.
fn cg_path(buf: &mut [u8; 96], g: Option<u8>, file: &[u8]) {
    let mut n = 0;
    append(buf, &mut n, CGROUP_DIR);
    if let Some(g) = g {
        append(buf, &mut n, b"/vsb");
        append_dec(buf, &mut n, g as u64);
    }
    if !file.is_empty() {
        append(buf, &mut n, b"/");
        append(buf, &mut n, file);
    }
    buf[n] = 0;
}

fn file_write(path: &[u8], data: &[u8]) -> Result<(), i64> {
    let fd = unsafe { syscall4(SYS_OPENAT, AT_FDCWD as usize, path.as_ptr() as usize, O_WRONLY, 0) };
    if fd < 0 { return Err(fd as i64); }
    let n = unsafe { syscall3(SYS_WRITE, fd as usize, data.as_ptr() as usize, data.len()) };
    unsafe { syscall1(SYS_CLOSE, fd as usize) };
    if n != data.len() as isize { return Err(n as i64); }
    Ok(())
}

fn file_read(path: &[u8], buf: &mut [u8]) -> Result<usize, i64> {
    let fd = unsafe { syscall4(SYS_OPENAT, AT_FDCWD as usize, path.as_ptr() as usize, 0, 0) };
    if fd < 0 { return Err(fd as i64); }
    let n = unsafe { syscall3(SYS_READ, fd as usize, buf.as_mut_ptr() as usize, buf.len()) };
    unsafe { syscall1(SYS_CLOSE, fd as usize) };
    if n < 0 { return Err(n as i64); }
    Ok(n as usize)
}

/// The text of a group file or `/proc` file up to its first newline.
fn first_line(buf: &[u8], n: usize) -> &[u8] {
    let s = &buf[..n];
    &s[..s.iter().position(|&b| b == b'\n').unwrap_or(s.len())]
}

fn mkdir_ok(path: &[u8]) -> Result<(), i64> {
    let r = unsafe { syscall3(SYS_MKDIRAT, AT_FDCWD as usize, path.as_ptr() as usize, 0o755) };
    if r < 0 && r != EEXIST { return Err(r as i64); }
    Ok(())
}

fn mount_ok(src: &[u8], dir: &[u8], fstype: &[u8]) -> Result<(), i64> {
    let r = unsafe { syscall5(SYS_MOUNT, src.as_ptr() as usize, dir.as_ptr() as usize, fstype.as_ptr() as usize, 0, 0) };
    if r < 0 && r != EBUSY { return Err(r as i64); }
    Ok(())
}

/// The cgroup v2 `cpu` controller: `cpu.weight` and `cpu.max` of the groups the bench makes.
impl super::bench_core::Domains for LinuxAbi {
    fn domain_prepare(&self) -> Result<(), i64> {
        mkdir_ok(b"/sys\0")?;
        mkdir_ok(b"/sys/fs\0")?;
        mkdir_ok(b"/sys/fs/cgroup\0")?;
        mkdir_ok(b"/proc\0")?;
        mount_ok(b"cgroup2\0", b"/sys/fs/cgroup\0", b"cgroup2\0")?;
        mount_ok(b"proc\0", b"/proc\0", b"proc\0")?;
        let mut p = [0u8; 96];
        cg_path(&mut p, None, b"cgroup.subtree_control");
        file_write(&p, b"+cpu")
    }

    fn domain_group(&self, g: u8, weight: u32, cap_pct: u32) -> Result<(), i64> {
        let mut p = [0u8; 96];
        cg_path(&mut p, Some(g), b"");
        mkdir_ok(&p)?;
        let mut v = [0u8; 32];
        let mut n = 0;
        append_dec(&mut v, &mut n, weight as u64);
        cg_path(&mut p, Some(g), b"cpu.weight");
        file_write(&p, &v[..n])?;
        n = 0;
        if cap_pct == 0 { append(&mut v, &mut n, b"max"); } else { append_dec(&mut v, &mut n, cap_pct as u64 * 1000); }
        append(&mut v, &mut n, b" ");
        append_dec(&mut v, &mut n, CPU_MAX_PERIOD_US as u64);
        cg_path(&mut p, Some(g), b"cpu.max");
        file_write(&p, &v[..n])
    }

    fn domain_enter(&self, g: u8) -> Result<(), i64> {
        let mut p = [0u8; 96];
        cg_path(&mut p, Some(g), b"cgroup.procs");
        file_write(&p, b"0")
    }

    fn domain_id(&self) -> Option<u64> {
        let mut b = [0u8; 128];
        let n = file_read(b"/proc/self/cgroup\0", &mut b).ok()?;
        let line = first_line(&b, n);
        if line.is_empty() { return None; }
        Some(line.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &c| (h ^ c as u64).wrapping_mul(0x0000_0100_0000_01b3)))
    }

    fn domain_config(&self) {
        self.write(b"[VSBENCH] linux domain-config: kernel=");
        let mut b = [0u8; 256];
        match file_read(b"/proc/version\0", &mut b) {
            Ok(n) => self.write(first_line(&b, n)),
            Err(_) => self.write(b"unknown"),
        }
        self.write(b" HZ=");
        let mut a = [0u8; 512];
        let hz = file_read(b"/proc/self/auxv\0", &mut a).ok().and_then(|n| {
            a[..n].chunks_exact(16).find_map(|c| {
                let k = u64::from_ne_bytes(c[..8].try_into().unwrap());
                (k == AT_CLKTCK).then(|| u64::from_ne_bytes(c[8..].try_into().unwrap()))
            })
        });
        match hz { Some(h) => crate::put_u(self, h), None => self.write(b"unknown") }
        self.write(b" cgroup2.controllers=");
        let mut r = [0u8; 64];
        let mut p = [0u8; 96];
        cg_path(&mut p, None, b"cgroup.controllers");
        match file_read(&p, &mut r) {
            Ok(n) => self.write(first_line(&r, n)),
            Err(_) => self.write(b"absent"),
        }
        self.write(b" cpu.max.burst=");
        cg_path(&mut p, Some(0), b"cpu.max.burst");
        match file_read(&p, &mut r) {
            Ok(n) => self.write(first_line(&r, n)),
            Err(_) => self.write(b"absent"),
        }
        self.write(b"\n");
    }
}
