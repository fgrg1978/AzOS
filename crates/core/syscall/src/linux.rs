// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Linux personality: in-kernel
//! translation of Linux syscalls for the tasks whose signed topology row says
//! `abi = "linux"`, behind Kconfig `PERSONALITY_LINUX`.
//!
//! # Two forms
//!
//! With Kconfig `PERSONALITY_LINUX_RUNTIME` a Linux row is hosted by the ring-3 runtime
//! (`userspace/lib/linux_rt`) and this file answers nothing: the kernel
//! reflects the trap (`azos_sched::foreign`) and keeps no Linux state for the
//! task. Both forms are kept; which one a domain runs by default is decided
//! by measuring them against each other, and until then neither replaces the
//! other.
//!
//! # Where it sits
//!
//! `scheduler::current_syscall_verdict` answers `FilterVerdict::Personality`
//! for a Linux task (its per-CPU filter word is 0, set at the context switch
//! from `Task::abi`), and the dispatch hands the call to the personality list
//! (`crate::personality`), whose Linux arm is [`Linux`]. A native task never
//! reaches this file, and with `PERSONALITY_LINUX` off the arm is not compiled.
//!
//! # What is preserved
//!
//! - **Authority.** Every call that touches a kernel object goes through the
//!   native handler that does it for a native task, with the task's own
//!   capability table: a file is opened by the same tree gate and minted as
//!   the same `Cap<File>`, a pipe is the same `Cap<Shm>` region with a
//!   byte ring in it that a native pipe is (`azos_ipc::kpipe`). A Linux row holds
//!   no hardware capability (the topology refuses one), so a Linux image has
//!   exactly the authority its row gives it and nothing the translation adds.
//! - **Seccomp after translation (P5).** Before each native call this asks
//!   the task's filter about the NATIVE number ([`reach`]), and a refusal
//!   kills the task as it would a native one. The profile of a Linux image
//!   lists the native numbers `azos_linux_abi::TABLE` says its calls
//!   reach; `tests/host/seccomp-tests` derives it from the source.
//!
//! # What the personality keeps
//!
//! Per Linux process, in a small pool ([`PROCS`]) whose entry the task's
//! [`State`] names: the descriptor table (small integers onto console /
//! `Cap<File>` handles / pipe regions / open directories), the working
//! directory, and the signal actions and mask. The umask is the
//! personality's one body's (`crate::linux_native`: the hosted runtime's
//! code, instantiated in the kernel for the calls moved to it). The pool
//! entry is written at spawn ([`proc_init`], [`proc_set_startup`]) and
//! dropped at `exit_group`; an entry whose task is gone is reused.
//!
//! `clone` in the fork and vfork shapes ([`sys_clone`]: the child is seeded
//! from its row and shares the parent's open descriptions) and `execve` of
//! an image of the caller's own row ([`sys_execve`]) are answered. Since
//! `clone` also makes threads ([`clone_thread`]), with `futex`,
//! `set_tid_address`, `exit` (the thread) and `exit_group` (the process):
//! the personality entry is the process's, keyed by its id (the group
//! leader's TID), and every thread reaches it.
//!
//! # Not answered yet
//!
//! `posix_spawn`'s `CLONE_VM | CLONE_VFORK` child with a stack, requeue and
//! priority-inheritance futexes, and everything outside
//! `azos_linux_abi::TABLE`, which answers `-ENOSYS` and is reported.
//! (`mprotect`, signal delivery and console input are answered.)

use azos_abi::cap::{ty, CapHandle};
use azos_linux_abi as lx;
use azos_linux_abi::errno as le;
use azos_linux_abi::nr;
use azos_sched::filter::FilterVerdict;
use azos_sync::SpinLock;

use crate::file_ops::file_ops;
use azos_abi::syscall_nr as k;
use azos_linux_abi::signal as sig;
use azos_sched::scheduler::signal as sigst;

/// Linux tasks alive at once (Kconfig `LINUX_PROCS`).
pub(crate) const PROCS: usize = azos_limits::LINUX_PROCS;
const _: () = assert!(PROCS < u8::MAX as usize, "State::proc holds an entry index + 1");
/// Descriptors per Linux task, 0..FDS (Kconfig `LINUX_FDS`).
const FDS: usize = azos_limits::LINUX_FDS;
/// Open directories per Linux task (Kconfig `LINUX_DIRS`).
const DIRS: usize = azos_limits::LINUX_DIRS;
const _: () = assert!(DIRS <= u8::MAX as usize, "FdEnt::dir holds a directory index");
/// Longest directory path kept for an open directory (Kconfig `LINUX_KEPT_PATH_MAX`).
const DIR_PATH_MAX: usize = azos_limits::LINUX_KEPT_PATH_MAX;
const _: () = assert!(DIR_PATH_MAX <= u8::MAX as usize, "DirEnt::len holds the length");
/// Longest working directory (Kconfig `LINUX_CWD_MAX`).
const CWD_MAX: usize = azos_limits::LINUX_CWD_MAX;
const _: () = assert!(CWD_MAX <= u8::MAX as usize, "Proc::cwd_len holds the length");
/// Longest path an open/stat call resolves (Kconfig `LINUX_PATH_MAX`).
const PATH_MAX: usize = azos_limits::LINUX_PATH_MAX;
/// Bytes one read, write, readv or writev moves at most (at most the native
/// clamp, 4096). Kconfig `LINUX_IO_MAX`.
const IO_MAX: usize = azos_limits::LINUX_IO_MAX;
/// Signals with an action slot (1..=64).
const NSIG: usize = 64;
/// Longest image path `/proc/self/exe` resolves to (Kconfig `LINUX_EXE_MAX`).
const EXE_MAX: usize = azos_limits::LINUX_EXE_MAX;
const _: () = assert!(EXE_MAX <= u8::MAX as usize, "Proc::exe_len holds the length");
const _: () = assert!(CWD_MAX <= DIR_PATH_MAX && EXE_MAX <= PATH_MAX, "resolve copies the cwd into a kept-path buffer and the image path into a path buffer");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Closed,
    Console,
    /// A `Cap<File>`.
    Handle,
    /// One end of a pipe: a `Cap<Shm>` region with a byte ring in it, the end
    /// named by `accmode` (0 reads, 1 writes).
    Pipe,
    Dir,
}

#[derive(Clone, Copy, Debug)]
struct FdEnt {
    kind: Kind,
    /// The `Cap<File>` handle for `Handle`, the pipe's `Cap<Shm>` for `Pipe`.
    handle: u32,
    /// The directory slot, for `Dir`.
    dir: u8,
    cloexec: bool,
    nonblock: bool,
    /// The Linux access mode it was opened with (0, 1, 2).
    accmode: u8,
}

const FD_CLOSED: FdEnt = FdEnt { kind: Kind::Closed, handle: 0, dir: 0, cloexec: false, nonblock: false, accmode: 0 };
const FD_CONSOLE: FdEnt = FdEnt { kind: Kind::Console, handle: 0, dir: 0, cloexec: false, nonblock: false, accmode: 2 };

#[derive(Clone, Copy)]
struct DirEnt {
    used: bool,
    len: u8,
    /// The index the next `getdents64` reads.
    next: u32,
    path: [u8; DIR_PATH_MAX],
}

const DIR_FREE: DirEnt = DirEnt { used: false, len: 0, next: 0, path: [0; DIR_PATH_MAX] };

struct Proc {
    /// 0: free.
    tid: u32,
    fds: [FdEnt; FDS],
    dirs: [DirEnt; DIRS],
    cwd: [u8; CWD_MAX],
    cwd_len: u8,
    act: [lx::KSigaction; NSIG],
    /// The topology row (image name) the task runs under: what a forked
    /// child is reseeded from, and the only row `execve` may enter.
    row: [u8; 16],
    row_len: u8,
    /// The image's path, what `/proc/self/exe` names (BusyBox's applets
    /// re-execute it).
    exe: [u8; EXE_MAX],
    exe_len: u8,
    /// Unanswered calls reported so far (bounded: a loop over an unanswered
    /// call must not flood the console).
    reported: u8,
}

const KSA_DFL: lx::KSigaction = lx::KSigaction { handler: 0, flags: 0, restorer: 0, mask: 0 };

const PROC_FREE: Proc = Proc {
    tid: 0,
    fds: [FD_CLOSED; FDS],
    dirs: [DIR_FREE; DIRS],
    cwd: [0; CWD_MAX],
    cwd_len: 0,
    act: [KSA_DFL; NSIG],
    row: [0; 16],
    row_len: 0,
    exe: [0; EXE_MAX],
    exe_len: 0,
    reported: 0,
};

static TABLE: SpinLock<[Proc; PROCS]> = SpinLock::new([PROC_FREE; PROCS]);

/// The ISA's layouts. A Linux task reaches this file only on an ISA that has
/// them: on x86_64 (`None`) spawn refuses a Linux row the ring-3 runtime does
/// not host (`azos_linux_abi::linux_task_runs`), and this file answers no
/// hosted task.
fn arch() -> lx::Arch {
    match lx::Arch::native() {
        Some(a) => a,
        None => unreachable!("no in-kernel Linux table on this ISA"),
    }
}

/// What the Linux personality keeps per task ([`Linux`]'s
/// `Personality::State`): which entry of [`TABLE`] is its process's. Every
/// thread of a process carries its process's (the scheduler copies it to a
/// thread the task starts).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct State {
    /// The entry's index + 1; 0: none.
    proc: u8,
}

impl azos_personality::StateWord for State {
    #[inline(always)]
    fn from_word(w: u64) -> Self {
        State { proc: w as u8 }
    }
    #[inline(always)]
    fn to_word(self) -> u64 {
        u64::from(self.proc)
    }
}

/// The index of the entry the current task's [`State`] names.
fn my_index() -> Option<usize> {
    use azos_personality::StateWord;
    usize::from(State::from_word(azos_sched::scheduler::current_personality_state()).proc).checked_sub(1)
}

/// Run `f` on the current task's entry, the one its [`State`] names. `None`
/// when it has none (a Linux task always has one: a spawn that cannot give
/// it one is refused), or when the entry named is no longer its process's.
fn with_me<R>(f: impl FnOnce(&mut Proc) -> R) -> Option<R> {
    let me = azos_sched::current_proc_tid();
    let i = my_index()?;
    let mut t = TABLE.lock();
    t.get_mut(i).filter(|p| p.tid == me && me != 0).map(f)
}

/// Give Linux child `tid` of row `row` its personality entry: the
/// console on descriptors 0, 1 and 2, working directory `/`. `false` when the
/// pool is full of live Linux tasks; the spawn is then refused.
pub fn proc_init(tid: u32, row: &str, exe: &[u8]) -> bool {
    if row.len() > 16 || exe.len() > EXE_MAX {
        return false;
    }
    let mut t = TABLE.lock();
    let slot = t.iter().position(|p| p.tid == tid).or_else(|| {
        t.iter().position(|p| p.tid == 0 || !azos_sched::scheduler::tid_is_linux(p.tid))
    });
    let Some(i) = slot else { return false };
    if !azos_sched::scheduler::set_task_personality_state(tid, azos_personality::StateWord::to_word(State { proc: i as u8 + 1 })) {
        return false;
    }
    let p = &mut t[i];
    *p = PROC_FREE;
    p.tid = tid;
    p.fds[0] = FD_CONSOLE;
    p.fds[1] = FD_CONSOLE;
    p.fds[2] = FD_CONSOLE;
    p.cwd[0] = b'/';
    p.cwd_len = 1;
    p.row[..row.len()].copy_from_slice(row.as_bytes());
    p.row_len = row.len() as u8;
    p.exe[..exe.len()].copy_from_slice(exe);
    p.exe_len = exe.len() as u8;
    // Its signal words, every disposition the default.
    sigst::attach(tid, 0, ignored_of(&p.act));
    drop(t);
    // Outside `TABLE`: the instance's lock yields while another holds it.
    crate::linux_native::start(i, tid, exe);
    true
}

/// The descriptors the roles a `SYS_SPAWN_EX` lend list gave Linux child
/// `tid` (`azos_linux_abi::startup::fds_from_roles`), and its working
/// directory. `false` when it has no entry.
pub fn proc_set_startup(
    tid: u32,
    roles: &[azos_abi::ushell::RoleEntry; azos_abi::ushell::STARTUP_ROLES],
    flags: u32,
    cwd: &[u8],
) -> bool {
    use azos_linux_abi::startup::FdSource;
    let mut t = TABLE.lock();
    let Some(p) = t.iter_mut().find(|p| p.tid == tid && tid != 0) else { return false };
    for (i, f) in azos_linux_abi::startup::fds_from_roles(roles, flags).iter().enumerate() {
        p.fds[i] = match *f {
            FdSource::Console => FD_CONSOLE,
            // A pipe's region (the shell's, a parent's; a native pipe is an
            // `Anon` region, which the kernel views page by page): `In`
            // reads, any other role writes (`Role::reads`, the rule the
            // kernel counted the child's ends by). A region that is no pipe,
            // or that the child holds without both rights, answers `EBADF`
            // on its first read or write (`pipe_open`).
            FdSource::Handle(h) if CapHandle::from_raw(h).kind() == ty::SHM.raw() => {
                FdEnt { kind: Kind::Pipe, handle: h, accmode: (i != 0) as u8, ..FD_CLOSED }
            }
            FdSource::Handle(h) => FdEnt { kind: Kind::Handle, handle: h, accmode: 2, ..FD_CLOSED },
            FdSource::Closed => FD_CLOSED,
        };
    }
    if !cwd.is_empty() && cwd[0] == b'/' && cwd.len() <= CWD_MAX {
        p.cwd[..cwd.len()].copy_from_slice(cwd);
        p.cwd_len = cwd.len() as u8;
    }
    true
}

/// Does the topology row named `image` say `abi = "linux"`? What `execve`
/// checks to start a Linux image: only a Linux program's `execve` replaces its
/// image with another Linux one (a native program starts one by spawn, which
/// tags it before it runs).
pub fn row_is_linux(image: &str) -> bool {
    azos_topology::get()
        .is_some_and(|t| t.abi_of(image.as_bytes()) == azos_personality::PersonalityId::LINUX)
}

/// 16 bytes for `AT_RANDOM`: from the kernel entropy pool when it is
/// seeded. Before that, a mix of the timebase and the TID: `AT_RANDOM`
/// seeds a stack-protector canary and hash seeds, and an unseeded pool must
/// not stop a spawn, but those bytes are not secret.
pub fn random16() -> [u8; 16] {
    let mut b = [0u8; 16];
    if crate::entropy::fill_kernel(&mut b) {
        return b;
    }
    let mut x = azos_time::now() ^ ((azos_sched::current_task_tid() as u64) << 32);
    for chunk in b.chunks_mut(8) {
        // splitmix64
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
    }
    b
}

// ── Seccomp after translation ───────────────────────────────────────────────

/// Ask the task's filter about native call `num` before the translation
/// makes it. Refused, the task is killed exactly as a native task would be.
fn reach(num: u64) {
    match azos_sched::scheduler::current_native_verdict(num) {
        FilterVerdict::Allow => {}
        FilterVerdict::Audit => crate::handlers::record_seccomp_audit(num as u16),
        FilterVerdict::Deny | FilterVerdict::Personality => {
            SECCOMP_REFUSED.record(num);
            crate::handlers::seccomp_deny_kill(num)
        }
    }
}

// ── Small helpers ───────────────────────────────────────────────────────────

fn neg(e: i64) -> i64 {
    -e
}

fn put_user(ptr: u64, bytes: &[u8]) -> bool {
    ptr != 0 && azos_sched::UserSlice::<u8>::new(ptr, bytes.len()).write_from(bytes).is_ok()
}

fn get_user(ptr: u64, bytes: &mut [u8]) -> bool {
    ptr != 0 && azos_sched::UserSlice::<u8>::new(ptr, bytes.len()).read_into(bytes).is_ok()
}

fn get_u64(ptr: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    get_user(ptr, &mut b).then(|| u64::from_le_bytes(b))
}

/// Copy a NUL-terminated user path into `buf`; its length, or a Linux errno.
fn user_path(ptr: u64, buf: &mut [u8; PATH_MAX]) -> Result<usize, i64> {
    if ptr == 0 {
        return Err(neg(le::EFAULT));
    }
    // A fault, or no NUL within `PATH_MAX`, is `EFAULT` (as it was: the
    // string copy refuses both).
    match azos_sched::UserCStr::new(ptr).read_into(&mut buf[..]) {
        Ok(0) => Err(neg(le::ENOENT)),
        Ok(n) => Ok(n),
        Err(_) => Err(neg(le::EFAULT)),
    }
}

fn fd_get(fd: u64) -> Result<FdEnt, i64> {
    if fd >= FDS as u64 {
        return Err(neg(le::EBADF));
    }
    match with_me(|p| p.fds[fd as usize]) {
        Some(e) if e.kind != Kind::Closed => Ok(e),
        _ => Err(neg(le::EBADF)),
    }
}

/// The lowest closed descriptor at or above `min`, claimed with `ent`.
fn fd_alloc(min: usize, ent: FdEnt) -> Result<usize, i64> {
    with_me(|p| {
        let i = (min..FDS).find(|&i| p.fds[i].kind == Kind::Closed)?;
        p.fds[i] = ent;
        Some(i)
    })
    .flatten()
    .ok_or(neg(le::EMFILE))
}

/// Resolve `path` against `dirfd` (`AT_FDCWD` or an open directory) into
/// `out`; the absolute path's length.
fn resolve(dirfd: u64, path: &[u8], out: &mut [u8; PATH_MAX]) -> Result<usize, i64> {
    // `/proc` is not mounted for a Linux task; its one name a static
    // program relies on is its own image.
    if path == b"/proc/self/exe" {
        let (e, n) = with_me(|p| (p.exe, p.exe_len as usize)).ok_or(neg(le::EBADF))?;
        if n == 0 {
            return Err(neg(le::ENOENT));
        }
        out[..n].copy_from_slice(&e[..n]);
        return Ok(n);
    }
    let mut base = [0u8; DIR_PATH_MAX];
    let base_len;
    if path.first() == Some(&b'/') || dirfd == lx::AT_FDCWD {
        let (c, n) = with_me(|p| (p.cwd, p.cwd_len as usize)).ok_or(neg(le::EBADF))?;
        base[..n].copy_from_slice(&c[..n]);
        base_len = n;
    } else {
        let e = fd_get(dirfd)?;
        if e.kind != Kind::Dir {
            return Err(neg(le::ENOTDIR));
        }
        let d = with_me(|p| p.dirs[e.dir as usize]).ok_or(neg(le::EBADF))?;
        base[..d.len as usize].copy_from_slice(&d.path[..d.len as usize]);
        base_len = d.len as usize;
    }
    lx::join_path(&base[..base_len], path, out).ok_or(neg(le::ENAMETOOLONG))
}

/// The record of `path` beneath the held tree that covers it
/// (`KpathRoot`): what every stat of a path the personality holds is.
fn stat_beneath_held(path: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
    crate::handlers::KpathRoot::covering(path, azos_abi::invoke::NODE_STATAT)?.stat(path)
}

/// Does `path` list beneath the held tree that covers it? A mount point the
/// VFS cannot stat is a directory when it does.
fn lists_beneath_held(path: &[u8]) -> bool {
    crate::handlers::KpathRoot::covering(path, azos_abi::invoke::NODE_READDIR)
        .and_then(|root| root.readdir(path, 0))
        .is_ok_and(|entry| entry.is_some())
}

/// Is `path` a directory? `stat` first; a mount point the VFS cannot stat
/// counts as one when it lists.
fn is_dir(path: &[u8]) -> Result<bool, i64> {
    reach(k::SYS_INVOKE);
    match stat_beneath_held(path) {
        Ok(st) => Ok(st.is_dir()),
        Err(e) => {
            reach(k::SYS_INVOKE);
            if lists_beneath_held(path) {
                Ok(true)
            } else {
                Err(lx::errno_from_native(e, le::ENOENT))
            }
        }
    }
}

// ── The dispatcher ──────────────────────────────────────────────────────────

/// The Linux personality, as the personality list routes it
/// (`crate::personality`).
pub struct Linux;

impl azos_personality::Personality for Linux {
    const ID: azos_personality::PersonalityId = azos_personality::PersonalityId::LINUX;
    const NAME: &'static str = "linux";
    type State = State;
    #[inline(always)]
    fn encode_status(s: azos_abi::error::Status) -> i64 {
        -lx::errno_of_status(s)
    }
}

impl crate::personality::Hooks for Linux {
    #[inline(always)]
    fn runtime() -> bool {
        azos_limits::PERSONALITY_LINUX_RUNTIME
    }

    /// The child's entry in the table, unless the ring-3 runtime hosts it:
    /// then that state is in its own memory, and the kernel keeps none.
    fn on_spawn(child: &azos_sched::spawn::SpawnPrepared, row: &str, exe: &[u8]) -> bool {
        if child.is_hosted() {
            #[cfg(feature = "spawn-log")]
            azos_records::kprintln!(
                "[SPAWN] tid={} {} hosted by the ring-3 runtime (entry in {:#x}..{:#x})",
                child.tid(), row, azos_abi::foreign::RUNTIME_BASE, azos_abi::foreign::RUNTIME_LIMIT,
            );
            return true;
        }
        proc_init(child.tid(), row, exe)
    }

    /// The initial stack a static Linux binary's `_start` reads. A hosted
    /// child gets the startup block of a native child first (its roles and
    /// working directory, which its runtime keeps); one of the in-kernel
    /// translation has them put in its entry. A spawn with no request gives
    /// argv the image's name, no environment, the console on 0..=2, unless
    /// the caller's hook already laid the stack out.
    fn exec_layout(child: &mut azos_sched::spawn::SpawnPrepared, st: Option<&crate::personality::Startup<'_>>, name: &[u8]) -> Option<bool> {
        let Some(st) = st else {
            if child.linux_stack_written() {
                return Some(true);
            }
            let mut argv = [0u8; 16];
            let n = name.len().min(argv.len() - 1);
            argv[..n].copy_from_slice(&name[..n]);
            return Some(child.write_linux_stack(&argv[..n + 1], 1, &[], 0, &random16()));
        };
        let startup = if child.is_hosted() {
            crate::ushell::write_hosted_startup(child, st)
        } else {
            proc_set_startup(child.tid(), st.roles, st.flags, st.cwd)
        };
        Some(startup && child.write_linux_stack(st.argv, st.argc, st.env, st.envc, &random16()))
    }
}

impl crate::personality::ZeroWord for Linux {
    #[inline(always)]
    fn zero_word(
        num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64,
        sepc: u64, user_sp: u64, regs: &azos_sched::UserRegs, out: &mut crate::SyscallOut,
    ) -> i64 {
        dispatch(num, a0, a1, a2, a3, a4, a5, sepc, user_sp, regs, out)
    }
}

/// Answer Linux call `num` for the current (Linux) task.
///
/// The identity calls are answered here, before [`dispatch_slow`], for the
/// reason `syscall_dispatch_out` has its own fast path: the big `match`
/// inlines every arm's locals into one frame, and the cheapest call should
/// not pay its prologue.
#[allow(clippy::too_many_arguments)]
pub fn dispatch(
    num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64,
    sepc: u64, user_sp: u64, regs: &azos_sched::UserRegs,
    out: &mut crate::SyscallOut,
) -> i64 {
    let _ = out;
    match num {
        // A process is a thread group; its id is its leader's TID.
        nr::GETPID => azos_sched::current_proc_tid() as i64,
        nr::GETTID => azos_sched::current_task_tid() as i64,
        // The word this thread's exit clears and wakes (musl points it at its
        // thread-list lock right before a thread exits).
        nr::SET_TID_ADDRESS => {
            azos_sched::group::set_current_clear_tid(a0);
            azos_sched::current_task_tid() as i64
        }
        nr::FUTEX => sys_futex(a0, a1, a2, a3, a4, a5),
        nr::GETUID | nr::GETEUID | nr::GETGID | nr::GETEGID | nr::UNAME | nr::UMASK | nr::GETPPID => one_body(num, a0),
        nr::CLONE => sys_clone(a0, a1, a2, a3, a4, sepc, user_sp, regs),
        nr::RT_SIGRETURN => sys_rt_sigreturn(user_sp),
        // Out of the big `match`, for the reason the identity calls
        // are (a mask change is the cheapest signal call, and the most made).
        nr::RT_SIGPROCMASK => sys_rt_sigprocmask(a0, a1, a2, a3),
        _ => {
            let r = dispatch_slow(num, a0, a1, a2, a3, a4, a5);
            // A restartable call a signal interrupted remembers its
            // first argument; the delivery at this same return decides
            // between `-EINTR` and running the call again (`SA_RESTART`).
            if r == -le::EINTR && matches!(num, nr::READ | nr::READV | nr::WRITE | nr::WRITEV | nr::WAIT4)
                && sigst::current_deliverable()
            {
                sigst::set_current_restart(a0);
            }
            r
        }
    }
}

/// A call of a family moved to the personality's one body
/// (`crate::linux_native`, the code the hosted runtime runs), answered by the
/// current process's instance of it. Out of line: `uname`'s record is on its
/// frame, not [`dispatch`]'s.
#[inline(never)]
fn one_body(num: u64, a0: u64) -> i64 {
    my_index().and_then(|i| crate::linux_native::call(i, num, a0)).unwrap_or_else(|| unanswered(num))
}

/// Everything but the identity calls. `#[inline(never)]` is structural: see
/// [`dispatch`].
///
/// So is it on the handlers that hold a buffer of 2 KiB or more (`sys_write`,
/// `sys_read` and `sys_rwv`: an `IO_MAX` bounce; `sys_getdents64`; the image
/// half of `execve`, [`exec_image`]): each has this one caller, and inlined
/// here their buffers were in this frame for every Linux call, 5.2 KiB. The
/// deepest kernel chain was a `close` that touches none of them: `sys_close`,
/// a TCP FIN, an ICMPv6 error, the NIC.
#[inline(never)]
fn dispatch_slow(num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    match num {
        nr::WRITE => sys_write(a0, a1, a2),
        nr::READ => sys_read(a0, a1, a2),
        nr::WRITEV => sys_rwv(a0, a1, a2, true),
        nr::READV => sys_rwv(a0, a1, a2, false),
        nr::OPENAT => sys_openat(a0, a1, a2),
        nr::CLOSE => sys_close(a0),
        nr::FSTAT => sys_fstat(a0, a1),
        nr::NEWFSTATAT => sys_newfstatat(a0, a1, a2, a3),
        nr::LSEEK => sys_lseek(a0, a1, a2),
        nr::GETDENTS64 => sys_getdents64(a0, a1, a2),
        nr::PIPE2 => sys_pipe2(a0, a1),
        nr::DUP => sys_dup3(a0, u64::MAX, 0),
        nr::DUP3 => sys_dup3(a0, a1, a2),
        nr::FCNTL => sys_fcntl(a0, a1, a2),
        nr::IOCTL => sys_ioctl(a0, a1, a2),
        nr::GETCWD => sys_getcwd(a0, a1),
        nr::CHDIR => sys_chdir(a0),
        nr::EXIT => sys_exit_thread(a0),
        nr::EXIT_GROUP => sys_exit_group(a0),
        nr::WAIT4 => sys_wait4(a0, a1, a2, a3),
        nr::EXECVE => sys_execve(a0, a1, a2),
        nr::BRK => {
            reach(k::SYS_INVOKE);
            crate::handlers::sys_brk(a0)
        }
        nr::MMAP => sys_mmap(a0, a1, a2, a3, a4, a5),
        nr::MPROTECT => {
            // Exactly PROT_READ/PROT_WRITE; PROT_EXEC refused. The native
            // path is `SYS_INVOKE`/`DOMAIN_MPROTECT`.
            reach(k::SYS_INVOKE);
            match lx::mman::mprotect_prot(a2) {
                Ok(p) => lx::errno_from_native(crate::handlers::sys_mprotect(a0, a1, p.bits()), le::ENOMEM),
                Err(e) => e,
            }
        }
        nr::MUNMAP => {
            reach(k::SYS_MO_UNMAP);
            lx::errno_from_native(crate::handlers::sys_munmap(a0, a1), le::EINVAL)
        }
        nr::CLOCK_GETTIME => sys_clock_gettime(a0, a1),
        nr::NANOSLEEP => sys_nanosleep(a0, a1),
        nr::SCHED_YIELD => {
            reach(k::SYS_YIELD);
            azos_sched::task_yield();
            0
        }
        nr::RT_SIGACTION => sys_rt_sigaction(a0, a1, a2, a3),
        nr::RT_SIGPENDING => sys_rt_sigpending(a0, a1),
        nr::RT_SIGSUSPEND => sys_rt_sigsuspend(a0, a1),
        nr::SIGALTSTACK => sys_sigaltstack(a0, a1),
        nr::KILL => sys_kill(a0 as i64, a1),
        nr::TKILL => sys_tkill(0, a0 as i64, a1),
        nr::TGKILL => {
            if (a0 as i64) <= 0 {
                return neg(le::EINVAL);
            }
            sys_tkill(a0 as i64, a1 as i64, a2)
        }
        // The head of this thread's robust futex list, walked at its
        // exit (`scheduler::robust_list_exit`). Linux's only length, else
        // `-EINVAL`; the address is checked when it is walked.
        nr::SET_ROBUST_LIST => {
            if a1 != lx::robust::HEAD_LEN {
                return neg(le::EINVAL);
            }
            azos_sched::group::set_current_robust_list(a0);
            0
        }
        nr::SCHED_GETAFFINITY => {
            // `sched_getaffinity(pid, size, mask)`: the thread's CPU set (0 =
            // the caller), padded to the kernel's mask length like Linux's;
            // the kernel answers the bytes written (a `long`).
            const WORDS: usize = azos_limits::NR_CPUS.div_ceil(64);
            if (a1 as usize) < WORDS * 8 {
                return neg(le::EINVAL);
            }
            let tid = if a0 == 0 { azos_sched::current_task_tid() } else { a0 as u32 };
            // A task it may not signal is as absent as for `kill`: no probing of TIDs.
            let me_thread = azos_sched::current_task_tid();
            if tid != me_thread && !may_signal(azos_sched::current_proc_tid(), me_thread, tid) {
                return neg(le::ESRCH);
            }
            let Some(pin) = azos_sched::task_cpu_affinity(tid) else { return neg(le::ESRCH) };
            let online = azos_sched::smp::NUM_ONLINE_CPUS.load(core::sync::atomic::Ordering::Acquire);
            let words = lx::cpu_set::<WORDS>(pin, online);
            if put_user_words(a2, &words) { (WORDS * 8) as i64 } else { neg(le::EFAULT) }
        }
        nr::PRCTL => match a0 {
            // PR_SET_NAME, PR_GET_NAME: the task's name is its image's.
            15 => 0,
            16 => if put_user(a1, &[0u8; 16]) { 0 } else { neg(le::EFAULT) },
            // PR_SET_CHILD_SUBREAPER, PR_GET_CHILD_SUBREAPER: the
            // same mark as the native `DOMAIN_SUBREAPER`.
            36 => {
                reach(k::SYS_INVOKE);
                azos_sched::scheduler::task_subreaper(Some(a1 != 0));
                0
            }
            37 => {
                reach(k::SYS_INVOKE);
                let on = azos_sched::scheduler::task_subreaper(None) as i32;
                if put_user(a1, &on.to_le_bytes()) { 0 } else { neg(le::EFAULT) }
            }
            _ => neg(le::EINVAL),
        },
        _ => unanswered(num),
    }
}

/// Calls answered `-ENOSYS`, per Linux number: what a real binary asks for
/// that the table lacks (the evidence a call is added on). Read with
/// [`not_answered`]; the console gets a line at the first few calls of a task
/// and at each doubling of a number's count.
static NOT_ANSWERED: lx::tally::Tally = lx::tally::Tally::new();
/// Translated calls a seccomp profile refused, per native number.
static SECCOMP_REFUSED: lx::tally::Tally = lx::tally::Tally::new();

/// Calls of Linux number `num` answered `-ENOSYS` since boot.
pub fn not_answered(num: u64) -> u32 {
    NOT_ANSWERED.count(num)
}

/// Calls of native number `num` a Linux task's profile refused since boot.
pub fn seccomp_refused(num: u64) -> u32 {
    SECCOMP_REFUSED.count(num)
}

/// A Linux call the personality does not answer: `-ENOSYS`, reported on the
/// console the first few times per task, never passed to a native handler.
fn unanswered(num: u64) -> i64 {
    let n = NOT_ANSWERED.record(num);
    let first = with_me(|p| {
        let f = p.reported < 16;
        p.reported = p.reported.saturating_add(1);
        f
    })
    .unwrap_or(false);
    if first {
        azos_records::kprintln!(
            "[LINUX] tid={} syscall {} not answered by the personality: -ENOSYS",
            azos_sched::current_task_tid(), num,
        );
    } else if lx::tally::worth_a_line(n) {
        azos_records::kprintln!("[LINUX] syscall {} answered -ENOSYS {} times, all tasks", num, n);
    }
    neg(le::ENOSYS)
}

// ── I/O ─────────────────────────────────────────────────────────────────────

#[inline(never)]
fn sys_write(fd: u64, buf: u64, count: u64) -> i64 {
    let e = match fd_get(fd) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let n = count.min(IO_MAX as u64);
    match e.kind {
        Kind::Console => {
            reach(k::SYS_INVOKE);
            lx::errno_from_native(crate::handlers::console_write_user(buf, n), le::EFAULT)
        }
        Kind::Handle => {
            reach(k::SYS_INVOKE);
            lx::errno_from_native(crate::handlers::sys_file_write_typed(e.handle as u64, buf, n), le::EPERM)
        }
        Kind::Pipe => {
            let mut k = core::mem::MaybeUninit::<[u8; IO_MAX]>::uninit();
            let Some(k) = crate::handlers::bounce_from_user(&mut k, buf, n as usize) else { return neg(le::EFAULT) };
            pipe_write(&e, k)
        }
        Kind::Dir => neg(le::EISDIR),
        Kind::Closed => neg(le::EBADF),
    }
}

#[inline(never)]
fn sys_read(fd: u64, buf: u64, count: u64) -> i64 {
    let e = match fd_get(fd) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let n = count.min(IO_MAX as u64);
    match e.kind {
        // Console input belongs to `SH.ELF` (one owner);
        // the shell lends it to its foreground Linux job, which reads it
        // through the line discipline. Anyone else sees end of file.
        Kind::Console => console_read(buf, n),
        Kind::Handle => {
            reach(k::SYS_INVOKE);
            lx::read_from_native(crate::handlers::sys_file_read_typed(e.handle as u64, buf, n), le::EPERM)
        }
        Kind::Pipe => {
            let n = n as usize;
            if n == 0 {
                return 0;
            }
            if !azos_sched::user_range_prepare_write(buf as usize, n) {
                return neg(le::EFAULT);
            }
            let mut k = core::mem::MaybeUninit::<[u8; IO_MAX]>::uninit();
            let k = crate::handlers::bounce_zeroed(&mut k, n);
            let got = pipe_read(&e, k);
            if got > 0 && !put_user(buf, &k[..got as usize]) {
                return neg(le::EFAULT);
            }
            got
        }
        Kind::Dir => neg(le::EISDIR),
        Kind::Closed => neg(le::EBADF),
    }
}

/// The console's line discipline (one console). `seen` is the console
/// interrupt count the line was edited under: a `^C` since then drops it.
struct Console {
    ld: sig::LineDisc,
    seen: u32,
}

static CONSOLE: SpinLock<Console> = SpinLock::new(Console { ld: sig::LineDisc::new(), seen: 0 });

/// May the current task read the console? Input is lent to it or to one of
/// its ancestors (the shell's foreground job and what that job runs).
fn console_lent_to_me() -> bool {
    let lendee = azos_console::uart::CONSOLE_RX.lendee();
    let me = azos_sched::current_task_tid();
    lendee != 0 && (lendee == me || azos_sched::scheduler::task_is_ancestor(lendee, me))
}

/// `read` on a console descriptor. Without the lend, end of file
/// (as before). With it: complete lines from the canonical line discipline,
/// typed bytes echoed; blocks on the RX interrupt (a clock ceiling bounds a
/// lost wake) and ends with `-EINTR` when a signal is to be delivered.
fn console_read(buf: u64, n: u64) -> i64 {
    let mut out = [0u8; sig::LINE_MAX];
    let want = (n as usize).min(sig::LINE_MAX);
    let r = console_read_k(&mut out[..want]);
    if r > 0 && !put_user(buf, &out[..r as usize]) {
        return neg(le::EFAULT);
    }
    r
}

/// [`console_read`] into a kernel buffer (at most a line): its count, 0 for
/// end of file, or a negative errno. `readv`'s source too (K2).
fn console_read_k(out: &mut [u8]) -> i64 {
    if out.is_empty() || cfg!(feature = "linux-console-eof-canary") || !console_lent_to_me() {
        return 0;
    }
    reach(k::SYS_INVOKE);
    use azos_console::uart;
    let me = azos_sched::current_task_tid();
    let want = out.len().min(sig::LINE_MAX);
    loop {
        // At most 16 input bytes per hold of the lock, their echo (at most
        // 4 bytes each) kept here and written after the lock is dropped: the
        // console write may wait for the TX ring, never under this lock.
        let mut echo = [0u8; 64];
        let mut ne = 0usize;
        let mut more = false;
        let got = {
            let mut c = CONSOLE.lock();
            let seq = uart::intr_seq();
            if seq != c.seen {
                c.seen = seq;
                c.ld.flush_all();
            }
            let mut raised = 0u64;
            let mut fed = 0;
            while uart::can_read() {
                if fed == 16 {
                    more = true;
                    break;
                }
                let mut b = [0u8; 1];
                if uart::rx_read(&mut b) == 0 {
                    break;
                }
                fed += 1;
                let mut put = |e: &[u8]| {
                    let k = e.len().min(echo.len() - ne);
                    echo[ne..ne + k].copy_from_slice(&e[..k]);
                    ne += k;
                };
                if let sig::Feed::Signal(s) = c.ld.feed(b[0], &mut put) {
                    raised = s;
                }
            }
            if raised != 0 {
                // `^C`/`^\\` read here (the RX interrupt was not the one to
                // see it): the same signal, to the same tasks.
                drop(c);
                console_signal(raised as u32);
                None
            } else {
                c.ld.take(&mut out[..want])
            }
        };
        if ne > 0 {
            uart::console_write(&echo[..ne]);
        }
        if more && got.is_none() {
            continue;
        }
        if let Some(k) = got {
            return k as i64;
        }
        if crate::ushell::stop_requested() {
            return neg(le::EINTR);
        }
        if !console_lent_to_me() {
            return 0;
        }
        let t = azos_time::now();
        if uart::rx_wake_wired() {
            uart::rx_waiter_arm(me);
            if uart::can_read() {
                uart::rx_waiter_disarm();
                continue;
            }
            crate::ushell::park_until(t.saturating_add(crate::ushell::ms_ticks(1000)));
            uart::rx_waiter_disarm();
        } else {
            crate::ushell::park_until(t.saturating_add(crate::ushell::ms_ticks(20)));
        }
    }
}

/// Signal `s` to the task console input is lent to and its descendants (the
/// foreground job, as a terminal's process group). From the console's RX
/// interrupt (`^C`), or from a reader that found the character itself.
/// Lock-free: the posts are atomics and TID wakes.
pub fn console_signal(s: u32) {
    let lendee = azos_console::uart::CONSOLE_RX.lendee();
    if lendee == 0 {
        return;
    }
    let _ = sigst::post(lendee, s, 0);
    let mut below = [0u32; 32];
    let found = azos_sched::scheduler::descendants_of(lendee, &mut below).min(below.len());
    // Processes only: a thread is reached through its process.
    for &t in &below[..found] {
        if azos_sched::group::proc_tid(t) == t {
            let _ = sigst::post(t, s, 0);
        }
    }
}

/// The calling thread's memory, for the iovec walk.
struct UserIov;

impl lx::iov::IovMem for UserIov {
    fn word(&mut self, addr: u64) -> Option<u64> {
        get_u64(addr)
    }
    fn copy_in(&mut self, dst: &mut [u8], base: u64) -> bool {
        get_user(base, dst)
    }
    fn copy_out(&mut self, base: u64, src: &[u8]) -> bool {
        put_user(base, src)
    }
    fn writable(&mut self, base: u64, len: usize) -> bool {
        base != 0 && azos_sched::user_range_prepare_write(base as usize, len)
    }
}

/// `readv`/`writev` (K2): ONE transfer per call, as Linux. `writev` gathers
/// the segments into one bounce of [`IO_MAX`] bytes and makes one typed
/// write: one console line under the ring-3 writers' lock, one pipe write
/// (whole or waiting whole up to `PIPE_BUF`), one file write under the
/// description's position lock. So no other writer of the same description
/// lands between two segments. `readv` makes one read and scatters it.
/// The walk itself, and its checks, are `azos_linux_abi::iov`.
#[inline(never)]
fn sys_rwv(fd: u64, iov: u64, cnt: u64, write: bool) -> i64 {
    let e = match fd_get(fd) {
        Ok(e) => e,
        Err(r) => return r,
    };
    match e.kind {
        Kind::Dir => return neg(le::EISDIR),
        Kind::Closed => return neg(le::EBADF),
        Kind::Console | Kind::Handle | Kind::Pipe => {}
    }
    let mut k = core::mem::MaybeUninit::<[u8; IO_MAX]>::uninit();
    let buf = crate::handlers::bounce_zeroed(&mut k, IO_MAX);
    if write {
        lx::iov::writev(&mut UserIov, iov, cnt, buf, |b| write_kbuf(&e, b))
    } else {
        lx::iov::readv(&mut UserIov, iov, cnt, buf, |b| read_kbuf(&e, b))
    }
}

/// One typed write of kernel bytes to the descriptor `e` (Console, Handle or Pipe).
fn write_kbuf(e: &FdEnt, b: &[u8]) -> i64 {
    match e.kind {
        Kind::Console => {
            reach(k::SYS_INVOKE);
            azos_console::uart::console_write_ring3(b);
            b.len() as i64
        }
        Kind::Handle => {
            reach(k::SYS_INVOKE);
            lx::errno_from_native(crate::handlers::file_write_typed_kbuf(e.handle as u64, b), le::EPERM)
        }
        Kind::Pipe => pipe_write(e, b),
        Kind::Dir => neg(le::EISDIR),
        Kind::Closed => neg(le::EBADF),
    }
}

/// One typed read into a kernel buffer from the descriptor `e`.
fn read_kbuf(e: &FdEnt, b: &mut [u8]) -> i64 {
    match e.kind {
        Kind::Console => console_read_k(b),
        Kind::Handle => {
            reach(k::SYS_INVOKE);
            lx::read_from_native(crate::handlers::file_read_typed_kbuf(e.handle as u64, b), le::EPERM)
        }
        Kind::Pipe => pipe_read(e, b),
        Kind::Dir => neg(le::EISDIR),
        Kind::Closed => neg(le::EBADF),
    }
}

// ── Pipes ───────────────────────────────────────────────────────────────────
//
// A pipe is a `Cap<Shm>` region with a byte ring in it (`azos_bytepipe`),
// the one a native program makes with `azos_libsys::pipe::create`. The two
// descriptors `pipe2` returns name the one region (`FdEnt::handle`) and differ
// in the end (`FdEnt::accmode`). The kernel runs the ring itself
// (`azos_ipc::kpipe`); who holds which end is the kernel's record per process
// (`memobj_pipe_drop`, a fork's `memobj_pipe_inherit`), so a peer that dies
// leaves its ends to the exit.

/// The packed region reference the pipe descriptor `e` names in this
/// process's table, the capability held with `need`.
fn pipe_region_with(e: &FdEnt, need: azos_abi::cap::CapPerms) -> Result<u32, i64> {
    let cap: azos_caps::cap::Cap<azos_caps::cap::targets::Shm> =
        azos_caps::cap::Cap::from_raw(CapHandle::from_raw(e.handle));
    azos_caps::cap_store::read_table(azos_sched::current_proc_tid(), |t| {
        let class = if need.contains(azos_abi::cap::CapPerms::WRITE) {
            azos_abi::invoke::CLASS_WRITE
        } else {
            azos_abi::invoke::CLASS_READ
        };
        t.get_op(cap, need, crate::invoke::class_op(azos_abi::cap::ty::SHM, class))
    })
    .unwrap_or(Err(azos_caps::cap::CapError::Stale))
    .map_err(|_| neg(le::EBADF))
}

/// The region a descriptor stands on, for bookkeeping that moves no data
/// (giving an end up, keeping the region across `execve`): `READ` finds it.
fn pipe_region(e: &FdEnt) -> Result<u32, i64> {
    pipe_region_with(e, azos_abi::cap::CapPerms::READ)
}

/// The kernel view of the pipe a descriptor names, for a `read` or `write`.
/// The kernel moves the ring's head, tail and data on the caller's behalf,
/// which a ring-3 task can only do through a writable mapping, so the
/// capability needs `READ | WRITE`: a descriptor on a read-only derivation
/// (a moved handle with its rights lowered) is `EBADF`.
fn pipe_open(e: &FdEnt) -> Result<azos_ipc::kpipe::KPipe, i64> {
    let r = pipe_region_with(e, azos_abi::cap::CapPerms::RW)?;
    azos_ipc::kpipe::KPipe::open(r).map_err(|_| neg(le::EBADF))
}

fn pipe_errno(e: azos_bytepipe::PipeError) -> i64 {
    match e {
        azos_bytepipe::PipeError::WouldBlock => neg(le::EAGAIN),
        azos_bytepipe::PipeError::Broken => neg(le::EPIPE),
        azos_bytepipe::PipeError::Interrupted => neg(le::EINTR),
    }
}

/// `read` on the read end `e` into the kernel buffer `b`: the bytes read, 0 at
/// end of file, or a negative Linux errno.
fn pipe_read(e: &FdEnt, b: &mut [u8]) -> i64 {
    if e.accmode != 0 {
        return neg(le::EBADF);
    }
    let kp = match pipe_open(e) {
        Ok(kp) => kp,
        Err(r) => return r,
    };
    match kp.read(b, e.nonblock) {
        Ok(n) => n as i64,
        Err(err) => pipe_errno(err),
    }
}

/// `write` of the kernel bytes `b` to the write end `e`. A write to a pipe
/// nobody reads raises SIGPIPE (its default ends the writer, 128 + 13) and
/// still answers `-EPIPE`.
fn pipe_write(e: &FdEnt, b: &[u8]) -> i64 {
    if e.accmode != 1 {
        return neg(le::EBADF);
    }
    let kp = match pipe_open(e) {
        Ok(kp) => kp,
        Err(r) => return r,
    };
    let r = match kp.write(b, e.nonblock) {
        Ok(n) => n as i64,
        Err(err) => pipe_errno(err),
    };
    if r == -le::EPIPE && !cfg!(feature = "linux-sigpipe-canary") {
        let me = azos_sched::current_task_tid();
        let _ = sigst::post(me, lx::sig::SIGPIPE as u32, 0);
    }
    r
}

/// The last descriptor naming end `e.accmode` of its pipe closed: this
/// process gives the end up (the last holder of an end wakes the peers), and,
/// when no descriptor names the region any more (`region_gone`), lets go of
/// the region itself.
fn pipe_release(e: &FdEnt, region_gone: bool) -> i64 {
    let tid = azos_sched::current_proc_tid();
    let r = match pipe_region(e) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let bit = if e.accmode == 1 { azos_ipc::memobj::PIPE_END_WRITE } else { azos_ipc::memobj::PIPE_END_READ };
    let _ = azos_ipc::memobj::memobj_pipe_drop(tid, r, bit);
    if region_gone {
        reach(k::SYS_CAP_CLOSE);
        let cap: azos_caps::cap::Cap<azos_caps::cap::targets::Shm> =
            azos_caps::cap::Cap::from_raw(CapHandle::from_raw(e.handle));
        let _ = azos_caps::cap_store::with_table(tid, |t| azos_ipc::memobj::memobj_release_cap(tid, t, cap));
    }
    0
}

fn sys_openat(dirfd: u64, path_ptr: u64, flags: u64) -> i64 {
    let mut raw = [0u8; PATH_MAX];
    let n = match user_path(path_ptr, &mut raw) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let mut path = [0u8; PATH_MAX];
    let plen = match resolve(dirfd, &raw[..n], &mut path) {
        Ok(l) => l,
        Err(e) => return e,
    };
    let path = &path[..plen];
    let Some(req) = lx::open_flags(flags, arch()) else { return neg(le::EINVAL) };
    let accmode = (flags & lx::oflag::O_ACCMODE) as u8;
    let cloexec = flags & lx::oflag::O_CLOEXEC != 0;

    // A directory is the personality's own descriptor, read later through
    // `readdir`; a create never names one.
    if !req.native.contains(azos_abi::fs::OpenFlags::CREATE) {
        match is_dir(path) {
            Ok(true) => {
                if accmode != 0 {
                    return neg(le::EISDIR);
                }
                return open_dir(path, cloexec);
            }
            Ok(false) if req.directory => return neg(le::ENOTDIR),
            Ok(false) => {}
            Err(e) => return e,
        }
    } else if req.directory {
        return neg(le::EINVAL);
    }

    reach(k::SYS_INVOKE);
    let h = crate::handlers::file_open_typed_kpath(path, req.native);
    if h < 0 {
        // A refusal by the capability check (the tree gate) has already been
        // recorded by it; say so, so the refusal is visible where it happened.
        if h == azos_abi::error::Status::Denied.to_syscall_ret() {
            let me = azos_sched::current_task_tid();
            let recorded = crate::handlers::take_denial_recorded_for(me);
            azos_records::kwarn!(
                "[LINUX] tid={} openat refused by the capability check: -EACCES{}",
                me, if recorded { " (recorded)" } else { " (not recorded: recorder bound or absent)" },
            );
        }
        return lx::errno_from_native(h, le::ENOENT);
    }
    let ent = FdEnt { kind: Kind::Handle, handle: h as u32, dir: 0, cloexec, nonblock: req.nonblock, accmode };
    match fd_alloc(0, ent) {
        Ok(fd) => fd as i64,
        Err(e) => {
            reach(k::SYS_CAP_CLOSE);
            let _ = crate::handlers::sys_close_typed(h as u64);
            e
        }
    }
}

fn open_dir(path: &[u8], cloexec: bool) -> i64 {
    if path.len() > DIR_PATH_MAX {
        return neg(le::ENAMETOOLONG);
    }
    let r = with_me(|p| {
        let d = p.dirs.iter().position(|d| !d.used)?;
        let fd = (0..FDS).find(|&i| p.fds[i].kind == Kind::Closed)?;
        p.dirs[d] = DirEnt { used: true, len: path.len() as u8, next: 0, path: [0; DIR_PATH_MAX] };
        p.dirs[d].path[..path.len()].copy_from_slice(path);
        p.fds[fd] = FdEnt { kind: Kind::Dir, dir: d as u8, cloexec, ..FD_CLOSED };
        Some(fd)
    })
    .flatten();
    match r {
        Some(fd) => fd as i64,
        None => neg(le::EMFILE),
    }
}

fn sys_close(fd: u64) -> i64 {
    let e = match fd_get(fd) {
        Ok(e) => e,
        Err(r) => return r,
    };
    // Mark it closed first, then release the handle if no other descriptor
    // names it (`dup3` aliases share one handle). A pipe's two descriptors
    // share one region: its end goes with the last descriptor naming that
    // end, the region with the last naming either.
    // The slot's transition is the token: a second thread closing the same
    // descriptor finds it closed and releases nothing (the handle number may
    // already name another file).
    let (named, end_named) = match with_me(|p| {
        if p.fds[fd as usize].kind == Kind::Closed {
            return None;
        }
        p.fds[fd as usize] = FD_CLOSED;
        if e.kind == Kind::Dir {
            p.dirs[e.dir as usize] = DIR_FREE;
        }
        let same = |f: &FdEnt| f.kind == e.kind && f.handle == e.handle;
        Some((p.fds.iter().any(same), p.fds.iter().any(|f| same(f) && f.accmode == e.accmode)))
    }) {
        Some(Some(n)) => n,
        Some(None) => return neg(le::EBADF),
        None => (true, true),
    };
    if e.kind == Kind::Pipe && !end_named {
        return pipe_release(&e, !named);
    }
    if e.kind == Kind::Handle && !named {
        reach(k::SYS_CAP_CLOSE);
        let r = crate::handlers::sys_close_typed(e.handle as u64);
        if r < 0 {
            return lx::errno_from_native(r, le::EIO);
        }
    }
    0
}

/// Fill `st` for an open descriptor.
fn stat_fd(e: FdEnt) -> Result<lx::Stat, i64> {
    let mut st = lx::Stat { nlink: 1, blksize: 512, ..lx::Stat::default() };
    match e.kind {
        Kind::Console => {
            st.mode = lx::mode::S_IFCHR | 0o620;
            // A tty major (4) in the old encoding: what `isatty` checks
            // through TCGETS anyway.
            st.rdev = 4 << 8;
        }
        Kind::Pipe => {
            st.mode = lx::mode::S_IFIFO | 0o600;
            st.blksize = 4096;
        }
        Kind::Handle => {
            reach(k::SYS_INVOKE);
            let fd = crate::handlers::file_desc_of(e.handle as u64).map_err(|r| lx::errno_from_native(r, le::EBADF))?;
            let ops = file_ops().ok_or(neg(le::EIO))?;
            // The size is where the end is; the offset is put back.
            let cur = ops.lseek(fd as i32, 0, 1);
            let end = ops.lseek(fd as i32, 0, 2);
            if cur < 0 || end < 0 {
                return Err(neg(le::EIO));
            }
            let _ = ops.lseek(fd as i32, cur, 0);
            // The rights of the handle itself, not of the name it was opened by.
            let me = azos_sched::current_task_tid();
            let rights = azos_caps::cap_store::with_table(me, |t| t.peek_raw(CapHandle::from_raw(e.handle)))
                .flatten()
                .map_or(azos_abi::cap::CapPerms::READ, |(_, p, _)| p);
            st.mode = lx::mode_of(azos_abi::fs::NodeKind::File, rights);
            st.size = end;
            st.ino = fd + 1;
        }
        Kind::Dir => {
            let d = with_me(|p| p.dirs[e.dir as usize]).ok_or(neg(le::EBADF))?;
            return stat_path(&d.path[..d.len as usize]);
        }
        Kind::Closed => return Err(neg(le::EBADF)),
    }
    st.blocks = lx::blocks_512(st.size);
    Ok(st)
}

fn stat_path(path: &[u8]) -> Result<lx::Stat, i64> {
    reach(k::SYS_INVOKE);
    let s = match stat_beneath_held(path) {
        Ok(s) => s,
        // A mount point the VFS cannot stat but can list is a directory.
        Err(e) => {
            reach(k::SYS_INVOKE);
            if lists_beneath_held(path) {
                let rights = crate::handlers::entry_rights(path, azos_abi::fs::NodeKind::Dir);
                azos_abi::fs::Stat { size: 0, kind: azos_abi::fs::NodeKind::Dir, rights, atime: 0, mtime: 0, ctime: 0 }
            } else {
                return Err(lx::errno_from_native(e, le::ENOENT));
            }
        }
    };
    // An inode number the path names stably, so `ls -i` and `find -inum`
    // see one number per file within a boot.
    let ino = path.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
    Ok(lx::Stat::from_native(&s, 1, ino))
}

fn sys_fstat(fd: u64, buf: u64) -> i64 {
    let e = match fd_get(fd) {
        Ok(e) => e,
        Err(r) => return r,
    };
    match stat_fd(e) {
        Ok(st) => if put_user(buf, &st.to_bytes()) { 0 } else { neg(le::EFAULT) },
        Err(r) => r,
    }
}

fn sys_newfstatat(dirfd: u64, path_ptr: u64, buf: u64, flags: u64) -> i64 {
    let mut raw = [0u8; PATH_MAX];
    let st = if flags & lx::AT_EMPTY_PATH != 0 && path_ptr != 0 && {
        let mut first = [0u8; 1];
        get_user(path_ptr, &mut first) && first[0] == 0
    } {
        match fd_get(dirfd).and_then(stat_fd) {
            Ok(s) => s,
            Err(r) => return r,
        }
    } else {
        let n = match user_path(path_ptr, &mut raw) {
            Ok(n) => n,
            Err(e) => return e,
        };
        let mut path = [0u8; PATH_MAX];
        let plen = match resolve(dirfd, &raw[..n], &mut path) {
            Ok(l) => l,
            Err(e) => return e,
        };
        match stat_path(&path[..plen]) {
            Ok(s) => s,
            Err(r) => return r,
        }
    };
    if put_user(buf, &st.to_bytes()) { 0 } else { neg(le::EFAULT) }
}

fn sys_lseek(fd: u64, off: u64, whence: u64) -> i64 {
    let e = match fd_get(fd) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if whence > 2 {
        return neg(le::EINVAL);
    }
    match e.kind {
        Kind::Handle => {
            reach(k::SYS_INVOKE);
            let d = match crate::handlers::file_desc_of(e.handle as u64) {
                Ok(d) => d,
                Err(r) => return lx::errno_from_native(r, le::EBADF),
            };
            let Some(ops) = file_ops() else { return neg(le::EIO) };
            lx::errno_from_native(ops.lseek(d as i32, off as i64, whence as i32), le::EINVAL)
        }
        // A directory rewinds (what `rewinddir` asks).
        Kind::Dir if off == 0 && whence == 0 => {
            with_me(|p| p.dirs[e.dir as usize].next = 0);
            0
        }
        Kind::Dir => neg(le::EINVAL),
        _ => neg(le::ESPIPE),
    }
}

#[inline(never)]
fn sys_getdents64(fd: u64, buf: u64, count: u64) -> i64 {
    let e = match fd_get(fd) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if e.kind != Kind::Dir {
        return neg(le::ENOTDIR);
    }
    let Some(d) = with_me(|p| p.dirs[e.dir as usize]) else { return neg(le::EBADF) };
    reach(k::SYS_INVOKE);
    let path = &d.path[..d.len as usize];
    // The covering tree is asked on every call, as a native listing's
    // directory is: one revoked since the opendir ends the listing.
    let root = match crate::handlers::KpathRoot::covering(path, azos_abi::invoke::NODE_READDIR) {
        Ok(r) => r,
        Err(r) => return lx::errno_from_native(r, le::EIO),
    };
    let mut out = [0u8; 2048];
    let cap = (count as usize).min(out.len());
    let mut used = 0usize;
    let mut idx = d.next;
    loop {
        let (name, _size, is_dir) = match root.readdir(path, idx) {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            // What was encoded is answered; the refusal is the next call's.
            Err(_) if used > 0 => break,
            Err(r) => return lx::errno_from_native(r, le::EIO),
        };
        let nlen = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        let ino = (idx as u64) + 2;
        let dt = if is_dir { lx::DT_DIR } else { lx::DT_REG };
        match lx::encode_dirent64(&mut out[used..cap], ino, idx as i64 + 1, dt, &name[..nlen]) {
            Some(n) => used += n,
            None => break,
        }
        idx += 1;
    }
    if used == 0 && matches!(root.readdir(path, idx), Ok(Some(_))) {
        // The next entry does not fit the caller's buffer at all.
        return neg(le::EINVAL);
    }
    if !put_user(buf, &out[..used]) && used > 0 {
        return neg(le::EFAULT);
    }
    with_me(|p| p.dirs[e.dir as usize].next = idx);
    used as i64
}

fn sys_pipe2(fds_ptr: u64, flags: u64) -> i64 {
    if flags & !(lx::oflag::O_CLOEXEC | lx::oflag::O_NONBLOCK) != 0 {
        return neg(le::EINVAL);
    }
    // `int fds[2]` is 8 bytes; checked before anything is made.
    if fds_ptr == 0 || !azos_sched::user_range_prepare_write(fds_ptr as usize, 8) {
        return neg(le::EFAULT);
    }
    // The region is a memory object (the native `SYS_MO_CREATE`'s authority),
    // under the same creation gate.
    reach(k::SYS_MO_CREATE);
    if let Err(e) = crate::families::creation_gate(azos_sched::domain::Create::MemObj(azos_ipc::kpipe::PAGES as u32)) {
        return lx::errno_from_native(e, le::EACCES);
    }
    let tid = azos_sched::current_proc_tid();
    let cap = match azos_ipc::kpipe::create(tid) {
        Ok(c) => c,
        Err(azos_ipc::memobj::MemObjError::NoMem) => return neg(le::ENOMEM),
        Err(_) => return neg(le::EMFILE),
    };
    let handle = cap.raw().as_raw();
    let cloexec = flags & lx::oflag::O_CLOEXEC != 0;
    let nonblock = flags & lx::oflag::O_NONBLOCK != 0;
    let fr = fd_alloc(0, FdEnt { kind: Kind::Pipe, handle, cloexec, nonblock, accmode: 0, dir: 0 });
    let fw = fr.and_then(|_| fd_alloc(0, FdEnt { kind: Kind::Pipe, handle, cloexec, nonblock, accmode: 1, dir: 0 }));
    match (fr, fw) {
        (Ok(a), Ok(c)) => {
            let mut o = [0u8; 8];
            o[..4].copy_from_slice(&(a as u32).to_le_bytes());
            o[4..].copy_from_slice(&(c as u32).to_le_bytes());
            if put_user(fds_ptr, &o) {
                0
            } else {
                // The array was checked writable: only a concurrent unmap gets
                // here. The pipe goes with its descriptors.
                let _ = sys_close(a as u64);
                let _ = sys_close(c as u64);
                neg(le::EFAULT)
            }
        }
        (r1, _) => {
            if let Ok(a) = r1 {
                with_me(|p| p.fds[a] = FD_CLOSED);
            }
            reach(k::SYS_CAP_CLOSE);
            let _ = azos_caps::cap_store::with_table(tid, |t| azos_ipc::memobj::memobj_release_cap(tid, t, cap));
            neg(le::EMFILE)
        }
    }
}

/// `dup3(old, new, flags)`; `new == u64::MAX` is `dup(old)` (lowest free).
fn sys_dup3(old: u64, new: u64, flags: u64) -> i64 {
    let e = match fd_get(old) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if flags & !lx::oflag::O_CLOEXEC != 0 {
        return neg(le::EINVAL);
    }
    if e.kind == Kind::Dir {
        // One directory cursor per descriptor; sharing it is not modelled.
        return neg(le::EINVAL);
    }
    let ent = FdEnt { cloexec: flags & lx::oflag::O_CLOEXEC != 0, ..e };
    if new == u64::MAX {
        return match fd_alloc(0, FdEnt { cloexec: false, ..e }) {
            Ok(fd) => fd as i64,
            Err(r) => r,
        };
    }
    if new == old {
        return neg(le::EINVAL);
    }
    if new >= FDS as u64 {
        return neg(le::EBADF);
    }
    if fd_get(new).is_ok() {
        let r = sys_close(new);
        if r < 0 {
            return r;
        }
    }
    with_me(|p| p.fds[new as usize] = ent);
    new as i64
}

fn sys_fcntl(fd: u64, cmd: u64, arg: u64) -> i64 {
    use lx::fcntl::*;
    let e = match fd_get(fd) {
        Ok(e) => e,
        Err(r) => return r,
    };
    match cmd {
        F_GETFD => e.cloexec as i64,
        F_SETFD => {
            with_me(|p| p.fds[fd as usize].cloexec = arg & FD_CLOEXEC != 0);
            0
        }
        F_GETFL => (e.accmode as u64 | if e.nonblock { lx::oflag::O_NONBLOCK } else { 0 }) as i64,
        F_SETFL => {
            with_me(|p| p.fds[fd as usize].nonblock = arg & lx::oflag::O_NONBLOCK != 0);
            0
        }
        F_DUPFD | F_DUPFD_CLOEXEC => {
            if e.kind == Kind::Dir {
                return neg(le::EINVAL);
            }
            if arg >= FDS as u64 {
                return neg(le::EINVAL);
            }
            match fd_alloc(arg as usize, FdEnt { cloexec: cmd == F_DUPFD_CLOEXEC, ..e }) {
                Ok(n) => n as i64,
                Err(r) => r,
            }
        }
        _ => neg(le::EINVAL),
    }
}

fn sys_ioctl(fd: u64, req: u64, arg: u64) -> i64 {
    use lx::ioctl::*;
    let e = match fd_get(fd) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if e.kind != Kind::Console {
        return neg(le::ENOTTY);
    }
    let ok = |b: bool| if b { 0 } else { neg(le::EFAULT) };
    match req {
        // The console has no size probe: 24 x 80.
        TIOCGWINSZ => ok(put_user(arg, &lx::winsize_bytes(24, 80))),
        TCGETS => ok(put_user(arg, &lx::termios_bytes())),
        // Accepted, without effect: the native shell owns the line
        // discipline.
        TCSETS | TCSETSW | TCSETSF | TIOCSWINSZ => 0,
        TIOCGPGRP => ok(put_user(arg, &(azos_sched::current_task_tid() as i32).to_le_bytes())),
        TIOCSPGRP => 0,
        _ => neg(le::EINVAL),
    }
}

fn sys_getcwd(buf: u64, size: u64) -> i64 {
    let Some((c, n)) = with_me(|p| (p.cwd, p.cwd_len as usize)) else { return neg(le::EFAULT) };
    if (size as usize) < n + 1 {
        return neg(le::ERANGE);
    }
    let mut out = [0u8; CWD_MAX + 1];
    out[..n].copy_from_slice(&c[..n]);
    if put_user(buf, &out[..n + 1]) { (n + 1) as i64 } else { neg(le::EFAULT) }
}

fn sys_chdir(path_ptr: u64) -> i64 {
    let mut raw = [0u8; PATH_MAX];
    let n = match user_path(path_ptr, &mut raw) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let mut path = [0u8; PATH_MAX];
    let plen = match resolve(lx::AT_FDCWD, &raw[..n], &mut path) {
        Ok(l) => l,
        Err(e) => return e,
    };
    match is_dir(&path[..plen]) {
        Ok(true) => {}
        Ok(false) => return neg(le::ENOTDIR),
        Err(e) => return e,
    }
    if plen > CWD_MAX {
        return neg(le::ENAMETOOLONG);
    }
    with_me(|p| {
        p.cwd[..plen].copy_from_slice(&path[..plen]);
        p.cwd_len = plen as u8;
    });
    0
}

// ── Process ─────────────────────────────────────────────────────────────────

fn sys_exit_group(code: u64) -> i64 {
    // The entry goes first: the native exit closes the task's descriptors and
    // never returns here. Not while other threads of the process still run
    // They are being stopped, and an entry whose process is gone is
    // reclaimed by the next `proc_init` anyway.
    let me = azos_sched::current_proc_tid();
    if azos_sched::group::live_members(me) <= 1 {
        let mut t = TABLE.lock();
        if let Some(p) = t.iter_mut().find(|p| p.tid == me && me != 0) {
            p.tid = 0;
        }
    }
    reach(k::SYS_EXIT);
    crate::handlers::sys_exit(code & 0xff)
}

/// `exit(code)`: ends only the calling thread while its process
/// has others; the process's last thread ends the process.
fn sys_exit_thread(code: u64) -> i64 {
    if azos_sched::group::live_members(azos_sched::current_proc_tid()) > 1 {
        reach(k::SYS_EXIT);
        azos_sched::scheduler::thread_exit((code & 0xff) as i32)
    }
    sys_exit_group(code)
}

// The PI futex word (crates/core/sync/src/pi_futex.rs) is Linux's, bit for
// bit. Its answers are native statuses, which `futex_answer` translates.
const _: () = {
    use azos_sync::pi_futex as pf;
    assert!(pf::FUTEX_TID_MASK == lx::robust::FUTEX_TID_MASK);
    assert!(pf::FUTEX_OWNER_DIED == lx::robust::FUTEX_OWNER_DIED);
    assert!(pf::FUTEX_WAITERS == lx::robust::FUTEX_WAITERS);
};

/// What a native futex call answered, as Linux's `futex` answers it: a count
/// or 0 passes, a status is its errno (`lx::STATUS_ERRNO`).
fn futex_answer(r: i64) -> i64 {
    lx::errno_from_native(r, le::EPERM)
}

/// An absolute futex deadline `ns`, on `CLOCK_REALTIME` if `realtime` and on
/// the monotonic clock otherwise, as the timer ticks the waits count in. The
/// real clock is the monotonic one plus the published real offset.
fn abs_deadline_ticks(ns: u64, realtime: bool) -> u64 {
    let mono = if realtime { ns.saturating_sub(azos_mm::vdso::clock_offsets().real) } else { ns };
    azos_abi::time::ns_to_ticks_ceil(mono, azos_time::TIMER_FREQ)
}

/// `futex(uaddr, op, val, timeout, uaddr2, val3)`:
/// `FUTEX_WAIT`, `FUTEX_WAKE` and their `_BITSET` forms with the full mask,
/// `FUTEX_REQUEUE` and `FUTEX_CMP_REQUEUE` (Kconfig `FUTEX_REQUEUE`).
/// With `FUTEX_PRIVATE_FLAG` the key is the process's; without it, a word of
/// a shm region the caller maps is keyed by the region (Kconfig
/// `FUTEX_SHARED`, the notify calls' key) and any other word is the
/// process's, as Linux keys a shared futex on private memory by its mm.
/// `FUTEX_WAIT`'s timeout is relative, `FUTEX_WAIT_BITSET`'s absolute on
/// the monotonic clock, or on the real one with `FUTEX_CLOCK_REALTIME`. With
/// Kconfig `FUTEX_PI`,
/// `FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2`, `FUTEX_TRYLOCK_PI` and
/// `FUTEX_UNLOCK_PI` too, through `azos_sync::pi_futex`, keyed as the
/// plain calls (a shm word without the flag by its region), and (N10d)
/// `FUTEX_WAIT_REQUEUE_PI` / `FUTEX_CMP_REQUEUE_PI`. Wake-op forms are not
/// answered.
fn sys_futex(uaddr: u64, op: u64, val: u64, timeout: u64, uaddr2: u64, val3: u64) -> i64 {
    use lx::futex::*;
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    let private = op & FUTEX_PRIVATE_FLAG != 0;
    let bitset = cmd == FUTEX_WAIT_BITSET || cmd == FUTEX_WAKE_BITSET;
    if bitset && val3 & 0xffff_ffff != FUTEX_BITSET_MATCH_ANY {
        return unanswered(nr::FUTEX);
    }
    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let deadline = if timeout == 0 {
                None
            } else {
                let mut b = [0u8; 16];
                if !get_user(timeout, &mut b) {
                    return neg(le::EFAULT);
                }
                let Some(ns) = lx::timespec_ns(&b) else { return neg(le::EINVAL) };
                Some(if cmd == FUTEX_WAIT {
                    let freq = azos_time::TIMER_FREQ;
                    azos_time::now().saturating_add(azos_abi::time::ns_to_ticks_ceil(ns, freq))
                } else {
                    abs_deadline_ticks(ns, op & FUTEX_CLOCK_REALTIME != 0)
                })
            };
            if uaddr & 3 != 0 {
                return neg(le::EINVAL);
            }
            reach(k::SYS_FUTEX_WAIT);
            if let Err(e) = crate::vdso_notify::futex_precheck(uaddr, val as u32) {
                return futex_answer(e);
            }
            futex_answer(azos_sched::futex::wait(
                &|| futex_look(uaddr, private),
                &|| crate::vdso_notify::futex_settle(uaddr),
                val as u32,
                deadline,
            ))
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let (key, _) = match futex_word(uaddr, private) {
                Ok(w) => w,
                Err(e) => return e,
            };
            reach(k::SYS_FUTEX_WAKE);
            futex_answer(crate::vdso_notify::wake_word(key, val.min(u32::MAX as u64) as u32))
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE if azos_sched::futex_table::REQUEUE => {
            // `timeout` carries `val2` (nr_requeue) for these ops.
            let (nr_wake, nr_requeue) = (val as u32 as i32, timeout as u32 as i32);
            if nr_wake < 0 || nr_requeue < 0 {
                return neg(le::EINVAL);
            }
            if uaddr & 3 != 0 {
                return neg(le::EINVAL);
            }
            let (to, _) = match futex_word(uaddr2, private) {
                Ok(w) => w,
                Err(e) => return e,
            };
            // A requeue is a wake that moves the rest: the wake's authority.
            reach(k::SYS_FUTEX_WAKE);
            let cmp = (cmd == FUTEX_CMP_REQUEUE).then_some(val3 as u32);
            // FUTEX_REQUEUE compares nothing: its source's key alone, found
            // here because the lookup waits for the region table.
            let from = match cmp {
                Some(_) => None,
                None => match futex_word(uaddr, private) {
                    Ok((key, _)) => Some(key),
                    Err(e) => return e,
                },
            };
            let look = || match from {
                Some(key) => Some((key, 0)),
                None => futex_look(uaddr, private),
            };
            let settle = || crate::vdso_notify::futex_settle(uaddr);
            match azos_sched::futex::requeue(&look, &settle, to, nr_wake as u32, nr_requeue as u32, cmp) {
                // Linux answers woken + requeued for both ops. The wake half
                // rings the source word's doorbell, as a FUTEX_WAKE does.
                Ok((woken, moved)) => {
                    if nr_wake > 0 {
                        if let Ok((key, _)) = futex_word(uaddr, private) {
                            crate::vdso_notify::ring_word(key);
                        }
                    }
                    (woken + moved) as i64
                }
                Err(e) => futex_answer(e),
            }
        }
        // N10d, Kconfig FUTEX_PI (n: ENOSYS below, as before): the
        // condition variable half of a PI mutex. `uaddr2` is the PI word.
        FUTEX_WAIT_REQUEUE_PI | FUTEX_CMP_REQUEUE_PI if azos_sync::pi_futex::ENABLED => {
            if uaddr & 3 != 0 || uaddr2 & 3 != 0 || uaddr == uaddr2 {
                return neg(le::EINVAL);
            }
            let (to, word) = match pi_word(uaddr2, private) {
                Ok(w) => w,
                Err(e) => return e,
            };
            let look = || futex_look(uaddr, private);
            let settle = || crate::vdso_notify::futex_settle(uaddr);
            if cmd == FUTEX_WAIT_REQUEUE_PI {
                // Absolute, on the clock the flag names (as FUTEX_LOCK_PI2's).
                let deadline = if timeout == 0 {
                    None
                } else {
                    let mut b = [0u8; 16];
                    if !get_user(timeout, &mut b) {
                        return neg(le::EFAULT);
                    }
                    let Some(ns) = lx::timespec_ns(&b) else { return neg(le::EINVAL) };
                    Some(abs_deadline_ticks(ns, op & FUTEX_CLOCK_REALTIME != 0))
                };
                reach(k::SYS_FUTEX_WAIT);
                if let Err(e) = crate::vdso_notify::futex_precheck(uaddr, val as u32) {
                    return futex_answer(e);
                }
                return futex_answer(azos_sched::futex::wait_requeue_pi(&look, &settle, to, val as u32, deadline, &word, azos_sync::pi_futex::Names::LinuxTid));
            }
            // `val` is nr_wake and must be 1; `timeout` carries nr_requeue.
            let nr_requeue = timeout as u32 as i32;
            if val != 1 || nr_requeue < 0 {
                return neg(le::EINVAL);
            }
            reach(k::SYS_FUTEX_WAKE);
            futex_answer(azos_sched::futex::cmp_requeue_pi(&look, &settle, to, nr_requeue as u32, val3 as u32, &word, azos_sync::pi_futex::Names::LinuxTid))
        }
        // N10, Kconfig FUTEX_PI: n answers ENOSYS (below) as before.
        FUTEX_LOCK_PI | FUTEX_LOCK_PI2 | FUTEX_TRYLOCK_PI | FUTEX_UNLOCK_PI if azos_sync::pi_futex::ENABLED => {
            use azos_sync::pi_futex::PiCmd;
            if uaddr & 3 != 0 {
                return neg(le::EINVAL);
            }
            let pcmd_is_unlock = cmd == FUTEX_UNLOCK_PI;
            let pcmd = match cmd {
                FUTEX_TRYLOCK_PI => PiCmd::TryLock,
                FUTEX_UNLOCK_PI => PiCmd::Unlock,
                // Absolute: on CLOCK_REALTIME for FUTEX_LOCK_PI, and for
                // FUTEX_LOCK_PI2 when the flag says so; else on the monotonic one.
                _ if timeout == 0 => PiCmd::Lock { deadline: None },
                _ => {
                    let mut b = [0u8; 16];
                    if !get_user(timeout, &mut b) {
                        return neg(le::EFAULT);
                    }
                    let Some(ns) = lx::timespec_ns(&b) else { return neg(le::EINVAL) };
                    let realtime = cmd == FUTEX_LOCK_PI || op & FUTEX_CLOCK_REALTIME != 0;
                    PiCmd::Lock { deadline: Some(abs_deadline_ticks(ns, realtime)) }
                }
            };
            // The native calls these stand for: a lock waits, an unlock wakes.
            reach(if pcmd_is_unlock { k::SYS_FUTEX_WAKE } else { k::SYS_FUTEX_WAIT });
            // Without FUTEX_PRIVATE_FLAG a word of a shm region is keyed by
            // the region (N10b), as N9 keys plain shared futexes.
            futex_answer(crate::vdso_notify::futex_pi(uaddr, !private, pcmd, azos_sync::pi_futex::Names::LinuxTid))
        }
        _ => unanswered(nr::FUTEX),
    }
}

/// The key and value of the word at `uaddr` from one look
/// (`vdso_notify::futex_look`): without `FUTEX_PRIVATE_FLAG` a word of a shm
/// region (Kconfig `FUTEX_SHARED`) by its region, any other by the process.
fn futex_look(uaddr: u64, private: bool) -> Option<(azos_sched::futex::Key, u32)> {
    crate::vdso_notify::futex_look(uaddr, !private && azos_sched::futex_table::SHARED)
}

/// The futex-table key of the word at `uaddr`, and whether it is a word of a
/// shm region, for the calls that compare nothing at it (a wake, a requeue's
/// target); a call that compares the word keys it by [`futex_look`].
fn futex_word(uaddr: u64, private: bool) -> Result<(azos_sched::futex::Key, bool), i64> {
    if uaddr & 3 != 0 {
        return Err(neg(le::EINVAL));
    }
    if !private && azos_sched::futex_table::SHARED {
        // The mapping is the process's, whichever thread asks (as notify).
        let tid = azos_sched::current_proc_tid();
        if let Some((region, off)) = azos_ipc::memobj::memobj_resolve_mapped(tid, uaddr as usize) {
            return Ok((azos_sched::futex::Key::Shared { obj: region, offset: off as u32 }, true));
        }
    }
    azos_sched::futex::private_key(uaddr).map(|key| (key, false)).ok_or(neg(le::EFAULT))
}

/// The key and word of the PI word at `uaddr` (requeue-PI's `uaddr2`),
/// keyed as `FUTEX_LOCK_PI` keys it: a shm word without
/// `FUTEX_PRIVATE_FLAG` by its region, any other by the caller's process.
fn pi_word(uaddr: u64, private: bool) -> Result<(azos_sched::futex::Key, LxPiWord), i64> {
    if !private && azos_sched::futex_table::SHARED {
        let tid = azos_sched::current_proc_tid();
        if let Some((region, off)) = azos_ipc::memobj::memobj_resolve_mapped(tid, uaddr as usize) {
            let key = azos_sched::futex::Key::Shared { obj: region, offset: off as u32 };
            return Ok((key, LxPiWord::Shm(crate::vdso_notify::ShmPiWord { tid, uaddr, key: (region, off) })));
        }
    }
    let key = azos_sched::futex::private_key(uaddr).ok_or(neg(le::EFAULT))?;
    Ok((key, LxPiWord::User(azos_sched::futex::UserWord(uaddr))))
}

/// A PI word of either kind ([`pi_word`]).
enum LxPiWord {
    Shm(crate::vdso_notify::ShmPiWord),
    User(azos_sched::futex::UserWord),
}

impl azos_sched::futex::PiWord for LxPiWord {
    fn read(&self) -> Result<u32, azos_sync::pi_futex::UserFault> {
        match self {
            LxPiWord::Shm(w) => w.read(),
            LxPiWord::User(w) => w.read(),
        }
    }
    fn cmpxchg(&self, expected: u32, new: u32) -> Result<u32, azos_sync::pi_futex::UserFault> {
        match self {
            LxPiWord::Shm(w) => w.cmpxchg(expected, new),
            LxPiWord::User(w) => w.cmpxchg(expected, new),
        }
    }
    fn fault_in(&self) -> bool {
        match self {
            LxPiWord::Shm(w) => w.fault_in(),
            LxPiWord::User(w) => w.fault_in(),
        }
    }
}

/// `wait4(pid, wstatus, options, rusage)`: pid > 0 or -1; `WNOHANG` (1);
/// `WUNTRACED`/`WCONTINUED` accepted (no task is ever stopped here). Blocks
/// on a clock deadline, never by counting yields, and ends with `-EINTR` when
/// the task is asked to stop. `rusage` is zeroed (no accounting is offered).
fn sys_wait4(pid: u64, status_ptr: u64, options: u64, rusage: u64) -> i64 {
    const WNOHANG: u64 = 1;
    const KNOWN: u64 = 1 | 2 | 8 | 0x4000_0000 | 0x8000_0000;
    if options & !KNOWN != 0 {
        return neg(le::EINVAL);
    }
    if rusage != 0 && !put_user(rusage, &[0u8; 144]) {
        return neg(le::EFAULT);
    }
    let pid = pid as i64;
    if pid == 0 || pid < -1 {
        // Process groups do not exist here.
        return neg(le::EINVAL);
    }
    // The children are the process's, whichever thread waits.
    let me = azos_sched::current_proc_tid();
    loop {
        let (got, code) = if pid > 0 {
            reach(k::SYS_INVOKE);
            match azos_sched::take_exit_note_for(me, pid as u32) {
                Ok((t, c)) => (t as i64, c),
                Err(azos_sched::WaitpidMiss::NotYet) => (0, 0),
                Err(azos_sched::WaitpidMiss::NotOurs) => return neg(le::ECHILD),
            }
        } else {
            reach(k::SYS_INVOKE);
            match azos_sched::take_exit_note(me) {
                Some((t, c)) => (t as i64, c),
                None if !azos_sched::scheduler::has_reapable_child(me) => return neg(le::ECHILD),
                None => (0, 0),
            }
        };
        if got > 0 {
            // A child a signal ended is reported killed by it
            // (`WIFSIGNALED`), as Linux does: by the signal recorded at its
            // end, or by the one its exit note maps to.
            let killed = if cfg!(feature = "linux-wait-exited-canary") { None } else { sigst::take_killed(got as u32) };
            let st = match killed {
                Some(sig) => lx::wait_status_signalled(sig),
                None if cfg!(feature = "linux-wait-exited-canary") => lx::exit_status::wait_status(code & 0xff),
                None => lx::exit_status::wait_status(code),
            };
            if status_ptr != 0 && !put_user(status_ptr, &st.to_le_bytes()) {
                return neg(le::EFAULT);
            }
            return got;
        }
        if options & WNOHANG != 0 {
            return 0;
        }
        if crate::ushell::stop_requested() {
            return neg(le::EINTR);
        }
        azos_sched::scheduler::set_current_waits_child(true);
        crate::ushell::park_until(azos_time::now().saturating_add(crate::ushell::ms_ticks(10)));
        azos_sched::scheduler::set_current_waits_child(false);
    }
}

// ── Memory ──────────────────────────────────────────────────────────────────

fn sys_mmap(addr: u64, len: u64, prot: u64, flags: u64, fd: u64, off: u64) -> i64 {
    use lx::mman::*;
    if flags & MAP_ANONYMOUS == 0 {
        return sys_mmap_file(len, prot, flags, fd, off);
    }
    // Anonymous private memory only: shared anonymous mappings are not
    // answered, and an executable mapping is refused (W^X).
    if flags & MAP_SHARED != 0 || flags & MAP_PRIVATE == 0 {
        return neg(le::ENOSYS);
    }
    // Linux ignores `fd` for an anonymous mapping, and so does this.
    let _ = fd;
    let (prot, flags) = match anon_map_flags(len, prot, flags) {
        Ok(pf) => pf,
        Err(e) => return e,
    };
    reach(k::SYS_MO_MAP);
    // The hint and `EXACT` are the kernel's to honour
    // (`handlers::mmap_place`); the pre-commit bits travel too.
    let r = crate::handlers::sys_mmap(addr, len, prot.bits(), flags.bits(), u64::MAX, 0);
    lx::errno_from_native(r, le::ENOMEM)
}

/// `mmap` of an open file: the page cache's mapping (`NODE_MMAP`,
/// `crate::file_map`). Exactly one of `MAP_SHARED` / `MAP_PRIVATE`; the address
/// hint is not honoured and `MAP_FIXED` / `MAP_FIXED_NOREPLACE` are refused
/// (the kernel places the mapping), and an executable mapping is refused (W^X).
fn sys_mmap_file(len: u64, prot: u64, flags: u64, fd: u64, off: u64) -> i64 {
    use lx::mman::*;
    let (prot, flags) = match file_map_flags(len, prot, flags) {
        Ok(pf) => pf,
        Err(e) => return e,
    };
    let e = match fd_get(fd) {
        Ok(e) => e,
        Err(r) => return r,
    };
    match e.kind {
        Kind::Handle => {}
        Kind::Closed => return neg(le::EBADF),
        // A console, a directory or a pipe has no pages to map.
        _ => return neg(le::ENODEV),
    }
    reach(k::SYS_INVOKE);
    let r = crate::file_map::sys_file_mmap(e.handle as u64, len, off, prot.bits(), flags.bits());
    lx::errno_from_native(r, le::ENOMEM)
}

// ── Time ────────────────────────────────────────────────────────────────────

fn now_ns() -> u64 {
    azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ)
}

fn sys_clock_gettime(id: u64, ts: u64) -> i64 {
    use azos_abi::time::{clock_now_with, ClockId};
    // Every clock a Linux task can name is a native one: the timer plus the
    // offset the vDSO publishes (REALTIME and TAI read as time since boot
    // until a time source sets them, as Linux's CLOCK_TAI does).
    let Some(clock) = ClockId::from_posix(id) else { return neg(le::EINVAL) };
    match clock_now_with(clock, now_ns, azos_mm::vdso::clock_offsets) {
        Ok(ns) if put_user(ts, &lx::timespec_bytes(ns)) => 0,
        Ok(_) => neg(le::EFAULT),
        Err(_) => neg(le::EINVAL),
    }
}

fn sys_nanosleep(req: u64, rem: u64) -> i64 {
    let mut b = [0u8; 16];
    if !get_user(req, &mut b) {
        return neg(le::EFAULT);
    }
    let Some(ns) = lx::timespec_ns(&b) else { return neg(le::EINVAL) };
    reach(k::SYS_SLEEP_UNTIL);
    let deadline = now_ns().saturating_add(ns);
    let tick_deadline = azos_abi::time::ns_to_ticks_ceil(deadline, azos_time::TIMER_FREQ);
    while azos_time::now() < tick_deadline {
        if crate::ushell::stop_requested() {
            let left = deadline.saturating_sub(now_ns());
            if rem != 0 {
                let _ = put_user(rem, &lx::timespec_bytes(left));
            }
            return neg(le::EINTR);
        }
        // Wake at least every 10 ms to look at the stop request.
        let step = azos_time::now().saturating_add(crate::ushell::ms_ticks(10));
        crate::ushell::park_until(step.min(tick_deadline));
    }
    0
}

// ── Signals ─────────────────────────────────────────────────────────────────
//
// The words (pending, mask, discarded set) live in the scheduler
// (`azos_sched::scheduler::signal`), lock-free, so a signal can be posted
// from another task, an exit or the console interrupt. The dispositions live
// here, and a signal is acted on only by its target, at its own return to
// user mode ([`on_return_to_user`], called by the trap paths when the
// scheduler's one-load check says there is work).
//
// Authority (who may signal whom): the ancestry rule `SYS_STOP` had before it
// took a Domain handle, kept here as the personality's own, POSIX-shaped one. A task
// signals itself freely; another task only if it is that task's ANCESTOR
// (`stop_policy::is_ancestor`, at most 8 steps), and only if its row's
// profile lists `SYS_STOP` (the native number `kill` reaches). Anything
// else, absent included, is `-ESRCH`, so a task cannot probe TIDs. No
// capability widens this today. A native target has no handlers (the native
// ABI is signal-free): it gets the native stop `lx::stop` maps the signal to.

/// The signals a disposition table discards on arrival: `SIG_IGN`, and
/// `SIG_DFL` where the default is not to end the task.
fn ignored_of(act: &[lx::KSigaction; NSIG]) -> u64 {
    let mut m = 0u64;
    for (i, a) in act.iter().enumerate() {
        let s = i as u64 + 1;
        let ign = match a.handler {
            lx::sig::SIG_IGN => true,
            lx::sig::SIG_DFL => sig::default_action(s) != sig::DefaultAction::Terminate,
            _ => false,
        };
        if ign {
            m |= sig::bit(s);
        }
    }
    m & !sig::bit(lx::sig::SIGKILL)
}

fn sys_rt_sigaction(s: u64, act: u64, oact: u64, setsize: u64) -> i64 {
    use lx::sig::*;
    if setsize != 8 || s == 0 || s > NSIG_MAX {
        return neg(le::EINVAL);
    }
    let a = arch();
    let size = lx::KSigaction::size(a);
    let mut new = None;
    if act != 0 {
        if s == SIGKILL || s == SIGSTOP {
            return neg(le::EINVAL);
        }
        let mut b = [0u8; 32];
        if !get_user(act, &mut b[..size]) {
            return neg(le::EFAULT);
        }
        new = lx::KSigaction::from_bytes(&b[..size], a);
    }
    let Some(old) = with_me(|p| {
        let old = p.act[s as usize - 1];
        if let Some(n) = new {
            p.act[s as usize - 1] = n;
            sigst::set_current_ignored(ignored_of(&p.act));
        }
        old
    }) else {
        return neg(le::EFAULT);
    };
    if oact != 0 && !put_user(oact, &old.to_bytes(a)[..size]) {
        return neg(le::EFAULT);
    }
    0
}

#[inline(never)]
fn sys_rt_sigprocmask(how: u64, set: u64, oset: u64, setsize: u64) -> i64 {
    use lx::sig::*;
    if setsize != 8 {
        return neg(le::EINVAL);
    }
    let new = if set != 0 {
        // One read of the word, in one access section (uaccess-pin: the
        // former direct pointer to the frame outlived the walk that found
        // it, and a sibling's `munmap` could free the frame under it).
        match get_u64(set) {
            Some(v) => Some(v),
            None => return neg(le::EFAULT),
        }
    } else {
        None
    };
    if new.is_some() && how > SIG_SETMASK {
        return neg(le::EINVAL);
    }
    let Some(old) = sigst::current_blocked() else { return neg(le::EFAULT) };
    if let Some(v) = new {
        // SIGKILL and SIGSTOP cannot be blocked (the scheduler drops them).
        sigst::set_current_blocked(match how {
            SIG_BLOCK => old | v,
            SIG_UNBLOCK => old & !v,
            _ => v,
        });
    }
    if oset != 0 {
        if !put_user(oset, &old.to_le_bytes()) {
            return neg(le::EFAULT);
        }
    }
    0
}

/// `rt_sigpending(set, size)`: the pending signals the mask holds back.
fn sys_rt_sigpending(set: u64, size: u64) -> i64 {
    if size != 8 {
        return neg(le::EINVAL);
    }
    let blocked = sigst::current_blocked().unwrap_or(0);
    if put_user(set, &(sigst::current_pending() & blocked).to_le_bytes()) { 0 } else { neg(le::EFAULT) }
}

/// `rt_sigsuspend(mask, size)`: wait under `mask` until a signal is
/// delivered; always `-EINTR`, never restarted. The caller's own mask is
/// what the handler's frame saves, so it comes back when the handler returns.
fn sys_rt_sigsuspend(mask_ptr: u64, size: u64) -> i64 {
    if size != 8 {
        return neg(le::EINVAL);
    }
    let Some(mask) = get_u64(mask_ptr) else { return neg(le::EFAULT) };
    reach(k::SYS_SLEEP_UNTIL);
    let Some(old) = sigst::current_blocked() else { return neg(le::EFAULT) };
    sigst::set_current_suspend_saved(old);
    sigst::set_current_blocked(mask);
    while !crate::ushell::stop_requested() {
        // A clock ceiling bounds a lost wake; a post wakes the wait at once.
        crate::ushell::park_until(azos_time::now().saturating_add(crate::ushell::ms_ticks(100)));
    }
    neg(le::EINTR)
}

/// `sigaltstack(ss, old_ss)`: no alternate stack is offered. The old one
/// reads back as disabled; asking to disable it is accepted, installing
/// one is `-EINVAL`.
fn sys_sigaltstack(ss: u64, old_ss: u64) -> i64 {
    if old_ss != 0 {
        let mut b = [0u8; 24];
        b[8..12].copy_from_slice(&sig::SS_DISABLE.to_le_bytes());
        if !put_user(old_ss, &b) {
            return neg(le::EFAULT);
        }
    }
    if ss != 0 {
        let mut b = [0u8; 24];
        if !get_user(ss, &mut b) {
            return neg(le::EFAULT);
        }
        if u32::from_le_bytes([b[8], b[9], b[10], b[11]]) & sig::SS_DISABLE == 0 {
            return neg(le::EINVAL);
        }
    }
    0
}

/// May the current process (`me`, its thread `me_thread`) signal process
/// `p`? Itself, or a descendant (the stop policy's ancestry, at most 8 steps;
/// a child forked by any of its threads is its child).
fn may_signal(me: u32, me_thread: u32, p: u32) -> bool {
    p == me
        || azos_sched::scheduler::task_is_ancestor(me, p)
        || azos_sched::scheduler::task_is_ancestor(me_thread, p)
}

/// Post `s` to process `p` (thread `thread`: to exactly that thread) on
/// behalf of process `me`; a native target gets its stop request instead.
fn signal_one(me: u32, p: u32, thread: Option<u32>, s: u64) -> bool {
    let r = match thread {
        // Gate canary only: a thread-directed signal is taken as the process's.
        Some(_) if cfg!(feature = "linux-tkill-process-canary") => sigst::post(p, s as u32, me),
        Some(t) => sigst::post_thread(t, s as u32, me),
        None => sigst::post(p, s as u32, me),
    };
    if r == sigst::Posted::NotLinux {
        // A native task: the stop its ABI has, by the one table (forced for
        // `SIGKILL`, the signal in the reason's tag).
        let force = lx::stop::how_of(s) == azos_abi::ushell::KILL_FORCE;
        let _ = azos_sched::scheduler::task_stop(thread.unwrap_or(p), force, lx::stop::reason_of(s));
    }
    if p != me {
        azos_records::kprintln!("[SIGNAL] tid={} -> tid={} sig={} ({:?})", me, thread.unwrap_or(p), s, r);
    }
    r == sigst::Posted::Overflow
}

/// `tkill(tid, sig)` / `tgkill(tgid, tid, sig)` (`tgid` 0: not checked):
/// thread `tid`, which must be a thread of the caller's process or of a
/// descendant process (`tgkill` also: of process `tgid`). It takes the signal
/// itself: if it blocks it, it stays pending on that thread.
fn sys_tkill(tgid: i64, tid: i64, s: u64) -> i64 {
    if s > lx::sig::NSIG_MAX || tid <= 0 || tgid < 0 {
        return neg(le::EINVAL);
    }
    let me = azos_sched::current_proc_tid();
    let me_thread = azos_sched::current_task_tid();
    let t = tid as u32;
    let p = azos_sched::group::proc_tid(t);
    if azos_sched::idx_for_tid(t).is_none() || (tgid != 0 && p != tgid as u32) || !may_signal(me, me_thread, p) {
        return neg(le::ESRCH);
    }
    if s == 0 {
        return 0;
    }
    if p != me {
        reach(k::SYS_STOP);
    }
    if signal_one(me, p, Some(t), s) {
        return neg(le::EAGAIN);
    }
    0
}

/// `kill(pid, sig)`: a process (any of its threads that does not block the
/// signal takes it). `pid > 0` one process; `0` the caller's process and its
/// descendants; `-1` its descendants; `< -1` process `-pid` and its
/// descendants (the nearest thing to a process group here: there are none).
/// `sig == 0` only checks.
fn sys_kill(pid: i64, s: u64) -> i64 {
    if s > lx::sig::NSIG_MAX {
        return neg(le::EINVAL);
    }
    let me = azos_sched::current_proc_tid();
    let me_thread = azos_sched::current_task_tid();
    // To itself: no authority to check, nothing to look up.
    if pid == me as i64 {
        if s != 0 {
            let _ = sigst::post(me, s as u32, me);
        }
        return 0;
    }
    let mut list = [0u32; 33];
    let mut n = 0usize;
    let root = match pid {
        p if p > 0 => {
            // A thread's TID names its process, as on Linux.
            list[0] = azos_sched::group::proc_tid(p as u32);
            n = 1;
            0
        }
        0 => {
            list[0] = me;
            n = 1;
            me
        }
        -1 => me,
        p => {
            let r = azos_sched::group::proc_tid(p.unsigned_abs() as u32);
            list[0] = r;
            n = 1;
            r
        }
    };
    if root != 0 {
        let mut below = [0u32; 32];
        let found = azos_sched::scheduler::descendants_of(root, &mut below).min(below.len());
        // Processes only: a thread is reached through its process.
        for &t in &below[..found] {
            if n < list.len() && azos_sched::group::proc_tid(t) == t {
                list[n] = t;
                n += 1;
            }
        }
    }
    let mut hit = 0u32;
    let mut overflow = false;
    let mut reached = false;
    for &p in &list[..n] {
        if p == 0 || !may_signal(me, me_thread, p) || azos_sched::idx_for_tid(p).is_none() {
            continue;
        }
        hit += 1;
        if s == 0 {
            continue;
        }
        if p != me && !reached {
            reach(k::SYS_STOP);
            reached = true;
        }
        overflow |= signal_one(me, p, None, s);
    }
    if hit == 0 {
        neg(le::ESRCH)
    } else if overflow {
        neg(le::EAGAIN)
    } else {
        0
    }
}

/// The frame being built or read back, as words. One at a time: a frame is
/// built or read at a return to user mode, short and free of waits.
static FRAME_BUF: SpinLock<[u64; sig::FRAME_WORDS_MAX]> = SpinLock::new([0; sig::FRAME_WORDS_MAX]);

fn put_user_words(ptr: u64, w: &[u64]) -> bool {
    ptr != 0 && azos_sched::UserSlice::<u64>::new(ptr, w.len()).write_from(w).is_ok()
}

fn get_user_words(ptr: u64, w: &mut [u64]) -> bool {
    ptr != 0 && azos_sched::UserSlice::<u64>::new(ptr, w.len()).read_into(w).is_ok()
}

/// End the current task's PROCESS as signal `s`'s default action does: the
/// whole thread group goes (`exit_group`: the exit path stops every other
/// member), with the note of a stop it was asked for (`lx::stop`'s reason for
/// `s`), and a Linux parent's `wait4` sees the child killed by `s`. At a
/// return to user mode (a safe point: no lock is held).
fn die_by_signal(s: u32) -> ! {
    let me = azos_sched::current_task_tid();
    let proc_id = azos_sched::current_proc_tid();
    azos_ipc::trace::trace_event(azos_ipc::trace::TRACE_SIGNAL, me, s, 0, 2);
    azos_records::kprintln!("[SIGNAL] tid={} ended by signal {}", me, s);
    // The entry is the process's: dropped by its last thread only, as
    // `exit_group` drops it.
    if azos_sched::group::live_members(proc_id) <= 1 {
        let mut t = TABLE.lock();
        if let Some(p) = t.iter_mut().find(|p| p.tid == proc_id && proc_id != 0) {
            p.tid = 0;
        }
    }
    sigst::mark_current_signalled(s);
    let note = azos_abi::exit_note::ExitNote::Stopped { forced: false, reason: lx::stop::reason_of(u64::from(s)) };
    azos_sched::task_exit_with_code(note.code())
}

/// `rt_sigreturn()`: the frame at the user stack pointer (where the handler
/// was entered with it, its own frame popped) is read back and applied at
/// this call's return to user mode ([`on_return_to_user`]), where the
/// registers are; a frame that cannot be read ends the task as `SIGSEGV`
/// would.
fn sys_rt_sigreturn(user_sp: u64) -> i64 {
    sigst::set_current_restore(user_sp);
    0
}

/// The current task returns to user mode with signal work counted
/// (the scheduler's one-load check). `ctx` is its user context as the trap
/// path holds it; `from_syscall` says it returns from a call (`a0`/`x0` is
/// that call's result). Applies a pending `rt_sigreturn`, then delivers the
/// first pending signal its mask lets through: discards it, ends the task,
/// or builds its handler's frame on the user stack and points `ctx` at the
/// handler. Returns whether `ctx` changed (the caller writes it back).
///
/// The caller supplies the FP file: `fp_save` reads the live one for a frame,
/// `fp_load` installs one a sigreturn read back.
pub fn on_return_to_user(
    ctx: &mut sig::Context,
    from_syscall: bool,
    fp_save: &mut dyn FnMut(&mut [u64]) -> bool,
    fp_load: &mut dyn FnMut(&[u64]),
) -> bool {
    if !azos_sched::scheduler::current_is_linux() {
        return false;
    }
    let a = arch();
    let (a0, spi) = match a {
        lx::Arch::Riscv64 => (10usize, 2usize),
        lx::Arch::Aarch64 => (0usize, 31usize),
    };
    let mut changed = false;
    let mut restart = sigst::take_current_restart().filter(|_| from_syscall);
    if let Some(sp) = sigst::take_current_restore() {
        let n = sig::head_words(a);
        let restored = {
            let mut buf = FRAME_BUF.lock();
            match get_user_words(sp, &mut buf[..n]).then(|| sig::read_frame_below(a, &buf[..n], azos_sched::process::USER_STACK_TOP as u64)).flatten() {
                Some((r, mask, true)) => {
                    let f = sig::fp_words(a);
                    get_user_words(sp + 8 * f.start as u64, &mut buf[f.clone()]).then(|| {
                        fp_load(&buf[f]);
                        (r, mask)
                    })
                }
                Some((r, mask, false)) => Some((r, mask)),
                None => None,
            }
        };
        let Some((r, mask)) = restored else { die_by_signal(11) };
        *ctx = r;
        sigst::set_current_blocked(mask);
        changed = true;
        // The interrupted call's result is the restored a0; nothing to
        // restart.
        restart = None;
    }
    if cfg!(feature = "linux-signal-canary") {
        // Gate canary only: nothing is ever delivered.
        return changed;
    }
    // A task a forced stop is ending (`SIGKILL`, an `exit_group` or
    // exec of a sibling) runs no handler, as Linux's `fatal_signal_pending`:
    // its signals stay pending, so a process-directed one goes back to the
    // process at its exit (`signal_state::detach`) instead of being taken
    // into a frame whose handler is cut off by the stop.
    if azos_sched::scheduler::current_forced_exit().is_some() {
        return changed;
    }
    let me = azos_sched::current_task_tid();
    while let Some((s, sender)) = sigst::take_current() {
        // The action and, for a handler, the mask its frame saves
        // (`rt_sigsuspend`'s caller's own), in one look at the table.
        let act = with_me(|p| p.act[s as usize - 1]).unwrap_or(KSA_DFL);
        let suspended = if act.handler > lx::sig::SIG_IGN { sigst::take_current_suspend_saved() } else { None };
        match act.handler {
            lx::sig::SIG_IGN => {
                azos_ipc::trace::trace_event(azos_ipc::trace::TRACE_SIGNAL, me, s, sender, 0);
                continue;
            }
            lx::sig::SIG_DFL => match sig::default_action(s as u64) {
                sig::DefaultAction::Terminate => die_by_signal(s),
                _ => {
                    azos_ipc::trace::trace_event(azos_ipc::trace::TRACE_SIGNAL, me, s, sender, 0);
                    continue;
                }
            },
            handler => {
                // The interrupted call: run again with `SA_RESTART`, else
                // `-EINTR`.
                if let Some(arg) = restart.take() {
                    if ctx.gpr[a0] as i64 == -le::EINTR && act.flags & sig::sa::RESTART != 0 {
                        ctx.gpr[a0] = arg;
                        ctx.pc = ctx.pc.wrapping_sub(4);
                    }
                }
                let ret = match a {
                    lx::Arch::Riscv64 => {
                        let t = azos_mm::vdso::code_page_phys();
                        (t != 0).then_some(azos_mm::vdso::SIGTRAMP_USER_VA as u64)
                    }
                    lx::Arch::Aarch64 => {
                        (act.flags & sig::sa::RESTORER != 0 && act.restorer != 0).then_some(act.restorer)
                    }
                };
                // No way back from the handler: end as the default would.
                let Some(ret) = ret else { die_by_signal(s) };
                let saved = suspended.unwrap_or_else(|| sigst::current_blocked().unwrap_or(0));
                let info = sig::Info {
                    signo: s,
                    code: if sender == 0 { sig::si::KERNEL } else { sig::si::USER },
                    pid: sender,
                    status: 0,
                };
                let base = sig::frame_base(a, ctx.gpr[spi]);
                let ok = {
                    let mut buf = FRAME_BUF.lock();
                    let fp = fp_save(&mut buf[sig::fp_words(a)]);
                    match sig::write_frame(a, &mut buf[..], ctx, saved, &info, fp) {
                        Some(n) => put_user_words(base, &buf[..n]),
                        None => false,
                    }
                } && (a != lx::Arch::Aarch64
                    // The frame record {fp, lr} after the ucontext.
                    || put_user_words(base + 8 * sig::a64_frame_record_word() as u64, &[ctx.gpr[29], ctx.gpr[30]]));
                if !ok {
                    // The stack cannot take the frame: SIGSEGV's default.
                    die_by_signal(11);
                }
                ctx.pc = handler;
                ctx.gpr[a0] = s as u64;
                ctx.gpr[a0 + 1] = base;
                ctx.gpr[a0 + 2] = base + sig::SIGINFO_SIZE as u64;
                ctx.gpr[spi] = base;
                match a {
                    lx::Arch::Riscv64 => ctx.gpr[1] = ret,
                    lx::Arch::Aarch64 => {
                        ctx.gpr[30] = ret;
                        ctx.gpr[29] = base + (sig::SIGINFO_SIZE + sig::A64_UC_SIZE) as u64;
                    }
                }
                let mut blocked = sigst::current_blocked().unwrap_or(0) | act.mask;
                if act.flags & sig::sa::NODEFER == 0 {
                    blocked |= sig::bit(s as u64);
                }
                sigst::set_current_blocked(blocked);
                if act.flags & sig::sa::RESETHAND != 0 {
                    with_me(|p| {
                        p.act[s as usize - 1] = KSA_DFL;
                        sigst::set_current_ignored(ignored_of(&p.act));
                    });
                }
                azos_ipc::trace::trace_event(azos_ipc::trace::TRACE_SIGNAL, me, s, sender, 1);
                return true;
            }
        }
    }
    // Only discarded signals interrupted the call: it runs again.
    if let Some(arg) = restart {
        if ctx.gpr[a0] as i64 == -le::EINTR {
            ctx.gpr[a0] = arg;
            ctx.pc = ctx.pc.wrapping_sub(4);
            changed = true;
        }
    }
    // `rt_sigsuspend` ended with no handler run: its caller's mask is back.
    if let Some(m) = sigst::take_current_suspend_saved() {
        sigst::set_current_blocked(m);
    }
    changed
}

// ── Stage 3: clone (fork shape) and execve ──────────────────────────────────

/// `clone(flags, newsp, ptid, tls, ctid)` in the shape `fork` and `vfork`
/// take: an exit signal in the low byte, optionally `CLONE_VM | CLONE_VFORK`
/// with no new stack (served as a fork: the child gets a copy-on-write copy,
/// which a vfork child may not tell apart); or a thread (
/// [`clone_thread`]). `posix_spawn`'s shared-memory child (`CLONE_VM |
/// CLONE_VFORK` with a stack) is not answered.
///
/// The child is reseeded from the parent's row, never from the parent's
/// table: it holds what the row declares and the
/// descriptors it inherits, nothing the parent acquired otherwise.
#[allow(clippy::too_many_arguments)]
fn sys_clone(
    flags: u64, newsp: u64, ptid: u64, tls: u64, ctid: u64,
    sepc: u64, user_sp: u64, regs: &azos_sched::UserRegs,
) -> i64 {
    use lx::clone::*;
    let rest = flags & !CSIGNAL;
    let vfork = CLONE_VM | CLONE_VFORK;
    // A thread.
    let thread = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    let optional = CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID
        | CLONE_DETACHED | CLONE_CHILD_SETTID;
    if flags & thread == thread && flags & !(thread | optional) == 0 && newsp != 0 {
        return clone_thread(flags, newsp, ptid, tls, ctid, sepc, regs);
    }
    if !(rest == 0 || (rest == vfork && newsp == 0)) {
        return unanswered(nr::CLONE);
    }
    reach(k::SYS_FOREIGN_FORK);
    // A fork from a thread is the process's; its descriptors are
    // the process's to duplicate.
    let _mm = azos_sched::group::mm_lock();
    let parent = azos_sched::current_proc_tid();
    let r = azos_sched::process::sys_fork_impl_hooked(sepc, user_sp, regs, &mut |child| {
        (crate::handlers::fork_regions_to_child(child) && fork_child_setup(parent, child)).then_some(()).ok_or(-1)
    });
    if r < 0 { neg(le::EAGAIN) } else { r }
}

/// A thread of the caller's process: it resumes after the `clone`
/// with a 0 return on stack `newsp`, its thread pointer `tls`
/// (`CLONE_SETTLS`), its TID stored at `ptid` (`CLONE_PARENT_SETTID`) and at
/// `ctid` (`CLONE_CHILD_SETTID`) before it runs, and `ctid` cleared and woken
/// at its exit (`CLONE_CHILD_CLEARTID`). It shares the personality entry
/// (descriptors, working directory, signal state) with every thread of the
/// process.
#[allow(clippy::too_many_arguments)]
fn clone_thread(
    flags: u64, newsp: u64, ptid: u64, tls: u64, ctid: u64,
    sepc: u64, regs: &azos_sched::UserRegs,
) -> i64 {
    use lx::clone::*;
    if newsp & 15 != 0 {
        return neg(le::EINVAL);
    }
    reach(k::SYS_THREAD_CREATE);
    let clear = if flags & CLONE_CHILD_CLEARTID != 0 { ctid } else { 0 };
    let tls = (flags & CLONE_SETTLS != 0).then_some(tls);
    let r = azos_sched::process::thread_create_impl(
        azos_sched::process::resume_pc_after(sepc), newsp, tls, clear, regs, None,
        &mut |child| {
            let id = (child as i32).to_le_bytes();
            // Its signal words: the creating thread's mask, the process's
            // dispositions, nothing pending (Linux's thread clone).
            let ign = with_me(|p| ignored_of(&p.act)).unwrap_or(0);
            sigst::attach(child, sigst::current_blocked().unwrap_or(0), ign);
            (flags & CLONE_PARENT_SETTID == 0 || ptid == 0 || put_user(ptid, &id))
                && (flags & CLONE_CHILD_SETTID == 0 || ctid == 0 || put_user(ctid, &id))
        },
    );
    if r < 0 { neg(le::EAGAIN) } else { r }
}

/// The parent's descriptors as the child sees them, its row's capabilities,
/// and a copy of the parent's personality state. In the parent's context,
/// before the child can run.
///
/// Only the descriptor slots (192 B), the row and the image
/// path are read onto the stack. The rest of the parent's entry — 64 signal
/// actions (2 KiB), the open directories, the working directory — is copied
/// entry to entry under `TABLE` at the end. The old body took the whole
/// entry by value as a tuple and then destructured it, which made this
/// closure the largest frame in the fleet image (5776 B).
fn fork_child_setup(parent: u32, child: u32) -> bool {
    let Some((fds, row, row_len, exe, exe_len)) = with_me(|p| (p.fds, p.row, p.row_len, p.exe, p.exe_len)) else {
        return false;
    };
    // The child inherits the mask and the dispositions, never a pending
    // signal (Linux's fork).
    let mask = sigst::current_blocked().unwrap_or(0);
    let Ok(row_str) = core::str::from_utf8(&row[..row_len as usize]) else { return false };
    if !proc_init(child, row_str, &exe[..exe_len as usize]) {
        return false;
    }
    match crate::spawn::seed_caps(child, row_str) {
        crate::spawn::Seeded::Caps { .. } => {}
        _ => return false,
    }
    #[cfg(feature = "linux-abi-fork-canary")]
    {
        // Gate canary only: the child gets a grant its row does not declare.
        let _ = azos_ipc::cap_seed::seed_one_cap_outcome(
            child, azos_abi::cap::CapKind::Node, azos_abi::cap::CapPerms::RW, "/fat",
        );
    }
    // Each distinct handle once; aliases (`dup3`) keep sharing it. Outside
    // `TABLE`: `dup_handle_into` takes the capability and file locks.
    let mut map = [(0u32, 0u32); FDS];
    let mut nmap = 0usize;
    let mut child_fds = fds;
    for e in child_fds.iter_mut() {
        if !matches!(e.kind, Kind::Handle | Kind::Pipe) {
            continue;
        }
        let new = match map[..nmap].iter().find(|m| m.0 == e.handle) {
            Some(m) => m.1,
            None => match dup_handle_into(parent, child, e.handle) {
                Some(h) => {
                    map[nmap] = (e.handle, h);
                    nmap += 1;
                    h
                }
                None => return false,
            },
        };
        e.handle = new;
    }
    let mut t = TABLE.lock();
    let Some(pi) = t.iter().position(|p| p.tid == parent && parent != 0) else { return false };
    let Some(ci) = t.iter().position(|p| p.tid == child) else { return false };
    if pi == ci {
        return false;
    }
    // Two disjoint entries, so each field is copied entry to entry.
    let (src, dst) = if pi < ci {
        let (a, b) = t.split_at_mut(ci);
        (&a[pi], &mut b[0])
    } else {
        let (a, b) = t.split_at_mut(pi);
        (&b[0], &mut a[ci])
    };
    dst.fds = child_fds;
    dst.dirs = src.dirs;
    dst.cwd = src.cwd;
    dst.cwd_len = src.cwd_len;
    dst.act = src.act;
    let ign = ignored_of(&dst.act);
    drop(t);
    crate::linux_native::fork(ci, pi);
    sigst::attach(child, mask, ign);
    true
}

/// Give `child` its own handle on what `parent`'s `handle` names: a handle on
/// the same pipe region (the child holds the ends the parent does, counted
/// now), or a duplicate descriptor of the same file. The duplicate shares the parent's
/// open file description, so the two share one offset as on Linux; each
/// descriptor keeps its own owner (`set_owner`). `None` if it cannot.
fn dup_handle_into(parent: u32, child: u32, handle: u32) -> Option<u32> {
    // A void source (expired, or derived from a revoked capability not yet
    // swept) is not duplicated.
    let h = CapHandle::from_raw(handle);
    let (kind, res) = azos_caps::cap_store::with_table(parent, |t| {
        if t.is_void(h) { None } else { t.peek_raw(h).map(|(k, _, r)| (k, r)) }
    })
    .flatten()?;
    // The child's capability is a copy that keeps the original's place in the
    // warrant tree (`grant_like`): forking neither sheds a revoke nor a deadline.
    match kind {
        ty::SHM => {
            use azos_ipc::memobj::{memobj_acquire_ref, memobj_pipe_drop_all_ref, memobj_pipe_inherit, memobj_release_ref};
            // The child's own reference and the ends the parent holds, counted
            // in the same step (`azos_bytepipe`).
            memobj_acquire_ref(child, res).ok()?;
            if memobj_pipe_inherit(parent, child, res).is_err() {
                let _ = memobj_release_ref(child, res);
                return None;
            }
            match azos_caps::cap_store::grant_like(parent, h, child, res) {
                Some(c) => Some(c.as_raw()),
                None => {
                    memobj_pipe_drop_all_ref(child, res);
                    let _ = memobj_release_ref(child, res);
                    None
                }
            }
        }
        ty::FILE if !azos_caps::file_cap::is_tree_resource(res) => {
            let ops = file_ops()?;
            let nfd = ops.dup(res as i32);
            if nfd < 0 {
                return None;
            }
            if ops.set_owner(nfd as i32, parent, child) != 0 {
                let _ = ops.close(nfd as i32);
                return None;
            }
            // The child owns the descriptor now; its exit closes it.
            azos_caps::cap_store::grant_like(parent, h, child, nfd as u32).map(|c| c.as_raw())
        }
        _ => None,
    }
}

/// Most argv and environment bytes an `execve` passes on.
const EXEC_STRINGS_MAX: usize = 2048;

/// Copy a NULL-terminated array of user string pointers into `out` as
/// NUL-terminated strings; `(bytes, count)`.
fn user_strv(ptr: u64, out: &mut [u8]) -> Result<(usize, usize), i64> {
    let mut used = 0usize;
    let mut n = 0usize;
    if ptr == 0 {
        return Ok((0, 0));
    }
    loop {
        let Some(sp) = get_u64(ptr + 8 * n as u64) else { return Err(neg(le::EFAULT)) };
        if sp == 0 {
            return Ok((used, n));
        }
        if n >= lx::STACK_STRINGS_MAX {
            return Err(-7); // E2BIG
        }
        let mut tmp = [0u8; 256];
        let l = match azos_sched::UserCStr::new(sp).read_into(&mut tmp) {
            Ok(l) => l,
            Err(_) => return Err(neg(le::EFAULT)),
        };
        if used + l + 1 > out.len() {
            return Err(-7);
        }
        out[used..used + l].copy_from_slice(&tmp[..l]);
        out[used + l] = 0;
        used += l + 1;
        n += 1;
    }
}

/// `execve(path, argv, envp)`: replace the image with a Linux image (its
/// digest bound to a row's profile), keeping the descriptors that are not
/// close-on-exec, the working directory, the mask and the ignored signals,
/// as Linux does.
///
/// The image may be another Linux row's. It then runs with THAT
/// row's authority, never the caller's: the caller must hold a launch grant
/// (`Cap<Launch>` `EXEC`) for it, as `SYS_SPAWN_EX` requires, and the new
/// image's capability table is the target row's seed plus only the handles
/// its inherited descriptors stand on; its filter is the target row's
/// profile. Refused without the grant (recorded, `-EACCES`); entered, it is
/// said on the console.
fn sys_execve(path_ptr: u64, argv_ptr: u64, envp_ptr: u64) -> i64 {
    // The descriptors close from this frame, after the image's buffers are
    // gone: closing a socket sends (a TCP FIN, the NIC), the deepest chain a
    // Linux call has, and it does not need 3 KiB of path and strings under it.
    let closing = match exec_image(path_ptr, argv_ptr, envp_ptr) {
        Ok(c) => c,
        Err(e) => return e,
    };
    for &i in closing.iter().filter(|&&i| i != usize::MAX) {
        let _ = sys_close(i as u64);
    }
    0
}

/// [`sys_execve`] up to the descriptors: the new image entered, its path,
/// actions and mask set; the close-on-exec descriptors to close (`usize::MAX`
/// in the slots that stay), or the errno.
#[inline(never)]
fn exec_image(path_ptr: u64, argv_ptr: u64, envp_ptr: u64) -> Result<[usize; FDS], i64> {
    let mut raw = [0u8; PATH_MAX];
    let n = match user_path(path_ptr, &mut raw) {
        Ok(n) => n,
        Err(e) => return Err(e),
    };
    let mut path = [0u8; PATH_MAX];
    let plen = match resolve(lx::AT_FDCWD, &raw[..n], &mut path) {
        Ok(l) => l,
        Err(e) => return Err(e),
    };
    let mut strs = [0u8; EXEC_STRINGS_MAX];
    let (al, argc) = match user_strv(argv_ptr, &mut strs) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let (el, envc) = match user_strv(envp_ptr, &mut strs[al..]) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let Some(ops) = file_ops() else { return Err(neg(le::EIO)) };
    let Some((row, row_len)) = with_me(|p| (p.row, p.row_len)) else { return Err(neg(le::EFAULT)) };
    reach(k::SYS_INVOKE);
    let random = random16();
    let Some(mut buf) = crate::handlers::exec_bounce() else { return Err(neg(le::ENOMEM)) };
    let img = match crate::spawn::read_image(ops, &path[..plen], &mut buf[..]) {
        Ok(i) => i,
        Err(e) => return Err(lx::errno_from_native(e, le::ENOENT)),
    };
    let me = azos_sched::current_task_tid();
    let Some(profile) = azos_caps::seccomp::image_for_digest(&img.digest) else {
        let _ = crate::handlers::exec_image_is_bound_by_digest(&img.digest);
        crate::exec_grant::record(me, crate::exec_grant::Site::Execve, crate::exec_grant::Basis::Unbound, &img.digest);
        return Err(neg(le::EACCES));
    };
    let own = core::str::from_utf8(&row[..row_len as usize]).unwrap_or("?");
    let cross = profile.image.as_bytes() != &row[..row_len as usize];
    if !row_is_linux(profile.image) {
        azos_records::kwarn!(
            "[LINUX] tid={} execve REFUSED: {} is not a Linux row (from row {})", me, profile.image, own,
        );
        let head = u32::from_be_bytes([img.digest[0], img.digest[1], img.digest[2], img.digest[3]]);
        crate::handlers::record_exec_refused(crate::ushell::SPAWN_REFUSED_ACTION_NO_LAUNCH, head);
        crate::exec_grant::record(me, crate::exec_grant::Site::Execve, crate::exec_grant::Basis::NotLinuxRow, &img.digest);
        return Err(neg(le::EACCES));
    }
    let verdict = if cross {
        // The Linux ABI names no grant: the personality names the one the task
        // holds on the image, and the exec takes the native decision on it.
        let grant = crate::exec_grant::held_grant(me, profile.image, &img.digest);
        crate::exec_grant::decide(me, crate::exec_grant::Site::Execve, grant, profile.image, &img.digest).map(|_| ())
    } else {
        // An exec into the caller's own image needs no grant, and still not a
        // program of a package below its security floor.
        crate::exec_grant::floor_check(me, crate::exec_grant::Site::Execve, &img.digest).map(|()| {
            crate::exec_grant::record(me, crate::exec_grant::Site::Execve, crate::exec_grant::Basis::OwnRow, &img.digest);
        })
    };
    if let Err(refused) = verdict {
        let head = u32::from_be_bytes([img.digest[0], img.digest[1], img.digest[2], img.digest[3]]);
        crate::handlers::record_exec_refused(refused.action(), head);
        azos_records::kwarn!(
            "[LINUX] tid={} execve REFUSED: row {} for {}: {}{}",
            me, own, profile.image, refused.why(), if refused.receipt != 0 { " (exec-grant record)" } else { "" },
        );
        return Err(neg(le::EACCES));
    }
    if cross && !crate::topo_sched::exec_may_enter(profile.image) {
        azos_records::kwarn!(
            "[LINUX] tid={} execve REFUSED: row {} declares a real-time reservation, which only a spawn admits", me, profile.image,
        );
        return Err(neg(le::EACCES));
    }
    let mem = if cross { Some(crate::topo_sched::resolve_mem(profile.image, None).0) } else { None };
    if mem.is_some_and(|m| !crate::topo_sched::partition_admissible(m)) {
        azos_records::kwarn!("[LINUX] tid={} execve REFUSED: row {} declares a partition this machine cannot isolate", me, profile.image);
        return Err(neg(le::EACCES));
    }
    let (argv, env) = strs[..al + el].split_at(al);
    let prepared = crate::spawn::with_elf(ops, &img, &path[..plen], &mut buf[..], &mut |elf| {
        azos_sched::process::exec_prepare_image(elf, mem, &mut |user_pt, aux| {
            azos_sched::spawn::write_linux_stack_into(
                user_pt, aux, azos_sched::process::USER_STACK_TOP as u64, argv, argc, env, envc, &random,
            )
        })
    });
    drop(buf);
    let Some(prepared) = prepared else { return Err(neg(le::ENOMEM)) };
    // Every check has passed and the new image is built;
    // only now do the other threads end (`handlers::exec_end_other_threads`:
    // a refused execve leaves them running; before, they ran on across it).
    // A thread that was not the leader holds the process's TID after it.
    if crate::handlers::exec_end_other_threads().is_err() {
        azos_sched::process::exec_abort(prepared);
        return Err(neg(le::EINTR));
    }
    let _ = azos_sched::process::exec_commit(prepared);
    crate::handlers::exec_forget_resolves();
    // The robust list named the old image's memory (Linux drops it at exec).
    azos_sched::group::set_current_robust_list(0);
    let me = azos_sched::current_task_tid();
    if cross {
        enter_row(me, profile, own);
    }
    // The new image starts without FP state (riscv64; aarch64 resets it on
    // the exec hand-off).
    azos_sched::fp::exec_reset();
    // The new image: close-on-exec descriptors closed, caught signals back to
    // their default (ignored ones stay ignored).
    let mut closing = [usize::MAX; FDS];
    with_me(|p| {
        if plen <= EXE_MAX {
            p.exe[..plen].copy_from_slice(&path[..plen]);
            p.exe_len = plen as u8;
        }
        for (i, f) in p.fds.iter().enumerate() {
            if f.cloexec && f.kind != Kind::Closed {
                closing[i] = i;
            }
        }
        for a in p.act.iter_mut() {
            if a.handler != lx::sig::SIG_IGN {
                *a = KSA_DFL;
            }
        }
        sigst::set_current_ignored(ignored_of(&p.act));
    });
    Ok(closing)
}

/// The current task (`me`, a Linux task that has just exec'd an
/// image of row `profile.image`) takes that row's authority instead of its
/// own row's (`own`): every capability goes but the pipe regions and open files
/// its inherited descriptors stand on, the row's grants are seeded, its
/// profile becomes the task's filter, and the row is what a fork reseeds
/// from and what `execve` is measured against from now on.
fn enter_row(me: u32, profile: &'static azos_caps::seccomp::ImageProfile, own: &str) {
    // The regions its pipe descriptors stand on.
    let fds = with_me(|p| p.fds).unwrap_or([FD_CLOSED; FDS]);
    let mut pipes = [0u32; FDS];
    let mut npipes = 0usize;
    for e in fds.iter().filter(|e| e.kind == Kind::Pipe) {
        if let Ok(r) = pipe_region(e) {
            pipes[npipes] = r;
            npipes += 1;
        }
    }
    // What the old row bound goes with its capabilities: its interrupt lines
    // (a message-signalled vector is kept for its slot) and the memory its
    // devices reach.
    azos_ipc::irq_bind::irq_release_for_new_row(&azos_irq::CHIP, me);
    azos_ipc::dma_bind::release_all(me);
    let dropped = azos_caps::cap_store::with_table(me, |t| {
        t.delete_where(|kind, res| {
            !((kind == ty::SHM && pipes[..npipes].contains(&res))
                || (kind == ty::FILE && !azos_caps::file_cap::is_tree_resource(res)))
        })
    })
    .unwrap_or(0);
    let seeded = crate::spawn::seed_caps(me, profile.image);
    azos_sched::set_current_syscall_filter(azos_caps::seccomp::image_filter(profile));
    with_me(|p| {
        let n = profile.image.len().min(p.row.len());
        p.row = [0; 16];
        p.row[..n].copy_from_slice(&profile.image.as_bytes()[..n]);
        p.row_len = n as u8;
    });
    crate::topo_sched::apply_exec_row(me, profile.image);
    let (prio, class) = azos_sched::current_sched_params();
    azos_records::kprintln!(
        "[LINUX] tid={} execve into row {} (from row {}): {} capabilities dropped, {:?}, class={} prio={}",
        me, profile.image, own, dropped, seeded, crate::topo_sched::class_name_of(class), prio,
    );
}
