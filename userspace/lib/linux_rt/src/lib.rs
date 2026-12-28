// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Linux personality for one process, running in ring 3. The kernel has no
//! Linux system-call numbers.
//!
//! The process address space also holds this runtime, mapped at spawn
//! (`azos_sched::foreign`). Each Linux trap is reflected to [`Runtime::dispatch`]
//! with the thread's registers in a [`ForeignFrame`] (`azos_abi::foreign`).
//! The runtime answers what it owns and turns the rest into native calls
//! through [`Native`], writes the result into the frame, and the wrapping
//! image (`userspace/services/lxrt`) resumes the program.
//!
//! # What the runtime keeps
//!
//! Process state lives in this address space: the descriptor table (small
//! integers onto the console, `Cap<File>` handles, pipe ends and open
//! directories; a pipe end is a byte ring in a shared region the image maps,
//! `azos_bytepipe`), the working directory, the umask, the signal actions,
//! mask and pending set, and the image path. A fork copies that state with
//! the address space. On spawn, the descriptors and working directory arrive
//! as roles in the startup block (`azos_abi::ushell::StartupBlock`).
//! [`Runtime::init`] builds the table from it.
//!
//! # What it asks of the kernel
//!
//! Only calls a native process already has. Every [`Native`] call is an
//! ordinary system call, filtered by the row's image profile and checked
//! against the task's capability tables. A Linux image has the authority its
//! row gives it. This crate adds none. A program that jumps in gets no more
//! than the image has.
//!
//! # Signals
//!
//! A signal the process sends itself (`kill` of its own id, `tkill`, `tgkill`,
//! `raise`) lands in the pending set and is delivered before the call returns:
//! ignored, ended with `128 + signo` (the default), or run in the program's
//! handler. The handler frame is written on the program's stack
//! (`azos_linux_abi::signal`). `rt_sigreturn` comes back here and restores
//! that frame. F/D/V state is not saved. A signal to a child goes over
//! `SYS_STOP` (`lx::stop`: `SIGKILL` forces, any other signal asks, and the
//! signal number sits in the reason's tag). The sender cannot see the
//! target's handlers, so a signal whose default action ends a process asks
//! it to end. SIGKILL is exact. A handler in another process is not run. A
//! signal that arrives from outside is not delivered: there is no upcall into
//! a running program yet. x86-64 has no frame layout here, so a handler there
//! returns `-ENOSYS`.
//!
//! # What it does not answer yet
//!
//! Requeue futexes, `set_robust_list`, and console input. The first two
//! return `-ENOSYS`. Console input returns end of file. Each is reported
//! once per call number, never silently. `lseek`, `mprotect`, futex wait and wake, and the
//! priority-inheritance futexes go through `NODE_SEEK`, `DOMAIN_MPROTECT` and
//! `SYS_FUTEX_WAIT`/`WAKE`. The PI ops use `FUTEX_OP_PI_*` on foreign names.
//! Every thread names itself with its Linux id via `FUTEX_OP_PI_NAME`, so the
//! kernel reads and writes the ids the program stores in its words, among
//! this process's threads only.
//!
//! # Threads and `execve`
//!
//! `clone` with `CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
//! CLONE_THREAD` is `SYS_THREAD_CREATE`. The new thread starts in the image's
//! trampoline, stores its id at `ptid`/`ctid` (`CLONE_PARENT_SETTID`,
//! `CLONE_CHILD_SETTID`), and resumes a copy of the creator's registers with
//! result 0 on the new stack. The id belongs to the runtime
//! (`azos_linux_abi::tid`: the native ABI gives a thread a handle, never a
//! number). `gettid` names a thread by the stack the call is made on.
//! `CLONE_CHILD_CLEARTID` is the native `ctid`, cleared and woken when the
//! thread ends. `set_tid_address` is `DOMAIN_CLEAR_THREAD_ON_EXIT`. `exit` ends the
//! calling thread (`SYS_THREAD_EXIT`) unless it is the last. `exit_group`
//! ends the process. State belongs to the process and is shared by every
//! thread. The signal mask and the pending set are shared too, so a signal
//! one thread sends another thread of this process runs the handler on the
//! sender.
//!
//! `execve` has no in-place native exec. It starts the image with
//! `SYS_SPAWN_EX` (arguments, environment, working directory, and descriptors
//! 0..=7 that are not close-on-exec), closes what it held, waits, and exits
//! with the image's code. The process id the caller's parent waits on stays.
//! The image has its own id, and its parent is the caller.
//!
//! Fork-shaped and vfork-shaped `clone`, and `wait4`, go through
//! `SYS_FOREIGN_FORK` and the domain's `wait` op. The fork already gives the
//! child the parent's open files at the same handles, offsets shared, and the
//! pipe regions as shared mappings. The kernel counts the child's pipe ends
//! in the fork, so the descriptor table copied with the address space is
//! already the child's.

#![no_std]

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};

use azos_abi::cap::HandleWord;
use azos_abi::fs::{DirItems, NodeKind};
use azos_abi::foreign::{ForeignFrame, REG_NUMBER, REG_RESULT, REG_SP};
use azos_abi::syscall_nr::PATH_MAX_BYTES;
use azos_abi::time::{ClockError, ClockId};
use azos_abi::ushell::RoleEntry;
use azos_linux_abi as lx;
use azos_linux_abi::errno as le;
use azos_linux_abi::nr;

macro_rules! runtime_native {
    ($($own:expr),*) => {
        &[
            azos_abi::syscall_nr::SYS_FOREIGN_ENTRY as u16,
            azos_abi::syscall_nr::SYS_FOREIGN_RESUME as u16,
            azos_abi::syscall_nr::SYS_FOREIGN_FORK as u16,
            azos_abi::syscall_nr::SYS_GETPID as u16,
            azos_abi::syscall_nr::SYS_INVOKE as u16,
            // `azos_libsys::console_cap` looks this up (`CAP_INFO_LOOKUP`) before
            // the first write to the console.
            azos_abi::syscall_nr::SYS_CAP_INFO as u16,
            $($own as u16),*
        ]
    };
}

/// Native calls the runtime makes on its own, whatever the Linux program
/// asks. It registers the trap entry, resumes the program, forks, reads its
/// process id, finds the console capability, and reads the clock when the
/// vDSO has no counter. A Linux image's seccomp profile lists these next to
/// the native numbers its Linux calls reach (`azos_linux_abi::native_reach`).
///
/// On x86_64 the list also has the thread calls. The runtime starts the
/// successor thread for `arch_prctl(ARCH_SET_FS)` and parks it in a sleep
/// loop (`lxrt` `successor::start`).
#[cfg(target_arch = "x86_64")]
pub const RUNTIME_NATIVE: &[u16] =
    runtime_native!(azos_abi::syscall_nr::SYS_THREAD_CREATE, azos_abi::syscall_nr::SYS_SLEEP_UNTIL);
/// Native calls the runtime makes on its own. See the x86_64 list.
#[cfg(not(target_arch = "x86_64"))]
pub const RUNTIME_NATIVE: &[u16] = runtime_native!();

/// `SYS_INVOKE` ops the runtime issues for the program's Linux calls (the
/// `Native` implementation in `userspace/services/lxrt`): console write, file
/// ops, `stat`/`readdir`, the clock, `wait4`, and the memory-object ops a
/// pipe's ends use. The runtime shares the program's address space, so the
/// program can issue every one of these itself. A Linux image's seccomp
/// profile lists their classes beside [`RUNTIME_NATIVE`].
/// `tests/host/seccomp-tests` checks that list and scans this source.
pub const RUNTIME_OPS: &[u16] = &[
    azos_abi::invoke::LOG_CONSOLE_WRITE,
    azos_abi::invoke::NODE_OPENAT,
    azos_abi::invoke::NODE_SUBDIR,
    azos_abi::invoke::NODE_READ,
    azos_abi::invoke::NODE_WRITE,
    azos_abi::invoke::NODE_STATAT,
    azos_abi::invoke::NODE_READDIR,
    azos_abi::invoke::DOMAIN_UPTIME,
    azos_abi::invoke::DOMAIN_LABEL,
    azos_abi::invoke::DOMAIN_WAIT,
    azos_abi::invoke::MEMOBJ_ACQUIRE,
    azos_abi::invoke::MEMOBJ_END_DROP,
    azos_abi::invoke::NODE_SEEK,
    azos_abi::invoke::DOMAIN_MPROTECT,
    azos_abi::invoke::DOMAIN_CLEAR_THREAD_ON_EXIT,
    azos_abi::invoke::DOMAIN_CHILD_CAP,
    azos_abi::invoke::DOMAIN_TASKINFO,
];

/// A descriptor as `execve` hands it to the image it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecFd {
    Closed,
    Console,
    /// A `Cap<File>` handle (moved).
    File(HandleWord),
    /// A pipe end (shared).
    Pipe(HandleWord),
}

/// What `execve` asks `SYS_SPAWN_EX` for.
pub struct SpawnImage<'a> {
    /// The image's absolute path, NUL-terminated.
    pub path: &'a [u8],
    /// NUL-separated argument strings and their count.
    pub argv: &'a [u8],
    pub argc: u32,
    /// NUL-separated `KEY=VALUE` strings and their count.
    pub env: &'a [u8],
    pub envc: u32,
    /// The working directory, NUL-terminated.
    pub cwd: &'a [u8],
    /// Descriptors with native role names.
    pub fds: [ExecFd; lx::startup::STARTUP_FDS],
}

/// Combined byte budget of the argv and personality tails.
pub const EXEC_STRINGS: usize = azos_limits::SPAWN_ARGS_MAX;
/// Maximum number of entries in a native move tail.
pub const EXEC_MOVES: usize = azos_limits::SPAWN_MOVES_MAX;
pub type ExecMoves = lx::startup::MoveList<EXEC_MOVES>;

/// Descriptors per process (Kconfig `LINUX_FDS`).
pub const FDS: usize = azos_limits::LINUX_FDS;
/// Open directories per process (Kconfig `LINUX_DIRS`).
pub const DIRS: usize = azos_limits::LINUX_DIRS;
const _: () = assert!(DIRS <= u8::MAX as usize, "FdEnt::dir holds a directory index");
/// Longest path kept for an open directory or an open file (Kconfig `LINUX_KEPT_PATH_MAX`).
pub const KEEP_PATH_MAX: usize = azos_limits::LINUX_KEPT_PATH_MAX;
const _: () = assert!(KEEP_PATH_MAX <= u8::MAX as usize, "a kept path's length is one byte");
/// Longest working directory (Kconfig `LINUX_CWD_MAX`).
pub const CWD_MAX: usize = azos_limits::LINUX_CWD_MAX;
const _: () = assert!(CWD_MAX <= u8::MAX as usize, "State::cwd_len holds the length");
/// Bytes one read, write, readv or writev moves at most (Kconfig
/// `LINUX_IO_MAX`).
pub const IO_MAX: usize = azos_limits::LINUX_IO_MAX;
/// Signals with an action slot (1..=64).
pub const NSIG: usize = 64;
/// Longest image path `/proc/self/exe` resolves to (Kconfig `LINUX_EXE_MAX`).
pub const EXE_MAX: usize = azos_limits::LINUX_EXE_MAX;
const _: () = assert!(EXE_MAX <= u8::MAX as usize, "State::exe_len holds the length");
const _: () = assert!(CWD_MAX <= KEEP_PATH_MAX, "resolve copies the cwd into a kept-path buffer");
/// Longest thing a name is resolved from or to besides itself: a kept directory, the working directory or the image's path.
const BASE_MAX: usize = if EXE_MAX > KEEP_PATH_MAX { EXE_MAX } else { KEEP_PATH_MAX };
/// Longest name resolved on the program's own stack. A longer one takes a private buffer.
const NAME_BYTES: usize = azos_abi::syscall_nr::READDIR_NAME_BYTES;
/// Stack bytes of [`Runtime::with_path`]: a name of `NAME_BYTES` bytes and the path it resolves to.
const PATH_LOCAL: usize = 2 * NAME_BYTES + BASE_MAX + 2;
/// Size of the native directory-entry name buffer.

/// The state of a pipe end, as `poll` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipeReady {
    /// Which end: a write end is ready when it has room, a read end when it
    /// holds bytes.
    pub write_end: bool,
    pub ready: bool,
    /// The other end is gone.
    pub hup: bool,
}

/// How long a `poll` that found nothing sleeps before looking again. A pipe
/// end has no event that can wake a sleeper without holding its futex word,
/// so the wait is a bounded sleep. That interval is the latency of a `poll`
/// on a pipe a peer fills later.
pub const POLL_TICK_NS: u64 = 1_000_000;

/// What the domain's `wait` op returns while the child has not ended.
const STILL_RUNNING: i64 = azos_abi::error::Status::TimedOut.to_syscall_ret();
/// Memory copies and `SYS_YIELD`, which every call family needs. The kernel's
/// instance (`crates/core/syscall/src/linux_native.rs`) implements only this
/// much, and answers families whose calls need nothing more
/// ([`Runtime::identity`]). A family that moves into the kernel takes its
/// native calls out of [`Native`] and onto a trait of its own here.
pub trait NativeMem {
    /// Copy `bytes` to the program at `ptr` (never 0). `false` when that
    /// write is not allowed. Callers do not store through these pointers.
    /// In ring 3 the copy is the program's own store. In the kernel it is a
    /// checked user copy.
    fn copy_out(&self, ptr: u64, bytes: &[u8]) -> bool;
    /// Copy the program's memory at `ptr` (never 0) into `bytes`. `false`
    /// when that read is not allowed.
    fn copy_in(&self, ptr: u64, bytes: &mut [u8]) -> bool;
    /// `SYS_YIELD`.
    fn yield_now(&self);
}

/// Process-id facts the kernel keeps. The kernel's instance answers these
/// beside [`Runtime::identity`] ([`Runtime::process_ids`]).
pub trait NativeIds: NativeMem {
    /// Calling process's parent, as the kernel has it now: the process that
    /// started or forked it, or the one that adopted it when its parent
    /// ended. 0 when it has none.
    fn parent_id(&self) -> u32;
}

/// Native calls the runtime makes. The runtime image implements them with
/// `azos_libsys`. Host tests implement them with a model. Every error is a
/// native negative code (`azos_linux_abi::errno_from_native` turns it into a
/// Linux errno).
pub trait Native: NativeIds {
    /// Process id (`SYS_GETPID`, from any of its threads). This is the Linux pid.
    fn getpid(&self) -> i64;
    /// Monotonic nanoseconds from the vDSO, with no system call.
    fn now_ns(&self) -> u64;
    /// Now on a native clock (`libsys::clock_now`, from the vDSO, no system call).
    fn clock_ns(&self, id: ClockId) -> Result<u64, ClockError>;
    /// Write to the console (the console handle's `WRITE` op). Bytes written.
    fn console_write(&self, buf: &[u8]) -> i64;
    /// Open `path` (NUL-terminated, absolute) with the native flags, under
    /// the task's root `Cap<Dir>` (`NODE_OPENAT`). Returns a `Cap<File>` handle.
    fn file_open(&self, path: &[u8], flags: azos_abi::fs::OpenFlags) -> i64;
    /// Read through a `Cap<File>` handle.
    fn handle_read(&self, h: HandleWord, buf: &mut [u8]) -> i64;
    /// Write through a `Cap<File>` handle.
    fn handle_write(&self, h: HandleWord, buf: &[u8]) -> i64;
    /// Close a handle of either kind (`SYS_CAP_CLOSE`).
    fn handle_close(&self, h: HandleWord) -> i64;
    /// Make a pipe. Returns read and write end handles. An end may be a token
    /// of the image's own byte pipes; see [`Native::handle_is_pipe`].
    fn pipe(&self, ends: &mut [HandleWord; 2]) -> i64;
    /// Read from pipe end `h`. Blocks for a byte, unless `nonblock` (the
    /// descriptor's `O_NONBLOCK`), in which case an empty pipe is `-EAGAIN`
    /// at once. The pipe itself keeps no mode.
    fn pipe_read(&self, h: HandleWord, buf: &mut [u8], nonblock: bool) -> i64;
    /// Write to pipe end `h`, blocking or not as [`Native::pipe_read`] does.
    /// `-EPIPE` when no reader is left.
    fn pipe_write(&self, h: HandleWord, buf: &[u8], nonblock: bool) -> i64;
    /// Whether `h` is a pipe end. A write to a pipe end with no reader left
    /// raises `SIGPIPE`.
    fn handle_is_pipe(&self, h: HandleWord) -> bool;
    /// What a call on pipe end `h` would find now, for `poll`. `None` when
    /// `h` names no open end.
    fn pipe_ready(&self, h: HandleWord) -> Option<PipeReady>;
    /// `NODE_STATAT` of absolute, NUL-terminated `path` under the image's
    /// root. The native record, or the native refusal.
    fn stat(&self, path: &[u8]) -> Result<azos_abi::fs::Stat, i64>;
    /// `NODE_READDIR`: entries of the absolute, NUL-terminated directory `dir` from `cookie` on (0: the first) as
    /// `azos_abi::fs::DirItems` records into `buf`. The bytes used, 0 past the last entry.
    fn read_dir(&self, dir: &[u8], cookie: u64, buf: &mut [u8]) -> Result<usize, i64>;
    /// Granule `SYS_MO_MAP` rounds a length up to. The build's page size.
    fn page_size(&self) -> u64;
    /// Anonymous private memory (`SYS_MO_MAP`). `flags` stay within
    /// `MapFlags::ANON`.
    fn mmap(&self, addr: u64, len: u64, prot: azos_abi::mem::Prot, flags: azos_abi::mem::MapFlags) -> i64;
    /// `SYS_MO_UNMAP`.
    fn munmap(&self, addr: u64, len: u64) -> i64;
    /// Sleep until the monotonic clock reads `deadline_ns` (`SYS_SLEEP_UNTIL`).
    fn sleep_until_ns(&self, deadline_ns: u64);
    /// `SYS_FOREIGN_FORK`: 0 in the child, the child's id in the parent. The
    /// child receives the parent's open descriptions at the same handles (the
    /// kernel duplicates them, offsets shared) and the parent's address
    /// space, this runtime's state included.
    fn fork(&self) -> i64;
    /// Domain `wait` on child `tid`'s Domain handle. The implementation keeps
    /// the pid-to-handle table; a task id is not a handle. When the child has
    /// ended, the exit note is in `code` and the return is `tid`. `TimedOut`
    /// while it still runs. Any other negative means it is not our child.
    fn waitpid(&self, tid: u32, code: &mut i32) -> i64;
    /// Domain `wait`, sleeping. Same results as [`waitpid`](Self::waitpid).
    /// `tid` 0 waits for any child. Returns when a child ends, `NotChild` when
    /// none can, or `Interrupted`.
    fn wait_block(&self, tid: u32, code: &mut i32) -> i64;
    /// `SYS_EXIT`.
    fn exit(&self, code: i32) -> !;
    /// `NODE_SEEK` on a `Cap<File>` handle: the new offset.
    fn handle_seek(&self, h: HandleWord, offset: i64, whence: u32) -> i64;
    /// `DOMAIN_MPROTECT`.
    fn mprotect(&self, addr: u64, len: u64, prot: azos_abi::mem::Prot) -> i64;
    /// `SYS_FUTEX_WAIT` on the word at `addr`. `timeout_ns` is relative;
    /// `WAIT_FOREVER` means none. Returns 0 if woken, `Again` if the word differs, or
    /// `TimedOut` or `Interrupted`.
    fn futex_wait(&self, addr: u64, expected: u32, timeout_ns: u64) -> i64;
    /// `SYS_FUTEX_WAKE`. How many waiters were woken.
    fn futex_wake(&self, addr: u64, n: u32) -> i64;
    /// Native PI word ops (`FUTEX_OP_PI_*`) on a word of foreign names
    /// (`FUTEX_PI_FOREIGN`). Takes the word at `addr`. `timeout_ns` is
    /// relative, `WAIT_FOREVER` means none, and `try_only` does not block.
    fn futex_lock_pi(&self, addr: u64, timeout_ns: u64, try_only: bool) -> i64;
    /// Release the PI word at `addr`.
    fn futex_unlock_pi(&self, addr: u64) -> i64;
    /// `FUTEX_OP_PI_NAME`: the calling thread's name in foreign PI words.
    fn pi_name(&self, name: u32) -> i64;
    /// `SYS_THREAD_CREATE` for a Linux thread. Resumes `start` (the creator's
    /// registers, result 0, stack pointer `newsp`) with thread pointer `tls`,
    /// after storing `tid` (its Linux id, assigned here) at every non-zero
    /// address in `settid`. `clear_tid` is the word cleared and woken when the
    /// thread ends, or 0 for none. Returns the new thread's native handle
    /// (positive), which the runtime closes when the thread ends, or a
    /// negative native code.
    fn thread_create(&self, start: &ForeignFrame, newsp: u64, clear_tid: u64, tls: u64, tid: i32, settid: [u64; 2]) -> i64;
    /// `SYS_THREAD_EXIT`. End the calling thread only.
    fn thread_exit(&self, code: i32) -> !;
    /// `DOMAIN_CLEAR_THREAD_ON_EXIT`. Word the calling thread's end clears and wakes.
    fn set_clear_tid(&self, addr: u64) -> i64;
    /// Calling thread's thread pointer. 0 where ring 3 cannot read it.
    fn thread_pointer(&self) -> u64;
    /// `SYS_SPAWN_EX` for `execve`. The child's id, or a negative native code.
    fn spawn_image(&self, img: &SpawnImage) -> i64;

    /// Private transient storage for exec strings and long paths, given back
    /// when `use_buf` returns. Implementations with a mapper can handle inputs
    /// larger than the small-string case on the caller's stack.
    fn with_buffer(&self, len: usize, use_buf: &mut dyn FnMut(&mut [u8]) -> i64) -> i64 {
        let mut buf = [0; 512];
        match buf.get_mut(..len) {
            Some(bytes) => use_buf(bytes),
            None => neg(le::ENOMEM),
        }
    }

    /// `SYS_STOP` on descendant `tid`, with one `how` ([`alert_how`]) and the
    /// reason `lx::stop` maps the signal to.
    fn alert(&self, tid: u32, how: u64, reason: azos_abi::ushell::StopReason) -> i64;
    /// Address of code that issues `rt_sigreturn`. A handler returns there
    /// when the program gave no `SA_RESTORER`.
    fn sigreturn_code(&self) -> u64;
    /// Resume at `frame` with thread pointer `tp` (x86-64
    /// `arch_prctl(ARCH_SET_FS)`). Ring 3 cannot write its FS base, and the
    /// kernel writes one only at a thread's first entry. A new thread of this
    /// process, started with `tp` (`SYS_THREAD_CREATE`), resumes the frame.
    /// The caller does not return to user mode. Comes back only when no
    /// thread could be made, with the native negative code.
    fn resume_with_thread_pointer(&self, frame: &ForeignFrame, tp: u64) -> i64;
}

/// Waiters yield. The state is small and is never held across a native call
/// that can block. A thread that fails to take the lock calls the `wait`
/// passed to [`Lock::with`] (`SYS_YIELD`), so under strict priority the
/// holder runs instead of being spun against.
pub struct Lock<T> {
    held: AtomicBool,
    v: UnsafeCell<T>,
}

// SAFETY: the flag serialises every access to the cell.
unsafe impl<T: Send> Sync for Lock<T> {}

impl<T> Lock<T> {
    /// A lock around `v`.
    pub const fn new(v: T) -> Self {
        Self { held: AtomicBool::new(false), v: UnsafeCell::new(v) }
    }

    /// Run `f` while holding the lock. `wait` runs between attempts when
    /// another thread holds it.
    pub fn with<R>(&self, wait: impl Fn(), f: impl FnOnce(&mut T) -> R) -> R {
        while self.held.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            wait();
        }
        // SAFETY: the flag is held.
        let r = f(unsafe { &mut *self.v.get() });
        self.held.store(false, Ordering::Release);
        r
    }
}

/// What a spawn hands the process: the request's roles and working directory
/// (`azos_abi::ushell::StartupBlock`). The image reads it from the address
/// the kernel passes in the second argument register.
pub struct Startup<'a> {
    /// Roles lent in: handles moved into this process's capability table, a
    /// pipe's region already adopted into its token, and the console.
    pub roles: &'a [RoleEntry],
    /// The request's `SPAWN_F_*` flags. Console input may or may not be lent.
    pub flags: u32,
    /// Working directory, absolute. Empty, or longer than `CWD_MAX`, keeps `/`.
    pub cwd: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Closed,
    Console,
    File,
    /// Pipe end. [`Native::handle_is_pipe`] tells these apart from files.
    Pipe,
    Dir,
}

#[derive(Clone, Copy, Debug)]
struct FdEnt {
    kind: Kind,
    /// Native handle. Meaningful for `File` and `Pipe`.
    handle: HandleWord,
    /// Directory slot. Meaningful for `Dir`.
    dir: u8,
    cloexec: bool,
    nonblock: bool,
    /// Linux access mode from open (0, 1, or 2).
    accmode: u8,
}

const FD_CLOSED: FdEnt = FdEnt { kind: Kind::Closed, handle: 0, dir: 0, cloexec: false, nonblock: false, accmode: 0 };
const FD_CONSOLE: FdEnt = FdEnt { kind: Kind::Console, handle: 0, dir: 0, cloexec: false, nonblock: false, accmode: 2 };

const fn nonblock(e: &FdEnt) -> bool {
    e.nonblock && !cfg!(feature = "canary-pipe-always-waits")
}

#[derive(Clone, Copy)]
struct DirEnt {
    used: bool,
    len: u8,
    /// Index the next `getdents64` reads.
    /// The cookie the listing goes on from.
    next: u64,
    path: [u8; KEEP_PATH_MAX],
}

const DIR_FREE: DirEnt = DirEnt { used: false, len: 0, next: 0, path: [0; KEEP_PATH_MAX] };

/// Path kept for an open file, so `fstat` can call the native `stat`.
#[derive(Clone, Copy)]
struct KeptPath {
    len: u8,
    path: [u8; KEEP_PATH_MAX],
}

const NO_PATH: KeptPath = KeptPath { len: 0, path: [0; KEEP_PATH_MAX] };

const KSA_DFL: lx::KSigaction = lx::KSigaction { handler: 0, flags: 0, restorer: 0, mask: 0 };

#[derive(Clone, Copy)]
struct State {
    fds: [FdEnt; FDS],
    paths: [KeptPath; FDS],
    dirs: [DirEnt; DIRS],
    cwd: [u8; CWD_MAX],
    cwd_len: u8,
    act: [lx::KSigaction; NSIG],
    mask: u64,
    /// Signals posted here and not yet delivered.
    pending: u64,
    umask: u32,
    exe: [u8; EXE_MAX],
    exe_len: u8,
    /// Unanswered calls reported so far. The counter saturates.
    reported: u8,
    /// Thread-id word last passed to `set_tid_address`.
    tid_addr: u64,
    /// Threads `clone` made that are still running: Linux ids, stacks, and
    /// native handles.
    threads: lx::tid::ThreadIds<THREADS>,
    /// Forked children not yet reaped. 0 is a free slot.
    children: [u32; CHILDREN],
    /// Program break. 0 until the program first asks. `brk` returns this.
    brk_cur: u64,
    /// End of the pages mapped for the break (`brk_cur` rounded up).
    brk_end: u64,
    /// FS base installed by `arch_prctl(ARCH_SET_FS)` (x86-64). 0 at start.
    fs_base: u64,
}

/// [`STATE_INIT`] with umask 0, so every byte is zero. [`Runtime::empty`]
/// holds this until reset.
const STATE_ZERO: State = State { umask: 0, ..STATE_INIT };

/// Threads one process may have besides its first. The native limit is 16 per group.
pub const THREADS: usize = 16;

/// Children one process may have unreaped at once.
pub const CHILDREN: usize = azos_limits::LINUX_RT_CHILD_HANDLES;
const RESERVED: u32 = u32::MAX;

const STATE_INIT: State = State {
    fds: [FD_CLOSED; FDS],
    paths: [NO_PATH; FDS],
    dirs: [DIR_FREE; DIRS],
    cwd: [0; CWD_MAX],
    cwd_len: 0,
    act: [KSA_DFL; NSIG],
    mask: 0,
    pending: 0,
    umask: 0o022,
    exe: [0; EXE_MAX],
    exe_len: 0,
    reported: 0,
    tid_addr: 0,
    threads: lx::tid::ThreadIds::new(),
    children: [0; CHILDREN],
    brk_cur: 0,
    brk_end: 0,
    fs_base: 0,
};

/// Layouts of the asm-generic calls this runtime answers. x86_64 has none of
/// its own (`None`). `lx::x86_64` feeds it asm-generic calls, whose flag
/// values are riscv64's, and writes the layouts that differ.
fn arch() -> lx::Arch {
    lx::Arch::native().unwrap_or(lx::Arch::Riscv64)
}

fn neg(e: i64) -> i64 {
    -e
}

/// Linux personality of one process.
pub struct Runtime<N> {
    native: N,
    st: Lock<State>,
    /// Process id (the first thread's), read from the kernel once in
    /// [`Runtime::init`]. `getpid` and `gettid` answer from it, with no
    /// native call.
    pid: AtomicI64,
    /// Threads still running, the first included.
    live: AtomicU32,
    /// A `clone` has made a thread, so `gettid` is the caller's id.
    threaded: AtomicBool,
    /// Top of the first thread's stack ([`Runtime::init`]). Calls below it
    /// belong to that thread (`lx::tid`).
    first_top: AtomicU64,
}

impl<N: NativeMem> Runtime<N> {
    /// Initial process state: console on descriptors 0, 1 and 2, working
    /// directory `/`.
    pub const fn new(native: N) -> Self {
        Self { native, st: Lock::new(STATE_INIT), pid: AtomicI64::new(0), live: AtomicU32::new(1), threaded: AtomicBool::new(false), first_top: AtomicU64::new(u64::MAX) }
    }

    /// Every byte zero, so a static that holds several sits in `.bss`. No
    /// process yet ([`pid`] is 0) until [`Runtime::reset`].
    ///
    /// [`pid`]: Runtime::pid
    pub const fn empty(native: N) -> Self {
        Self { native, st: Lock::new(STATE_ZERO), pid: AtomicI64::new(0), live: AtomicU32::new(0), threaded: AtomicBool::new(false), first_top: AtomicU64::new(0) }
    }

    /// Run `f` on the process state. Yields through the native call while
    /// another thread holds it.
    fn locked<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        self.st.with(|| self.native.yield_now(), f)
    }

    /// The native calls, for the image that wraps the runtime.
    pub fn native(&self) -> &N {
        &self.native
    }

    /// Copy `bytes` to user address `ptr`. 0, or `-EFAULT` for a null pointer
    /// or memory the program may not write.
    fn put_user(&self, ptr: u64, bytes: &[u8]) -> i64 {
        if ptr == 0 || !self.native.copy_out(ptr, bytes) {
            return neg(le::EFAULT);
        }
        0
    }

    /// Copy user bytes at `ptr` into `bytes`. 0, or `-EFAULT` for a null
    /// pointer or memory the program may not read.
    fn get_user(&self, ptr: u64, bytes: &mut [u8]) -> i64 {
        if ptr == 0 || !self.native.copy_in(ptr, bytes) {
            return neg(le::EFAULT);
        }
        0
    }

    /// Identity calls. User and group ids are 0: this kernel has no users
    /// (POSIX subset rule 3). Also `uname`, and the file-creation mask kept
    /// here. `None` for any other number. One body serves both sides. The
    /// hosted runtime answers from [`Self::call`]. The kernel's personality
    /// uses its own instance (`crates/core/syscall/src/linux_native.rs`).
    pub fn identity(&self, num: u64, a0: u64) -> Option<i64> {
        Some(match num {
            nr::GETUID | nr::GETEUID | nr::GETGID | nr::GETEGID => 0,
            nr::UNAME => self.put_user(a0, &lx::utsname_bytes(arch(), b"azos")),
            nr::UMASK => self.locked(|s| {
                let old = s.umask;
                if !cfg!(feature = "canary-identity-mask-unkept") {
                    s.umask = (a0 & 0o777) as u32;
                }
                old as i64
            }),
            _ => return None,
        })
    }

    /// Copy `parent`'s process state. A hosted runtime gets that from the
    /// address-space copy on fork. An instance that lives outside the process
    /// (the kernel's) does the copy here for the child.
    pub fn fork_from(&self, parent: &Self) {
        let st = parent.locked(|s| *s);
        self.locked(|s| *s = st);
    }

    /// Install `pid`, the console on descriptors 0..=2, working directory `/`,
    /// and image path `exe` (what `/proc/self/exe` names). [`Runtime::init`]
    /// starts from this. A kernel instance is given only this at spawn.
    pub fn reset(&self, pid: i64, exe: &[u8]) {
        self.pid.store(pid, Ordering::Relaxed);
        self.live.store(1, Ordering::Relaxed);
        self.threaded.store(false, Ordering::Relaxed);
        self.locked(|s| {
            *s = STATE_INIT;
            s.cwd[0] = b'/';
            s.cwd_len = 1;
            s.fds[0] = FD_CONSOLE;
            s.fds[1] = FD_CONSOLE;
            s.fds[2] = FD_CONSOLE;
            let n = exe.len().min(EXE_MAX);
            s.exe[..n].copy_from_slice(&exe[..n]);
            s.exe_len = n as u8;
        });
    }

    /// Process id, as [`Runtime::reset`] or [`Runtime::init`] stored it.
    pub fn pid(&self) -> i64 {
        self.pid.load(Ordering::Relaxed)
    }
}

impl<N: NativeIds> Runtime<N> {
    /// Process-id calls taken from the kernel. `getppid` is the parent the
    /// kernel has now, or 1 (init's id, which is what Linux answers for an
    /// orphan) when it has none. `None` for any other number.
    pub fn process_ids(&self, num: u64) -> Option<i64> {
        match num {
            nr::GETPPID if cfg!(feature = "canary-ppid-fixed") => Some(1),
            nr::GETPPID => Some(match self.native.parent_id() {
                0 => 1,
                p => i64::from(p),
            }),
            _ => None,
        }
    }
}

impl<N: Native> Runtime<N> {
    /// [`Runtime::reset`] for the caller, then descriptors and working
    /// directory from `startup`. A spawn that gave none (`SYS_SPAWN_EX`
    /// without a request) keeps the reset state. `stack_top` is the program's
    /// initial stack pointer. The first thread's calls are made below it.
    pub fn init(&self, exe: &[u8], startup: Option<&Startup>, stack_top: u64) {
        self.reset(self.native.getpid(), exe);
        self.name_thread(self.pid32());
        self.first_top.store(stack_top, Ordering::Relaxed);
        let Some(st) = startup else { return };
        self.locked(|s| {
            use azos_linux_abi::startup::FdSource;
            for (fd, f) in azos_linux_abi::startup::fds_from_roles(st.roles, st.flags).iter().take(FDS).enumerate() {
                s.fds[fd] = match *f {
                    FdSource::Console => FD_CONSOLE,
                    // The handle's own bits say which kind. Native read, write and
                    // close serve both.
                    FdSource::Handle(h) => FdEnt {
                        kind: if self.native.handle_is_pipe(h) { Kind::Pipe } else { Kind::File },
                        handle: h,
                        accmode: 2,
                        ..FD_CLOSED
                    },
                    FdSource::Closed => FD_CLOSED,
                };
            }
            if st.cwd.first() == Some(&b'/') && st.cwd.len() <= CWD_MAX {
                s.cwd[..st.cwd.len()].copy_from_slice(st.cwd);
                s.cwd_len = st.cwd.len() as u8;
            }
        });
    }

    /// Answer the Linux call in `f` and store the result there. The number
    /// sits in the ISA's number register. The arguments are the first six
    /// argument registers (`azos_abi::foreign`).
    pub fn dispatch(&self, f: &mut ForeignFrame) {
        let num = f.gpr[REG_NUMBER];
        if num == nr::RT_SIGRETURN {
            self.sigreturn(f);
            self.deliver(f);
            return;
        }
        let a = |i: usize| f.gpr[REG_RESULT + i];
        let sp = f.gpr[REG_SP];
        let r = if num == nr::CLONE && is_thread_clone(a(0), a(1)) {
            self.sys_clone_thread(f, (REG_RESULT, REG_SP), a(0), a(1), a(2), a(3), a(4))
        } else {
            self.call(sp, num, a(0), a(1), a(2), a(3), a(4), a(5))
        };
        f.gpr[REG_RESULT] = r as u64;
        self.deliver(f);
    }

    /// Answer the x86-64 Linux call in `f` and store the result there.
    /// [`Self::dispatch`] covers the asm-generic ISAs. The number is in `rax`
    /// and the arguments in `rdi rsi rdx r10 r8 r9`.
    /// `azos_linux_abi::x86_64::translate` turns the call into the one this
    /// runtime answers. Layouts that differ (`struct stat`, `struct utsname`,
    /// `struct sigaction`) are written in x86-64 form. An unanswered call is
    /// `-ENOSYS`, reported under the x86-64 number.
    pub fn dispatch_x86_64(&self, f: &mut ForeignFrame) {
        use lx::x86_64::{self as x86, Post};
        let num = f.gpr[x86::REG_NUMBER];
        let args = x86::REG_ARGS.map(|r| f.gpr[r]);
        let sp = f.gpr[X86_RSP];
        let r = match x86::translate(num, args) {
            None => self.unanswered(num),
            Some(c) => {
                let a = c.args;
                match c.post {
                    Post::None if c.num == nr::CLONE && is_thread_clone(a[0], a[1]) => {
                        self.sys_clone_thread(f, (x86::REG_RESULT, X86_RSP), a[0], a[1], a[2], a[3], a[4])
                    }
                    Post::None => self.call(sp, c.num, a[0], a[1], a[2], a[3], a[4], a[5]),
                    Post::PollMs(ms) => {
                        let wait = if (ms as i32) < 0 {
                            None
                        } else {
                            Some(self.native.now_ns().saturating_add(u64::from(ms) * 1_000_000))
                        };
                        self.poll(a[0], a[1], wait)
                    }
                    Post::Sigaction => self.sys_rt_sigaction(lx::Arch::Aarch64, a[0], a[1], a[2], a[3]),
                    Post::Uname(buf) => self.put_user(buf, &x86::utsname_bytes(b"azos")),
                    Post::ArchPrctl => self.sys_arch_prctl(f, a[0], a[1]),
                    Post::DupSame(fd) => {
                        let r = self.call(sp, c.num, a[0], a[1], a[2], a[3], a[4], a[5]);
                        if r < 0 { r } else { fd as i64 }
                    }
                    Post::Stat(buf) => {
                        let r = self.call(sp, c.num, a[0], a[1], a[2], a[3], a[4], a[5]);
                        if r < 0 {
                            r
                        } else {
                            // The call left the generic layout at `buf`.
                            let mut g = [0u8; lx::STAT_SIZE];
                            if self.get_user(buf, &mut g) != 0 {
                                neg(le::EFAULT)
                            } else {
                                self.put_user(buf, &x86::stat_from_generic(&g))
                            }
                        }
                    }
                }
            }
        };
        f.gpr[x86::REG_RESULT] = r as u64;
    }

    /// `arch_prctl(code, addr)` on x86-64. The FS base is musl's thread
    /// pointer. `ARCH_SET_FS` stores the result in the frame, then resumes on
    /// a thread started with that base
    /// ([`Native::resume_with_thread_pointer`]). It returns only when that
    /// failed, and the base is then not installed. `ARCH_GET_FS` stores the
    /// last base. A non-canonical base is `-EPERM`. Any other code is
    /// `-EINVAL`, matching Linux.
    fn sys_arch_prctl(&self, f: &mut ForeignFrame, code: u64, addr: u64) -> i64 {
        use lx::x86_64::arch_prctl::{FS_LIMIT, GET_FS, SET_FS};
        match code {
            SET_FS if addr >= FS_LIMIT => neg(le::EPERM),
            SET_FS => {
                let old = self.locked(|s| core::mem::replace(&mut s.fs_base, addr));
                f.gpr[lx::x86_64::REG_RESULT] = 0;
                let r = self.native.resume_with_thread_pointer(f, addr);
                self.locked(|s| s.fs_base = old);
                lx::errno_from_native(r, le::ENOMEM)
            }
            GET_FS => self.put_user(addr, &self.locked(|s| s.fs_base).to_le_bytes()),
            _ => neg(le::EINVAL),
        }
    }

    /// Linux call `num`, made on the stack at `sp`. The stack names the thread.
    #[expect(clippy::too_many_arguments, reason = "Linux syscall dispatch receives six argument registers and the caller stack")]
    fn call(&self, sp: u64, num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        match num {
            nr::GETPID => self.pid.load(Ordering::Relaxed),
            nr::GETTID => self.tid(sp),
            nr::SET_TID_ADDRESS if !cfg!(feature = "canary-no-threads") => {
                self.locked(|s| s.tid_addr = a0);
                let r = self.native.set_clear_tid(a0);
                if r < 0 { lx::errno_from_native(r, le::EINVAL) } else { self.tid(sp) }
            }
            nr::SET_TID_ADDRESS => {
                self.locked(|s| s.tid_addr = a0);
                self.pid.load(Ordering::Relaxed)
            }
            nr::GETUID | nr::GETEUID | nr::GETGID | nr::GETEGID | nr::UNAME | nr::UMASK => {
                self.identity(num, a0).unwrap_or_else(|| self.unanswered(num))
            }
            nr::WRITE => self.sys_write(a0, a1, a2),
            nr::READ => self.sys_read(a0, a1, a2),
            nr::WRITEV => self.sys_rwv(a0, a1, a2, true),
            nr::READV => self.sys_rwv(a0, a1, a2, false),
            nr::OPENAT => self.sys_openat(a0, a1, a2),
            nr::CLOSE => self.sys_close(a0),
            nr::FSTAT => self.sys_fstat(a0, a1),
            nr::NEWFSTATAT => self.sys_newfstatat(a0, a1, a2, a3),
            nr::GETDENTS64 => self.sys_getdents64(a0, a1, a2),
            nr::PIPE2 => self.sys_pipe2(a0, a1),
            nr::DUP => self.sys_dup3(a0, u64::MAX, 0),
            nr::DUP3 => self.sys_dup3(a0, a1, a2),
            nr::FCNTL => self.sys_fcntl(a0, a1, a2),
            nr::IOCTL => self.sys_ioctl(a0, a1, a2),
            nr::GETCWD => self.sys_getcwd(a0, a1),
            nr::CHDIR => self.sys_chdir(a0),
            nr::EXIT if !cfg!(feature = "canary-no-threads") => self.sys_exit(sp, a0),
            nr::EXIT | nr::EXIT_GROUP => self.native.exit((a0 & 0xff) as i32),
            nr::EXECVE if !cfg!(feature = "canary-no-execve") => self.sys_execve(a0, a1, a2),
            nr::CLONE => self.sys_clone(a0, a1),
            nr::WAIT4 => self.sys_wait4(a0, a1, a2, a3),
            nr::GETPPID => self.process_ids(num).unwrap_or_else(|| self.unanswered(num)),
            nr::BRK => self.sys_brk(a0),
            nr::MMAP => self.sys_mmap(a0, a1, a2, a3, a4),
            nr::MUNMAP => lx::errno_from_native(self.native.munmap(a0, a1), le::EINVAL),
            nr::CLOCK_GETTIME => self.sys_clock_gettime(a0, a1),
            nr::NANOSLEEP => self.sys_nanosleep(a0),
            nr::PPOLL => self.sys_ppoll(a0, a1, a2),
            nr::SCHED_YIELD => {
                self.native.yield_now();
                0
            }
            nr::LSEEK if !cfg!(feature = "canary-no-lseek") => self.sys_lseek(a0, a1, a2),
            nr::MPROTECT if !cfg!(feature = "canary-no-mprotect") => self.sys_mprotect(a0, a1, a2),
            nr::FUTEX if !cfg!(feature = "canary-no-futex") => self.sys_futex(a0, a1, a2, a3, a5),
            nr::KILL if !cfg!(feature = "canary-no-kill") => self.sys_kill(a0 as i64, a1),
            nr::TKILL if !cfg!(feature = "canary-no-kill") => self.sys_tgkill(a0, a0, a1),
            nr::TGKILL if !cfg!(feature = "canary-no-kill") => self.sys_tgkill(a0, a1, a2),
            nr::RT_SIGACTION => self.sys_rt_sigaction(arch(), a0, a1, a2, a3),
            nr::RT_SIGPROCMASK => self.sys_rt_sigprocmask(a0, a1, a2, a3),
            nr::RT_SIGPENDING => self.sys_rt_sigpending(a0, a1),
            nr::SIGALTSTACK => self.sys_sigaltstack(a0, a1),
            nr::SCHED_GETAFFINITY => {
                if a1 < 8 {
                    return neg(le::EINVAL);
                }
                if self.put_user(a2, &1u64.to_le_bytes()) == 0 { 8 } else { neg(le::EFAULT) }
            }
            nr::PRCTL => match a0 {
                // PR_SET_NAME, PR_GET_NAME. The task name is the image's.
                15 => 0,
                16 => self.put_user(a1, &[0u8; 16]),
                _ => neg(le::EINVAL),
            },
            _ => self.unanswered(num),
        }
    }

    /// A Linux call this runtime does not answer. `-ENOSYS`, and a console
    /// line the first few times this number shows up.
    fn unanswered(&self, num: u64) -> i64 {
        let first = self.locked(|s| {
            let f = s.reported < 16;
            s.reported = s.reported.saturating_add(1);
            f
        });
        if first {
            let mut line = [0u8; 96];
            let mut n = 0;
            for part in [&b"[LINUX] tid="[..], &dec(self.pid.load(Ordering::Relaxed) as u64), &b" syscall "[..], &dec(num),
                &b" not answered by the personality: -ENOSYS\n"[..]]
            {
                let take = part.len().min(line.len() - n);
                line[n..n + take].copy_from_slice(&part[..take]);
                n += take;
            }
            let _ = self.native.console_write(&line[..n]);
        }
        neg(le::ENOSYS)
    }

    /// `clone(flags, newsp, ...)` in the shape `fork` and `vfork` take. An
    /// exit signal in the low byte, or `CLONE_VM | CLONE_VFORK` with no new
    /// stack. The latter is served as a fork: the child gets a copy-on-write
    /// copy, which a vfork child cannot tell apart. A thread, or
    /// `posix_spawn`'s shared-memory child, is not answered.
    ///
    /// The native fork already puts this process's open descriptions at the
    /// same handles in the child, so the descriptor table copied with the
    /// address space is the child's. The child only needs its own ids.
    fn sys_clone(&self, flags: u64, newsp: u64) -> i64 {
        use lx::clone::*;
        let rest = flags & !CSIGNAL;
        if !(rest == 0 || (rest == (CLONE_VM | CLONE_VFORK) && newsp == 0)) {
            return self.unanswered(nr::CLONE);
        }
        // Reserve the slot before the fork. A child past the table could not be named later.
        let slot = self.locked(|s| {
            let i = s.children.iter().position(|&c| c == 0)?;
            s.children[i] = RESERVED;
            Some(i)
        });
        if slot.is_none() && !cfg!(feature = "canary-fork-unbounded") {
            return neg(le::EAGAIN);
        }
        let r = self.native.fork();
        if r < 0 {
            self.locked(|s| slot.map(|i| s.children[i] = 0));
            return neg(le::EAGAIN);
        }
        if r == 0 {
            // Child side: its own id, and no children of its own yet. The
            // parent's id is the kernel's to report (`getppid`).
            self.pid.store(self.native.getpid(), Ordering::Relaxed);
            self.name_thread(self.pid32());
            self.live.store(1, Ordering::Relaxed);
            self.threaded.store(false, Ordering::Relaxed);
            self.locked(|s| {
                s.children = [0; CHILDREN];
                s.threads.clear();
            });
            return 0;
        }
        self.locked(|s| slot.map(|i| s.children[i] = r as u32));
        r
    }

    /// Process id narrowed to a Linux tid.
    fn pid32(&self) -> i32 {
        self.pid.load(Ordering::Relaxed) as i32
    }

    /// Publish `tid` as this thread's name in the PI words the program writes
    /// (its `gettid`). A kernel without PI futexes refuses the name. Those
    /// calls fail there too, so the refusal is not reported.
    fn name_thread(&self, tid: i32) {
        let _ = self.native.pi_name(if cfg!(feature = "canary-pi-unnamed") { 0 } else { tid as u32 });
    }

    /// A thread `clone` made calls this on itself, before the program's first
    /// instruction. `tid` is its Linux id.
    pub fn thread_started(&self, tid: i32) {
        self.name_thread(tid);
    }

    /// Id of the thread whose call was made on the stack at `sp`. The
    /// process id, until a `clone` made a thread (`lx::tid`).
    fn tid(&self, sp: u64) -> i64 {
        if !self.threaded.load(Ordering::Relaxed) {
            return self.pid.load(Ordering::Relaxed);
        }
        let first = self.first_top.load(Ordering::Relaxed);
        i64::from(self.locked(|s| s.threads.of_sp(self.pid32(), first, sp)))
    }

    /// `exit` of the thread on the stack at `sp`. Its id is free again and
    /// its native handle is closed. The last thread ends the process with
    /// its code.
    fn sys_exit(&self, sp: u64, code: u64) -> i64 {
        let code = (code & 0xff) as i32;
        if self.live.fetch_sub(1, Ordering::AcqRel) > 1 {
            let me = self.tid(sp) as i32;
            if let Some(h) = self.locked(|s| s.threads.remove(self.pid32(), me)).filter(|&h| h != 0) {
                let _ = self.native.handle_close(h);
            }
            self.native.thread_exit(code)
        }
        self.native.exit(code)
    }

    /// `clone` as a thread ([`is_thread_clone`]). `SYS_THREAD_CREATE` with the
    /// creator's registers as the new thread's, result 0, on `newsp`.
    fn sys_clone_thread(&self, f: &ForeignFrame, regs: (usize, usize), flags: u64, newsp: u64, ptid: u64, tls: u64, ctid: u64) -> i64 {
        use lx::clone::*;
        if cfg!(feature = "canary-no-threads") {
            return self.unanswered(nr::CLONE);
        }
        if newsp & 15 != 0 {
            return neg(le::EINVAL);
        }
        let mut start = *f;
        start.gpr[regs.0] = 0;
        start.gpr[regs.1] = newsp;
        let clear = if flags & CLONE_CHILD_CLEARTID != 0 { ctid } else { 0 };
        let tp = if flags & CLONE_SETTLS != 0 {
            tls
        } else {
            // No `CLONE_SETTLS`: keep the creator's thread pointer.
            match self.native.thread_pointer() {
                0 => self.locked(|s| s.fs_base),
                t => t,
            }
        };
        let settid = [
            if flags & CLONE_PARENT_SETTID != 0 { ptid } else { 0 },
            if flags & CLONE_CHILD_SETTID != 0 { ctid } else { 0 },
        ];
        let pid = self.pid32();
        let Some(tid) = self.locked(|s| s.threads.add(pid, newsp)) else { return neg(le::EAGAIN) };
        self.threaded.store(true, Ordering::Relaxed);
        self.live.fetch_add(1, Ordering::AcqRel);
        let r = self.native.thread_create(&start, newsp, clear, tp, tid, settid);
        if r <= 0 {
            self.live.fetch_sub(1, Ordering::AcqRel);
            self.locked(|s| s.threads.remove(pid, tid));
            return neg(le::EAGAIN);
        }
        self.locked(|s| s.threads.set_handle(pid, tid, r as HandleWord));
        i64::from(tid)
    }

    /// `execve(path, argv, envp)`. The image is started with `SYS_SPAWN_EX`:
    /// the strings, the working directory, and descriptors 0..=7 that are not
    /// close-on-exec. This process closes what it held, waits, and exits with
    /// the image's code. A descriptor at 8 or above that would stay open
    /// across exec past the last representable role is `-EMFILE`. `-E2BIG` past
    /// the request's limits, `-ENOENT` when the image cannot be read,
    /// `-EACCES` when the row may not start it.
    fn sys_execve(&self, path_ptr: u64, argv_ptr: u64, envp_ptr: u64) -> i64 {
        self.with_path(lx::AT_FDCWD, path_ptr, &mut |path| self.exec_path(path, argv_ptr, envp_ptr))
    }

    /// [`Self::sys_execve`] of the image at `path`, absolute and NUL-terminated.
    fn exec_path(&self, path: &[u8], argv_ptr: u64, envp_ptr: u64) -> i64 {
        let page = self.native.page_size() as usize;
        let (al, _) = match user_strv(&self.native, argv_ptr, None, EXEC_STRINGS, page) {
            Ok(v) => v, Err(e) => return e,
        };
        let (el, _) = match user_strv(&self.native, envp_ptr, None, EXEC_STRINGS - al, page) {
            Ok(v) => v, Err(e) => return e,
        };
        let (fds, cwd, cwd_len) = self.locked(|s| (s.fds, s.cwd, s.cwd_len as usize));
        let mut zc = [0u8; CWD_MAX + 1];
        zc[..cwd_len].copy_from_slice(&cwd[..cwd_len]);
        let mut carry = [ExecFd::Closed; lx::startup::STARTUP_FDS];
        for (i, e) in fds.iter().enumerate() {
            let c = match e.kind {
                Kind::Closed | Kind::Dir => ExecFd::Closed,
                _ if e.cloexec => ExecFd::Closed,
                Kind::Console => ExecFd::Console,
                Kind::File => ExecFd::File(e.handle),
                Kind::Pipe => ExecFd::Pipe(e.handle),
            };
            if let Some(slot) = carry.get_mut(i) {
                *slot = c;
            } else if c != ExecFd::Closed {
                return neg(le::EMFILE);
            }
        }
        let mut child = 0;
        let copied = self.native.with_buffer(al + el, &mut |buf| {
            let (argv, env) = buf.split_at_mut(al);
            let (al, argc) = match user_strv(&self.native, argv_ptr, Some(argv), al, page) {
                Ok(v) => v, Err(e) => return e,
            };
            let (el, envc) = match user_strv(&self.native, envp_ptr, Some(env), el, page) {
                Ok(v) => v, Err(e) => return e,
            };
            child = self.native.spawn_image(&SpawnImage {
                path, argv: &argv[..al], argc, env: &env[..el], envc, cwd: &zc[..cwd_len + 1], fds: carry,
            });
            0
        });
        if copied < 0 { return copied; }
        if child < 0 {
            use azos_abi::error::Status as N;
            return match N::from_syscall_ret(child) {
                Some(N::Denied) => neg(le::EACCES),
                Some(N::TableFull) => neg(le::EMFILE),
                Some(N::Invalid) => neg(le::EINVAL),
                Some(N::NoMemory | N::Quota) => neg(le::ENOMEM),
                Some(N::Again) => neg(le::EAGAIN),
                _ => neg(le::ENOENT),
            };
        }
        // Drop what the image does not inherit. File handles were moved. Pipe
        // ends were shared and still belong to this process.
        for e in fds.iter() {
            match e.kind {
                Kind::Pipe => {
                    let _ = self.native.handle_close(e.handle);
                }
                Kind::File if e.cloexec => {
                    let _ = self.native.handle_close(e.handle);
                }
                _ => {}
            }
        }
        // The child's exit wakes this sleep (`DOMAIN_WAIT`, no time limit).
        loop {
            let mut code = 0i32;
            if self.native.wait_block(child as u32, &mut code) > 0 {
                self.native.exit(code & 0xff);
            }
        }
    }

    /// `wait4(pid, wstatus, options, rusage)`. `pid > 0` or `-1`. `WNOHANG`
    /// is bit 0. `WUNTRACED` and `WCONTINUED` are accepted; nothing here is
    /// ever stopped. The wait blocks on the clock, not by counting yields.
    /// `rusage` is zeroed. No accounting is offered.
    fn sys_wait4(&self, pid: u64, status_ptr: u64, options: u64, rusage: u64) -> i64 {
        const WNOHANG: u64 = 1;
        const KNOWN: u64 = 1 | 2 | 8 | 0x4000_0000 | 0x8000_0000;
        if options & !KNOWN != 0 {
            return neg(le::EINVAL);
        }
        if rusage != 0 && self.put_user(rusage, &[0u8; 144]) != 0 {
            return neg(le::EFAULT);
        }
        let pid = pid as i64;
        if pid == 0 || pid < -1 {
            // No process groups.
            return neg(le::EINVAL);
        }
        loop {
            let kids = self.locked(|s| s.children);
            let mut found: Option<(u32, i32)> = None;
            let mut any = false;
            for &k in kids.iter().filter(|&&k| k != 0 && k != RESERVED) {
                if pid > 0 && k as i64 != pid {
                    continue;
                }
                let mut code = 0i32;
                match self.native.waitpid(k, &mut code) {
                    r if r > 0 => {
                        any = true;
                        found = Some((k, code));
                        break;
                    }
                    STILL_RUNNING => any = true,
                    // Not our child anymore (another waiter took it). It will
                    // never answer, so drop the slot.
                    _ => self.locked(|s| {
                        if let Some(c) = s.children.iter_mut().find(|c| **c == k) {
                            *c = 0;
                        }
                    }),
                }
            }
            if let Some((tid, code)) = found {
                self.locked(|s| {
                    if let Some(c) = s.children.iter_mut().find(|c| **c == tid) {
                        *c = 0;
                    }
                });
                if status_ptr != 0 && self.put_user(status_ptr, &lx::exit_status::wait_status(code).to_le_bytes()) != 0 {
                    return neg(le::EFAULT);
                }
                return tid as i64;
            }
            if !any {
                return neg(le::ECHILD);
            }
            if options & WNOHANG != 0 {
                return 0;
            }
            // Sleep until that child, or any child, ends. The scan above then
            // reaps it, and also drops what the kernel already reaped.
            let mut code = 0i32;
            let target = if pid > 0 { pid as u32 } else { 0 };
            let r = self.native.wait_block(target, &mut code);
            if r > 0 {
                self.locked(|s| {
                    if let Some(c) = s.children.iter_mut().find(|c| **c == r as u32) {
                        *c = 0;
                    }
                });
                if status_ptr != 0 && self.put_user(status_ptr, &lx::exit_status::wait_status(code).to_le_bytes()) != 0 {
                    return neg(le::EFAULT);
                }
                return r;
            }
            if r == azos_abi::error::Status::Interrupted.to_syscall_ret() {
                return neg(le::EINTR);
            }
        }
    }

    fn fd_get(&self, fd: u64) -> Result<FdEnt, i64> {
        if fd >= FDS as u64 {
            return Err(neg(le::EBADF));
        }
        let e = self.locked(|s| s.fds[fd as usize]);
        if e.kind == Kind::Closed { Err(neg(le::EBADF)) } else { Ok(e) }
    }

    /// Lowest closed descriptor at or above `min`, taken for `ent`. A file
    /// keeps `path` when it fits: a cut one would name another file.
    fn fd_alloc(&self, min: usize, ent: FdEnt, path: Option<&[u8]>) -> Result<usize, i64> {
        self.locked(|s| {
            let i = (min..FDS).find(|&i| s.fds[i].kind == Kind::Closed)?;
            s.fds[i] = ent;
            s.paths[i] = NO_PATH;
            if let Some(p) = path.filter(|p| p.len() <= KEEP_PATH_MAX) {
                s.paths[i].path[..p.len()].copy_from_slice(p);
                s.paths[i].len = p.len() as u8;
            }
            Some(i)
        })
        .ok_or(neg(le::EMFILE))
    }

    /// Resolve `path` against `dirfd` (`AT_FDCWD` or an open directory) into
    /// `out`, at least [`BASE_MAX`] bytes. Returns the absolute path's length.
    fn resolve(&self, dirfd: u64, path: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        // `/proc` is not mounted for a Linux task. The one name a static
        // program needs is its own image.
        if path == b"/proc/self/exe" {
            let (e, n) = self.locked(|s| (s.exe, s.exe_len as usize));
            if n == 0 {
                return Err(neg(le::ENOENT));
            }
            out[..n].copy_from_slice(&e[..n]);
            return Ok(n);
        }
        let mut base = [0u8; KEEP_PATH_MAX];
        let base_len;
        if path.first() == Some(&b'/') || dirfd == lx::AT_FDCWD {
            let (c, n) = self.locked(|s| (s.cwd, s.cwd_len as usize));
            base[..n].copy_from_slice(&c[..n]);
            base_len = n;
        } else {
            let e = self.fd_get(dirfd)?;
            if e.kind != Kind::Dir {
                return Err(neg(le::ENOTDIR));
            }
            let d = self.locked(|s| s.dirs[e.dir as usize]);
            base[..d.len as usize].copy_from_slice(&d.path[..d.len as usize]);
            base_len = d.len as usize;
        }
        lx::join_path(&base[..base_len], path, out).ok_or(neg(le::ENAMETOOLONG))
    }

    /// Resolve the program's string at `path_ptr` against `dirfd` and answer
    /// `f` of the absolute path, NUL-terminated. A name of up to `NAME_BYTES`
    /// bytes and its path sit on the program's stack. A longer one, up to the
    /// native ceiling (`PATH_MAX_BYTES`), takes one private buffer for both:
    /// the stack may be a thread's or a signal's, of a few KiB.
    fn with_path(&self, dirfd: u64, path_ptr: u64, f: &mut dyn FnMut(&[u8]) -> i64) -> i64 {
        let len = match user_path_len(path_ptr) {
            Ok(n) => n,
            Err(e) => return e,
        };
        let mut resolved = |buf: &mut [u8]| {
            let (name, out) = buf.split_at_mut(len);
            if !self.native.copy_in(path_ptr, name) {
                return neg(le::EFAULT);
            }
            let room = (out.len() - 1).min(PATH_MAX_BYTES - 1);
            match self.resolve(dirfd, name, &mut out[..room]) {
                Ok(n) => {
                    out[n] = 0;
                    f(&out[..n + 1])
                }
                Err(e) => e,
            }
        };
        let need = 2 * len + BASE_MAX + 2;
        let mut local = [0u8; PATH_LOCAL];
        match local.get_mut(..need) {
            Some(buf) => resolved(buf),
            None if cfg!(feature = "canary-path-stack-only") => neg(le::ENAMETOOLONG),
            None => self.native.with_buffer(need, &mut resolved),
        }
    }

    /// Does the NUL-terminated `dir` list an entry?
    fn lists(&self, dir: &[u8]) -> bool {
        let mut one = [0u8; azos_abi::fs::DIR_BUF_MIN];
        self.native.read_dir(dir, 0, &mut one).is_ok_and(|used| used > 0)
    }

    /// Whether `zp` (absolute, NUL-terminated) is a directory. `stat` first. A
    /// mount point the VFS cannot stat still counts when it lists.
    fn is_dir(&self, zp: &[u8]) -> Result<bool, i64> {
        match self.native.stat(zp) {
            Ok(st) => Ok(st.is_dir()),
            Err(e) => {
                if self.lists(zp) {
                    Ok(true)
                } else {
                    Err(lx::errno_from_native(e, le::ENOENT))
                }
            }
        }
    }

    fn sys_write(&self, fd: u64, buf: u64, count: u64) -> i64 {
        let e = match self.fd_get(fd) {
            Ok(e) => e,
            Err(r) => return r,
        };
        let n = count.min(IO_MAX as u64) as usize;
        match e.kind {
            Kind::Console | Kind::File | Kind::Pipe => {
                // SAFETY: the program's own memory; a bad pointer faults the
                // process, as it would the program.
                let src = unsafe { user_slice(buf, n) };
                self.write_bytes(&e, src)
            }
            Kind::Dir => neg(le::EISDIR),
            Kind::Closed => neg(le::EBADF),
        }
    }

    /// Read a file or a pipe end. A pipe read blocks, or returns at once,
    /// according to the descriptor's `O_NONBLOCK`.
    fn read_handle(&self, e: &FdEnt, b: &mut [u8]) -> i64 {
        match e.kind {
            Kind::Pipe => self.native.pipe_read(e.handle, b, nonblock(e)),
            _ => self.native.handle_read(e.handle, b),
        }
    }

    fn write_bytes(&self, e: &FdEnt, b: &[u8]) -> i64 {
        match e.kind {
            Kind::Console => lx::errno_from_native(self.native.console_write(b), le::EFAULT),
            Kind::File => lx::errno_from_native(self.native.handle_write(e.handle, b), le::EIO),
            Kind::Pipe => {
                let r = lx::errno_from_native(self.native.pipe_write(e.handle, b, nonblock(e)), le::EIO);
                if r == neg(le::EPIPE) {
                    self.sigpipe();
                }
                r
            }
            Kind::Dir => neg(le::EISDIR),
            Kind::Closed => neg(le::EBADF),
        }
    }

    /// Write to a pipe with no reader: `SIGPIPE`. There is no upcall into the
    /// program, so a handler is not run. The default action is the one the
    /// kernel personality took: the writer exits with status 128 + 13.
    /// Ignored or blocked, the write only fails with `EPIPE`.
    fn sigpipe(&self) {
        use lx::sig::SIGPIPE;
        let (handler, masked) = self.locked(|s| (s.act[SIGPIPE as usize - 1].handler, s.mask & (1 << (SIGPIPE - 1)) != 0));
        if handler == 0 && !masked {
            self.native.exit(128 + SIGPIPE as i32);
        }
    }

    fn sys_read(&self, fd: u64, buf: u64, count: u64) -> i64 {
        let e = match self.fd_get(fd) {
            Ok(e) => e,
            Err(r) => return r,
        };
        let n = count.min(IO_MAX as u64) as usize;
        match e.kind {
            // No console input for a hosted task yet. End of file.
            Kind::Console => 0,
            Kind::File | Kind::Pipe => {
                // SAFETY: as `sys_write`.
                let dst = unsafe { user_slice_mut(buf, n) };
                lx::read_from_native(self.read_handle(&e, dst), le::EIO)
            }
            Kind::Dir => neg(le::EISDIR),
            Kind::Closed => neg(le::EBADF),
        }
    }

    /// `readv` / `writev`. One transfer per call, same as Linux. The walk
    /// and its checks live in `azos_linux_abi::iov`.
    fn sys_rwv(&self, fd: u64, iov: u64, cnt: u64, write: bool) -> i64 {
        let e = match self.fd_get(fd) {
            Ok(e) => e,
            Err(r) => return r,
        };
        match e.kind {
            Kind::Dir => return neg(le::EISDIR),
            Kind::Closed => return neg(le::EBADF),
            Kind::Console | Kind::File | Kind::Pipe => {}
        }
        let mut bounce = [0u8; IO_MAX];
        if write {
            lx::iov::writev(&mut UserIov, iov, cnt, &mut bounce, |b| self.write_bytes(&e, b))
        } else {
            lx::iov::readv(&mut UserIov, iov, cnt, &mut bounce, |b| match e.kind {
                Kind::Console => 0,
                _ => lx::read_from_native(self.read_handle(&e, b), le::EIO),
            })
        }
    }

    fn sys_openat(&self, dirfd: u64, path_ptr: u64, flags: u64) -> i64 {
        self.with_path(dirfd, path_ptr, &mut |zp| self.open_path(zp, flags))
    }

    /// [`Self::sys_openat`] of `zp`, absolute and NUL-terminated.
    fn open_path(&self, zp: &[u8], flags: u64) -> i64 {
        let path = without_nul(zp);
        let Some(req) = lx::open_flags(flags, arch()) else { return neg(le::EINVAL) };
        let accmode = (flags & lx::oflag::O_ACCMODE) as u8;
        let cloexec = flags & lx::oflag::O_CLOEXEC != 0;

        // A directory stays a runtime descriptor and is read later with
        // `readdir`. Creating a file never yields a directory.
        if !req.native.contains(azos_abi::fs::OpenFlags::CREATE) {
            match self.is_dir(zp) {
                Ok(true) => {
                    if accmode != 0 {
                        return neg(le::EISDIR);
                    }
                    return self.open_dir(path, cloexec);
                }
                Ok(false) if req.directory => return neg(le::ENOTDIR),
                Ok(false) => {}
                Err(e) => return e,
            }
        } else if req.directory {
            return neg(le::EINVAL);
        }

        let h = self.native.file_open(zp, req.native);
        if h < 0 {
            return lx::errno_from_native(h, le::ENOENT);
        }
        let ent = FdEnt { kind: Kind::File, handle: h as HandleWord, dir: 0, cloexec, nonblock: req.nonblock, accmode };
        match self.fd_alloc(0, ent, Some(path)) {
            Ok(fd) => fd as i64,
            Err(e) => {
                let _ = self.native.handle_close(h as HandleWord);
                e
            }
        }
    }

    fn open_dir(&self, path: &[u8], cloexec: bool) -> i64 {
        if path.len() > KEEP_PATH_MAX {
            return neg(le::ENAMETOOLONG);
        }
        let r = self.locked(|s| {
            let d = s.dirs.iter().position(|d| !d.used)?;
            let fd = (0..FDS).find(|&i| s.fds[i].kind == Kind::Closed)?;
            s.dirs[d] = DirEnt { used: true, len: path.len() as u8, next: 0, path: [0; KEEP_PATH_MAX] };
            s.dirs[d].path[..path.len()].copy_from_slice(path);
            s.fds[fd] = FdEnt { kind: Kind::Dir, dir: d as u8, cloexec, ..FD_CLOSED };
            s.paths[fd] = NO_PATH;
            Some(fd)
        });
        match r {
            Some(fd) => fd as i64,
            None => neg(le::EMFILE),
        }
    }

    fn sys_close(&self, fd: u64) -> i64 {
        let e = match self.fd_get(fd) {
            Ok(e) => e,
            Err(r) => return r,
        };
        // Mark it closed first. Release the handle only when no other
        // descriptor still names it (`dup3` aliases share one handle).
        let still_named = self.locked(|s| {
            s.fds[fd as usize] = FD_CLOSED;
            s.paths[fd as usize] = NO_PATH;
            if e.kind == Kind::Dir {
                s.dirs[e.dir as usize] = DIR_FREE;
            }
            matches!(e.kind, Kind::File | Kind::Pipe)
                && s.fds.iter().any(|f| matches!(f.kind, Kind::File | Kind::Pipe) && f.handle == e.handle)
        });
        if matches!(e.kind, Kind::File | Kind::Pipe) && !still_named {
            let r = self.native.handle_close(e.handle);
            if r < 0 {
                return lx::errno_from_native(r, le::EIO);
            }
        }
        0
    }

    /// The record of `zp`, absolute and NUL-terminated.
    fn stat_path(&self, zp: &[u8]) -> Result<lx::Stat, i64> {
        let st = match self.native.stat(zp) {
            Ok(st) => st,
            Err(e) => {
                // A mount point the VFS cannot stat but can list is a directory.
                // Read-only: the listing says nothing more.
                if self.lists(zp) {
                    use azos_abi::fs::Stat;
                    Stat { size: 0, kind: NodeKind::Dir, rights: azos_abi::cap::CapPerms::READ, atime: 0, mtime: 0, ctime: 0 }
                } else {
                    return Err(lx::errno_from_native(e, le::ENOENT));
                }
            }
        };
        // Stable for a given path, so `ls -i` and `find -inum` see one number
        // per file for the life of the boot.
        let ino = without_nul(zp).iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
        Ok(lx::Stat::from_native(&st, 1, ino))
    }

    fn stat_fd(&self, fd: u64, e: FdEnt) -> Result<lx::Stat, i64> {
        let mut st = lx::Stat { nlink: 1, blksize: 512, ..lx::Stat::default() };
        match e.kind {
            Kind::Console => {
                st.mode = lx::mode::S_IFCHR | 0o620;
                // Tty major 4 in the old encoding. `isatty` checks this through
                // TCGETS anyway.
                st.rdev = 4 << 8;
            }
            Kind::Pipe => {
                st.mode = lx::mode::S_IFIFO | 0o600;
                st.blksize = 4096;
            }
            Kind::File => {
                let (p, n) = self.locked(|s| (s.paths[fd as usize].path, s.paths[fd as usize].len as usize));
                if n == 0 {
                    // Handed over by the spawn (`> f`), or opened by a longer path than is kept. No path, so the native `stat`
                    // cannot be asked and the size stays unknown.
                    st.mode = lx::mode::S_IFREG | 0o644;
                } else {
                    return self.stat_path(&kept_nul(&p[..n])[..n + 1]);
                }
            }
            Kind::Dir => {
                let d = self.locked(|s| s.dirs[e.dir as usize]);
                let n = d.len as usize;
                return self.stat_path(&kept_nul(&d.path[..n])[..n + 1]);
            }
            Kind::Closed => return Err(neg(le::EBADF)),
        }
        st.blocks = (st.size + 511) / 512;
        Ok(st)
    }

    fn sys_fstat(&self, fd: u64, buf: u64) -> i64 {
        let e = match self.fd_get(fd) {
            Ok(e) => e,
            Err(r) => return r,
        };
        match self.stat_fd(fd, e) {
            Ok(st) => self.put_user(buf, &st.to_bytes()),
            Err(r) => r,
        }
    }

    fn sys_newfstatat(&self, dirfd: u64, path_ptr: u64, buf: u64, flags: u64) -> i64 {
        if flags & lx::AT_EMPTY_PATH != 0 && path_ptr != 0 && {
            // SAFETY: one byte of the program's own string.
            unsafe { *(path_ptr as *const u8) == 0 }
        } {
            return match self.fd_get(dirfd).and_then(|e| self.stat_fd(dirfd, e)) {
                Ok(st) => self.put_user(buf, &st.to_bytes()),
                Err(r) => r,
            };
        }
        self.with_path(dirfd, path_ptr, &mut |zp| match self.stat_path(zp) {
            Ok(st) => self.put_user(buf, &st.to_bytes()),
            Err(r) => r,
        })
    }

    fn sys_getdents64(&self, fd: u64, buf: u64, count: u64) -> i64 {
        let e = match self.fd_get(fd) {
            Ok(e) => e,
            Err(r) => return r,
        };
        if e.kind != Kind::Dir {
            return neg(le::ENOTDIR);
        }
        let d = self.locked(|s| s.dirs[e.dir as usize]);
        let z = kept_nul(&d.path[..d.len as usize]);
        let zp = &z[..d.len as usize + 1];
        let mut out = [0u8; 2048];
        let cap = (count as usize).min(out.len());
        let mut recs = [0u8; 2048];
        let got = match self.native.read_dir(zp, d.next, &mut recs) {
            Ok(n) => n,
            Err(r) => return lx::errno_from_native(r, le::EIO),
        };
        let (mut used, mut next) = (0usize, d.next);
        for item in DirItems::new(&recs[..got]) {
            let dt = if item.kind == NodeKind::Dir { lx::DT_DIR } else { lx::DT_REG };
            let Some(n) = lx::encode_dirent64(&mut out[used..cap], item.next.wrapping_add(1), item.next as i64, dt, item.name) else { break };
            used += n;
            next = item.next;
        }
        if used == 0 && got > 0 {
            // The next entry does not fit in the caller's buffer.
            return neg(le::EINVAL);
        }
        if used > 0 && self.put_user(buf, &out[..used]) != 0 {
            return neg(le::EFAULT);
        }
        self.locked(|s| s.dirs[e.dir as usize].next = next);
        used as i64
    }

    fn sys_pipe2(&self, fds_ptr: u64, flags: u64) -> i64 {
        if flags & !(lx::oflag::O_CLOEXEC | lx::oflag::O_NONBLOCK) != 0 {
            return neg(le::EINVAL);
        }
        let cloexec = flags & lx::oflag::O_CLOEXEC != 0;
        let nonblock = flags & lx::oflag::O_NONBLOCK != 0;
        let mut ends = [0; 2];
        let r = self.native.pipe(&mut ends);
        if r < 0 {
            // `pipe` has no EDQUOT: a spent budget is no memory for it.
            let e = lx::errno_from_native(r, le::EMFILE);
            return if e == neg(le::EDQUOT) { neg(le::ENOMEM) } else { e };
        }
        let fr = self.fd_alloc(0, FdEnt { kind: Kind::Pipe, handle: ends[0], cloexec, nonblock, accmode: 0, dir: 0 }, None);
        let fw = fr.and_then(|_| {
            self.fd_alloc(0, FdEnt { kind: Kind::Pipe, handle: ends[1], cloexec, nonblock, accmode: 1, dir: 0 }, None)
        });
        match (fr, fw) {
            (Ok(a), Ok(c)) => {
                let mut o = [0u8; 8];
                o[..4].copy_from_slice(&(a as u32).to_le_bytes());
                o[4..].copy_from_slice(&(c as u32).to_le_bytes());
                if self.put_user(fds_ptr, &o) == 0 { 0 } else { neg(le::EFAULT) }
            }
            (r1, _) => {
                if let Ok(a) = r1 {
                    self.locked(|s| s.fds[a] = FD_CLOSED);
                }
                let _ = self.native.handle_close(ends[0]);
                let _ = self.native.handle_close(ends[1]);
                neg(le::EMFILE)
            }
        }
    }

    /// `dup3(old, new, flags)`. `new == u64::MAX` is `dup(old)`, the lowest free.
    fn sys_dup3(&self, old: u64, new: u64, flags: u64) -> i64 {
        let e = match self.fd_get(old) {
            Ok(e) => e,
            Err(r) => return r,
        };
        if flags & !lx::oflag::O_CLOEXEC != 0 {
            return neg(le::EINVAL);
        }
        if e.kind == Kind::Dir {
            // Each directory descriptor has its own cursor. Sharing one is not modelled.
            return neg(le::EINVAL);
        }
        let kept = self.locked(|s| s.paths[old as usize]);
        let kp = &kept.path[..kept.len as usize];
        if new == u64::MAX {
            return match self.fd_alloc(0, FdEnt { cloexec: false, ..e }, Some(kp)) {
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
        if self.fd_get(new).is_ok() {
            let r = self.sys_close(new);
            if r < 0 {
                return r;
            }
        }
        self.locked(|s| {
            s.fds[new as usize] = FdEnt { cloexec: flags & lx::oflag::O_CLOEXEC != 0, ..e };
            s.paths[new as usize] = kept;
        });
        new as i64
    }

    fn sys_fcntl(&self, fd: u64, cmd: u64, arg: u64) -> i64 {
        use lx::fcntl::*;
        let e = match self.fd_get(fd) {
            Ok(e) => e,
            Err(r) => return r,
        };
        match cmd {
            F_GETFD => e.cloexec as i64,
            F_SETFD => {
                self.locked(|s| s.fds[fd as usize].cloexec = arg & FD_CLOEXEC != 0);
                0
            }
            F_GETFL => (e.accmode as u64 | if e.nonblock { lx::oflag::O_NONBLOCK } else { 0 }) as i64,
            F_SETFL => {
                let on = arg & lx::oflag::O_NONBLOCK != 0;
                self.locked(|s| s.fds[fd as usize].nonblock = on);
                0
            }
            F_DUPFD | F_DUPFD_CLOEXEC => {
                if e.kind == Kind::Dir || arg >= FDS as u64 {
                    return neg(le::EINVAL);
                }
                let kept = self.locked(|s| s.paths[fd as usize]);
                match self.fd_alloc(arg as usize, FdEnt { cloexec: cmd == F_DUPFD_CLOEXEC, ..e }, Some(&kept.path[..kept.len as usize])) {
                    Ok(n) => n as i64,
                    Err(r) => r,
                }
            }
            _ => neg(le::EINVAL),
        }
    }

    fn sys_ioctl(&self, fd: u64, req: u64, arg: u64) -> i64 {
        use lx::ioctl::*;
        let e = match self.fd_get(fd) {
            Ok(e) => e,
            Err(r) => return r,
        };
        if e.kind != Kind::Console {
            return neg(le::ENOTTY);
        }
        match req {
            // The console has no size probe. 24 rows by 80 columns.
            TIOCGWINSZ => self.put_user(arg, &lx::winsize_bytes(24, 80)),
            TCGETS => self.put_user(arg, &lx::termios_bytes()),
            // Accepted, and ignored. The native shell owns the line discipline.
            TCSETS | TCSETSW | TCSETSF | TIOCSWINSZ => 0,
            TIOCGPGRP => self.put_user(arg, &(self.pid.load(Ordering::Relaxed) as i32).to_le_bytes()),
            TIOCSPGRP => 0,
            _ => neg(le::EINVAL),
        }
    }

    fn sys_getcwd(&self, buf: u64, size: u64) -> i64 {
        let (c, n) = self.locked(|s| (s.cwd, s.cwd_len as usize));
        if (size as usize) < n + 1 {
            return neg(le::ERANGE);
        }
        let mut out = [0u8; CWD_MAX + 1];
        out[..n].copy_from_slice(&c[..n]);
        if self.put_user(buf, &out[..n + 1]) == 0 { (n + 1) as i64 } else { neg(le::EFAULT) }
    }

    fn sys_chdir(&self, path_ptr: u64) -> i64 {
        self.with_path(lx::AT_FDCWD, path_ptr, &mut |zp| {
            match self.is_dir(zp) {
                Ok(true) => {}
                Ok(false) => return neg(le::ENOTDIR),
                Err(e) => return e,
            }
            let path = without_nul(zp);
            if path.len() > CWD_MAX {
                return neg(le::ENAMETOOLONG);
            }
            self.locked(|s| {
                s.cwd[..path.len()].copy_from_slice(path);
                s.cwd_len = path.len() as u8;
            });
            0
        })
    }

    /// Program break, built on the native memory call. The native ABI has no
    /// break; a native program maps memory, and a Linux program expects a
    /// break. The break is a run of anonymous pages mapped one after another:
    /// the first page on the first request, then whatever is missing at the
    /// end. The kernel places a mapping whose hint is the end of what the task
    /// has right there, so a mapping the program made past the run stops it from growing. The answer is
    /// then the old break, which is how Linux refuses, and malloc falls back
    /// to `mmap`. Shrinking is not done. A request below the break returns
    /// the break.
    fn sys_brk(&self, addr: u64) -> i64 {
        use azos_abi::mem::{MapFlags, Prot};
        let page = self.native.page_size();
        self.locked(|s| {
            if s.brk_end == 0 {
                let first = self.native.mmap(0, page, Prot::READ_WRITE, MapFlags::NONE);
                if first <= 0 {
                    return 0;
                }
                s.brk_cur = first as u64;
                s.brk_end = s.brk_cur + page;
            }
            if addr <= s.brk_cur {
                return s.brk_cur as i64;
            }
            // End the request needs, rounded up to a granule. A request that
            // wraps the address space is refused, same as one that cannot
            // be mapped.
            let Some(want) = addr.checked_add(page - 1).map(|a| a & !(page - 1)) else {
                return s.brk_cur as i64;
            };
            if want > s.brk_end {
                let more = want - s.brk_end;
                // The hint: at the end of the run if it is still the end of what the task has, not in an address given back.
                let at = self.native.mmap(s.brk_end, more, Prot::READ_WRITE, MapFlags::NONE);
                if at != s.brk_end as i64 {
                    // Not adjacent to the run, or refused. Give back whatever was mapped.
                    if at > 0 {
                        let _ = self.native.munmap(at as u64, more);
                    }
                    return s.brk_cur as i64;
                }
                s.brk_end = want;
            }
            s.brk_cur = addr;
            addr as i64
        })
    }

    fn sys_mmap(&self, addr: u64, len: u64, prot: u64, flags: u64, fd: u64) -> i64 {
        use lx::mman::*;
        // Anonymous private memory only. File mappings and shared mappings
        // are not answered. An executable mapping is refused (W^X).
        if flags & MAP_ANONYMOUS == 0 || flags & MAP_SHARED != 0 || flags & MAP_PRIVATE == 0 {
            return neg(le::ENOSYS);
        }
        let _ = fd;
        let (prot, flags) = match anon_map_flags(len, prot, flags) {
            Ok(pf) => pf,
            Err(e) => return e,
        };
        // The hint, `EXACT`, and the pre-commit bits are passed through. The
        // kernel places the mapping.
        lx::map_from_native(self.native.mmap(addr, len, prot, flags))
    }

    fn sys_clock_gettime(&self, id: u64, ts: u64) -> i64 {
        // Every clock a Linux task can name is a native one
        // (`lx::clock::to_native`). REALTIME and TAI read as time since boot
        // until a time source sets them.
        let Some(clock) = lx::clock::to_native(id) else { return neg(le::EINVAL) };
        match self.native.clock_ns(clock) {
            Ok(ns) => self.put_user(ts, &lx::timespec_bytes(ns)),
            Err(_) => neg(le::EINVAL),
        }
    }

    fn sys_nanosleep(&self, req: u64) -> i64 {
        let mut b = [0u8; 16];
        if self.get_user(req, &mut b) != 0 {
            return neg(le::EFAULT);
        }
        let Some(ns) = lx::timespec_ns(&b) else { return neg(le::EINVAL) };
        self.native.sleep_until_ns(self.native.now_ns().saturating_add(ns));
        0
    }

    /// `ppoll(fds, nfds, timeout, ...)`. The signal-mask argument is not
    /// applied. No signal is delivered for the duration of the wait.
    fn sys_ppoll(&self, fds: u64, nfds: u64, tmo: u64) -> i64 {
        let wait = if tmo == 0 {
            None
        } else {
            let mut b = [0u8; 16];
            if self.get_user(tmo, &mut b) != 0 {
                return neg(le::EFAULT);
            }
            let Some(ns) = lx::timespec_ns(&b) else { return neg(le::EINVAL) };
            Some(self.native.now_ns().saturating_add(ns))
        };
        self.poll(fds, nfds, wait)
    }

    /// Write each descriptor's readiness into its `revents`. When none are
    /// ready, sleep until `deadline` (`None` waits without a bound), checking
    /// again every [`POLL_TICK_NS`]. Returns how many have a nonzero `revents`.
    fn poll(&self, fds: u64, nfds: u64, deadline: Option<u64>) -> i64 {
        use lx::poll::{parse, NFDS_MAX, POLLFD_BYTES};
        if nfds > NFDS_MAX {
            return neg(le::EINVAL);
        }
        loop {
            let mut ready = 0i64;
            for i in 0..nfds {
                let at = fds.wrapping_add(i * POLLFD_BYTES as u64);
                let mut rec = [0u8; POLLFD_BYTES];
                if self.get_user(at, &mut rec) != 0 {
                    return neg(le::EFAULT);
                }
                let (fd, events) = parse(&rec);
                let revents = if fd < 0 { 0 } else { self.revents(fd as u64, events) };
                if self.put_user(at.wrapping_add(6), &revents.to_le_bytes()) != 0 {
                    return neg(le::EFAULT);
                }
                ready += i64::from(revents != 0);
            }
            if ready > 0 {
                return ready;
            }
            let now = self.native.now_ns();
            let next = match deadline {
                Some(d) if now >= d => return 0,
                Some(d) => d.min(now.saturating_add(POLL_TICK_NS)),
                None => now.saturating_add(POLL_TICK_NS),
            };
            self.native.sleep_until_ns(next);
        }
    }

    fn revents(&self, fd: u64, events: u16) -> u16 {
        use lx::poll::*;
        let Ok(e) = self.fd_get(fd) else { return POLLNVAL };
        let raw = match e.kind {
            // A console read returns end of file at once, and a write never waits.
            Kind::Console | Kind::File | Kind::Dir => POLLIN | POLLOUT,
            Kind::Pipe => match self.native.pipe_ready(e.handle) {
                None => POLLNVAL,
                Some(p) if p.write_end => {
                    if p.hup {
                        POLLERR
                    } else if p.ready {
                        POLLOUT
                    } else {
                        0
                    }
                }
                Some(p) => (if p.ready { POLLIN } else { 0 }) | (if p.hup { POLLHUP } else { 0 }),
            },
            Kind::Closed => POLLNVAL,
        };
        raw & (events | POLLERR | POLLHUP | POLLNVAL)
    }

    /// `lseek`. A file's offset lives in the open description the native
    /// handle names, so every duplicate shares it. A directory can rewind.
    /// The console and pipe ends cannot seek.
    fn sys_lseek(&self, fd: u64, off: u64, whence: u64) -> i64 {
        let e = match self.fd_get(fd) {
            Ok(e) => e,
            Err(r) => return r,
        };
        if whence > 2 {
            return neg(le::EINVAL);
        }
        match e.kind {
            Kind::File => lx::errno_from_native(self.native.handle_seek(e.handle, off as i64, whence as u32), le::EINVAL),
            Kind::Dir if off == 0 && whence == 0 => {
                self.locked(|s| s.dirs[e.dir as usize].next = 0);
                0
            }
            Kind::Dir => neg(le::EINVAL),
            _ => neg(le::ESPIPE),
        }
    }

    /// `mprotect`. `PROT_EXEC` is refused before the native call, which has
    /// no execute bit, so W^X holds here as it did in the kernel table. An
    /// empty range succeeds when it is aligned.
    fn sys_mprotect(&self, addr: u64, len: u64, prot: u64) -> i64 {
        let prot = match lx::mman::mprotect_prot(prot) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if len == 0 {
            return if addr & (self.native.page_size() - 1) == 0 { 0 } else { neg(le::EINVAL) };
        }
        lx::errno_from_native(self.native.mprotect(addr, len, prot), le::ENOMEM)
    }

    /// `futex` wait and wake, plain or `_BITSET` with `MATCH_ANY`, plus the
    /// priority-inheritance lock, trylock and unlock on the native PI word
    /// ops (same word protocol). The kernel keys the word by process, so
    /// `FUTEX_PRIVATE_FLAG` changes nothing. Requeue is not answered.
    fn sys_futex(&self, uaddr: u64, op: u64, val: u64, timeout: u64, val3: u64) -> i64 {
        use lx::futex::*;
        let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
        let bitset = cmd == FUTEX_WAIT_BITSET || cmd == FUTEX_WAKE_BITSET;
        if bitset && val3 & 0xffff_ffff != FUTEX_BITSET_MATCH_ANY {
            return self.unanswered(nr::FUTEX);
        }
        match cmd {
            FUTEX_WAIT | FUTEX_WAIT_BITSET => {
                if uaddr == 0 {
                    return neg(le::EFAULT);
                }
                if uaddr & 3 != 0 {
                    return neg(le::EINVAL);
                }
                let rel = if timeout == 0 {
                    azos_abi::invoke::WAIT_FOREVER
                } else {
                    let mut b = [0u8; 16];
                    if self.get_user(timeout, &mut b) != 0 {
                        return neg(le::EFAULT);
                    }
                    let Some(ns) = lx::timespec_ns(&b) else { return neg(le::EINVAL) };
                    if cmd == FUTEX_WAIT {
                        ns
                    } else {
                        let clock = if op & FUTEX_CLOCK_REALTIME != 0 { ClockId::REAL } else { ClockId::MONO };
                        let Ok(now) = self.native.clock_ns(clock) else { return neg(le::EINVAL) };
                        match ns.checked_sub(now) {
                            Some(d) if d > 0 => d,
                            _ => return neg(le::ETIMEDOUT),
                        }
                    }
                };
                lx::errno_from_native(self.native.futex_wait(uaddr, val as u32, rel), le::EINVAL)
            }
            FUTEX_WAKE | FUTEX_WAKE_BITSET => {
                if uaddr == 0 {
                    return neg(le::EFAULT);
                }
                if uaddr & 3 != 0 || (val as i32) < 0 {
                    return neg(le::EINVAL);
                }
                lx::errno_from_native(self.native.futex_wake(uaddr, val as u32), le::EINVAL)
            }
            FUTEX_LOCK_PI | FUTEX_LOCK_PI2 | FUTEX_TRYLOCK_PI => {
                if uaddr == 0 {
                    return neg(le::EFAULT);
                }
                if uaddr & 3 != 0 {
                    return neg(le::EINVAL);
                }
                // Absolute. CLOCK_REALTIME for FUTEX_LOCK_PI, and for
                // FUTEX_LOCK_PI2 when the flag says so. Otherwise the monotonic
                // clock.
                let rel = if cmd == FUTEX_TRYLOCK_PI {
                    0
                } else if timeout == 0 {
                    azos_abi::invoke::WAIT_FOREVER
                } else {
                    let mut b = [0u8; 16];
                    if self.get_user(timeout, &mut b) != 0 {
                        return neg(le::EFAULT);
                    }
                    let Some(ns) = lx::timespec_ns(&b) else { return neg(le::EINVAL) };
                    let realtime = cmd == FUTEX_LOCK_PI || op & FUTEX_CLOCK_REALTIME != 0;
                    let clock = if realtime { ClockId::REAL } else { ClockId::MONO };
                    let Ok(now) = self.native.clock_ns(clock) else { return neg(le::EINVAL) };
                    match ns.checked_sub(now) {
                        Some(d) if d > 0 => d,
                        _ => return neg(le::ETIMEDOUT),
                    }
                };
                lx::errno_from_native(self.native.futex_lock_pi(uaddr, rel, cmd == FUTEX_TRYLOCK_PI), le::EINVAL)
            }
            FUTEX_UNLOCK_PI => {
                if uaddr == 0 {
                    return neg(le::EFAULT);
                }
                if uaddr & 3 != 0 {
                    return neg(le::EINVAL);
                }
                lx::errno_from_native(self.native.futex_unlock_pi(uaddr), le::EINVAL)
            }
            _ => self.unanswered(nr::FUTEX),
        }
    }

    /// `kill(pid, sig)`. No process groups.
    fn sys_kill(&self, pid: i64, sig: u64) -> i64 {
        if sig > lx::sig::NSIG_MAX {
            return neg(le::EINVAL);
        }
        if pid == 0 || pid == self.pid.load(Ordering::Relaxed) {
            return self.post_self(sig);
        }
        if pid < 0 {
            return neg(le::ESRCH);
        }
        self.signal_child(pid as u32, sig)
    }

    /// `tgkill(tgid, tid, sig)`. This process's threads share one pending
    /// set, so a tid of ours is posted here. Any other tid is a child.
    fn sys_tgkill(&self, tgid: u64, tid: u64, sig: u64) -> i64 {
        if sig > lx::sig::NSIG_MAX {
            return neg(le::EINVAL);
        }
        let own_thread = tgid as i64 == self.pid.load(Ordering::Relaxed)
            && tid != 0
            && self.locked(|s| s.threads.contains(self.pid32(), tid as i32));
        if tgid != tid && !own_thread {
            return neg(le::ESRCH);
        }
        if own_thread || tid as i64 == self.pid.load(Ordering::Relaxed) {
            self.post_self(sig)
        } else {
            self.signal_child(tid as u32, sig)
        }
    }

    fn post_self(&self, sig: u64) -> i64 {
        if sig == 0 {
            return 0;
        }
        let handled = self.locked(|s| s.act[sig as usize - 1].handler > lx::sig::SIG_IGN);
        if handled && lx::Arch::native().is_none() {
            return self.unanswered(nr::KILL);
        }
        self.locked(|s| s.pending |= lx::signal::bit(sig));
        0
    }

    /// Signal a child through `SYS_STOP`. That ends it, which is what the
    /// default action does. A signal whose default is to discard it, and
    /// signal 0, only check that the child exists.
    fn signal_child(&self, pid: u32, sig: u64) -> i64 {
        let child = self.locked(|s| s.children.contains(&pid));
        if sig == 0 || lx::signal::default_action(sig) != lx::signal::DefaultAction::Terminate {
            return if child { 0 } else { neg(le::ESRCH) };
        }
        if sig > 31 {
            return self.unanswered(nr::KILL);
        }
        match self.native.alert(pid, alert_how(sig), lx::stop::reason_of(sig)) {
            r if r > 0 => 0,
            r => lx::errno_from_native(r, le::ESRCH),
        }
    }

    /// First pending signal the mask lets through, taken off the pending
    /// set. Returns its action and the mask the interrupted code had.
    fn take_signal(&self) -> Option<(u64, lx::KSigaction, u64)> {
        self.locked(|s| {
            let ready = s.pending & !s.mask;
            if ready == 0 {
                return None;
            }
            let sig = u64::from(ready.trailing_zeros()) + 1;
            s.pending &= !lx::signal::bit(sig);
            let act = s.act[sig as usize - 1];
            let old = s.mask;
            if act.handler > lx::sig::SIG_IGN {
                s.mask |= act.mask;
                if act.flags & lx::signal::sa::NODEFER == 0 {
                    s.mask |= lx::signal::bit(sig);
                }
                if act.flags & lx::signal::sa::RESETHAND != 0 {
                    s.act[sig as usize - 1] = KSA_DFL;
                }
            }
            Some((sig, act, old))
        })
    }

    /// At the return of the call in `f`, take what is pending: ignore it, end
    /// the process, or enter the handler on a frame below the program's stack
    /// pointer.
    fn deliver(&self, f: &mut ForeignFrame) {
        use lx::signal::{self as sg, DefaultAction};
        while let Some((sig, act, old_mask)) = self.take_signal() {
            match act.handler {
                lx::sig::SIG_IGN => continue,
                lx::sig::SIG_DFL => match sg::default_action(sig) {
                    DefaultAction::Terminate => self.native.exit(128 + sig as i32),
                    _ => continue,
                },
                handler => {
                    let Some(arch) = lx::Arch::native() else { self.native.exit(128 + 11) };
                    let base = sg::frame_base(arch, f.gpr[REG_SP]);
                    let ctx = sg::Context { gpr: f.gpr, pc: f.pc, pstate: f.flags };
                    let info = sg::Info { signo: sig as u32, code: sg::si::USER, pid: self.pid.load(Ordering::Relaxed) as u32, status: 0 };
                    let mut w = [0u64; sg::FRAME_WORDS_MAX];
                    let Some(n) = sg::write_frame(arch, &mut w, &ctx, old_mask, &info, false) else {
                        self.native.exit(128 + 11)
                    };
                    let mut bytes = [0u8; sg::FRAME_WORDS_MAX * 8];
                    for (i, v) in w[..n].iter().enumerate() {
                        bytes[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
                    }
                    self.put_user(base, &bytes[..n * 8]);
                    let restorer = if act.flags & sg::sa::RESTORER != 0 && act.restorer != 0 {
                        act.restorer
                    } else {
                        self.native.sigreturn_code()
                    };
                    f.gpr[REG_RESULT] = sig;
                    f.gpr[REG_RESULT + 1] = base;
                    f.gpr[REG_RESULT + 2] = base + sg::SIGINFO_SIZE as u64;
                    f.gpr[REG_SP] = base;
                    match arch {
                        lx::Arch::Riscv64 => f.gpr[1] = restorer,
                        lx::Arch::Aarch64 => {
                            // Frame record {fp, lr}, placed after the ucontext.
                            let rec = base + 8 * sg::a64_frame_record_word() as u64;
                            let mut r = [0u8; 16];
                            r[..8].copy_from_slice(&ctx.gpr[29].to_le_bytes());
                            r[8..].copy_from_slice(&ctx.gpr[30].to_le_bytes());
                            self.put_user(rec, &r);
                            f.gpr[29] = rec;
                            f.gpr[30] = restorer;
                        }
                    }
                    f.pc = handler;
                    return;
                }
            }
        }
    }

    /// `rt_sigreturn`. Restore the registers and the mask from the frame at
    /// the stack pointer the handler returned with. A frame that cannot be
    /// read ends the process, as `SIGSEGV` would.
    fn sigreturn(&self, f: &mut ForeignFrame) {
        use lx::signal as sg;
        let Some(arch) = lx::Arch::native() else { self.native.exit(128 + 11) };
        let n = sg::head_words(arch);
        let sp = f.gpr[REG_SP];
        if sp == 0 || sp & 15 != 0 {
            self.native.exit(128 + 11);
        }
        let mut bytes = [0u8; sg::FRAME_WORDS_MAX * 8];
        self.get_user(sp, &mut bytes[..n * 8]);
        let mut w = [0u64; sg::FRAME_WORDS_MAX];
        for (i, v) in w[..n].iter_mut().enumerate() {
            *v = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]));
        }
        let Some((ctx, mask, _fp)) = sg::read_frame(arch, &w[..n]) else { self.native.exit(128 + 11) };
        f.gpr = ctx.gpr;
        f.pc = ctx.pc;
        f.flags = ctx.pstate & azos_abi::foreign::FLAGS_USER_MASK;
        self.locked(|s| s.mask = mask);
    }

    /// `rt_sigaction`, using the kernel `struct sigaction` of `a`'s layout.
    fn sys_rt_sigaction(&self, a: lx::Arch, s: u64, act: u64, oact: u64, setsize: u64) -> i64 {
        use lx::sig::*;
        if setsize != 8 || s == 0 || s > NSIG_MAX {
            return neg(le::EINVAL);
        }
        let size = lx::KSigaction::size(a);
        let mut new = None;
        if act != 0 {
            if s == SIGKILL || s == SIGSTOP {
                return neg(le::EINVAL);
            }
            let mut b = [0u8; 32];
            if self.get_user(act, &mut b[..size]) != 0 {
                return neg(le::EFAULT);
            }
            new = lx::KSigaction::from_bytes(&b[..size], a);
        }
        let old = self.locked(|st| {
            let old = st.act[s as usize - 1];
            if let Some(n) = new {
                st.act[s as usize - 1] = n;
            }
            old
        });
        if oact != 0 && self.put_user(oact, &old.to_bytes(a)[..size]) != 0 {
            return neg(le::EFAULT);
        }
        0
    }

    fn sys_rt_sigprocmask(&self, how: u64, set: u64, oset: u64, setsize: u64) -> i64 {
        use lx::sig::*;
        if setsize != 8 {
            return neg(le::EINVAL);
        }
        let new = if set != 0 {
            let mut b = [0u8; 8];
            if self.get_user(set, &mut b) != 0 {
                return neg(le::EFAULT);
            }
            Some(u64::from_le_bytes(b))
        } else {
            None
        };
        if new.is_some() && how > SIG_SETMASK {
            return neg(le::EINVAL);
        }
        let unblockable = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));
        let old = self.locked(|s| {
            let old = s.mask;
            if let Some(v) = new {
                s.mask = match how {
                    SIG_BLOCK => old | v,
                    SIG_UNBLOCK => old & !v,
                    _ => v,
                } & !unblockable;
            }
            old
        });
        if oset != 0 && self.put_user(oset, &old.to_le_bytes()) != 0 {
            return neg(le::EFAULT);
        }
        0
    }

    /// Signals posted to this process that its mask holds back.
    fn sys_rt_sigpending(&self, set: u64, size: u64) -> i64 {
        if size != 8 {
            return neg(le::EINVAL);
        }
        let held = self.locked(|s| s.pending & s.mask);
        self.put_user(set, &held.to_le_bytes())
    }

    /// `sigaltstack`. No alternate stack is offered. The old one reads back
    /// as disabled. Asking to disable it is accepted. Installing one is
    /// `-EINVAL`.
    fn sys_sigaltstack(&self, ss: u64, old_ss: u64) -> i64 {
        if old_ss != 0 {
            let mut b = [0u8; 24];
            b[8..12].copy_from_slice(&lx::signal::SS_DISABLE.to_le_bytes());
            if self.put_user(old_ss, &b) != 0 {
                return neg(le::EFAULT);
            }
        }
        if ss != 0 {
            let mut b = [0u8; 24];
            if self.get_user(ss, &mut b) != 0 {
                return neg(le::EFAULT);
            }
            if u32::from_le_bytes([b[8], b[9], b[10], b[11]]) & lx::signal::SS_DISABLE == 0 {
                return neg(le::EINVAL);
            }
        }
        0
    }
}

// The runtime shares the program's address space, so a user pointer is a
// pointer. A bad one faults the process, the same way the kernel ends any
// task that faults. The in-kernel table answered `-EFAULT` for that case.
// Pointers this runtime only forwards to a native call still come back as
// `-EFAULT`.

/// `n` bytes at user address `ptr`.
///
/// # Safety
/// `[ptr, ptr + n)` must be readable by the process (a fault otherwise).
unsafe fn user_slice<'a>(ptr: u64, n: usize) -> &'a [u8] {
    if n == 0 {
        return &[];
    }
    unsafe { core::slice::from_raw_parts(ptr as *const u8, n) }
}

/// `n` bytes at user address `ptr`, writable.
///
/// # Safety
/// As [`user_slice`], writable.
unsafe fn user_slice_mut<'a>(ptr: u64, n: usize) -> &'a mut [u8] {
    if n == 0 {
        return &mut [];
    }
    unsafe { core::slice::from_raw_parts_mut(ptr as *mut u8, n) }
}

fn put_user(ptr: u64, bytes: &[u8]) -> i64 {
    if ptr == 0 {
        return neg(le::EFAULT);
    }
    // SAFETY: the program's own memory.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len()) };
    0
}

fn get_user(ptr: u64, bytes: &mut [u8]) -> i64 {
    if ptr == 0 {
        return neg(le::EFAULT);
    }
    // SAFETY: the program's own memory.
    unsafe { core::ptr::copy_nonoverlapping(ptr as *const u8, bytes.as_mut_ptr(), bytes.len()) };
    0
}

/// `rsp` in the frame's x86-64 register order (the hardware encoding, `azos_abi::foreign`).
const X86_RSP: usize = 4;

/// Whether this `clone` is a thread: `CLONE_VM | CLONE_FS | CLONE_FILES |
/// CLONE_SIGHAND | CLONE_THREAD`, the optional flags a C library adds, and a
/// stack of its own.
fn is_thread_clone(flags: u64, newsp: u64) -> bool {
    use lx::clone::*;
    let thread = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    let optional = CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_DETACHED
        | CLONE_CHILD_SETTID;
    flags & thread == thread && flags & !(thread | optional) == 0 && newsp != 0
}

/// Measure or collect a vector. Both passes check every bound independently.
fn user_strv(
    native: &impl NativeMem, mut slot: u64, mut out: Option<&mut [u8]>, limit: usize, page: usize,
) -> Result<(usize, u32), i64> {
    let (mut used, mut count) = (0, 0);
    while slot != 0 {
        let mut word = [0; 8];
        if !native.copy_in(slot, &mut word) { return Err(neg(le::EFAULT)); }
        let mut addr = u64::from_le_bytes(word);
        if addr == 0 { break; }
        let start = used;
        loop {
            if used == limit || used - start >= page * 32 { return Err(neg(le::E2BIG)); }
            let mut byte = [0];
            if !native.copy_in(addr, &mut byte) { return Err(neg(le::EFAULT)); }
            if let Some(buf) = out.as_deref_mut() { buf[used] = byte[0]; }
            used += 1;
            if byte[0] == 0 { break; }
            addr = addr.checked_add(1).ok_or(neg(le::EFAULT))?;
        }
        count += 1;
        slot = slot.checked_add(8).ok_or(neg(le::EFAULT))?;
    }
    Ok((used, count))
}

/// Length of the program's path string at `ptr`.
fn user_path_len(ptr: u64) -> Result<usize, i64> {
    if ptr == 0 {
        return Err(neg(le::EFAULT));
    }
    // SAFETY: byte by byte up to the terminator, the program's own string.
    match (0..PATH_MAX_BYTES).find(|&i| unsafe { *((ptr + i as u64) as *const u8) } == 0) {
        Some(0) => Err(neg(le::ENOENT)),
        Some(n) => Ok(n),
        None => Err(neg(le::ENAMETOOLONG)),
    }
}

fn without_nul(zp: &[u8]) -> &[u8] {
    &zp[..zp.len() - 1]
}

/// A kept path with a NUL after it.
fn kept_nul(path: &[u8]) -> [u8; KEEP_PATH_MAX + 1] {
    let mut z = [0u8; KEEP_PATH_MAX + 1];
    z[..path.len()].copy_from_slice(path);
    z
}

/// Calling process's memory, for the iovec walk.
struct UserIov;

impl lx::iov::IovMem for UserIov {
    fn word(&mut self, addr: u64) -> Option<u64> {
        if addr == 0 {
            return None;
        }
        // SAFETY: an iovec word of the program's own array.
        Some(unsafe { core::ptr::read_unaligned(addr as *const u64) })
    }
    fn copy_in(&mut self, dst: &mut [u8], base: u64) -> bool {
        base != 0 && get_user(base, dst) == 0
    }
    fn copy_out(&mut self, base: u64, src: &[u8]) -> bool {
        base != 0 && put_user(base, src) == 0
    }
    fn writable(&mut self, base: u64, _len: usize) -> bool {
        base != 0
    }
}

fn dec(v: u64) -> DecBuf {
    DecBuf::new(v)
}

/// Digits of a decimal number. `Deref` yields that slice.
struct DecBuf {
    b: [u8; 20],
    from: usize,
}

impl DecBuf {
    fn new(mut v: u64) -> Self {
        let mut b = [0u8; 20];
        let mut i = 20;
        loop {
            i -= 1;
            b[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        Self { b, from: i }
    }
}

impl core::ops::Deref for DecBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.b[self.from..]
    }
}

/// `how` for `SYS_STOP` on a Linux signal (`lx::stop::how_of`). `SIGKILL`
/// cannot be caught, so it forces. Every other terminating signal asks.
pub fn alert_how(sig: u64) -> u64 {
    if cfg!(feature = "canary-alert-how-both") {
        return azos_abi::ushell::KILL_REQUEST | azos_abi::ushell::KILL_FORCE;
    }
    lx::stop::how_of(sig)
}
