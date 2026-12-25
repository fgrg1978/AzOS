// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Linux runtime image (Kconfig `PERSONALITY_LINUX_RUNTIME`): `userspace/lib/linux_rt`
//! over the native ABI, linked at `azos_abi::foreign`'s runtime window and embedded
//! in the kernel image (`kernel/src/boot/seams.rs`).
//! Mapped into a Linux process at spawn and started here: `sp` at the initial stack
//! (argc, argv, envp, the auxiliary vector), the second argument register at the spawn
//! startup block (descriptors and working directory, or 0), every other register zero.
//! `_start` registers [`lxrt_trap_entry`] with `SYS_FOREIGN_ENTRY`, then resumes at
//! `AT_ENTRY` with that stack and every register zero, exactly the state a Linux process
//! starts in. Later syscalls trap there: the kernel has pushed the program's registers
//! and passes their address in `a0`/`x0` and as `sp`. [`lxrt_trap`] answers, stores the result, and resumes.
//! Runs on the program's stack between two of its instructions, so no floating point
//! (riscv64imac, `aarch64-unknown-none-softfloat`, and `x86_64-unknown-none`, which is soft-float and names no SSE register): its FP/SIMD registers stay live.
//! On x86_64 the calls are Linux's x86-64 ones (another table, other argument registers, other `struct stat`): [`lxrt_trap`] hands the frame to [`Runtime::dispatch_x86_64`] (`azos_linux_abi::x86_64`).
//! The startup block's address is in `rsi`; a trap's frame is in `rdi` and as `rsp`, 16-byte aligned, below the program's red zone.

#![no_std]
#![no_main]
#![cfg_attr(any(target_os = "azos", target_os = "none"), feature(cfg_overflow_checks))]

#[cfg(any(target_os = "azos", target_os = "none"))]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("lxrt: riscv64, aarch64 or x86_64 only (the ISAs that host the Linux personality)");

use azos_abi::error::Status;
use azos_abi::foreign::{ForeignFrame, REG_SP};
use azos_libsys as sys;
use azos_linux_abi::at;
use azos_abi::ushell::{StartupBlock, STARTUP_BLOCK_SIZE};
use azos_linux_rt::{Native, NativeIds, NativeMem, PipeReady, Runtime, Startup};

struct Sys;

use azos_abi::cap::{targets::Dir, CapRef, DirRights};
type DirRef = CapRef<'static, Dir>;

// Absolute display name of the inherited cwd, and the authority for names beneath it.
static INHERITED_DIR: sys::Lock<Option<(DirRef, [u8; azos_linux_rt::CWD_MAX], usize)>> = sys::Lock::new(None);

fn path_dir(path: &[u8]) -> Result<(DirRef, &[u8]), i64> {
    if let Some((dir, name, len)) = *INHERITED_DIR.lock() {
        if let Some(rest) = path.strip_prefix(&name[..len]) {
            if rest == b"\0" { return Ok((dir, b".\0")); }
            if let Some(relative) = rest.strip_prefix(b"/") { return Ok((dir, relative)); }
        }
    }
    sys::fs::beneath_root(path).map_err(|e| e.word() as i64)
}

fn private_buffer(len: usize, use_buf: &mut dyn FnMut(&mut [u8]) -> i64) -> Result<i64, ()> {
    let mut local = [0; 512];
    if len <= local.len() { return Ok(use_buf(&mut local[..len])); }
    let at = sys::mem::map_anon(len, sys::Prot::READ_WRITE).map_err(|_| ())?;
    // SAFETY: this new private mapping covers len writable bytes for the closure's lifetime.
    let result = use_buf(unsafe { core::slice::from_raw_parts_mut(at.as_ptr(), len) });
    // SAFETY: the temporary mapping is no longer borrowed.
    let _ = unsafe { sys::mem::unmap_anon(at, len) };
    Ok(result)
}

/// The pipe end a descriptor's word names.
fn pipe_end(h: azos_abi::cap::HandleWord) -> Option<sys::pipe::PipeEnd> {
    sys::pipe::PipeEnd::from_word(h)
}

/// `wait4`'s words: the child's id, `TimedOut` while it runs, another negative status when it can never answer.
/// A pid is this personality's name: `tid` 0 is any child, another is waited on through its Domain handle ([`child_domain`]).
fn domain_wait(tid: u32, code: &mut i32, timeout_ns: u64) -> isize {
    use azos_abi::invoke::{DOMAIN_SELF, DOMAIN_WAIT};
    let (handle, kept) = if tid == 0 {
        (DOMAIN_SELF.to_word(), true)
    } else {
        match child_domain(tid) {
            Ok(h) => h,
            Err(e) => return e,
        }
    };
    let (r, rep) = sys::invoke_values::<DOMAIN_WAIT>(handle, [timeout_ns, 0, 0, 0]);
    if !kept {
        let _ = sys::caps::close(handle);
    }
    if r > 0 {
        *code = rep[0] as u32 as i32;
    }
    r
}

/// Domain handle of `tid`: the one its spawn gave, else the kernel's for a fork (also once that child has ended and waits to be reaped), kept for the next call.
/// `false` when the table is full: the caller uses it once and closes it.
fn child_domain(tid: u32) -> Result<(azos_abi::cap::HandleWord, bool), isize> {
    if let Some(h) = CHILDREN.lock().iter().find(|c| c.0 == tid).map(|c| c.1) {
        return Ok((h, true));
    }
    let h = azos_lx_sys::domain_child_cap(tid);
    if h < 0 {
        return Err(h);
    }
    Ok((h as azos_abi::cap::HandleWord, hold_child(tid, h as azos_abi::cap::HandleWord)))
}

impl NativeMem for Sys {
    // Shared address space: a copy is the program's own load or store, and a bad pointer faults the program.
    fn copy_out(&self, ptr: u64, bytes: &[u8]) -> bool {
        // SAFETY: the program's own memory.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len()) };
        true
    }
    fn copy_in(&self, ptr: u64, bytes: &mut [u8]) -> bool {
        // SAFETY: the program's own memory.
        unsafe { core::ptr::copy_nonoverlapping(ptr as *const u8, bytes.as_mut_ptr(), bytes.len()) };
        true
    }
    fn yield_now(&self) {
        sys::yield_now();
    }
}

impl NativeIds for Sys {
    /// `DOMAIN_TASKINFO`'s parent word; 0 (none) if the call fails.
    fn parent_id(&self) -> u32 {
        let mut b = [0u8; sys::TASKINFO_BYTES];
        match sys::taskinfo(&mut b) {
            Ok(n) if n == sys::TASKINFO_BYTES => {
                let at = azos_abi::syscall_nr::TASKINFO_PARENT * 8;
                let mut w = [0u8; 8];
                w.copy_from_slice(&b[at..at + 8]);
                u64::from_le_bytes(w) as u32
            }
            _ => 0,
        }
    }
}

fn io_word(r: Result<usize, sys::call_error::IoError>) -> i64 {
    r.map_or_else(|e| -(e.code() as i64), |n| n as i64)
}

impl Native for Sys {
    fn getpid(&self) -> i64 {
        azos_lx_sys::foreign_getpid()
    }
    fn now_ns(&self) -> u64 {
        sys::vdso_now_ns()
    }
    fn clock_ns(&self, id: azos_abi::time::ClockId) -> Result<u64, azos_abi::time::ClockError> {
        sys::clock_now(id)
    }
    fn console_write(&self, buf: &[u8]) -> i64 {
        // The console itself, or whatever the spawner lent as `Out`.
        sys::call_error::word_of(sys::console_write(sys::STDOUT, buf)) as i64
    }
    fn file_open(&self, path: &[u8], flags: sys::OpenFlags) -> i64 {
        // The runtime's POSIX paths resolve against the task's root `Cap<Dir>`.
        let (dir, name) = match path_dir(path) { Ok(d) => d, Err(e) => return e };
        match sys::fs::open_at(dir, name, flags) {
            Ok(f) => azos_abi::cap::CapHandle::from_wire(f.into_raw() as u64).expect("minted handle").to_ret(),
            Err(e) => e.word() as i64,
        }
    }
    fn handle_read(&self, h: azos_abi::cap::HandleWord, buf: &mut [u8]) -> i64 {
        azos_posix_compat::file_read_typed(h, buf) as i64
    }
    fn handle_write(&self, h: azos_abi::cap::HandleWord, buf: &[u8]) -> i64 {
        azos_posix_compat::file_write_typed(h, buf) as i64
    }
    fn handle_close(&self, h: azos_abi::cap::HandleWord) -> i64 {
        azos_posix_compat::close_typed(h) as i64
    }
    // Pipes are byte rings in shared regions; an end is a token, which `handle_close` already routes.
    fn pipe(&self, ends: &mut [azos_abi::cap::HandleWord; 2]) -> i64 {
        match sys::pipe::create() {
            Ok(t) => {
                *ends = t.map(|end| end.token() as azos_abi::cap::HandleWord);
                0
            }
            Err(e) => -(e.code() as i64),
        }
    }
    fn pipe_read(&self, h: azos_abi::cap::HandleWord, buf: &mut [u8], nonblock: bool) -> i64 {
        let Some(end) = pipe_end(h) else { return Status::BadHandle.to_syscall_ret() };
        io_word(if nonblock { sys::pipe::try_read(end, buf) } else { sys::pipe::read(end, buf) })
    }
    fn pipe_write(&self, h: azos_abi::cap::HandleWord, buf: &[u8], nonblock: bool) -> i64 {
        let Some(end) = pipe_end(h) else { return Status::BadHandle.to_syscall_ret() };
        io_word(if nonblock { sys::pipe::try_write(end, buf) } else { sys::pipe::write(end, buf) })
    }
    fn handle_is_pipe(&self, h: azos_abi::cap::HandleWord) -> bool {
        pipe_end(h).is_some()
    }
    fn pipe_ready(&self, h: azos_abi::cap::HandleWord) -> Option<PipeReady> {
        sys::pipe::ready(pipe_end(h)?).map(|r| PipeReady { write_end: r.end == sys::pipe::End::Write, ready: r.ready, hup: r.hup })
    }
    fn stat(&self, path: &[u8]) -> Result<sys::Stat, i64> {
        let (root, name) = path_dir(path)?;
        azos_posix_compat::stat_at(root.raw(), name).map_err(|e| e.to_syscall_ret())
    }
    fn read_dir(&self, dir: &[u8], cookie: u64, buf: &mut [u8]) -> Result<usize, i64> {
        let (root, dir) = path_dir(dir)?;
        sys::fs::read_dir(root, dir, cookie, buf).map(|r| r.used).map_err(|e| e.word() as i64)
    }
    fn page_size(&self) -> u64 {
        sys::page_size() as u64
    }
    fn mmap(&self, addr: u64, len: u64, prot: sys::Prot, flags: sys::MapFlags) -> i64 {
        let r = match azos_linux_abi::mman::anon_place(addr, flags) {
            Ok(None) => sys::mem::map_anon_with(len as usize, prot, flags),
            Ok(Some(at)) => match core::ptr::NonNull::new(at as usize as *mut u8) {
                Some(at) => sys::mem::map_anon_at(at, len as usize, prot, flags),
                None => Err(sys::call_error::MemError::Invalid),
            },
            Err(e) => return e,
        };
        r.map_or_else(|e| e.word() as i64, |p| p.as_ptr() as i64)
    }
    fn munmap(&self, addr: u64, len: u64) -> i64 {
        match core::ptr::NonNull::new(addr as usize as *mut u8) {
            // SAFETY: the personality caller is responsible for ending all guest uses of the named pages.
            Some(at) => unsafe { sys::mem::unmap_anon(at, len as usize) }.map_or_else(|e| e.word() as i64, |()| 0),
            None => sys::call_error::MemError::Invalid.word() as i64,
        }
    }
    fn sleep_until_ns(&self, deadline_ns: u64) {
        let _ = sys::time::sleep_until(deadline_ns);
    }
    // The child holds every pipe end the parent does and shares the regions (fork of a `Cap<Shm>` counts the child's ends in that step).
    fn fork(&self) -> i64 {
        azos_lx_sys::foreign_fork() as i64
    }
    fn waitpid(&self, tid: u32, code: &mut i32) -> i64 {
        let r = domain_wait(tid, code, 0);
        if r > 0 {
            forget_child(r as u32);
        } else if r < 0 && tid != 0 && r != azos_abi::error::Status::TimedOut.to_syscall_ret() as isize {
            forget_child(tid);
        }
        r as i64
    }
    fn wait_block(&self, tid: u32, code: &mut i32) -> i64 {
        let r = domain_wait(tid, code, azos_abi::invoke::WAIT_FOREVER);
        if r > 0 {
            forget_child(r as u32);
        }
        r as i64
    }
    fn exit(&self, code: i32) -> ! {
        sys::exit(code)
    }
    fn handle_seek(&self, h: azos_abi::cap::HandleWord, offset: i64, whence: u32) -> i64 {
        azos_posix_compat::file_seek_typed(h, offset, u64::from(whence)) as i64
    }
    fn mprotect(&self, addr: u64, len: u64, prot: sys::Prot) -> i64 {
        // SAFETY: the hosted program names its own pages and answers for them: it shares this address space and could make the call itself.
        unsafe { sys::invoke(sys::invoke_abi::DOMAIN_SELF.to_word(), sys::invoke_abi::DOMAIN_MPROTECT, [addr, len, prot.bits(), 0]) }.0 as i64
    }
    fn futex_wait(&self, addr: u64, expected: u32, timeout_ns: u64) -> i64 {
        sys::call_error::word_of(sys::futex::wait(addr as usize, expected, timeout_ns)) as i64
    }
    fn futex_wake(&self, addr: u64, n: u32) -> i64 {
        sys::call_error::word_of(sys::futex::wake(addr as usize, n)) as i64
    }
    fn futex_lock_pi(&self, addr: u64, timeout_ns: u64, try_only: bool) -> i64 {
        // SAFETY: as `mprotect`: the word is the program's.
        status_word(unsafe { azos_lx_sys::futex_lock_pi_foreign_addr(addr as usize, timeout_ns, try_only) })
    }
    fn futex_unlock_pi(&self, addr: u64) -> i64 {
        // SAFETY: as `mprotect`: the word is the program's.
        status_word(unsafe { azos_lx_sys::futex_unlock_pi_foreign_addr(addr as usize) })
    }
    fn pi_name(&self, name: u32) -> i64 {
        status_word(azos_lx_sys::futex_pi_name(name))
    }
    fn alert(&self, tid: u32, how: u64, reason: azos_abi::ushell::StopReason) -> i64 {
        match child_domain(tid) {
            Ok((handle, kept)) => {
                let how = sys::domain::Stop::new(how == sys::KILL_FORCE, reason);
                let r = sys::call_error::word_of(sys::domain::stop(handle, how)) as i64;
                if !kept {
                    let _ = sys::caps::close(handle);
                }
                r
            }
            Err(e) => e as i64,
        }
    }
    fn sigreturn_code(&self) -> u64 {
        lxrt_sigreturn as *const () as usize as u64
    }
    fn thread_create(&self, start: &ForeignFrame, newsp: u64, clear_tid: u64, tls: u64, tid: i32, settid: [u64; 2]) -> i64 {
        let size = core::mem::size_of::<ThreadStart>() as u64;
        if newsp < size + 256 {
            return azos_abi::error::Status::Invalid.to_syscall_ret();
        }
        // Hand-over block sits just below the new sp, where the trampoline runs; the program uses that stack only after the trampoline has resumed it.
        let at = (newsp - size) & !15;
        // SAFETY: the new thread's stack, which nothing runs on yet. The stack, the word and the thread pointer are the program's own,
        // as its `clone` named them.
        let made = unsafe {
            core::ptr::write(at as *mut ThreadStart, ThreadStart { frame: *start, tid, settid });
            sys::thread::create_with_tls(lxrt_thread_start, at as usize, at, clear_tid as *mut u32, tls)
        };
        match made {
            Ok(t) => azos_abi::cap::CapHandle::from_wire(t.into_raw() as u64).expect("minted handle").to_ret(),
            Err(e) => -i64::from(e.code()),
        }
    }
    fn thread_exit(&self, code: i32) -> ! {
        sys::thread_exit(code)
    }
    fn set_clear_tid(&self, addr: u64) -> i64 {
        // SAFETY: as `mprotect`: the word is the program's.
        unsafe { azos_lx_sys::foreign_set_clear_tid(addr) as i64 }
    }
    fn thread_pointer(&self) -> u64 {
        let tp: u64;
        // SAFETY: reads a register the program owns; the runtime never writes it.
        #[cfg(target_arch = "riscv64")]
        unsafe {
            core::arch::asm!("mv {}, tp", out(reg) tp, options(nomem, nostack));
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nomem, nostack));
        }
        // x86-64: ring 3 cannot read its FS base; the runtime keeps the one it installed.
        #[cfg(target_arch = "x86_64")]
        {
            tp = 0;
        }
        tp
    }
    // Pipe ends are shared (the region cap goes in the list; the kernel counts the end the role names: a read end only as `In`, a write end as any other role) and the files are moved.
    // Console fd 0 is input lent (`SPAWN_F_CONSOLE_IN`), fd 1 or 2 the console lent (`Role::Console`): the personality's numbering, undone here.
    fn spawn_image(&self, img: &azos_linux_rt::SpawnImage) -> i64 {
        use azos_abi::ushell::{Move, Role, SPAWN_F_CONSOLE_IN, SPAWN_F_DIE_WITH_PARENT, SPAWN_F_DOMAIN_CAP, SPAWN_REQ_SIZE};
        let mut moves = azos_linux_rt::ExecMoves::new();
        let mut flags = SPAWN_F_DIE_WITH_PARENT | SPAWN_F_DOMAIN_CAP;
        let mut console = false;
        for (fd, f) in img.fds.iter().enumerate() {
            let Some(role) = azos_linux_abi::startup::role_of(fd) else { continue };
            let handle = match *f {
                azos_linux_rt::ExecFd::Closed => continue,
                azos_linux_rt::ExecFd::Console => {
                    match role {
                        Role::In => flags |= SPAWN_F_CONSOLE_IN,
                        _ => console = true,
                    }
                    continue;
                }
                azos_linux_rt::ExecFd::File(h) => h,
                azos_linux_rt::ExecFd::Pipe(tok) => {
                    let Some(end) = pipe_end(tok).filter(|end| end.writes() != role.reads()) else {
                        return azos_abi::error::Status::Invalid.to_syscall_ret();
                    };
                    match sys::pipe::region_of(end) {
                        Ok((cap, _)) => cap,
                        Err(e) => return -(e.code() as i64),
                    }
                }
            };
            let at = match *f {
                azos_linux_rt::ExecFd::File(_) => u64::try_from(azos_posix_compat::file_seek_typed(handle, 0, 1)).unwrap_or(0),
                _ => 0,
            };
            if let Err(e) = moves.push(Move::handle(role, handle as u64).starting_at(at)) { return e.to_syscall_ret(); }
        }
        if console && moves.push(Move::console()).is_err() { return Status::TableFull.to_syscall_ret(); }
        let mut minted = None;
        let dir = azos_linux_abi::startup::cwd_move(img.cwd, |cwd| {
            let (parent, name) = path_dir(cwd)?;
            let info = sys::caps::info(parent).map_err(|e| e.word() as i64)?;
            Ok(azos_linux_abi::startup::CwdDir {
                handle: parent.raw() as u64,
                rights: info.dir,
                relative: if name == b".\0" { &[] } else { name },
            })
        }, |d| {
            let parent = DirRef::from_raw(d.handle as usize).ok_or(Status::CapKind.to_syscall_ret())?;
            // The child changes files there where this program may; the kernel refuses a right no directory of ours has.
            use azos_abi::{call_error::FsError, cap::CapError};
            let mint = |rights| sys::fs::subdir(parent, d.relative, rights);
            let look = DirRights::VIEW | DirRights::LEND;
            let (cap, rights) = match mint(DirRights::ALL) {
                Ok(cap) => (cap, DirRights::ALL),
                Err(e) if !matches!(e, FsError::Denied | FsError::Cap(CapError::MissingPerms)) => return Err(e.word() as i64),
                Err(_) => (mint(look).map_err(|e| e.word() as i64)?, look),
            };
            let handle = cap.raw();
            minted = Some(cap);
            Ok((handle as u64, rights))
        });
        match dir {
            Ok(Some(m)) => if let Err(e) = moves.push(m) { return e.to_syscall_ret(); },
            Ok(None) => {}
            Err(e) => return e,
        }
        let moves = moves.as_slice();
        let Some(size) = SPAWN_REQ_SIZE.checked_add(core::mem::size_of_val(moves))
            .and_then(|v| v.checked_add(img.argv.len())).and_then(|v| v.checked_add(img.env.len())) else {
            return Status::Invalid.to_syscall_ret();
        };
        let launch = match sys::domain::launch_for(img.path) { Ok(l) => l, Err(e) => return e.word() as i64 };
        let tid = private_buffer(size, &mut |buf| {
            let Some(req) = sys::spawn::encode(buf, flags, moves, img.argv, img.env) else { return Status::Invalid.to_syscall_ret() };
            match sys::domain::spawn(launch, img.path, Some(req)) {
                Ok(child) => {
                    if let Some(h) = child.task.map(sys::Cap::into_raw) {
                        if !hold_child(child.id, h) { let _ = sys::caps::close(h); }
                    }
                    i64::from(child.id)
                }
                Err(e) => e.word() as i64,
            }
        }).unwrap_or_else(|_| Status::NoMemory.to_syscall_ret());
        if tid > 0 {
            if let Some(cap) = minted { cap.into_raw(); }
        }
        tid
    }
    fn with_buffer(&self, len: usize, use_buf: &mut dyn FnMut(&mut [u8]) -> i64) -> i64 {
        private_buffer(len, use_buf).unwrap_or(-azos_linux_abi::errno::ENOMEM)
    }
    fn resume_with_thread_pointer(&self, frame: &ForeignFrame, tp: u64) -> i64 {
        #[cfg(target_arch = "x86_64")]
        {
            successor::start(frame, tp)
        }
        // Ring 3 writes the thread pointer itself here; the runtime is never asked.
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (frame, tp);
            azos_abi::error::Status::Unsupported.to_syscall_ret()
        }
    }
}

// arch-only: x86_64's `arch_prctl(ARCH_SET_FS)`; riscv64's `tp` and aarch64's
// `TPIDR_EL0` are written by the program itself.
#[cfg(target_arch = "x86_64")]
mod successor {
    use super::{sys, ForeignFrame};
    use azos_abi::syscall_nr::{SLEEP_RELATIVE, SYS_SLEEP_UNTIL, SYS_THREAD_CREATE};

    /// Successor stack, from its first instruction until it resumes the program, one at a time.
    /// x86_64 has no Linux-thread rows yet: two `arch_prctl(ARCH_SET_FS)` calls at once would share it.
    const STACK_BYTES: usize = 4096;
    #[repr(C, align(16))]
    struct Stack(core::cell::UnsafeCell<[u8; STACK_BYTES]>);
    // SAFETY: only the successor thread touches it, see above.
    unsafe impl Sync for Stack {}
    static STACK: Stack = Stack(core::cell::UnsafeCell::new([0; STACK_BYTES]));

    // Successor entry: `rsp` at its stack's aligned top, frame in `rdx`. Own section, padded to 16: `_start` after it keeps its alignment, and the kernel refuses an odd entry.
    core::arch::global_asm!(
        ".pushsection .text.lxrt_successor,\"ax\",@progbits",
        ".p2align 4",
        ".globl lxrt_successor_entry",
        "lxrt_successor_entry:",
        "    and rsp, -16",
        "    call lxrt_successor",
        "    ud2",
        ".p2align 4",
        ".popsection",
    );

    unsafe extern "C" {
        fn lxrt_successor_entry();
    }

    /// Start the caller's successor with FS base `tp`, resuming `frame`, and park the caller for good; the native error when no thread could be made.
    /// The frame and the program's stack below it are the program's again the moment the successor runs, so nothing may touch the stack after the create.
    /// The park loop is registers only, and the parked thread is ended with the process (the successor's `exit_group`).
    pub(super) fn start(frame: &ForeignFrame, tp: u64) -> i64 {
        let top = STACK.0.get() as usize + STACK_BYTES;
        // The program's thread moves to the successor, and its PI name with it.
        let _ = azos_lx_sys::futex_pi_name(0);
        let r: i64;
        // SAFETY: SYS_THREAD_CREATE(entry, stack, arg = the frame, no
        // clear-tid word, tls); on success the loop never ends, so the
        // registers it rewrites are never read back. On failure only rax and
        // the call's clobbers changed.
        unsafe {
            // The vDSO entries return through r12: no stack is touched.
            azos_abi::syscall_asm!(x86_64;
                "lea r12, [rip + 4f]",
                "jmp {create}",
                "4:",
                "test rax, rax",
                "js 3f",
                "2:",
                "mov eax, {sleep}",
                "mov rdi, {hour}",
                "mov esi, {rel}",
                "xor edx, edx",
                "xor r10d, r10d",
                "xor r8d, r8d",
                "lea r12, [rip + 2b]",
                "jmp {sleep_entry}",
                "3:",
                create = in(reg) azos_abi::vdso::syscall_entry(SYS_THREAD_CREATE),
                sleep_entry = in(reg) azos_abi::vdso::syscall_entry(SYS_SLEEP_UNTIL),
                sleep = const SYS_SLEEP_UNTIL,
                hour = const 3_600_000_000_000u64,
                rel = const SLEEP_RELATIVE,
                inlateout("rax") SYS_THREAD_CREATE as i64 => r,
                in("rdi") lxrt_successor_entry as *const () as usize as u64,
                in("rsi") top as u64,
                in("rdx") frame as *const ForeignFrame as u64,
                in("r10") 0u64,
                in("r8") tp,
                in("r9") 0u64,
                out("rcx") _, out("r11") _, out("r12") _,
            );
        }
        // No successor: the program's thread keeps its name.
        let _ = azos_lx_sys::futex_pi_name(u32::try_from(azos_lx_sys::foreign_getpid()).unwrap_or(0));
        r
    }

    /// Resume the program's frame (it carries the call's result) on this thread and its FS base.
    ///
    /// # Safety
    /// `frame` is the frame of the trap [`start`] answered; the thread that
    /// took it never returns to user mode.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn lxrt_successor(_zero: u64, _stack: u64, frame: *const ForeignFrame) -> ! {
        let _ = azos_lx_sys::futex_pi_name(u32::try_from(azos_lx_sys::foreign_getpid()).unwrap_or(0));
        // SAFETY: as above.
        unsafe { azos_lx_sys::foreign_resume(frame) };
        sys::exit(121)
    }
}


/// Registers to resume and the words to store its id in, left on the new stack for the thread's first instructions.
#[repr(C)]
struct ThreadStart {
    frame: ForeignFrame,
    /// The thread's Linux id (the runtime's, `azos_linux_abi::tid`).
    tid: i32,
    settid: [u64; 2],
}

/// `SYS_THREAD_CREATE` entry `(0, stack, start)`: store the id where `clone` asked and resume the creator's registers with result 0.
extern "C" fn lxrt_thread_start(_zero: u64, _stack: u64, start: u64) -> ! {
    // SAFETY: `Sys::thread_create` wrote the block at `start` before the
    // thread could run.
    let st = unsafe { &*(start as *const ThreadStart) };
    RT.thread_started(st.tid);
    for a in st.settid {
        if a != 0 {
            // SAFETY: the 32-bit words the program named in its `clone`.
            unsafe { core::ptr::write_volatile(a as *mut i32, st.tid) };
        }
    }
    // SAFETY: the frame is the creator's, copied.
    unsafe { azos_lx_sys::foreign_resume(&st.frame) };
    sys::exit(121)
}

static RT: Runtime<Sys> = Runtime::new(Sys);

/// 0, or the negated status: the word the runtime's native calls answer.
fn status_word(r: Result<(), azos_abi::error::Status>) -> i64 {
    r.map_or_else(|e| e.to_syscall_ret(), |()| 0)
}

/// Domain handle of each child this process spawned or forked and has not reaped, by TID: a stop (`SYS_STOP`) and a wait name a Domain.
/// A forked child's is asked for at the first stop or wait. Fork is refused while every slot is taken, so a live child always has one.
static CHILDREN: sys::Lock<[(u32, azos_abi::cap::HandleWord); azos_linux_rt::CHILDREN]> = sys::Lock::new([(0, 0); azos_linux_rt::CHILDREN]);

/// Remember the handle of child `tid`. `false` when the table is full: the handle stays the caller's.
fn hold_child(tid: u32, handle: azos_abi::cap::HandleWord) -> bool {
    match CHILDREN.lock().iter_mut().find(|c| c.0 == 0) {
        Some(slot) => {
            *slot = (tid, handle);
            true
        }
        None => false,
    }
}

/// The child `tid` was reaped: its handle is let go.
fn forget_child(tid: u32) {
    let mut t = CHILDREN.lock();
    if let Some(slot) = t.iter_mut().find(|c| c.0 == tid) {
        let handle = slot.1;
        *slot = (0, 0);
        drop(t);
        let _ = sys::caps::close(handle);
    }
}

// `_start`: the kernel starts the process here, `sp` at the Linux initial stack. `lxrt_trap_entry`: frame address in the first argument register and as `sp`.
// Every register of the program is in the frame, so these may clobber any.
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".section .text._start,\"ax\",@progbits",
    ".globl _start",
    "_start:",
    "    mv a0, sp",       // a1 stays: the startup block
    "    call lxrt_start",
    ".globl lxrt_trap_entry",
    "lxrt_trap_entry:",
    "    call lxrt_trap",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".section .text._start,\"ax\",@progbits",
    ".globl _start",
    "_start:",
    "    mov x0, sp",      // x1 stays: the startup block
    "    bl lxrt_start",
    ".globl lxrt_trap_entry",
    "lxrt_trap_entry:",
    "    bl lxrt_trap",
);

// x86_64: `rsp` is the Linux initial stack, 16-byte aligned, and `rsi` the startup block (SysV takes the first two arguments in `rdi` and `rsi`).
// A trap is entered with `rsp` = `rdi` = the frame (16-byte aligned), so the `call` leaves the stack as a callee expects.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".section .text._start,\"ax\",@progbits",
    ".globl _start",
    "_start:",
    "    mov rdi, rsp",    // rsi stays: the startup block
    "    call lxrt_start",
    "    ud2",
    ".globl lxrt_trap_entry",
    "lxrt_trap_entry:",
    "    call lxrt_trap",
    "    ud2",
);

// A handler without `SA_RESTORER` returns to `rt_sigreturn` (139 on the asm-generic ISAs).
// x86-64 has no handler frames here, so its stub is never entered.
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".section .text.lxrt_sigreturn,\"ax\",@progbits",
    ".globl lxrt_sigreturn",
    "lxrt_sigreturn:",
    "    li a7, 139",
    "    ecall",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".section .text.lxrt_sigreturn,\"ax\",@progbits",
    ".globl lxrt_sigreturn",
    "lxrt_sigreturn:",
    "    mov x8, #139",
    "    svc #0",
);
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".section .text.lxrt_sigreturn,\"ax\",@progbits",
    ".globl lxrt_sigreturn",
    "lxrt_sigreturn:",
    "    ud2",
);

unsafe extern "C" {
    fn lxrt_trap_entry();
    /// `rt_sigreturn`'s trampoline.
    fn lxrt_sigreturn();
}

/// # Safety
/// `sp` is the stack pointer the kernel started the process with: the Linux
/// initial stack (`azos_linux_abi::layout_initial_stack`). `startup` is the
/// address of the spawn request's startup block, or 0.
#[unsafe(no_mangle)]
unsafe extern "C" fn lxrt_start(sp: *const u64, startup: u64) -> ! {
    // The runtime is entered at `_start`, not through libsys's entry.
    // SAFETY: the caller's contract.
    unsafe { sys::adopt_vdso(startup as usize) };
    // SAFETY: the kernel laid the stack out; argc, argv, envp and the
    // auxiliary vector are walked up to their terminators.
    let (entry, execfn) = unsafe {
        let argc = *sp as usize;
        let mut p = sp.add(1 + argc + 1);
        while *p != 0 {
            p = p.add(1);
        }
        p = p.add(1);
        let (mut entry, mut execfn) = (0u64, 0u64);
        while *p != at::NULL {
            match *p {
                at::ENTRY => entry = *p.add(1),
                at::EXECFN => execfn = *p.add(1),
                _ => {}
            }
            p = p.add(2);
        }
        (entry, execfn)
    };
    if entry == 0 {
        sys::exit(127);
    }
    // Image name for `/proc/self/exe`: what the kernel put in `AT_EXECFN` (the first argument).
    let mut name = [0u8; 64];
    let mut n = 0;
    if execfn != 0 {
        // SAFETY: a NUL-terminated string on the initial stack.
        unsafe {
            while n < name.len() && *((execfn + n as u64) as *const u8) != 0 {
                name[n] = *((execfn + n as u64) as *const u8);
                n += 1;
            }
        }
    }
    // The spawn request's descriptors and working directory. A block this ABI did not write is the kernel's bug, not a reason to run the program on descriptors it did not ask for.
    let mut entries = [azos_abi::ushell::RoleEntry::EMPTY; azos_abi::ushell::STARTUP_ROLES];
    const REFUSED: i32 = azos_abi::exit_note::EXIT_STARTUP_REFUSED as i32;
    let given = if startup == 0 {
        None
    } else {
        // SAFETY: the kernel mapped the startup region there; `len` is its fixed prefix, then the length the prefix declares.
        let first = |len: usize| unsafe { core::slice::from_raw_parts(startup as *const u8, len) };
        let Some(len) = StartupBlock::region_len(first(STARTUP_BLOCK_SIZE), startup) else { sys::exit(REFUSED) };
        let region = first(len);
        let Some(b) = StartupBlock::read(region, startup, &mut entries) else { sys::exit(REFUSED) };
        let Some(cwd) = StartupBlock::tail(region, startup, b.pers, b.pers_bytes as usize) else { sys::exit(REFUSED) };
        let roles = &mut entries[..b.nroles as usize];
        if let Some(r) = azos_abi::ushell::role_entry(roles, azos_abi::ushell::Role::Dir) {
            let Some(dir) = DirRef::from_raw(r.handle as usize) else { sys::exit(122) };
            let mut name = [0; azos_linux_rt::CWD_MAX];
            if cwd.len() > name.len() || !cwd.starts_with(b"/") { sys::exit(122); }
            name[..cwd.len()].copy_from_slice(cwd);
            *INHERITED_DIR.lock() = Some((dir, name, cwd.len()));
        }
        azos_posix_compat::adopt_startup(roles);
        Some(Startup { roles, flags: b.flags, cwd })
    };
    // First: the process id is served only to a thread that hosts a foreign program.
    // SAFETY: the entry above, written for the state the kernel leaves at a foreign call.
    if unsafe { azos_lx_sys::foreign_entry(lxrt_trap_entry as *const () as usize as u64) } != 0 {
        sys::exit(126);
    }
    RT.init(&name[..n], given.as_ref(), sp as u64);
    let mut frame = ForeignFrame::ZERO;
    frame.pc = entry;
    frame.gpr[REG_SP] = sp as u64;
    // SAFETY: `frame` is the state a Linux process starts in.
    unsafe { azos_lx_sys::foreign_resume(&frame) };
    sys::exit(125)
}

/// A Linux system call, reflected by the kernel: answer it and resume the program.
///
/// # Safety
/// `frame` is the address of the frame the kernel pushed on the program's
/// stack (and the stack pointer on entry).
#[unsafe(no_mangle)]
unsafe extern "C" fn lxrt_trap(frame: *mut ForeignFrame) -> ! {
    // SAFETY: the kernel just wrote it; nothing else holds it.
    let f = unsafe { &mut *frame };
    #[cfg(target_arch = "x86_64")]
    RT.dispatch_x86_64(f);
    #[cfg(not(target_arch = "x86_64"))]
    RT.dispatch(f);
    // SAFETY: the frame, with the result in it.
    unsafe { azos_lx_sys::foreign_resume(frame) };
    sys::exit(124)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(123)
}
