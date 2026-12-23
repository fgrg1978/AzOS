// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Linux runtime (`userspace/lib/linux_rt`) over a model of the native
//! calls. The runtime answers through raw pointers into the program's own
//! memory, which here is the test's: every buffer below is a host buffer.

#[cfg(test)]
mod tests {
    use azos_abi::foreign::{ForeignFrame, REG_NUMBER, REG_RESULT};
    use azos_linux_abi as lx;
    use azos_linux_abi::errno as le;
    use azos_linux_abi::nr;
    use azos_abi::cap::{CapHandle, ty, CapType};
    use azos_abi::ushell::{Role, RoleEntry};
    const STARTUP_ROLES: usize = lx::startup::STARTUP_FDS;
    use azos_linux_rt::{ExecFd, Native, NativeIds, NativeMem, PipeReady, Runtime, SpawnImage, Startup};
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    /// A model of the native calls: a tiny file system, pipes, a clock.
    #[derive(Default)]
    struct Model {
        files: BTreeMap<Vec<u8>, Vec<u8>>,
        dirs: Vec<Vec<u8>>,
        /// The entry of any directory from which the medium fails.
        unreadable_from: Option<u32>,
        /// handle -> (path or pipe id, offset, is_pipe)
        handles: BTreeMap<u32, (Vec<u8>, usize, Option<usize>)>,
        pipes: Vec<Vec<u8>>,
        /// What the next `pipe` answers when it is refused (0: it is made).
        pipe_refused: i64,
        next_handle: u32,
        console: Vec<u8>,
        closed: Vec<u32>,
        now: u64,
        /// The offsets the kernel publishes (the vDSO's clock words).
        offsets: azos_abi::time::ClockOffsets,
        slept_until: Option<u64>,
        denied_prefix: Vec<u8>,
        exited: Option<i32>,
        /// What the next fork answers; the pid a thread asks for after it.
        fork_result: i64,
        pid: i64,
        child_pid_after_fork: i64,
        /// tid -> exit code, for the children that have ended.
        ended: BTreeMap<u32, i32>,
        /// children the model knows (a waitpid on another is -ECHILD)
        kids: Vec<u32>,
        /// Where the next anonymous mapping goes (the kernel places them one
        /// after the other); the lengths unmapped.
        map_next: u64,
        unmapped: Vec<(u64, u64)>,
        /// A write to a pipe answers `-EPIPE` (no reader left).
        broken_pipes: bool,
        /// The pipe calls, in order: the end and whether the call was not to
        /// wait.
        nonblock: Vec<(u32, bool)>,
        /// `resume_with_thread_pointer`: what a failed create answers (0: the
        /// resume happens, modelled as a panic, the call not returning), and
        /// each call's (thread pointer, result register of the frame).
        resume_fails: i64,
        resumed: Vec<(u64, u64)>,
        /// The parent the kernel has for the process (`NativeIds`; 0: none).
        parent: u32,
        /// `futex_wait` calls (addr, expected, relative ns) and what the next one answers.
        futex_waits: Vec<(u64, u32, u64)>,
        futex_answer: i64,
        futex_wakes: Vec<(u64, u32)>,
        /// PI word calls: (addr, relative ns, trylock) for a take, addr for a release.
        pi_locks: Vec<(u64, u64, bool)>,
        pi_unlocks: Vec<u64>,
        /// The names threads gave themselves for PI words, in order.
        pi_names: Vec<u32>,
        /// `mprotect` calls (addr, len, prot).
        protects: Vec<(u64, u64, u64)>,
        /// `thread_create` calls: (newsp, clear_tid, tls, settid, result register, sp register,
        /// the Linux id the runtime gave).
        threads: Vec<(u64, u64, u64, [u64; 2], u64, u64, i32)>,
        /// The slot of the next thread's native handle (0: the create is refused),
        /// and the code a thread's `thread_exit` ended with.
        next_thread: i64,
        thread_exited: Option<i32>,
        /// The word `set_clear_tid` named last.
        clear_tid: u64,
        /// `spawn_image` calls (path, argv, argc, env, envc, cwd, fds), what the next answers (0: a
        /// child id) and the exit code the child will have.
        spawned: Vec<(Vec<u8>, Vec<u8>, u32, Vec<u8>, u32, Vec<u8>, [ExecFd; lx::startup::STARTUP_FDS])>,
        spawn_answer: i64,
        spawn_code: i32,
        /// The spawned child ends after this many sleeps (0: it has ended at the spawn).
        late_after: usize,
        /// Sleeping waits for a child (`wait_block`).
        blocks: usize,
        /// `alert` calls (tid, how, the reason's word).
        alerts: Vec<(u32, u64, u32)>,
        /// The write ends of the model's pipes (a pipe's handles are otherwise alike).
        write_ends: Vec<u32>,
        /// The pipes whose other end is gone.
        peer_gone: Vec<usize>,
        /// Bytes that arrive in a pipe the next time the process sleeps.
        fill_on_sleep: Option<(usize, Vec<u8>)>,
        /// Every deadline the process slept until.
        sleeps: Vec<u64>,
        /// The length of every private buffer asked for.
        buffers: Vec<usize>,
    }

    struct Mock(RefCell<Model>);

    fn trim(p: &[u8]) -> &[u8] {
        p.strip_suffix(&[0]).unwrap_or(p)
    }

    impl NativeIds for Mock {
        fn parent_id(&self) -> u32 {
            self.0.borrow().parent
        }
    }

    impl NativeMem for Mock {
            fn copy_out(&self, ptr: u64, bytes: &[u8]) -> bool {
                // SAFETY: the tests pass their own buffers' addresses.
                unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len()) };
                true
            }
            fn copy_in(&self, ptr: u64, bytes: &mut [u8]) -> bool {
                // SAFETY: as `copy_out`.
                unsafe { core::ptr::copy_nonoverlapping(ptr as *const u8, bytes.as_mut_ptr(), bytes.len()) };
                true
            }
            fn yield_now(&self) {}
    }

    impl Native for Mock {
        fn getpid(&self) -> i64 {
            self.0.borrow().pid
        }
        fn now_ns(&self) -> u64 {
            let mut m = self.0.borrow_mut();
            m.now += 1000;
            m.now
        }
        fn clock_ns(&self, id: azos_abi::time::ClockId) -> Result<u64, azos_abi::time::ClockError> {
            let offsets = self.0.borrow().offsets;
            azos_abi::time::clock_now_with(id, || self.now_ns(), || offsets)
        }
        fn console_write(&self, buf: &[u8]) -> i64 {
            self.0.borrow_mut().console.extend_from_slice(buf);
            buf.len() as i64
        }
        fn file_open(&self, path: &[u8], flags: azos_abi::fs::OpenFlags) -> i64 {
            let mut m = self.0.borrow_mut();
            let p = trim(path).to_vec();
            let create = flags.contains(azos_abi::fs::OpenFlags::CREATE);
            if !m.denied_prefix.is_empty() && p.starts_with(&m.denied_prefix) && create {
                return -(azos_abi::error::Status::Denied as i64);
            }
            if !m.files.contains_key(&p) {
                if !create {
                    return -1;
                }
                m.files.insert(p.clone(), Vec::new());
            }
            m.next_handle += 1;
            let h = m.next_handle;
            m.handles.insert(h, (p, 0, None));
            h as i64
        }
        fn handle_read(&self, h: u32, buf: &mut [u8]) -> i64 {
            let mut m = self.0.borrow_mut();
            let Some((path, off, pipe)) = m.handles.get(&h).cloned() else { return -100 };
            match pipe {
                Some(id) => {
                    let n = buf.len().min(m.pipes[id].len());
                    buf[..n].copy_from_slice(&m.pipes[id][..n]);
                    m.pipes[id].drain(..n);
                    n as i64
                }
                None => {
                    let data = m.files[&path].clone();
                    let n = buf.len().min(data.len().saturating_sub(off));
                    buf[..n].copy_from_slice(&data[off..off + n]);
                    m.handles.get_mut(&h).unwrap().1 += n;
                    n as i64
                }
            }
        }
        fn handle_write(&self, h: u32, buf: &[u8]) -> i64 {
            let mut m = self.0.borrow_mut();
            let Some((path, _, pipe)) = m.handles.get(&h).cloned() else { return -100 };
            if pipe.is_some() && m.broken_pipes {
                return -(azos_abi::error::Status::BrokenPipe as i64);
            }
            match pipe {
                Some(id) => m.pipes[id].extend_from_slice(buf),
                None => m.files.get_mut(&path).unwrap().extend_from_slice(buf),
            }
            buf.len() as i64
        }
        fn handle_close(&self, h: u32) -> i64 {
            let mut m = self.0.borrow_mut();
            m.closed.push(h);
            m.handles.remove(&h);
            0
        }
        fn handle_is_pipe(&self, h: u32) -> bool {
            // The model names a pipe end by the kind of its handle (a pipe is a
            // shared region; the runtime's tokens are not capabilities).
            CapHandle::from_wire((h) as u64).unwrap_or(azos_abi::cap::CAP_NULL).kind() == ty::SHM.raw()
        }
        fn pipe_read(&self, h: u32, buf: &mut [u8], nonblock: bool) -> i64 {
            self.0.borrow_mut().nonblock.push((h, nonblock));
            self.handle_read(h, buf)
        }
        fn pipe_write(&self, h: u32, buf: &[u8], nonblock: bool) -> i64 {
            self.0.borrow_mut().nonblock.push((h, nonblock));
            self.handle_write(h, buf)
        }
        fn pipe(&self, ends: &mut [u32; 2]) -> i64 {
            let mut m = self.0.borrow_mut();
            if m.pipe_refused < 0 {
                return m.pipe_refused;
            }
            m.pipes.push(Vec::new());
            let id = m.pipes.len() - 1;
            for e in ends.iter_mut() {
                m.next_handle += 1;
                *e = m.next_handle;
                let h = m.next_handle;
                m.handles.insert(h, (Vec::new(), 0, Some(id)));
            }
            m.write_ends.push(ends[1]);
            0
        }
        fn pipe_ready(&self, h: u32) -> Option<PipeReady> {
            let m = self.0.borrow();
            let id = (*m.handles.get(&h)?).2?;
            let write_end = m.write_ends.contains(&h);
            Some(PipeReady { write_end, ready: write_end || !m.pipes[id].is_empty(), hup: m.peer_gone.contains(&id) })
        }
        fn stat(&self, path: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
            use azos_abi::fs::{NodeKind, Stat};
            let m = self.0.borrow();
            let p = trim(path);
            let rights = azos_abi::cap::CapPerms::RW;
            if let Some(d) = m.files.get(p) {
                return Ok(Stat { size: d.len() as u64, kind: NodeKind::File, rights, atime: 0, mtime: 0, ctime: 0 });
            }
            if p == b"/" || m.dirs.iter().any(|d| d == p) {
                return Ok(Stat { size: 0, kind: NodeKind::Dir, rights, atime: 0, mtime: 0, ctime: 0 });
            }
            Err(azos_abi::error::Status::NotFound.to_syscall_ret())
        }
        fn read_dir(&self, dir: &[u8], cookie: u64, buf: &mut [u8]) -> Result<usize, i64> {
            let m = self.0.borrow();
            if m.unreadable_from.is_some_and(|i| cookie >= u64::from(i)) {
                return Err(azos_abi::error::Status::Io.to_syscall_ret());
            }
            let d = trim(dir);
            let prefix = if d == b"/" { b"/".to_vec() } else { [d, b"/"].concat() };
            let entries = m.files.iter().filter_map(|(p, data)| {
                p.strip_prefix(prefix.as_slice()).filter(|rest| !rest.contains(&b'/')).map(|name| (name, data.len()))
            });
            let mut used = 0;
            for (i, (name, len)) in entries.enumerate().skip(cookie as usize) {
                if m.unreadable_from.is_some_and(|limit| i >= limit as usize) {
                    break;
                }
                let e = azos_abi::fs::DirItem { next: i as u64 + 1, size: len as u64, kind: azos_abi::fs::NodeKind::File, name };
                match e.put(&mut buf[used..]) {
                    Some(n) => used += n,
                    None => break,
                }
            }
            Ok(used)
        }
        fn page_size(&self) -> u64 {
            4096
        }
        fn mmap(&self, _addr: u64, len: u64, _prot: azos_abi::mem::Prot, _flags: azos_abi::mem::MapFlags) -> i64 {
            let mut m = self.0.borrow_mut();
            let at = m.map_next;
            m.map_next += (len + 4095) & !4095;
            at as i64
        }
        fn munmap(&self, addr: u64, len: u64) -> i64 {
            self.0.borrow_mut().unmapped.push((addr, len));
            0
        }
        fn sleep_until_ns(&self, deadline_ns: u64) {
            let mut m = self.0.borrow_mut();
            m.slept_until = Some(deadline_ns);
            m.sleeps.push(deadline_ns);
            if m.late_after > 0 && m.sleeps.len() >= m.late_after {
                let code = m.spawn_code;
                m.ended.insert(500, code);
            }
            if let Some((id, data)) = m.fill_on_sleep.take() {
                m.pipes[id].extend(data);
            }
        }
        fn fork(&self) -> i64 {
            let mut m = self.0.borrow_mut();
            let r = m.fork_result;
            if r > 0 {
                m.kids.push(r as u32);
            } else if r == 0 {
                m.parent = m.pid as u32;
                m.pid = m.child_pid_after_fork;
            }
            r
        }
        fn wait_block(&self, tid: u32, code: &mut i32) -> i64 {
            let any = {
                let mut m = self.0.borrow_mut();
                m.blocks += 1;
                // The sleep ends when a child does: a late child ends now.
                if m.late_after > 0 && m.kids.contains(&500) && !m.ended.contains_key(&500) {
                    let c = m.spawn_code;
                    m.ended.insert(500, c);
                }
                if m.kids.is_empty() {
                    return -(azos_abi::error::Status::NotChild as i64);
                }
                m.ended.keys().next().copied()
            };
            match (tid, any) {
                (0, Some(k)) => self.waitpid(k, code),
                (0, None) => azos_abi::error::Status::TimedOut.to_syscall_ret(),
                _ => self.waitpid(tid, code),
            }
        }
        fn waitpid(&self, tid: u32, code: &mut i32) -> i64 {
            let mut m = self.0.borrow_mut();
            if !m.kids.contains(&tid) {
                return -(azos_abi::error::Status::NotChild as i64);
            }
            match m.ended.remove(&tid) {
                Some(c) => {
                    *code = c;
                    m.kids.retain(|k| *k != tid);
                    tid as i64
                }
                None => azos_abi::error::Status::TimedOut.to_syscall_ret(),
            }
        }
        fn exit(&self, code: i32) -> ! {
            self.0.borrow_mut().exited = Some(code);
            panic!("exit({code})");
        }
        fn handle_seek(&self, h: u32, offset: i64, whence: u32) -> i64 {
            let mut m = self.0.borrow_mut();
            let Some((path, off, pipe)) = m.handles.get(&h).cloned() else { return -100 };
            if pipe.is_some() {
                return -29;
            }
            let len = m.files.get(&path).map_or(0, |f| f.len()) as i64;
            let base = match whence {
                0 => 0,
                1 => off as i64,
                _ => len,
            };
            let new = base + offset;
            if new < 0 {
                return -(azos_abi::error::Status::Invalid as i64);
            }
            m.handles.insert(h, (path, new as usize, None));
            new
        }
        fn mprotect(&self, addr: u64, len: u64, prot: azos_abi::mem::Prot) -> i64 {
            self.0.borrow_mut().protects.push((addr, len, prot.bits()));
            0
        }
        fn futex_wait(&self, addr: u64, expected: u32, timeout_ns: u64) -> i64 {
            let mut m = self.0.borrow_mut();
            m.futex_waits.push((addr, expected, timeout_ns));
            m.futex_answer
        }
        fn futex_wake(&self, addr: u64, n: u32) -> i64 {
            self.0.borrow_mut().futex_wakes.push((addr, n));
            1
        }
        fn futex_lock_pi(&self, addr: u64, timeout_ns: u64, try_only: bool) -> i64 {
            self.0.borrow_mut().pi_locks.push((addr, timeout_ns, try_only));
            0
        }
        fn futex_unlock_pi(&self, addr: u64) -> i64 {
            self.0.borrow_mut().pi_unlocks.push(addr);
            0
        }
        fn pi_name(&self, name: u32) -> i64 {
            self.0.borrow_mut().pi_names.push(name);
            0
        }
        fn alert(&self, tid: u32, how: u64, reason: azos_abi::ushell::StopReason) -> i64 {
            let mut m = self.0.borrow_mut();
            if how != azos_abi::ushell::KILL_REQUEST && how != azos_abi::ushell::KILL_FORCE {
                return -22;
            }
            if !m.kids.contains(&tid) {
                return -(azos_abi::error::Status::NoTask as i64);
            }
            m.alerts.push((tid, how, reason.word()));
            1
        }
        fn sigreturn_code(&self) -> u64 {
            0x7000
        }
        fn thread_create(&self, start: &ForeignFrame, newsp: u64, clear_tid: u64, tls: u64, tid: i32, settid: [u64; 2]) -> i64 {
            let mut m = self.0.borrow_mut();
            if m.next_thread == 0 {
                return -(azos_abi::error::Status::Again as i64);
            }
            let slot = m.next_thread as u16;
            m.next_thread += 1;
            m.threads.push((newsp, clear_tid, tls, settid, start.gpr[REG_RESULT], start.gpr[azos_abi::foreign::REG_SP], tid));
            CapHandle::pack_checked(ty::THREAD, 1, (slot) as u32).expect("handle fields fit").to_ret()
        }
        fn thread_exit(&self, code: i32) -> ! {
            self.0.borrow_mut().thread_exited = Some(code);
            panic!("thread_exit({code})");
        }
        fn set_clear_tid(&self, addr: u64) -> i64 {
            self.0.borrow_mut().clear_tid = addr;
            0
        }
        fn thread_pointer(&self) -> u64 {
            0x7777
        }
        fn with_buffer(&self, len: usize, use_buf: &mut dyn FnMut(&mut [u8]) -> i64) -> i64 {
            self.0.borrow_mut().buffers.push(len);
            use_buf(&mut vec![0; len])
        }
        fn spawn_image(&self, img: &SpawnImage) -> i64 {
            let mut m = self.0.borrow_mut();
            m.spawned.push((img.path.to_vec(), img.argv.to_vec(), img.argc, img.env.to_vec(), img.envc, img.cwd.to_vec(), img.fds));
            if m.spawn_answer < 0 {
                return m.spawn_answer;
            }
            let child = 500;
            m.kids.push(child);
            let code = m.spawn_code;
            if m.late_after == 0 {
                m.ended.insert(child, code);
            }
            child as i64
        }
        fn resume_with_thread_pointer(&self, frame: &ForeignFrame, tp: u64) -> i64 {
            let fails = {
                let mut m = self.0.borrow_mut();
                m.resumed.push((tp, frame.gpr[0]));
                m.resume_fails
            };
            if fails != 0 {
                return fails;
            }
            panic!("resumed on a thread with fs {tp:#x}");
        }
    }

    fn model() -> Model {
        let mut m = Model::default();
        m.files.insert(b"/fat/HELLO.ELF".to_vec(), b"\x7fELF-and-more-bytes".to_vec());
        m.files.insert(b"/fat/OTHER.TXT".to_vec(), b"abc".to_vec());
        m.dirs.push(b"/fat".to_vec());
        m.denied_prefix = b"/fat/NEW".to_vec();
        m.pid = 42;
        m.map_next = 0x4000_0000;
        m
    }

    /// A process a spawn with no request started: the console, and `/`.
    fn rt() -> Runtime<Mock> {
        let r = Runtime::new(Mock(RefCell::new(model())));
        r.init(b"/fat/HELLO.ELF", None, FIRST_TOP);
        r
    }

    /// A native handle of kind `kind`, as the kernel packs them (the runtime
    /// reads the kind from the handle's own bits).
    ///
    /// The runtime's `Native` trait carries handles as `u32` (a handle is 32 bits wide
    /// today), so the model converts with a check: a wider handle fails here, it is not cut.
    fn handle(kind: CapType, slot: u16) -> u32 {
        let w = CapHandle::pack_checked(kind, 1, (slot) as u32).expect("handle fields fit").to_word();
        u32::try_from(w).expect("a handle fits the runtime's 32-bit Native word")
    }

    /// A process a `SYS_SPAWN_EX` request started: the lent `roles` and `cwd`
    /// arrive in the startup block.
    fn rt_spawned(roles: &[RoleEntry; STARTUP_ROLES], cwd: &[u8]) -> Runtime<Mock> {
        let r = Runtime::new(Mock(RefCell::new(model())));
        r.init(b"/fat/HELLO.ELF", Some(&Startup { roles, flags: 0, cwd }), FIRST_TOP);
        r
    }

    /// The top of the first thread's stack, as the loader left it.
    const FIRST_TOP: u64 = 0x7fff_0000;

    fn call(r: &Runtime<Mock>, num: u64, a: [u64; 6]) -> i64 {
        call_on(r, 0, num, a)
    }

    /// [`call`] made on the stack at `sp` (which names the calling thread).
    fn call_on(r: &Runtime<Mock>, sp: u64, num: u64, a: [u64; 6]) -> i64 {
        let mut f = ForeignFrame::ZERO;
        f.gpr[azos_abi::foreign::REG_SP] = sp;
        f.gpr[REG_NUMBER] = num;
        for (i, v) in a.iter().enumerate() {
            f.gpr[REG_RESULT + i] = *v;
        }
        r.dispatch(&mut f);
        f.gpr[REG_RESULT] as i64
    }

    fn c(s: &str) -> Vec<u8> {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    }

    fn p(v: &[u8]) -> u64 {
        v.as_ptr() as u64
    }

    #[test]
    fn a_spawn_request_hands_over_its_descriptors_and_working_directory() {
        // `cat < in > out 2>&1`-shaped: 0 a pipe's read end, 1 and 2 one
        // file handle (aliased), 3.. closed.
        let (pipe_h, file_h) = (handle(ty::SHM, 5), handle(ty::FILE, 6));
        let mut roles = [RoleEntry::default(); STARTUP_ROLES];
        roles[0] = RoleEntry::new(Role::In, u64::from(pipe_h));
        roles[1] = RoleEntry::new(Role::Out, u64::from(file_h));
        roles[2] = RoleEntry::new(Role::Log, u64::from(file_h));
        let r = rt_spawned(&roles, b"/fat");
        // The handles the kernel moved into the process: open in the model.
        r.native().0.borrow_mut().pipes.push(b"from the pipe".to_vec());
        r.native().0.borrow_mut().handles.insert(pipe_h, (Vec::new(), 0, Some(0)));
        r.native().0.borrow_mut().handles.insert(file_h, (b"/fat/OTHER.TXT".to_vec(), 3, None));

        // The working directory is the request's, not `/`.
        let mut cwd = [0u8; 16];
        assert_eq!(call(&r, nr::GETCWD, [cwd.as_mut_ptr() as u64, 16, 0, 0, 0, 0]), 5);
        assert_eq!(&cwd[..5], b"/fat\0");
        let rel = c("OTHER.TXT");
        let fd = call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&rel), 0, 0, 0, 0]);
        assert_eq!(fd, 3, "a relative name resolves against the spawn's directory, and the lowest free fd is 3");

        // Descriptor 0 reads the pipe, 1 and 2 write the file.
        let mut buf = [0u8; 8];
        assert_eq!(call(&r, nr::READ, [0, buf.as_mut_ptr() as u64, 8, 0, 0, 0]), 8);
        assert_eq!(&buf, b"from the");
        assert_eq!(call(&r, nr::WRITE, [1, p(b"xy"), 2, 0, 0, 0]), 2);
        assert_eq!(call(&r, nr::WRITE, [2, p(b"z"), 1, 0, 0, 0]), 1);
        assert_eq!(r.native().0.borrow().files[&b"/fat/OTHER.TXT".to_vec()], b"abcxyz");
        assert!(r.native().0.borrow().console.is_empty(), "nothing went to the console");
        // The kinds come from the handles: a pipe is a FIFO, a file a regular file.
        let mut st = [0u8; lx::STAT_SIZE];
        assert_eq!(call(&r, nr::FSTAT, [0, st.as_mut_ptr() as u64, 0, 0, 0, 0]), 0);
        assert_eq!(u32::from_le_bytes(st[16..20].try_into().unwrap()) & lx::mode::S_IFMT, lx::mode::S_IFIFO);
        assert_eq!(call(&r, nr::FSTAT, [1, st.as_mut_ptr() as u64, 0, 0, 0, 0]), 0);
        assert_eq!(u32::from_le_bytes(st[16..20].try_into().unwrap()) & lx::mode::S_IFMT, lx::mode::S_IFREG);
        // 3 is the file the test opened; 4 and up were closed by the request.
        assert_eq!(call(&r, nr::WRITE, [5, p(b"x"), 1, 0, 0, 0]), -le::EBADF);
        // `2>&1`: one handle on two descriptors is closed once, with the last.
        assert_eq!(call(&r, nr::CLOSE, [1, 0, 0, 0, 0, 0]), 0);
        assert!(!r.native().0.borrow().closed.contains(&file_h));
        assert_eq!(call(&r, nr::CLOSE, [2, 0, 0, 0, 0, 0]), 0);
        assert!(r.native().0.borrow().closed.contains(&file_h));
    }

    /// `/fat/` and a fill, `n` bytes in all, NUL-terminated.
    fn long_path(n: usize) -> Vec<u8> {
        let mut v = b"/fat/".to_vec();
        v.resize(n, b'a');
        v.push(0);
        v
    }

    /// **A path of up to 4095 bytes reaches the kernel whole, from `open`, `stat` and `execve`, and one of 4096 is `ENAMETOOLONG`.**
    /// 256 bytes need no buffer beyond the program's stack; a longer one asks for one private buffer, never more stack.
    ///
    /// **Canary** `canary-path-stack-only`: a path past the stack buffer is refused.
    #[test]
    fn long_paths_reach_the_kernel() {
        const MAX: usize = azos_abi::syscall_nr::PATH_MAX_BYTES;
        let argv = [0u64];
        let mut st = [0u8; lx::STAT_SIZE];
        for (n, private) in [(255, 0), (256, 0), (257, 1), (MAX - 1, 1)] {
            let r = rt();
            let path = long_path(n);
            r.native().0.borrow_mut().files.insert(path[..n].to_vec(), b"long".to_vec());
            assert_eq!(call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&path), 0, 0, 0, 0]), 3, "{n}");
            assert_eq!(r.native().0.borrow().buffers.len(), private, "{n}");
            assert_eq!(call(&r, nr::NEWFSTATAT, [lx::AT_FDCWD, p(&path), st.as_mut_ptr() as u64, 0, 0, 0]), 0, "{n}");
            assert_eq!(i64::from_le_bytes(st[48..56].try_into().unwrap()), 4, "{n}");
            r.native().0.borrow_mut().spawn_answer = -(azos_abi::error::Status::Denied as i64);
            assert_eq!(call(&r, nr::EXECVE, [p(&path), argv.as_ptr() as u64, 0, 0, 0, 0]), -le::EACCES, "{n}");
            assert_eq!(r.native().0.borrow().spawned[0].0, path, "{n}");
        }
        let r = rt();
        let path = long_path(MAX);
        assert_eq!(call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&path), 0, 0, 0, 0]), -le::ENAMETOOLONG);
        assert_eq!(call(&r, nr::EXECVE, [p(&path), argv.as_ptr() as u64, 0, 0, 0, 0]), -le::ENAMETOOLONG);
        assert_eq!(call(&r, nr::CHDIR, [p(&path), 0, 0, 0, 0, 0]), -le::ENAMETOOLONG);
        // The name alone fits, its place in the working directory does not.
        let fat = c("/fat");
        assert_eq!(call(&r, nr::CHDIR, [p(&fat), 0, 0, 0, 0, 0]), 0);
        let rel = [vec![b'a'; MAX - 1], vec![0]].concat();
        assert_eq!(call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&rel), 0, 0, 0, 0]), -le::ENAMETOOLONG);
        assert!(r.native().0.borrow().spawned.is_empty());
    }

    /// The path kept for `fstat` is the whole one or none: a cut one could be another file's.
    ///
    /// **Canary** (not a gate row): keep the first `KEEP_PATH_MAX` bytes again and the size is the other file's.
    #[test]
    fn long_path_not_kept_cut() {
        let r = rt();
        let path = long_path(azos_linux_rt::KEEP_PATH_MAX + 1);
        let cut = path[..azos_linux_rt::KEEP_PATH_MAX].to_vec();
        {
            let mut m = r.native().0.borrow_mut();
            m.files.insert(path[..path.len() - 1].to_vec(), b"long".to_vec());
            m.files.insert(cut, vec![0; 99]);
        }
        let fd = call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&path), 0, 0, 0, 0]);
        let mut st = [0u8; lx::STAT_SIZE];
        assert_eq!(call(&r, nr::FSTAT, [fd as u64, st.as_mut_ptr() as u64, 0, 0, 0, 0]), 0);
        assert_ne!(u64::from_le_bytes(st[48..56].try_into().unwrap()), 99, "another file's size");
    }

    #[test]
    fn a_request_may_leave_descriptors_closed_and_lend_the_console() {
        let mut roles = [RoleEntry::default(); STARTUP_ROLES];
        roles[0] = RoleEntry::new(Role::Console, 0);
        let r = rt_spawned(&roles, b"");
        // The console is lent: 1 and 2 write it; 0 is closed (no console
        // input lent) and so is 3 (no grant); an empty working directory
        // leaves `/`.
        assert_eq!(call(&r, nr::WRITE, [1, p(b"ok"), 2, 0, 0, 0]), 2);
        assert_eq!(call(&r, nr::WRITE, [2, p(b"!"), 1, 0, 0, 0]), 1);
        assert_eq!(r.native().0.borrow().console, b"ok!");
        assert_eq!(call(&r, nr::WRITE, [3, p(b"no"), 2, 0, 0, 0]), -le::EBADF);
        let mut buf = [0u8; 1];
        assert_eq!(call(&r, nr::READ, [0, buf.as_mut_ptr() as u64, 1, 0, 0, 0]), -le::EBADF);
        let mut cwd = [0u8; 4];
        assert_eq!(call(&r, nr::GETCWD, [cwd.as_mut_ptr() as u64, 4, 0, 0, 0, 0]), 2);
        assert_eq!(&cwd[..2], b"/\0");
    }

    #[test]
    fn a_working_directory_that_is_not_absolute_or_too_long_keeps_root() {
        let roles = [RoleEntry::default(); STARTUP_ROLES];
        for bad in [&b"fat"[..], &[b'/'; 200][..]] {
            let r = rt_spawned(&roles, bad);
            let mut cwd = [0u8; 4];
            assert_eq!(call(&r, nr::GETCWD, [cwd.as_mut_ptr() as u64, 4, 0, 0, 0, 0]), 2);
        }
    }

    #[test]
    fn identity_is_answered_without_a_native_call() {
        let r = rt();
        assert_eq!(call(&r, nr::GETPID, [0; 6]), 42);
        assert_eq!(call(&r, nr::GETTID, [0; 6]), 42);
        assert_eq!(call(&r, nr::SET_TID_ADDRESS, [0; 6]), 42);
        assert_eq!(call(&r, nr::GETUID, [0; 6]), 0);
        assert_eq!(call(&r, nr::GETEGID, [0; 6]), 0);
    }

    #[test]
    fn umask_returns_the_old_one() {
        let r = rt();
        assert_eq!(call(&r, nr::UMASK, [0o077, 0, 0, 0, 0, 0]), 0o022);
        assert_eq!(call(&r, nr::UMASK, [0o022, 0, 0, 0, 0, 0]), 0o077);
    }

    #[test]
    fn uname_names_linux_and_the_machine() {
        let r = rt();
        let mut u = [0u8; 390];
        assert_eq!(call(&r, nr::UNAME, [u.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0);
        assert_eq!(&u[..5], b"Linux");
        assert_eq!(&u[65..69], b"azos");
    }

    #[test]
    fn the_console_is_open_on_0_1_2_and_writes_go_to_it() {
        let r = rt();
        let msg = b"hello";
        assert_eq!(call(&r, nr::WRITE, [1, p(msg), 5, 0, 0, 0]), 5);
        assert_eq!(call(&r, nr::WRITE, [2, p(msg), 5, 0, 0, 0]), 5);
        assert_eq!(r.native().0.borrow().console, b"hellohello");
        assert_eq!(call(&r, nr::WRITE, [3, p(msg), 5, 0, 0, 0]), -le::EBADF);
        // Console input is not offered yet: end of file, not a hang.
        let mut buf = [0u8; 4];
        assert_eq!(call(&r, nr::READ, [0, buf.as_mut_ptr() as u64, 4, 0, 0, 0]), 0);
    }

    #[test]
    fn a_file_is_opened_read_stat_ed_and_closed() {
        let r = rt();
        let path = c("/fat/HELLO.ELF");
        let fd = call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&path), 0, 0, 0, 0]);
        assert_eq!(fd, 3);
        let mut buf = [0u8; 4];
        assert_eq!(call(&r, nr::READ, [fd as u64, buf.as_mut_ptr() as u64, 4, 0, 0, 0]), 4);
        assert_eq!(&buf, b"\x7fELF");
        let mut st = [0u8; lx::STAT_SIZE];
        assert_eq!(call(&r, nr::FSTAT, [fd as u64, st.as_mut_ptr() as u64, 0, 0, 0, 0]), 0);
        let size = i64::from_le_bytes(st[48..56].try_into().unwrap());
        assert_eq!(size, 19);
        assert_eq!(u32::from_le_bytes(st[16..20].try_into().unwrap()) & lx::mode::S_IFMT, lx::mode::S_IFREG);
        assert_eq!(call(&r, nr::CLOSE, [fd as u64, 0, 0, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::CLOSE, [fd as u64, 0, 0, 0, 0, 0]), -le::EBADF);
        // The lowest closed descriptor is the next one.
        assert_eq!(call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&path), 0, 0, 0, 0]), 3);
    }

    #[test]
    fn a_missing_file_is_enoent_and_a_refused_create_is_eacces() {
        let r = rt();
        let missing = c("/fat/NOSUCH.TXT");
        assert_eq!(call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&missing), 0, 0, 0, 0]), -le::ENOENT);
        let denied = c("/fat/NEWFILE.TXT");
        assert_eq!(
            call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&denied), lx::oflag::O_CREAT | 1, 0, 0, 0]),
            -le::EACCES
        );
    }

    #[test]
    fn a_relative_path_resolves_against_the_working_directory() {
        let r = rt();
        let dir = c("/fat");
        assert_eq!(call(&r, nr::CHDIR, [p(&dir), 0, 0, 0, 0, 0]), 0);
        let mut cwd = [0u8; 64];
        assert_eq!(call(&r, nr::GETCWD, [cwd.as_mut_ptr() as u64, 64, 0, 0, 0, 0]), 5);
        assert_eq!(&cwd[..5], b"/fat\0");
        let rel = c("OTHER.TXT");
        let fd = call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&rel), 0, 0, 0, 0]);
        assert!(fd >= 3);
        let mut buf = [0u8; 8];
        assert_eq!(call(&r, nr::READ, [fd as u64, buf.as_mut_ptr() as u64, 8, 0, 0, 0]), 3);
        assert_eq!(&buf[..3], b"abc");
        // chdir to a file, or to nothing, is refused.
        let file = c("/fat/OTHER.TXT");
        assert_eq!(call(&r, nr::CHDIR, [p(&file), 0, 0, 0, 0, 0]), -le::ENOTDIR);
        let none = c("/nowhere");
        assert_eq!(call(&r, nr::CHDIR, [p(&none), 0, 0, 0, 0, 0]), -le::ENOENT);
    }

    #[test]
    fn getdents64_lists_a_directory_in_one_or_more_calls() {
        let r = rt();
        let dir = c("/fat");
        let fd = call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&dir), lx::oflag::o_directory(lx::Arch::native().unwrap()), 0, 0, 0]);
        assert!(fd >= 3);
        let mut buf = [0u8; 512];
        let n = call(&r, nr::GETDENTS64, [fd as u64, buf.as_mut_ptr() as u64, 512, 0, 0, 0]);
        assert!(n > 0);
        let mut names = Vec::new();
        let mut off = 0usize;
        while off < n as usize {
            let reclen = u16::from_le_bytes([buf[off + 16], buf[off + 17]]) as usize;
            let end = buf[off + 19..].iter().position(|&b| b == 0).unwrap();
            names.push(String::from_utf8(buf[off + 19..off + 19 + end].to_vec()).unwrap());
            off += reclen;
        }
        assert_eq!(names, ["HELLO.ELF", "OTHER.TXT"]);
        assert_eq!(call(&r, nr::GETDENTS64, [fd as u64, buf.as_mut_ptr() as u64, 512, 0, 0, 0]), 0);
        // A file is not a directory.
        let file = c("/fat/HELLO.ELF");
        let ffd = call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&file), 0, 0, 0, 0]);
        assert_eq!(call(&r, nr::GETDENTS64, [ffd as u64, buf.as_mut_ptr() as u64, 512, 0, 0, 0]), -le::ENOTDIR);
    }

    /// Canary (by hand): the failed entry taken as the end: the second call answers 0.
    #[test]
    fn getdents64_answers_a_read_error() {
        let r = rt();
        let dir = c("/fat");
        let fd = call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&dir), lx::oflag::o_directory(lx::Arch::native().unwrap()), 0, 0, 0]);
        assert!(fd >= 3);
        r.native().0.borrow_mut().unreadable_from = Some(1);
        let mut buf = [0u8; 512];
        let list = |buf: &mut [u8; 512]| call(&r, nr::GETDENTS64, [fd as u64, buf.as_mut_ptr() as u64, 512, 0, 0, 0]);
        assert!(list(&mut buf) > 0, "the entry before it");
        assert_eq!(list(&mut buf), -le::EIO, "never the end of the directory");
        assert_eq!(list(&mut buf), -le::EIO);
    }

    #[test]
    fn refused_pipe_answers_as_documented() {
        use azos_abi::error::Status as S;
        let r = rt();
        let mut fds = [0u32; 2];
        for (status, want) in [(S::Quota, le::ENOMEM), (S::NoMemory, le::ENOMEM), (S::TableFull, le::EMFILE)] {
            r.native().0.borrow_mut().pipe_refused = -(status as i64);
            assert_eq!(call(&r, nr::PIPE2, [fds.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), -want, "{status:?}");
        }
    }

    #[test]
    fn a_pipe_moves_bytes_and_dup3_aliases_one_handle() {
        let r = rt();
        let mut fds = [0u32; 2];
        assert_eq!(call(&r, nr::PIPE2, [fds.as_mut_ptr() as u64, lx::oflag::O_CLOEXEC, 0, 0, 0, 0]), 0);
        let (rd, wr) = (fds[0] as u64, fds[1] as u64);
        assert_eq!(call(&r, nr::DUP3, [wr, 9, 0, 0, 0, 0]), 9);
        // Closing the original write end leaves the alias, and the handle.
        assert_eq!(call(&r, nr::CLOSE, [wr, 0, 0, 0, 0, 0]), 0);
        assert!(r.native().0.borrow().closed.is_empty());
        assert_eq!(call(&r, nr::WRITE, [9, p(b"pipe-bytes"), 10, 0, 0, 0]), 10);
        let mut buf = [0u8; 16];
        assert_eq!(call(&r, nr::READ, [rd, buf.as_mut_ptr() as u64, 16, 0, 0, 0]), 10);
        assert_eq!(&buf[..10], b"pipe-bytes");
        // The last alias closes the native handle.
        assert_eq!(call(&r, nr::CLOSE, [9, 0, 0, 0, 0, 0]), 0);
        assert_eq!(r.native().0.borrow().closed.len(), 1);
        // fcntl: the descriptor flags are per descriptor.
        assert_eq!(call(&r, nr::FCNTL, [rd, lx::fcntl::F_GETFD, 0, 0, 0, 0]), 1);
        assert_eq!(call(&r, nr::FCNTL, [rd, lx::fcntl::F_SETFD, 0, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::FCNTL, [rd, lx::fcntl::F_GETFD, 0, 0, 0, 0]), 0);
        // dup picks the lowest free descriptor; F_DUPFD at or above its argument.
        assert_eq!(call(&r, nr::DUP, [rd, 0, 0, 0, 0, 0]), 4);
        assert_eq!(call(&r, nr::FCNTL, [rd, lx::fcntl::F_DUPFD, 10, 0, 0, 0]), 10);
    }

    /// A write to a pipe with no reader left (`-EPIPE` from the native pipe):
    /// the SIGPIPE default ends the writer with 128 + 13, as the kernel's own
    /// personality did; ignored or blocked, the call only fails.
    #[test]
    fn a_write_to_a_broken_pipe_raises_sigpipe_by_default() {
        let r = rt();
        let mut fds = [0u32; 2];
        assert_eq!(call(&r, nr::PIPE2, [fds.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0);
        r.native().0.borrow_mut().broken_pipes = true;
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            call(&r, nr::WRITE, [fds[1] as u64, p(b"x"), 1, 0, 0, 0])
        }));
        assert!(res.is_err(), "the default action ended the process");
        assert_eq!(r.native().0.borrow().exited, Some(128 + 13));
    }

    #[test]
    fn sigpipe_ignored_or_blocked_leaves_epipe() {
        let r = rt();
        let mut fds = [0u32; 2];
        assert_eq!(call(&r, nr::PIPE2, [fds.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0);
        r.native().0.borrow_mut().broken_pipes = true;
        // SIG_IGN.
        let act = [1u64, 0, 0, 0];
        assert_eq!(call(&r, nr::RT_SIGACTION, [13, act.as_ptr() as u64, 0, 8, 0, 0]), 0);
        assert_eq!(call(&r, nr::WRITE, [fds[1] as u64, p(b"x"), 1, 0, 0, 0]), -le::EPIPE);
        assert_eq!(r.native().0.borrow().exited, None);
        // Back to the default, but blocked.
        let dfl = [0u64, 0, 0, 0];
        assert_eq!(call(&r, nr::RT_SIGACTION, [13, dfl.as_ptr() as u64, 0, 8, 0, 0]), 0);
        let set = 1u64 << 12;
        assert_eq!(call(&r, nr::RT_SIGPROCMASK, [0, &set as *const u64 as u64, 0, 8, 0, 0]), 0);
        assert_eq!(call(&r, nr::WRITE, [fds[1] as u64, p(b"x"), 1, 0, 0, 0]), -le::EPIPE);
        assert_eq!(r.native().0.borrow().exited, None);
    }

    /// The pipe keeps no mode: `O_NONBLOCK` is the descriptor's, and each
    /// read and write of a pipe end says whether it waits.
    ///
    /// **Canary.** `canary-pipe-always-waits` (linux_rt): every pipe call
    /// waits, and the reads after `F_SETFL` still ask to.
    #[test]
    fn setfl_on_a_pipe_end_makes_its_calls_not_wait() {
        let r = rt();
        let mut fds = [0u32; 2];
        assert_eq!(call(&r, nr::PIPE2, [fds.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0);
        let (rd, wr) = (fds[0] as u64, fds[1] as u64);
        let mut b = [0u8; 4];
        assert_eq!(call(&r, nr::READ, [rd, b.as_mut_ptr() as u64, 4, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::FCNTL, [rd, lx::fcntl::F_SETFL, lx::oflag::O_NONBLOCK, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::FCNTL, [rd, lx::fcntl::F_GETFL, 0, 0, 0, 0]) as u64 & lx::oflag::O_NONBLOCK, lx::oflag::O_NONBLOCK);
        assert_eq!(call(&r, nr::READ, [rd, b.as_mut_ptr() as u64, 4, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::WRITE, [wr, p(b"x"), 1, 0, 0, 0]), 1);
        let n = r.native().0.borrow().nonblock.clone();
        assert_eq!(n.iter().map(|c| c.1).collect::<Vec<_>>(), [false, true, false], "the read end's calls after F_SETFL do not wait; the write end's still do");
        assert!(n[0].0 == n[1].0 && n[1].0 != n[2].0, "two calls on the read end, one on the write end");
        // A pipe made non-blocking: both ends' calls.
        let mut nb = [0u32; 2];
        assert_eq!(call(&r, nr::PIPE2, [nb.as_mut_ptr() as u64, lx::oflag::O_NONBLOCK, 0, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::WRITE, [nb[1] as u64, p(b"x"), 1, 0, 0, 0]), 1);
        assert_eq!(r.native().0.borrow().nonblock.last().map(|c| c.1), Some(true));
        // A file is not a pipe: nothing reaches the pipe.
        let file = c("/fat/HELLO.ELF");
        let ffd = call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&file), 0, 0, 0, 0]);
        assert_eq!(call(&r, nr::FCNTL, [ffd as u64, lx::fcntl::F_SETFL, lx::oflag::O_NONBLOCK, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::READ, [ffd as u64, b.as_mut_ptr() as u64, 4, 0, 0, 0]) >= 0, true);
        assert_eq!(r.native().0.borrow().nonblock.len(), 4);
    }

    #[test]
    fn writev_gathers_into_one_write() {
        let r = rt();
        let iov: [(u64, u64); 2] = [(p(b"lx: writev "), 11), (p(b"ok\n"), 3)];
        assert_eq!(call(&r, nr::WRITEV, [1, iov.as_ptr() as u64, 2, 0, 0, 0]), 14);
        assert_eq!(r.native().0.borrow().console, b"lx: writev ok\n");
    }

    #[test]
    fn the_tty_ioctls_answer_on_the_console_only() {
        let r = rt();
        let mut ws = [0u16; 4];
        assert_eq!(call(&r, nr::IOCTL, [1, 0x5413, ws.as_mut_ptr() as u64, 0, 0, 0]), 0);
        assert_eq!((ws[0], ws[1]), (24, 80));
        let path = c("/fat/HELLO.ELF");
        let fd = call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&path), 0, 0, 0, 0]);
        assert_eq!(call(&r, nr::IOCTL, [fd as u64, 0x5413, ws.as_mut_ptr() as u64, 0, 0, 0]), -le::ENOTTY);
    }

    #[test]
    fn signal_state_is_kept_and_sigkill_cannot_be_caught_or_blocked() {
        let r = rt();
        let act = [1u64, 0, 0, 0];
        let mut old = [0u64; 4];
        let size = lx::KSigaction::size(lx::Arch::native().unwrap());
        assert_eq!(call(&r, nr::RT_SIGACTION, [2, act.as_ptr() as u64, 0, 8, 0, 0]), 0);
        assert_eq!(call(&r, nr::RT_SIGACTION, [2, 0, old.as_mut_ptr() as u64, 8, 0, 0]), 0);
        assert_eq!(old[0], 1);
        let _ = size;
        assert_eq!(call(&r, nr::RT_SIGACTION, [9, act.as_ptr() as u64, 0, 8, 0, 0]), -le::EINVAL);
        let set = (1u64 << 16) | (1u64 << 8);
        let mut got = 0u64;
        assert_eq!(call(&r, nr::RT_SIGPROCMASK, [0, &set as *const u64 as u64, 0, 8, 0, 0]), 0);
        assert_eq!(call(&r, nr::RT_SIGPROCMASK, [0, 0, &mut got as *mut u64 as u64, 8, 0, 0]), 0);
        assert_eq!(got, set & !(1u64 << 8));
        assert_eq!(call(&r, nr::RT_SIGPROCMASK, [7, &set as *const u64 as u64, 0, 8, 0, 0]), -le::EINVAL);
    }

    /// Every Linux clock id the personality answers reads its native clock:
    /// CLOCK_TAI and CLOCK_BOOTTIME add the offsets the kernel published to
    /// the monotonic reading, the others do not move. An id nothing serves
    /// (CPU time, unknown) is -EINVAL. **Canary:** serving TAI as MONO fails
    /// the `tai` row; an unknown id answering 0 fails the last two.
    #[test]
    fn clock_ids_read_their_native_clock() {
        let r = rt();
        r.native().0.borrow_mut().offsets =
            azos_abi::time::ClockOffsets { real: 5_000_000_000, tai: 5_000_000_000 + 37_000_000_000, boot: 3_000_000_000, ..azos_abi::time::ClockOffsets::ZERO };
        let read = |id: u64| {
            let mut ts = [0u8; 16];
            let rc = call(&r, nr::CLOCK_GETTIME, [id, ts.as_mut_ptr() as u64, 0, 0, 0, 0]);
            (rc, lx::timespec_ns(&ts))
        };
        let sec = |ns: Option<u64>| ns.unwrap() / 1_000_000_000;
        assert_eq!(sec(read(1).1), 0, "monotonic");
        assert_eq!(sec(read(4).1), 0, "monotonic raw");
        assert_eq!(sec(read(6).1), 0, "monotonic coarse");
        assert_eq!(sec(read(0).1), 5, "realtime");
        assert_eq!(sec(read(5).1), 5, "realtime coarse");
        assert_eq!(sec(read(7).1), 3, "boottime includes the suspended time");
        assert_eq!(sec(read(11).1), 42, "tai is realtime plus the leap offset");
        for id in [2u64, 3, 8, 9, 10, 12, 99] {
            assert_eq!(read(id).0, -le::EINVAL, "clock {id}");
        }
    }

    #[test]
    fn time_and_sleep_use_the_native_clock() {
        let r = rt();
        let mut ts = [0u8; 16];
        assert_eq!(call(&r, nr::CLOCK_GETTIME, [1, ts.as_mut_ptr() as u64, 0, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::CLOCK_GETTIME, [99, ts.as_mut_ptr() as u64, 0, 0, 0, 0]), -le::EINVAL);
        let req = lx::timespec_bytes(20_000_000);
        assert_eq!(call(&r, nr::NANOSLEEP, [req.as_ptr() as u64, 0, 0, 0, 0, 0]), 0);
        let slept = r.native().0.borrow().slept_until.unwrap();
        assert!(slept >= 20_000_000);
    }

    #[test]
    fn memory_calls_pass_through_with_the_linux_rules() {
        let r = rt();
        use lx::mman::*;
        // The break: asked, it is where the first page was mapped; it grows
        // by mapping what is missing next to the run; it never shrinks.
        let base = call(&r, nr::BRK, [0, 0, 0, 0, 0, 0]);
        assert_eq!(base, 0x4000_0000);
        assert_eq!(call(&r, nr::BRK, [base as u64 + 10_000, 0, 0, 0, 0, 0]), base + 10_000);
        assert_eq!(call(&r, nr::BRK, [base as u64 + 100, 0, 0, 0, 0, 0]), base + 10_000);
        assert_eq!(call(&r, nr::BRK, [0, 0, 0, 0, 0, 0]), base + 10_000);
        let ok = call(&r, nr::MMAP, [0, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0]);
        assert!(ok > 0);
        // A mapping of the program's own now sits where the break would grow:
        // the break stays, and the pages the attempt mapped are given back.
        assert_eq!(call(&r, nr::BRK, [base as u64 + 40_000, 0, 0, 0, 0, 0]), base + 10_000);
        assert_eq!(r.native().0.borrow().unmapped.len(), 1);
        assert_eq!(call(&r, nr::MUNMAP, [ok as u64, 16384, 0, 0, 0, 0]), 0);
        // Executable and fixed mappings are refused; file mappings are not answered.
        let x = call(&r, nr::MMAP, [0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0]);
        assert_eq!(x, -le::EACCES);
        let f = call(&r, nr::MMAP, [0, 4096, PROT_READ, MAP_PRIVATE, 3, 0]);
        assert_eq!(f, -le::ENOSYS);
    }

    #[test]
    fn pi_futexes_are_the_native_pi_word_operations() {
        use lx::futex::*;
        let r = rt();
        assert_eq!(call(&r, nr::FUTEX, [0x1000, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::FUTEX, [0x1000, FUTEX_TRYLOCK_PI, 0, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::FUTEX, [0x1000, FUTEX_UNLOCK_PI, 0, 0, 0, 0]), 0);
        // A misaligned word is refused before the kernel is asked.
        assert_eq!(call(&r, nr::FUTEX, [0x1002, FUTEX_LOCK_PI, 0, 0, 0, 0]), -le::EINVAL);
        let m = r.native().0.borrow();
        assert_eq!(m.pi_locks, vec![(0x1000, azos_abi::invoke::WAIT_FOREVER, false), (0x1000, 0, true)]);
        assert_eq!(m.pi_unlocks, vec![0x1000]);
    }

    #[test]
    fn what_has_no_native_primitive_yet_answers_enosys_and_is_reported_once_per_call() {
        let r = rt();
        assert_eq!(call(&r, nr::SET_ROBUST_LIST, [0, 24, 0, 0, 0, 0]), -le::ENOSYS);
        // Requeue has no native primitive yet.
        assert_eq!(call(&r, nr::FUTEX, [0x1000, 3, 1, 1, 0x2000, 0]), -le::ENOSYS);
        let console = String::from_utf8(r.native().0.borrow().console.clone()).unwrap();
        assert_eq!(console.matches("not answered by the personality: -ENOSYS").count(), 2);
        assert!(console.contains("syscall 99 "));
        // With no child to wait for, wait4 says so.
        assert_eq!(call(&r, nr::WAIT4, [u64::MAX, 0, 0, 0, 0, 0]), -le::ECHILD);
    }

    #[test]
    fn lseek_moves_a_file_description_and_refuses_what_cannot_seek() {
        let r = rt();
        let path = c("/fat/HELLO.ELF");
        let fd = call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&path), 0, 0, 0, 0]);
        assert!(fd >= 3);
        let fd = fd as u64;
        assert_eq!(call(&r, nr::LSEEK, [fd, 4, 0, 0, 0, 0]), 4);
        assert_eq!(call(&r, nr::LSEEK, [fd, 2, 1, 0, 0, 0]), 6);
        assert_eq!(call(&r, nr::LSEEK, [fd, (-3i64) as u64, 2, 0, 0, 0]), 16);
        assert_eq!(call(&r, nr::LSEEK, [fd, (-100i64) as u64, 1, 0, 0, 0]), -le::EINVAL);
        assert_eq!(call(&r, nr::LSEEK, [fd, 0, 3, 0, 0, 0]), -le::EINVAL);
        assert_eq!(call(&r, nr::LSEEK, [1, 0, 0, 0, 0, 0]), -le::ESPIPE);
        assert_eq!(call(&r, nr::LSEEK, [9, 0, 0, 0, 0, 0]), -le::EBADF);
    }

    #[test]
    fn mprotect_passes_the_range_on_and_keeps_exec_refused() {
        let r = rt();
        assert_eq!(call(&r, nr::MPROTECT, [0x4000_0000, 8192, 1, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::MPROTECT, [0x4000_0000, 8192, 5, 0, 0, 0]), -le::EACCES);
        // `PROT_EXEC` never reaches the native call, which has no execute bit.
        assert_eq!(r.native().0.borrow().protects, vec![(0x4000_0000, 8192, 1)]);
        // Empty: success when aligned, no native call.
        assert_eq!(call(&r, nr::MPROTECT, [0x4000_0000, 0, 1, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::MPROTECT, [0x4000_0001, 0, 1, 0, 0, 0]), -le::EINVAL);
        assert_eq!(r.native().0.borrow().protects.len(), 1);
    }

    #[test]
    fn futex_wait_and_wake_map_onto_the_native_pair() {
        use lx::futex::*;
        let r = rt();
        let word = [7u32; 1];
        let a = word.as_ptr() as u64;
        r.native().0.borrow_mut().futex_answer = -(azos_abi::error::Status::Again as i64);
        assert_eq!(call(&r, nr::FUTEX, [a, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 7, 0, 0, 0]), -le::EAGAIN);
        r.native().0.borrow_mut().futex_answer = 0;
        let ts = lx::timespec_bytes(2_000_000);
        assert_eq!(call(&r, nr::FUTEX, [a, FUTEX_WAIT, 7, p(&ts), 0, 0]), 0);
        r.native().0.borrow_mut().futex_answer = -(azos_abi::error::Status::TimedOut as i64);
        assert_eq!(call(&r, nr::FUTEX, [a, FUTEX_WAIT, 7, p(&ts), 0, 0]), -le::ETIMEDOUT);
        // An absolute deadline already past never reaches the kernel.
        let past = lx::timespec_bytes(1);
        let n = r.native().0.borrow().futex_waits.len();
        assert_eq!(call(&r, nr::FUTEX, [a, FUTEX_WAIT_BITSET, 7, p(&past), 0, FUTEX_BITSET_MATCH_ANY]), -le::ETIMEDOUT);
        assert_eq!(r.native().0.borrow().futex_waits.len(), n);
        assert_eq!(call(&r, nr::FUTEX, [a, FUTEX_WAKE, 3, 0, 0, 0]), 1);
        assert_eq!(call(&r, nr::FUTEX, [a + 1, FUTEX_WAKE, 3, 0, 0, 0]), -le::EINVAL);
        // A mask other than MATCH_ANY is not answered.
        assert_eq!(call(&r, nr::FUTEX, [a, FUTEX_WAKE_BITSET, 1, 0, 0, 2]), -le::ENOSYS);
        let m = r.native().0.borrow();
        assert_eq!(m.futex_waits[0], (a, 7, azos_abi::invoke::WAIT_FOREVER));
        assert_eq!(m.futex_waits[1], (a, 7, 2_000_000));
        assert_eq!(m.futex_wakes, vec![(a, 3)]);
    }

    #[test]
    fn kill_of_self_ends_ignores_or_blocks_by_the_action_and_mask() {
        let r = rt();
        let pid = 42u64;
        // Ignored by default: SIGCHLD.
        assert_eq!(call(&r, nr::KILL, [pid, 17, 0, 0, 0, 0]), 0);
        assert_eq!(r.native().0.borrow().exited, None);
        // Blocked: pending, reported by sigpending, nothing ends.
        let mut mask = 1u64 << (15 - 1);
        assert_eq!(call(&r, nr::RT_SIGPROCMASK, [0, p(&mask.to_le_bytes()), 0, 8, 0, 0]), 0);
        assert_eq!(call(&r, nr::KILL, [pid, 15, 0, 0, 0, 0]), 0);
        let mut held = [0u8; 8];
        assert_eq!(call(&r, nr::RT_SIGPENDING, [held.as_mut_ptr() as u64, 8, 0, 0, 0, 0]), 0);
        assert_eq!(u64::from_le_bytes(held), mask);
        assert_eq!(r.native().0.borrow().exited, None);
        // Signal 0 only checks; an unknown process is ESRCH.
        assert_eq!(call(&r, nr::KILL, [pid, 0, 0, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::KILL, [999, 0, 0, 0, 0, 0]), -le::ESRCH);
        assert_eq!(call(&r, nr::KILL, [pid, 65, 0, 0, 0, 0]), -le::EINVAL);
        // Unblocking delivers it: the default action ends the process with 128 + signo.
        mask = 0;
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            call(&r, nr::RT_SIGPROCMASK, [2, p(&mask.to_le_bytes()), 0, 8, 0, 0])
        }));
        assert!(ended.is_err());
        assert_eq!(r.native().0.borrow().exited, Some(128 + 15));
    }

    #[test]
    fn kill_of_a_child_is_a_native_alert_and_a_stranger_is_esrch() {
        let r = rt();
        r.native().0.borrow_mut().fork_result = 77;
        r.native().0.borrow_mut().kids.push(77);
        assert_eq!(call(&r, nr::CLONE, [17, 0, 0, 0, 0, 0]), 77);
        assert_eq!(call(&r, nr::KILL, [77, 9, 0, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::KILL, [77, 15, 0, 0, 0, 0]), 0);
        // Discarded by default: only the child's existence is checked.
        assert_eq!(call(&r, nr::KILL, [77, 17, 0, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::KILL, [78, 17, 0, 0, 0, 0]), -le::ESRCH);
        assert_eq!(call(&r, nr::KILL, [78, 9, 0, 0, 0, 0]), -le::ESRCH);
        assert_eq!(r.native().0.borrow().alerts, vec![(77, 2, 1), (77, 1, 1)]);
        // A thread of another process: tgkill wants the same id twice.
        assert_eq!(call(&r, nr::TGKILL, [77, 78, 9, 0, 0, 0]), -le::ESRCH);
    }

    /// **A signal reaches the stop with one valid how and the reason of the
    /// shared table:** `SIGKILL` forces, the others ask, and a signal other
    /// than `SIGTERM`/`SIGKILL` rides in the reason's tag.
    #[test]
    fn kill_signals_reach_the_stop_with_one_how_and_the_tables_reason() {
        use azos_abi::ushell::{StopReason, KILL_FORCE, KILL_REQUEST};
        let r = rt();
        r.native().0.borrow_mut().fork_result = 77;
        r.native().0.borrow_mut().kids.push(77);
        assert_eq!(call(&r, nr::CLONE, [17, 0, 0, 0, 0, 0]), 77);
        let op = StopReason::OPERATOR;
        for (sig, how, reason) in [(1, KILL_REQUEST, op.with_tag(1)), (2, KILL_REQUEST, op.with_tag(2)), (15, KILL_REQUEST, op), (9, KILL_FORCE, op)] {
            assert_eq!(call(&r, nr::KILL, [77, sig, 0, 0, 0, 0]), 0, "kill({sig}) is accepted by the stop");
            assert_eq!(r.native().0.borrow().alerts.last(), Some(&(77, how, reason.word())), "kill({sig})");
        }
    }

    #[test]
    fn kill_signals_reach_the_alert_with_one_valid_how() {
        use azos_abi::ushell::{KILL_FORCE, KILL_REQUEST};
        let r = rt();
        r.native().0.borrow_mut().fork_result = 77;
        r.native().0.borrow_mut().kids.push(77);
        assert_eq!(call(&r, nr::CLONE, [17, 0, 0, 0, 0, 0]), 77);
        for (sig, how) in [(1, KILL_REQUEST), (2, KILL_REQUEST), (3, KILL_REQUEST), (15, KILL_REQUEST), (9, KILL_FORCE)] {
            assert_eq!(call(&r, nr::KILL, [77, sig, 0, 0, 0, 0]), 0, "kill({sig}) must be accepted by the alert");
            assert_eq!(r.native().0.borrow().alerts.last(), Some(&(77, how, lx::stop::reason_of(sig).word())));
        }
    }

    #[test]
    fn a_handler_runs_on_a_frame_and_rt_sigreturn_restores_the_interrupted_registers() {
        if lx::Arch::native().is_none() {
            return;
        }
        use azos_abi::foreign::REG_SP;
        let r = rt();
        let act = lx::KSigaction { handler: 0x5000, flags: 0, restorer: 0, mask: 1 << (10 - 1) };
        let b = act.to_bytes(lx::Arch::native().unwrap());
        assert_eq!(call(&r, nr::RT_SIGACTION, [12, p(&b), 0, 8, 0, 0]), 0);
        let mut stack = vec![0u8; 8192];
        let top = (stack.as_mut_ptr() as u64 + 8192) & !15;
        let mut f = ForeignFrame::ZERO;
        f.gpr[REG_NUMBER] = nr::KILL;
        f.gpr[REG_RESULT] = 42;
        f.gpr[REG_RESULT + 1] = 12;
        f.gpr[REG_SP] = top;
        f.gpr[5] = 0xdead_beef;
        f.pc = 0x4444;
        r.dispatch(&mut f);
        assert_eq!(f.pc, 0x5000);
        // The handler's return address is the runtime's trampoline.
        assert!(f.gpr[1] == 0x7000 || f.gpr[30] == 0x7000);
        assert!(f.gpr[REG_SP] < top && f.gpr[REG_SP] & 15 == 0);
        let frame = f.gpr[REG_SP];
        // The handler runs with its own mask and the signal blocked.
        let mut cur = [0u8; 8];
        assert_eq!(call(&r, nr::RT_SIGPROCMASK, [0, 0, cur.as_mut_ptr() as u64, 8, 0, 0]), 0);
        assert_eq!(u64::from_le_bytes(cur), (1 << 11) | (1 << 9));
        // The handler returns: rt_sigreturn.
        let mut g = ForeignFrame::ZERO;
        g.gpr[REG_NUMBER] = nr::RT_SIGRETURN;
        g.gpr[REG_SP] = frame;
        r.dispatch(&mut g);
        assert_eq!(g.pc, 0x4444);
        assert_eq!(g.gpr[5], 0xdead_beef);
        assert_eq!(g.gpr[REG_SP], top);
        assert_eq!(g.gpr[REG_RESULT], 0, "kill returned 0 in the interrupted context");
        assert_eq!(call(&r, nr::RT_SIGPROCMASK, [0, 0, cur.as_mut_ptr() as u64, 8, 0, 0]), 0);
        assert_eq!(u64::from_le_bytes(cur), 0);
    }

    #[test]
    fn fork_gives_the_parent_a_child_it_can_wait_for() {
        let r = rt();
        r.native().0.borrow_mut().fork_result = 77;
        // fork: exit signal SIGCHLD in the low byte.
        assert_eq!(call(&r, nr::CLONE, [17, 0, 0, 0, 0, 0]), 77);
        let mut st = -1i32;
        // Still running: WNOHANG says 0, a pid that is not ours says ECHILD.
        assert_eq!(call(&r, nr::WAIT4, [77, &mut st as *mut i32 as u64, 1, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::WAIT4, [78, &mut st as *mut i32 as u64, 1, 0, 0, 0]), -le::ECHILD);
        // It exits 5: wait4(-1) reaps it with the Linux status for an exit.
        r.native().0.borrow_mut().ended.insert(77, 5);
        assert_eq!(call(&r, nr::WAIT4, [u64::MAX, &mut st as *mut i32 as u64, 0, 0, 0, 0]), 77);
        assert_eq!(st, 5 << 8);
        // And it is gone: nothing left to wait for.
        assert_eq!(call(&r, nr::WAIT4, [u64::MAX, &mut st as *mut i32 as u64, 0, 0, 0, 0]), -le::ECHILD);
    }

    /// Fills the children table: one fork per slot, ids 100 and up.
    fn fork_children(r: &Runtime<Mock>) -> u32 {
        let n = azos_linux_rt::CHILDREN as u32;
        for i in 0..n {
            r.native().0.borrow_mut().fork_result = i64::from(100 + i);
            assert_eq!(call(r, nr::CLONE, [17, 0, 0, 0, 0, 0]), i64::from(100 + i));
        }
        n
    }

    /// **Canary** `canary-fork-unbounded`: fork takes no slot first, so the
    /// one past the table succeeds, red.
    #[test]
    fn fork_when_full_is_eagain() {
        let r = rt();
        let n = fork_children(&r);
        r.native().0.borrow_mut().fork_result = 900;
        assert_eq!(call(&r, nr::CLONE, [17, 0, 0, 0, 0, 0]), -le::EAGAIN);
        assert!(!r.native().0.borrow().kids.contains(&900), "no child was left behind");
        // One child reaped, one slot free: the next fork is served.
        r.native().0.borrow_mut().ended.insert(100, 0);
        let mut st = -1i32;
        assert_eq!(call(&r, nr::WAIT4, [100, &mut st as *mut i32 as u64, 0, 0, 0, 0]), 100);
        r.native().0.borrow_mut().fork_result = i64::from(100 + n);
        assert_eq!(call(&r, nr::CLONE, [17, 0, 0, 0, 0, 0]), i64::from(100 + n));
    }

    #[test]
    fn table_children_are_waited_on() {
        let r = rt();
        let n = fork_children(&r);
        let mut st = -1i32;
        for i in (0..n).rev() {
            r.native().0.borrow_mut().ended.insert(100 + i, i as i32);
            assert_eq!(call(&r, nr::WAIT4, [u64::from(100 + i), &mut st as *mut i32 as u64, 0, 0, 0, 0]), i64::from(100 + i));
            assert_eq!(st, (i as i32) << 8);
        }
        assert_eq!(call(&r, nr::WAIT4, [u64::MAX, 0, 1, 0, 0, 0]), -le::ECHILD);
    }

    #[test]
    fn failed_fork_keeps_no_slot() {
        let r = rt();
        r.native().0.borrow_mut().fork_result = -1;
        for _ in 0..=azos_linux_rt::CHILDREN {
            assert_eq!(call(&r, nr::CLONE, [17, 0, 0, 0, 0, 0]), -le::EAGAIN);
        }
        fork_children(&r);
    }

    #[test]
    fn a_vfork_with_no_new_stack_is_a_fork_and_one_with_a_stack_is_not_answered() {
        use lx::clone::*;
        let r = rt();
        r.native().0.borrow_mut().fork_result = 9;
        assert_eq!(call(&r, nr::CLONE, [CLONE_VM | CLONE_VFORK | 17, 0, 0, 0, 0, 0]), 9);
        assert_eq!(call(&r, nr::CLONE, [CLONE_VM | CLONE_VFORK | 17, 0x1000, 0, 0, 0, 0]), -le::ENOSYS);
    }

    #[test]
    fn the_forked_child_has_its_own_id_its_parents_as_ppid_and_no_children() {
        let r = rt();
        assert_eq!(call(&r, nr::GETPPID, [0; 6]), 1, "a process with no parent");
        r.native().0.borrow_mut().parent = 7;
        assert_eq!(call(&r, nr::GETPPID, [0; 6]), 7, "the shell that started it");
        r.native().0.borrow_mut().fork_result = 0;
        r.native().0.borrow_mut().child_pid_after_fork = 43;
        // A child of its own, forked earlier in the parent, is not the new child's.
        assert_eq!(call(&r, nr::CLONE, [17, 0, 0, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::GETPID, [0; 6]), 43);
        assert_eq!(call(&r, nr::GETPPID, [0; 6]), 42);
        assert_eq!(call(&r, nr::WAIT4, [u64::MAX, 0, 1, 0, 0, 0]), -le::ECHILD);
    }

    #[test]
    fn a_descriptor_survives_the_fork_the_native_fork_keeps_the_handle() {
        let r = rt();
        let path = c("/fat/HELLO.ELF");
        let fd = call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&path), 0, 0, 0, 0]);
        r.native().0.borrow_mut().fork_result = 0;
        r.native().0.borrow_mut().child_pid_after_fork = 50;
        assert_eq!(call(&r, nr::CLONE, [17, 0, 0, 0, 0, 0]), 0);
        // The same descriptor, the same handle: the child reads where it is.
        let mut buf = [0u8; 4];
        assert_eq!(call(&r, nr::READ, [fd as u64, buf.as_mut_ptr() as u64, 4, 0, 0, 0]), 4);
        assert_eq!(&buf, b"\x7fELF");
    }

    /// What musl's `pthread_create` passes: the thread shape, `CLONE_SYSVSEM`,
    /// `CLONE_SETTLS`, `CLONE_PARENT_SETTID`, `CLONE_CHILD_CLEARTID`, `CLONE_DETACHED`.
    const MUSL_THREAD: u64 = 0x7d0f00;

    fn caught(r: &Runtime<Mock>, f: impl FnOnce() -> i64) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        let _ = r;
    }

    /// A thread `clone` made is the personality's number (the process id plus
    /// one plus its slot), never the native handle the create answered.
    #[test]
    fn clone_as_a_thread_is_a_native_thread_with_the_creators_frame() {
        let r = rt();
        r.native().0.borrow_mut().next_thread = 9;
        let (mut ptid, mut ctid) = (0u32, 0u32);
        let (pp, cp) = (&mut ptid as *mut u32 as u64, &mut ctid as *mut u32 as u64);
        // asm-generic order: flags, newsp, ptid, tls, ctid.
        assert_eq!(call(&r, nr::CLONE, [MUSL_THREAD, 0x8000, pp, 0x5555, cp, 0]), 43);
        {
            let m = r.native().0.borrow();
            assert_eq!(m.threads.len(), 1);
            let t = m.threads[0];
            assert_eq!((t.0, t.1, t.2, t.3), (0x8000, cp, 0x5555, [pp, 0]), "stack, clear-tid word, tls, ids stored");
            assert_eq!((t.4, t.5), (0, 0x8000), "the thread resumes with result 0 on its stack");
            assert_eq!(t.6, 43, "the id the thread stores at ptid is the one clone answers");
        }
        // Without CLONE_SETTLS it keeps the creator's thread pointer.
        let plain = MUSL_THREAD & !0x80000;
        assert_eq!(call(&r, nr::CLONE, [plain, 0x9000, 0, 0, 0, 0]), 44);
        assert_eq!(r.native().0.borrow().threads[1].2, 0x7777);
        // A misaligned stack is refused; the shape without a stack is not a thread.
        assert_eq!(call(&r, nr::CLONE, [MUSL_THREAD, 0x8008, 0, 0, 0, 0]), -le::EINVAL);
        assert_eq!(call(&r, nr::CLONE, [MUSL_THREAD, 0, 0, 0, 0, 0]), -le::ENOSYS);
        // A thread past the native limit is EAGAIN and is not counted.
        r.native().0.borrow_mut().next_thread = 0;
        assert_eq!(call(&r, nr::CLONE, [MUSL_THREAD, 0xa000, 0, 0, 0, 0]), -le::EAGAIN);
    }

    /// `gettid` is the thread the call was made on, by its stack; a thread's
    /// `exit` frees its id and closes its native handle.
    #[test]
    fn a_threaded_process_exits_by_thread_until_the_last_and_exit_group_ends_all() {
        const ON_THREAD: u64 = 0x8000 - 0x100;
        const ON_FIRST: u64 = FIRST_TOP - 0x100;
        let r = rt();
        r.native().0.borrow_mut().next_thread = 9;
        assert_eq!(call_on(&r, ON_FIRST, nr::CLONE, [MUSL_THREAD, 0x8000, 0, 0, 0, 0]), 43);
        // gettid names the calling thread; getpid stays the process's.
        assert_eq!((call_on(&r, ON_THREAD, nr::GETPID, [0; 6]), call_on(&r, ON_THREAD, nr::GETTID, [0; 6])), (42, 43));
        assert_eq!(call_on(&r, ON_FIRST, nr::GETTID, [0; 6]), 42, "the first thread is the process");
        // tgkill of a sibling thread is the process's own signal; of a stranger, ESRCH.
        assert_eq!(call(&r, nr::TGKILL, [42, 43, 0, 0, 0, 0]), 0);
        assert_eq!(call(&r, nr::TGKILL, [42, 99, 0, 0, 0, 0]), -le::ESRCH);
        // The thread's `exit` ends the thread only, and lets its handle go.
        caught(&r, || call_on(&r, ON_THREAD, nr::EXIT, [3, 0, 0, 0, 0, 0]));
        assert_eq!(r.native().0.borrow().thread_exited, Some(3));
        assert_eq!(r.native().0.borrow().exited, None);
        assert_eq!(r.native().0.borrow().closed, vec![handle(ty::THREAD, 9)], "its handle");
        assert_eq!(call(&r, nr::TGKILL, [42, 43, 0, 0, 0, 0]), -le::ESRCH, "an ended thread is gone");
        // The last thread's `exit` ends the process.
        caught(&r, || call_on(&r, ON_FIRST, nr::EXIT, [4, 0, 0, 0, 0, 0]));
        assert_eq!(r.native().0.borrow().exited, Some(4));
        // `exit_group` ends the process whatever runs.
        let r = rt();
        r.native().0.borrow_mut().next_thread = 9;
        call(&r, nr::CLONE, [MUSL_THREAD, 0x8000, 0, 0, 0, 0]);
        caught(&r, || call(&r, nr::EXIT_GROUP, [5, 0, 0, 0, 0, 0]));
        assert_eq!((r.native().0.borrow().exited, r.native().0.borrow().thread_exited), (Some(5), None));
    }

    /// The kernel reads and writes a PI word's owner by the names threads
    /// gave themselves: the runtime names the first thread by the process id
    /// at its start (and a fork's child at its own), and a thread `clone`
    /// made by its id before the program runs on it. Each name is the id
    /// `gettid` answers on that thread, which the program writes into its PI
    /// words, so the kernel boosts the thread the word names.
    ///
    /// **Canary.** `azos_linux_rt/canary-pi-unnamed`: every thread is named 0.
    #[test]
    fn every_thread_is_named_for_pi_words_by_its_gettid() {
        const ON_THREAD: u64 = 0x8000 - 0x100;
        let r = rt();
        assert_eq!(r.native().0.borrow().pi_names, vec![42], "the first thread, at the start");
        r.native().0.borrow_mut().next_thread = 9;
        let tid = call(&r, nr::CLONE, [MUSL_THREAD, 0x8000, 0, 0, 0, 0]);
        assert_eq!(tid, 43);
        let given = r.native().0.borrow().threads[0].6;
        assert_eq!(i64::from(given), tid, "the thread starts knowing its id");
        r.thread_started(given);
        assert_eq!(r.native().0.borrow().pi_names, vec![42, 43]);
        assert_eq!(call_on(&r, ON_THREAD, nr::GETTID, [0; 6]), 43, "the name is the thread's gettid");
        // The PI calls are the foreign-name ones (the native side's choice).
        assert_eq!(call(&r, nr::FUTEX, [0x1000, lx::futex::FUTEX_LOCK_PI, 0, 0, 0, 0]), 0);
        assert_eq!(r.native().0.borrow().pi_locks, vec![(0x1000, azos_abi::invoke::WAIT_FOREVER, false)]);
    }

    #[test]
    fn set_tid_address_names_the_clear_word_natively() {
        let r = rt();
        assert_eq!(call(&r, nr::SET_TID_ADDRESS, [0x6000, 0, 0, 0, 0, 0]), 42);
        assert_eq!(r.native().0.borrow().clear_tid, 0x6000);
    }

    /// A `char *const *` the runtime reads as the program's own memory.
    fn strv(items: &[&[u8]]) -> (Vec<Vec<u8>>, Vec<u64>) {
        let owned: Vec<Vec<u8>> = items.iter().map(|i| c(std::str::from_utf8(i).unwrap())).collect();
        let mut ptrs: Vec<u64> = owned.iter().map(|o| o.as_ptr() as u64).collect();
        ptrs.push(0);
        (owned, ptrs)
    }

    #[test]
    fn exec_moves_accept_the_last_role_and_refuse_one_more() {
        use azos_abi::{error::Status, ushell::Move};
        let mut moves = azos_linux_rt::ExecMoves::new();
        for fd in 0..azos_linux_rt::EXEC_MOVES {
            let role = lx::startup::role_of(fd).unwrap();
            moves.push(Move::handle(role, 1)).unwrap();
        }
        assert_eq!(moves.push(Move::console()), Err(Status::TableFull));
        assert_eq!(moves.as_slice().len(), azos_linux_rt::EXEC_MOVES);
    }

    #[test]
    fn execve_starts_the_image_with_its_strings_and_descriptors_and_exits_with_its_code() {
        let r = rt();
        r.native().0.borrow_mut().spawn_code = 7;
        let (_a, argv) = strv(&[b"lxhello", b"exec-child"]);
        let (_e, envp) = strv(&[b"A=1"]);
        let path = c("/proc/self/exe");
        // fd 3 is close-on-exec: it does not reach the image.
        let fd = call(&r, nr::OPENAT, [lx::AT_FDCWD as u64, c("/fat/OTHER.TXT").as_ptr() as u64, 0, 0, 0, 0]);
        assert_eq!(fd, 3);
        assert_eq!(call(&r, nr::FCNTL, [3, 2 /* F_SETFD */, 1, 0, 0, 0]), 0);
        caught(&r, || call(&r, nr::EXECVE, [path.as_ptr() as u64, argv.as_ptr() as u64, envp.as_ptr() as u64, 0, 0, 0]));
        let m = r.native().0.borrow();
        assert_eq!(m.exited, Some(7), "the caller exits with the image's code");
        let s = &m.spawned[0];
        assert_eq!(s.0, c("/fat/HELLO.ELF"), "/proc/self/exe is the running image");
        assert_eq!((s.1.as_slice(), s.2), (&b"lxhello exec-child "[..], 2));
        assert_eq!((s.3.as_slice(), s.4), (&b"A=1 "[..], 1));
        assert_eq!(s.5, c("/"));
        assert_eq!(&s.6[..4], &[ExecFd::Console, ExecFd::Console, ExecFd::Console, ExecFd::Closed]);
    }

    #[test]
    fn execve_sleeps_in_one_wait_for_the_image_not_a_poll() {
        let r = rt();
        {
            let mut m = r.native().0.borrow_mut();
            m.late_after = 12;
            m.spawn_code = 2;
        }
        let (_a, argv) = strv(&[b"x"]);
        let p = c("/fat/HELLO.ELF");
        caught(&r, || call(&r, nr::EXECVE, [p.as_ptr() as u64, argv.as_ptr() as u64, 0, 0, 0, 0]));
        let m = r.native().0.borrow();
        assert_eq!(m.exited, Some(2));
        assert_eq!(m.blocks, 1, "one sleeping wait, woken by the image's end");
        assert!(m.sleeps.is_empty(), "no polling sleep");
    }

    #[test]
    fn execve_errors_leave_the_process_running() {
        let r = rt();
        let (_a, argv) = strv(&[b"x"]);
        let p = c("/fat/NOPE");
        r.native().0.borrow_mut().spawn_answer = -(azos_abi::error::Status::Denied as i64);
        assert_eq!(call(&r, nr::EXECVE, [p.as_ptr() as u64, argv.as_ptr() as u64, 0, 0, 0, 0]), -le::EACCES);
        r.native().0.borrow_mut().spawn_answer = -(azos_abi::error::Status::Quota as i64);
        assert_eq!(call(&r, nr::EXECVE, [p.as_ptr() as u64, argv.as_ptr() as u64, 0, 0, 0, 0]), -le::ENOMEM, "the image is there");
        r.native().0.borrow_mut().spawn_answer = -1;
        assert_eq!(call(&r, nr::EXECVE, [p.as_ptr() as u64, argv.as_ptr() as u64, 0, 0, 0, 0]), -le::ENOENT);
        // More string bytes than the request carries.
        let one = vec![b'a'; 4000];
        let many: Vec<&[u8]> = vec![&one[..]; azos_linux_rt::EXEC_STRINGS / one.len() + 1];
        let (_m, big) = strv(&many);
        assert_eq!(call(&r, nr::EXECVE, [p.as_ptr() as u64, big.as_ptr() as u64, 0, 0, 0, 0]), -7);
        assert_eq!(call(&r, nr::EXECVE, [0, 0, 0, 0, 0, 0]), -le::EFAULT);
        assert_eq!(r.native().0.borrow().exited, None);
    }

    #[test]
    fn exit_ends_the_process_with_the_low_byte() {
        let r = rt();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            call(&r, nr::EXIT_GROUP, [0x1ff, 0, 0, 0, 0, 0])
        }));
        assert!(res.is_err());
        assert_eq!(r.native().0.borrow().exited, Some(0xff));
    }

    #[test]
    fn the_runtime_lists_its_own_native_calls() {
        use azos_abi::syscall_nr::*;
        for n in [SYS_FOREIGN_ENTRY, SYS_FOREIGN_RESUME, SYS_FOREIGN_FORK, SYS_GETPID, SYS_INVOKE, SYS_CAP_INFO] {
            assert!(azos_linux_rt::RUNTIME_NATIVE.contains(&(n as u16)), "{n}");
        }
    }

    /// The runtime image is linked where the kernel maps it: lxrt's build
    /// script hands the linker `azos_abi::foreign::RUNTIME_BASE` itself as the
    /// image base, on every ISA that hosts the personality (no linker script
    /// carries a copy of it). A drift would load the image nowhere and fail
    /// every Linux spawn.
    #[test]
    fn the_runtime_is_linked_where_the_kernel_maps_it() {
        use azos_abi::foreign::{RUNTIME_BASE, RUNTIME_LIMIT};
        let build = include_str!("../../../../userspace/services/lxrt/build.rs");
        assert!(
            build.contains(r#"--image-base={:#x}", azos_abi::foreign::RUNTIME_BASE"#),
            "lxrt/build.rs does not link the runtime at azos_abi::foreign::RUNTIME_BASE"
        );
        assert!(RUNTIME_LIMIT > RUNTIME_BASE);
        assert_eq!(RUNTIME_BASE % 4096, 0);
    }

    // ── x86_64: the runtime's x86-64 face (`Runtime::dispatch_x86_64`) ──────
    //
    // Canaries (by hand, each reverted): `REG_ARGS[3]` = 1 (rcx
    // for r10): the run dies on a wild pointer (a fourth argument read as
    // 0xdead0001 by the openat row);
    // `stat_from_generic` unshuffled: the stat rows red; the `Post::DupSame`
    // answer dropped: the dup2 row red; the `Sigaction` arm calling the
    // riscv64 layout: the restorer row red. Does not discriminate: which
    // descriptor number a pipe gets (the model hands out the lowest free).

    /// One x86-64 call as a program's `syscall` makes it: the number in rax,
    /// the arguments in rdi rsi rdx r10 r8 r9 (`ForeignFrame` x86_64 order).
    fn xcall(r: &Runtime<Mock>, num: u64, a: [u64; 6]) -> i64 {
        let mut f = ForeignFrame::ZERO;
        f.gpr[0] = num;
        for (i, v) in a.iter().enumerate() {
            f.gpr[[7, 6, 2, 10, 8, 9][i]] = *v;
        }
        // The registers `syscall` clobbers and the unused ones carry noise a
        // wrong register choice would read.
        f.gpr[1] = 0xdead_0001;
        f.gpr[11] = 0xdead_0002;
        r.dispatch_x86_64(&mut f);
        assert_eq!(f.gpr[1], 0xdead_0001, "only rax is written");
        f.gpr[0] as i64
    }

    use lx::x86_64::nr as xnr;

    #[test]
    fn x86_open_fstat_read_close_with_the_x86_struct_stat() {
        let r = rt();
        let path = c("/fat/HELLO.ELF");
        // open(path, O_RDONLY, 0): the older call, no dirfd.
        let fd = xcall(&r, xnr::OPEN, [p(&path), 0, 0, 0, 0, 0]);
        assert_eq!(fd, 3);
        let mut buf = [0u8; 4];
        assert_eq!(xcall(&r, xnr::READ, [fd as u64, buf.as_mut_ptr() as u64, 4, 0, 0, 0]), 4);
        assert_eq!(&buf, b"\x7fELF");
        let mut st = [0xAAu8; 144];
        assert_eq!(xcall(&r, xnr::FSTAT, [fd as u64, st.as_mut_ptr() as u64, 0, 0, 0, 0]), 0);
        // x86-64 `struct stat`: st_nlink@16 (64 bits), st_mode@24, st_size@48.
        assert_eq!(u64::from_le_bytes(st[16..24].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(st[24..28].try_into().unwrap()) & lx::mode::S_IFMT, lx::mode::S_IFREG);
        assert_eq!(i64::from_le_bytes(st[48..56].try_into().unwrap()), 19);
        assert!(st[120..].iter().all(|&b| b == 0), "the 144 bytes are all written");
        assert_eq!(xcall(&r, xnr::CLOSE, [fd as u64, 0, 0, 0, 0, 0]), 0);
        // stat and lstat by path; a missing one is -ENOENT with the buffer untouched.
        for n in [xnr::STAT, xnr::LSTAT] {
            let mut st = [0xAAu8; 144];
            assert_eq!(xcall(&r, n, [p(&path), st.as_mut_ptr() as u64, 0, 0, 0, 0]), 0);
            assert_eq!(i64::from_le_bytes(st[48..56].try_into().unwrap()), 19, "{n}");
            let none = c("/fat/NONE");
            let mut un = [0xAAu8; 144];
            assert_eq!(xcall(&r, n, [p(&none), un.as_mut_ptr() as u64, 0, 0, 0, 0]), -le::ENOENT);
            assert!(un.iter().all(|&b| b == 0xAA), "a failed stat writes nothing");
        }
        // newfstatat(AT_FDCWD, path, buf, 0): the buffer is the third argument.
        let mut st = [0u8; 144];
        assert_eq!(xcall(&r, xnr::NEWFSTATAT, [lx::AT_FDCWD, p(&path), st.as_mut_ptr() as u64, 0, 0, 0]), 0);
        assert_eq!(i64::from_le_bytes(st[48..56].try_into().unwrap()), 19);
    }

    #[test]
    fn x86_openat_and_mmap_read_their_fourth_and_fifth_arguments_from_r10_and_r8() {
        let r = rt();
        let path = c("/fat/NEWFILE");
        // O_CREAT under a denied prefix: the flags (rdx) and the call both arrive.
        assert_eq!(xcall(&r, xnr::OPENAT, [lx::AT_FDCWD, p(&path), lx::oflag::O_CREAT | 1, 0o644, 0, 0]), -le::EACCES);
        // mmap(0, 4096, PROT_READ|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0):
        // the flags are r10; executable memory is refused, a file mapping is not answered.
        use lx::mman::*;
        let x = xcall(&r, xnr::MMAP, [0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0]);
        assert_eq!(x, -le::EACCES);
        let ok = xcall(&r, xnr::MMAP, [0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0]);
        assert!(ok > 0);
        assert_eq!(xcall(&r, xnr::MUNMAP, [ok as u64, 8192, 0, 0, 0, 0]), 0);
    }

    #[test]
    fn x86_pipe_dup2_and_the_dup2_onto_itself() {
        let r = rt();
        let mut fds = [0i32; 2];
        assert_eq!(xcall(&r, xnr::PIPE, [fds.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0);
        assert!(fds[0] >= 3 && fds[1] >= 3 && fds[0] != fds[1]);
        assert_eq!(xcall(&r, xnr::WRITE, [fds[1] as u64, p(b"ping"), 4, 0, 0, 0]), 4);
        // dup2(read end, 9) then read from 9.
        assert_eq!(xcall(&r, xnr::DUP2, [fds[0] as u64, 9, 0, 0, 0, 0]), 9);
        let mut b = [0u8; 4];
        assert_eq!(xcall(&r, xnr::READ, [9, b.as_mut_ptr() as u64, 4, 0, 0, 0]), 4);
        assert_eq!(&b, b"ping");
        // dup2(fd, fd) is `fd` when open (dup3 would say -EINVAL), -EBADF when not.
        assert_eq!(xcall(&r, xnr::DUP2, [9, 9, 0, 0, 0, 0]), 9);
        assert_eq!(xcall(&r, xnr::DUP2, [12, 12, 0, 0, 0, 0]), -le::EBADF);
        // dup(fd) is the lowest free descriptor.
        let used = [0, 1, 2, fds[0] as i64, fds[1] as i64, 9];
        let lowest = (0..).find(|n| !used.contains(n)).unwrap();
        assert_eq!(xcall(&r, xnr::DUP, [fds[0] as u64, 0, 0, 0, 0, 0]), lowest);
    }

    #[test]
    fn x86_uname_says_x86_64() {
        let r = rt();
        let mut u = [0u8; lx::UTSNAME_SIZE];
        assert_eq!(xcall(&r, xnr::UNAME, [u.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0);
        assert_eq!(&u[..5], b"Linux");
        assert_eq!(&u[4 * 65..4 * 65 + 7], b"x86_64\0");
    }

    #[test]
    fn x86_fork_vfork_and_wait4() {
        let r = rt();
        r.native().0.borrow_mut().fork_result = 77;
        assert_eq!(xcall(&r, xnr::FORK, [0; 6]), 77);
        r.native().0.borrow_mut().fork_result = 78;
        assert_eq!(xcall(&r, xnr::VFORK, [0; 6]), 78);
        let mut st = -1i32;
        r.native().0.borrow_mut().ended.insert(77, 5);
        assert_eq!(xcall(&r, xnr::WAIT4, [77, &mut st as *mut i32 as u64, 0, 0, 0, 0]), 77);
        assert_eq!(st, 5 << 8);
        // x86-64 `clone` arrives as the asm-generic one: tls and ctid swap.
        {
            let r = rt();
            r.native().0.borrow_mut().next_thread = 60;
            let (mut ptid, mut ctid) = (0u32, 0u32);
            let (pp, cp) = (&mut ptid as *mut u32 as u64, &mut ctid as *mut u32 as u64);
            assert_eq!(xcall(&r, xnr::CLONE, [MUSL_THREAD, 0x1000, pp, cp, 0x5555, 0]), 43);
            let m = r.native().0.borrow();
            assert_eq!((m.threads[0].0, m.threads[0].1, m.threads[0].2, m.threads[0].3), (0x1000, cp, 0x5555, [pp, 0]));
        }
    }

    #[test]
    fn x86_rt_sigaction_keeps_the_restorer_in_the_x86_layout() {
        let r = rt();
        // struct sigaction on x86-64: handler@0 flags@8 restorer@16 mask@24.
        let mut act = [0u8; 32];
        act[0..8].copy_from_slice(&0x4000_1000u64.to_le_bytes());
        act[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes()); // SA_RESTORER
        act[16..24].copy_from_slice(&0x4000_2000u64.to_le_bytes());
        act[24..32].copy_from_slice(&0x8u64.to_le_bytes());
        assert_eq!(xcall(&r, xnr::RT_SIGACTION, [2, act.as_ptr() as u64, 0, 8, 0, 0]), 0);
        let mut old = [0u8; 32];
        assert_eq!(xcall(&r, xnr::RT_SIGACTION, [2, 0, old.as_mut_ptr() as u64, 8, 0, 0]), 0);
        assert_eq!(old, act);
        // The wrong set size is refused.
        assert_eq!(xcall(&r, xnr::RT_SIGACTION, [2, 0, old.as_mut_ptr() as u64, 4, 0, 0]), -le::EINVAL);
    }

    #[test]
    fn x86_gaps_use_generic_dispatch() {
        let r = rt();
        let path = c("/fat/HELLO.ELF");
        let fd = call(&r, nr::OPENAT, [lx::AT_FDCWD, p(&path), 0, 0, 0, 0]);
        assert!(fd >= 3);
        for (x86_nr, generic, args, expected) in [
            (8, nr::LSEEK, [fd as u64, 4, 0, 0, 0, 0], 4),
            (10, nr::MPROTECT, [0x4000_0000, 4096, 1, 0, 0, 0], 0),
            (59, nr::EXECVE, [0; 6], -le::EFAULT),
            (62, nr::KILL, [42, 0, 0, 0, 0, 0], 0),
            (200, nr::TKILL, [42, 0, 0, 0, 0, 0], 0),
            (202, nr::FUTEX, [0x1000, lx::futex::FUTEX_WAKE, 1, 0, 0, 0], 1),
            (234, nr::TGKILL, [42, 42, 0, 0, 0, 0], 0),
        ] {
            assert_eq!(call(&r, generic, args), expected, "generic syscall {generic}");
            assert_eq!(xcall(&r, x86_nr, args), -le::ENOSYS, "x86-64 syscall {x86_nr}");
            let model = r.native().0.borrow();
            let console = String::from_utf8_lossy(&model.console);
            assert!(console.contains(&format!("syscall {x86_nr} not answered")), "{console}");
        }
    }

    #[test]
    fn x86_refuses_sigreturn_and_1000() {
        let r = rt();
        assert_eq!(xcall(&r, 15, [0; 6]), -le::ENOSYS);
        assert_eq!(xcall(&r, 1000, [0; 6]), -le::ENOSYS);
        let console = String::from_utf8(r.native().0.borrow().console.clone()).unwrap();
        for n in [15, 1000] {
            assert!(console.contains(&format!("syscall {n} not answered")), "{console}");
        }

        // The generic dispatcher terminates on an invalid frame.
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            call(&r, nr::RT_SIGRETURN, [0; 6])
        }));
        assert!(res.is_err());
        assert_eq!(r.native().0.borrow().exited, Some(128 + 11));
    }

    /// `arch_prctl(ARCH_SET_FS)` resumes the program on a thread started with
    /// the base, the frame already carrying the call's 0; the call does not
    /// come back, and `ARCH_GET_FS` then answers the base.
    ///
    /// **Canary.** Write the result after the resume (or not at all): the
    /// recorded result register is the call number, red.
    #[test]
    fn x86_arch_prctl_set_fs_resumes_on_a_thread_with_the_base() {
        let r = rt();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            xcall(&r, xnr::ARCH_PRCTL, [0x1002, 0x7f00_1000, 0, 0, 0, 0])
        }));
        assert!(res.is_err(), "a set that worked must not return to the trapping thread");
        assert_eq!(r.native().0.borrow().resumed, vec![(0x7f00_1000, 0)]);
        let mut base = 0u64;
        assert_eq!(xcall(&r, xnr::ARCH_PRCTL, [0x1003, &mut base as *mut u64 as u64, 0, 0, 0, 0]), 0);
        assert_eq!(base, 0x7f00_1000);
    }

    /// A set no thread could be made for answers the native error, and the
    /// old base stays; a non-canonical base is `-EPERM` without a create, an
    /// unknown code `-EINVAL`.
    #[test]
    fn x86_arch_prctl_refusals() {
        let r = rt();
        r.native().0.borrow_mut().resume_fails = -(azos_abi::error::Status::Again as i64);
        assert_eq!(xcall(&r, xnr::ARCH_PRCTL, [0x1002, 0x7f00_1000, 0, 0, 0, 0]), -le::EAGAIN);
        let mut base = 1u64;
        assert_eq!(xcall(&r, xnr::ARCH_PRCTL, [0x1003, &mut base as *mut u64 as u64, 0, 0, 0, 0]), 0);
        assert_eq!(base, 0, "a failed set left the base it replaced");
        assert_eq!(xcall(&r, xnr::ARCH_PRCTL, [0x1002, 1 << 47, 0, 0, 0, 0]), -le::EPERM);
        assert_eq!(r.native().0.borrow().resumed.len(), 1, "a refused base made a thread");
        assert_eq!(xcall(&r, xnr::ARCH_PRCTL, [0x1001, 0, 0, 0, 0, 0]), -le::EINVAL);
        assert_eq!(xcall(&r, xnr::ARCH_PRCTL, [0x1003, 0, 0, 0, 0, 0]), -le::EFAULT);
    }

    #[test]
    fn x86_every_translated_call_is_answered_by_the_runtime() {
        // A translated number the runtime's own match does not know would
        // fall to its `unanswered` and print a report: none may, at any argument.
        for n in 0..1024u64 {
            if lx::x86_64::translate(n, [0; 6]).is_none() || n == xnr::EXIT || n == xnr::EXIT_GROUP || n == xnr::PPOLL {
                continue;
            }
            let r = rt();
            let _ = xcall(&r, n, [0; 6]);
            let console = String::from_utf8(r.native().0.borrow().console.clone()).unwrap();
            assert!(!console.contains("not answered"), "x86-64 call {n} reached the runtime's unanswered path: {console}");
        }
    }

    #[test]
    fn x86_identity_and_exit() {
        let r = rt();
        assert_eq!(xcall(&r, xnr::GETPID, [0; 6]), 42);
        assert_eq!(xcall(&r, xnr::GETTID, [0; 6]), 42);
        assert_eq!(xcall(&r, xnr::GETUID, [0; 6]), 0);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| xcall(&r, xnr::EXIT_GROUP, [3, 0, 0, 0, 0, 0])));
        assert!(res.is_err());
        assert_eq!(r.native().0.borrow().exited, Some(3));
    }

    // ── poll / ppoll ────────────────────────────────────────────────────────

    use lx::poll::{POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT};

    /// One `struct pollfd`.
    fn pfd(fd: i32, events: u16) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&fd.to_le_bytes());
        b[4..6].copy_from_slice(&events.to_le_bytes());
        b
    }

    fn revents(b: &[u8; 8]) -> u16 {
        u16::from_le_bytes([b[6], b[7]])
    }

    /// `ppoll(fds, n, timeout)` with a timeout of `ns` nanoseconds.
    fn ppoll(r: &Runtime<Mock>, fds: &mut [[u8; 8]], ns: Option<u64>) -> i64 {
        let ts = ns.map(lx::timespec_bytes);
        let tmo = ts.as_ref().map_or(0, |t| t.as_ptr() as u64);
        call(r, nr::PPOLL, [fds.as_mut_ptr() as u64, fds.len() as u64, tmo, 0, 0, 0])
    }

    /// A pipe in the runtime: its descriptors (read, write) and the model's id.
    fn rt_pipe(r: &Runtime<Mock>) -> (i32, i32, usize) {
        let mut fds = [0i32; 2];
        assert_eq!(call(r, nr::PIPE2, [fds.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0);
        (fds[0], fds[1], r.native().0.borrow().pipes.len() - 1)
    }

    #[test]
    fn poll_an_empty_pipe_with_a_writer_is_not_ready_and_does_not_wait_at_timeout_zero() {
        let r = rt();
        let (rd, _, _) = rt_pipe(&r);
        let mut fds = [pfd(rd, POLLIN)];
        assert_eq!(ppoll(&r, &mut fds, Some(0)), 0);
        assert_eq!(revents(&fds[0]), 0);
        assert!(r.native().0.borrow().sleeps.is_empty(), "a timeout of zero must not sleep");
    }

    #[test]
    fn poll_a_pipe_with_bytes_is_readable() {
        let r = rt();
        let (rd, wr, id) = rt_pipe(&r);
        r.native().0.borrow_mut().pipes[id].extend_from_slice(b"x");
        let mut fds = [pfd(rd, POLLIN), pfd(wr, POLLIN | POLLOUT)];
        assert_eq!(ppoll(&r, &mut fds, Some(0)), 2);
        assert_eq!(revents(&fds[0]), POLLIN);
        assert_eq!(revents(&fds[1]), POLLOUT, "the write end has room, and POLLIN is not its event");
    }

    #[test]
    fn poll_a_pipe_whose_writer_is_gone_reports_hangup_even_if_unasked() {
        let r = rt();
        let (rd, _, id) = rt_pipe(&r);
        r.native().0.borrow_mut().peer_gone.push(id);
        let mut fds = [pfd(rd, 0)];
        assert_eq!(ppoll(&r, &mut fds, Some(0)), 1);
        assert_eq!(revents(&fds[0]), POLLHUP);
        // With bytes left it is readable as well.
        r.native().0.borrow_mut().pipes[id].extend_from_slice(b"x");
        let mut fds = [pfd(rd, POLLIN)];
        assert_eq!(ppoll(&r, &mut fds, Some(0)), 1);
        assert_eq!(revents(&fds[0]), POLLIN | POLLHUP);
    }

    #[test]
    fn poll_a_write_end_with_no_reader_is_an_error() {
        let r = rt();
        let (_, wr, id) = rt_pipe(&r);
        r.native().0.borrow_mut().peer_gone.push(id);
        let mut fds = [pfd(wr, POLLOUT)];
        assert_eq!(ppoll(&r, &mut fds, Some(0)), 1);
        assert_eq!(revents(&fds[0]), POLLERR);
    }

    #[test]
    fn poll_names_a_closed_descriptor_and_skips_a_negative_one() {
        let r = rt();
        let mut fds = [pfd(9, POLLIN), pfd(-1, POLLIN), pfd(0, POLLIN)];
        assert_eq!(ppoll(&r, &mut fds, Some(0)), 2, "the closed descriptor and the console count, the negative one does not");
        assert_eq!(revents(&fds[0]), POLLNVAL);
        assert_eq!(revents(&fds[1]), 0);
        assert_eq!(revents(&fds[2]), POLLIN, "the console reads end of file at once: readable");
        let mut one = [pfd(1, POLLOUT)];
        assert_eq!(ppoll(&r, &mut one, Some(0)), 1);
        assert_eq!(revents(&one[0]), POLLOUT);
    }

    #[test]
    fn poll_waits_for_a_pipe_a_peer_fills_and_for_its_timeout() {
        let r = rt();
        let (rd, _, id) = rt_pipe(&r);
        // Nothing arrives: a timeout of 3 ticks sleeps, then answers 0.
        let mut fds = [pfd(rd, POLLIN)];
        let before = r.native().0.borrow().now;
        assert_eq!(ppoll(&r, &mut fds, Some(3 * azos_linux_rt::POLL_TICK_NS)), 0);
        assert!(!r.native().0.borrow().sleeps.is_empty(), "a timeout that has not passed sleeps");
        assert!(r.native().0.borrow().now > before);
        // Bytes arrive while it sleeps: no timeout, and it answers 1.
        r.native().0.borrow_mut().sleeps.clear();
        r.native().0.borrow_mut().fill_on_sleep = Some((id, b"hi".to_vec()));
        assert_eq!(ppoll(&r, &mut fds, None), 1);
        assert_eq!(revents(&fds[0]), POLLIN);
        assert_eq!(r.native().0.borrow().sleeps.len(), 1);
    }

    #[test]
    fn poll_refuses_too_many_descriptors_and_a_bad_timespec() {
        let r = rt();
        let mut fds = [pfd(0, POLLIN)];
        assert_eq!(call(&r, nr::PPOLL, [fds.as_mut_ptr() as u64, lx::poll::NFDS_MAX + 1, 0, 0, 0, 0]), -le::EINVAL);
        let bad = lx::timespec_bytes(0);
        let mut neg_nsec = bad;
        neg_nsec[8..16].copy_from_slice(&(-1i64).to_le_bytes());
        assert_eq!(call(&r, nr::PPOLL, [fds.as_mut_ptr() as u64, 1, neg_nsec.as_ptr() as u64, 0, 0, 0]), -le::EINVAL);
    }

    #[test]
    fn x86_poll_takes_its_timeout_in_milliseconds() {
        let r = rt();
        let (rd, _, id) = rt_pipe(&r);
        let mut fds = [pfd(rd, POLLIN)];
        let fp = fds.as_mut_ptr() as u64;
        assert_eq!(xcall(&r, xnr::POLL, [fp, 1, 0, 0, 0, 0]), 0);
        assert!(r.native().0.borrow().sleeps.is_empty());
        // 5 ms on an empty pipe: it sleeps, and answers 0 once the time is up.
        assert_eq!(xcall(&r, xnr::POLL, [fp, 1, 5, 0, 0, 0]), 0);
        assert!(!r.native().0.borrow().sleeps.is_empty());
        // The register holds an `int`: -1 in the low 32 bits is "wait without
        // bound" whatever the upper half holds; a ready descriptor answers at once.
        r.native().0.borrow_mut().pipes[id].extend_from_slice(b"x");
        r.native().0.borrow_mut().sleeps.clear();
        assert_eq!(xcall(&r, xnr::POLL, [fp, 1, 0xdead_ffff_ffff, 0, 0, 0]), 1);
        assert_eq!(revents(&fds[0]), POLLIN);
        assert!(r.native().0.borrow().sleeps.is_empty());
        // ppoll is the same call with a timespec.
        let ts = lx::timespec_bytes(0);
        assert_eq!(xcall(&r, xnr::PPOLL, [fp, 1, ts.as_ptr() as u64, 0, 0, 0]), 1);
    }

    /// A thread that finds the state lock held calls the native yield between
    /// attempts (the lock's doc: it yields, it does not spin against a holder
    /// that may be a lower priority). Canary: a lock that spins never calls
    /// `wait`, so the holder is never released and the test fails on its
    /// timeout assertion.
    #[test]
    fn a_contended_state_lock_yields_instead_of_spinning() {
        use azos_linux_rt::Lock;
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
        let lock = Lock::new(0u32);
        let holding = AtomicBool::new(false);
        let release = AtomicBool::new(false);
        let waits = AtomicU32::new(0);
        std::thread::scope(|sc| {
            sc.spawn(|| {
                lock.with(|| {}, |v| {
                    *v += 1;
                    holding.store(true, Ordering::SeqCst);
                    // The holder lets go only once the other thread has yielded.
                    let t0 = std::time::Instant::now();
                    while !release.load(Ordering::SeqCst) && t0.elapsed().as_secs() < 5 {
                        std::thread::yield_now();
                    }
                });
            });
            while !holding.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            lock.with(
                || {
                    waits.fetch_add(1, Ordering::SeqCst);
                    release.store(true, Ordering::SeqCst);
                },
                |v| *v += 1,
            );
        });
        assert!(waits.load(Ordering::SeqCst) >= 1, "the contended thread never yielded");
        assert!(release.load(Ordering::SeqCst), "the holder was never released by a yield");
        assert_eq!(lock.with(|| {}, |v| *v), 2);
    }
}

/// The identity family is the Linux personality's one body
/// (`Runtime::identity`): the kernel instantiates the runtime over the
/// in-kernel native calls, which give it the program's memory and nothing
/// else (`NativeMem`). These run it the same way, over memory only.
#[cfg(test)]
mod identity {
    use azos_linux_abi as lx;
    use azos_linux_abi::errno as le;
    use azos_linux_abi::nr;
    use azos_linux_rt::{NativeIds, NativeMem, Runtime};
    use std::cell::Cell;

    /// The program's memory, and whether it may be written.
    #[derive(Default)]
    struct MemOnly {
        refuse: Cell<bool>,
        yields: Cell<u32>,
        parent: Cell<u32>,
    }

    /// The kernel's parent fact, as the kernel's instance asks it.
    impl NativeIds for MemOnly {
        fn parent_id(&self) -> u32 {
            self.parent.get()
        }
    }

    impl NativeMem for MemOnly {
        fn copy_out(&self, ptr: u64, bytes: &[u8]) -> bool {
            if self.refuse.get() {
                return false;
            }
            // SAFETY: the tests pass their own buffers' addresses.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len()) };
            true
        }
        fn copy_in(&self, ptr: u64, bytes: &mut [u8]) -> bool {
            // SAFETY: as `copy_out`.
            unsafe { core::ptr::copy_nonoverlapping(ptr as *const u8, bytes.as_mut_ptr(), bytes.len()) };
            !self.refuse.get()
        }
        fn yield_now(&self) {
            self.yields.set(self.yields.get() + 1);
        }
    }

    fn rt() -> Runtime<MemOnly> {
        let r = Runtime::new(MemOnly::default());
        r.reset(41, b"/bin/x");
        r
    }

    #[test]
    fn the_mask_is_the_runtime_state() {
        let r = rt();
        assert_eq!(r.identity(nr::UMASK, 0o077), Some(0o022), "a fresh process's mask");
        assert_eq!(r.identity(nr::UMASK, 0o7777), Some(0o077), "the old one comes back; only 0o777 is kept");
        assert_eq!(r.identity(nr::UMASK, 0), Some(0o777));
        r.reset(41, b"/bin/x");
        assert_eq!(r.identity(nr::UMASK, 0), Some(0o022), "a reset process starts over");
        assert_eq!(r.pid(), 41);
    }

    #[test]
    fn a_fork_takes_the_parents_mask() {
        let (parent, child) = (rt(), rt());
        parent.identity(nr::UMASK, 0o027);
        child.fork_from(&parent);
        assert_eq!(child.identity(nr::UMASK, 0), Some(0o027));
        assert_eq!(parent.identity(nr::UMASK, 0), Some(0o027), "the parent keeps its own");
    }

    #[test]
    fn uname_writes_through_the_native_copy() {
        let r = rt();
        let mut buf = [0u8; lx::UTSNAME_SIZE];
        assert_eq!(r.identity(nr::UNAME, buf.as_mut_ptr() as u64), Some(0));
        assert_eq!(&buf[..5], b"Linux");
        assert_eq!(&buf[65..69], b"azos", "the node name");
        assert_eq!(r.identity(nr::UNAME, 0), Some(-le::EFAULT), "a null pointer");
        r.native().refuse.set(true);
        assert_eq!(r.identity(nr::UNAME, buf.as_mut_ptr() as u64), Some(-le::EFAULT), "memory the program may not write");
    }

    #[test]
    fn the_ids_are_zero_and_other_calls_are_not_this_familys() {
        let r = rt();
        for n in [nr::GETUID, nr::GETEUID, nr::GETGID, nr::GETEGID] {
            assert_eq!(r.identity(n, 0), Some(0));
        }
        assert_eq!(r.identity(nr::GETPID, 0), None);
        assert_eq!(r.identity(nr::WRITE, 0), None);
    }

    /// `getppid` is the parent the kernel has now, as Linux answers it: the
    /// starter, the forker or the adopter, and 1 for a process with none.
    /// Canary: `canary-ppid-fixed`.
    #[test]
    fn getppid_is_the_kernels_parent() {
        let r = rt();
        r.native().parent.set(42);
        assert_eq!(r.process_ids(nr::GETPPID), Some(42));
        r.native().parent.set(9);
        assert_eq!(r.process_ids(nr::GETPPID), Some(9), "adopted when its parent ended");
        r.native().parent.set(0);
        assert_eq!(r.process_ids(nr::GETPPID), Some(1), "an orphan's parent is init");
        assert_eq!(r.process_ids(nr::GETPID), None);
    }

    /// The zero-initialised instance serves no process until it is reset.
    #[test]
    fn empty_runtime_requires_reset() {
        let r = Runtime::empty(MemOnly::default());
        assert_eq!(r.pid(), 0);
        r.reset(5, b"/x");
        assert_eq!(r.pid(), 5);
        assert_eq!(r.identity(nr::UMASK, 0), Some(0o022), "the reset gives it the initial mask");
    }
}
