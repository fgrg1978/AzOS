// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One connection at a time. Logins are keys the signed topology lists. The host secret never reaches this program.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

extern crate alloc;

mod auth;
#[expect(dead_code, reason = "The SSH session uses the shared line discipline without the local terminal controls")]
#[path = "../../termd/src/disc.rs"]
mod disc;
#[expect(dead_code, reason = "The SSH session uses the shared editor without the local terminal inspection helpers")]
#[path = "../../termd/src/edit.rs"]
mod edit;
mod kex;
mod packet;
mod policy;
#[expect(dead_code, reason = "The SSH session shares path resolution without the full shell applet interface")]
#[path = "../../sh/src/path.rs"]
mod path;
#[expect(dead_code, reason = "The SSH session shares spawn request encoding without all shell descriptor options")]
#[path = "../../sh/src/req.rs"]
mod req;
mod server;
mod session;
mod wire;

use alloc::format;
use alloc::vec::Vec;
use auth::AuthKey;
use core::sync::atomic::Ordering;
use azos_inspect_lib::{str_in, Inspector, Source};
use azos_libsys as sys;
use azos_libsys::spawn;
use sys::call_error::FsError;
use azos_ualloc::UserAlloc;
use req::{Lend, ReqBuilder};
use server::{Config, Decision, Env, Event, Rule, Server, Verdict};
use session::{Read, Runner, Session};

#[global_allocator]
static ALLOC: UserAlloc = UserAlloc::new();

/// Kernel port for this Domain's memory pressure. 0 means there is none.
static PRESSURE_PORT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static PRESSURE: policy::Pressure = policy::Pressure::new();

/// Next queued pressure level, or `None` when the port is empty. Do not allocate: the allocator calls this with its lock held.
fn next_pressure_level() -> Option<u8> {
    let word = PRESSURE_PORT.load(Ordering::Relaxed);
    if word == 0 {
        return None;
    }
    // SAFETY: a port word `watch_memory` gave up for the task's life. The view never closes it.
    let port = unsafe { sys::CapRef::<sys::targets::Port>::from_raw_unchecked(word) };
    while let Ok(Some(event)) = sys::port::poll(port) {
        if let Some(level) = sys::port::pressure_level(&event) {
            return Some(level);
        }
    }
    None
}

fn memory_short() -> bool {
    PRESSURE.short(next_pressure_level)
}

/// At warning, put quarantined chunks back on their free lists instead of mapping another block. The next connection then asks for those same classes.
/// A build without reclaim refuses the bind. There is then no signal, and the allocator keeps its quarantine.
fn watch_memory() {
    let Ok(port) = sys::port::create() else { return };
    if sys::port::bind(port.as_ref(), sys::port::Source::Pressure, 0).is_err() {
        return;
    }
    PRESSURE_PORT.store(port.into_raw(), Ordering::Relaxed);
    ALLOC.watch_pressure(memory_short);
}

/// Keystore name of the host key. Sixteen bytes is the field's limit.
const HOST_KEY_NAME: &[u8] = b"sshd.host";
const _: () = assert!(HOST_KEY_NAME.len() <= 16);
/// The only directory tree this row is allowed to touch.
const OWN: &[u8] = b"/fat";
const AUTH_LOG: &[u8] = b"/fat/SSHAUTH.LOG\0";
/// Log from before the last rotation.
const AUTH_LOG_OLD: &[u8] = b"/fat/SSHAUTH.OLD\0";
/// Auth log is rotated once it reaches this many bytes.
const LOG_MAX: usize = 32 * 1024;
/// Milliseconds to finish login. An idle client holds the only slot, and a real login is much faster than this.
const LOGIN_GRACE_MS: u64 = 10_000;
/// Window, in ms. Extra connections during a session are written once per window, so a flood cannot wear the flash or push login lines out of the log.
const REFUSAL_WINDOW_MS: u64 = 10_000;
/// Milliseconds a closing connection gets to send what it still has.
const FLUSH_MS: u64 = 2_000;
/// Milliseconds for the client to close the channel after its command ends.
const CLOSE_WAIT_MS: u64 = 10_000;
/// Loop sleep, in ms, while the connection is busy. `IDLE_MS` is the sleep after it has been quiet.
const BUSY_MS: u64 = 1;
const IDLE_MS: u64 = 5;
/// Pause between accept attempts while nobody is connected.
const LISTEN_MS: u64 = 20;
/// Poll period of the wait for the entropy seed.
const SEED_POLL_MS: u64 = 100;

/// `REWRITE` replaces the file. `APPEND` adds to it. Both create the file when it is missing.
const REWRITE: sys::OpenFlags = sys::OpenFlags::WRITE.union(sys::OpenFlags::CREATE).union(sys::OpenFlags::TRUNCATE);
const APPEND: sys::OpenFlags = sys::OpenFlags::WRITE.union(sys::OpenFlags::CREATE).union(sys::OpenFlags::APPEND);

fn put(line: &str) {
    let _ = sys::console_write(sys::STDOUT, line.as_bytes());
}

/// Open `path` under [`OWN`]. The file layer still cannot open a file inside a directory, so each name is a root of the volume.
fn open_path(path: &[u8], flags: sys::OpenFlags) -> Result<sys::Cap<sys::targets::File>, FsError> {
    sys::fs::open_own(sys::name_beneath(OWN, path).ok_or(FsError::Invalid)?, flags)
}

/// Whole file, stopping at `buf.len()`. `Err` when it does not open or a read fails: a prefix is not the file.
fn read_file(path: &[u8], buf: &mut [u8]) -> Result<usize, FsError> {
    let file = open_path(path, sys::OpenFlags::READ)?;
    let mut got = 0;
    while got < buf.len() {
        match sys::fs::read_at(file.as_ref(), got as u64, &mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(_) => return Err(FsError::Refused),
        }
    }
    Ok(got)
}

/// Size of the file, at most `cap`; 0 for none.
fn file_len(path: &[u8], cap: usize) -> usize {
    let Ok(file) = open_path(path, sys::OpenFlags::READ) else { return 0 };
    sys::fs::stat(file.as_ref()).map_or(0, |st| usize::try_from(st.size).map_or(cap, |n| n.min(cap)))
}

/// `Err` unless every byte of `data` was written.
fn write_file(path: &[u8], flags: sys::OpenFlags, data: &[u8]) -> Result<(), ()> {
    let file = open_path(path, flags | sys::OpenFlags::APPEND).map_err(|_| ())?;
    let mut at = 0;
    while at < data.len() {
        match sys::fs::append(file.as_ref(), &data[at..]) {
            Ok(n @ 1..) => at += n,
            _ => return Err(()),
        }
    }
    Ok(())
}

struct Host {
    entropy: azos_abi::cap::HandleWord,
    /// Kernel `keys` endpoint. `host_key` is this host key's handle on it.
    keys: azos_abi::cap::HandleWord,
    host_key: u32,
    trail: policy::Trail,
    refusals: policy::Refusals,
    /// Refused key exchanges. Any peer can raise one before doing work, so the sealed log gets one count per window.
    kex_refusals: policy::Refusals,
    /// Unsigned probes for keys we do not list, counted per window.
    probes: policy::Refusals,
}

struct FatLog;

impl policy::Volume for FatLog {
    fn append(&mut self, rec: &[u8]) -> bool {
        write_file(AUTH_LOG, APPEND, rec).is_ok()
    }

    /// Copy the log to `.OLD` and start empty. `false` leaves the current log where it is.
    fn rotate(&mut self) -> bool {
        // Heap, not the stack: ring 3 only has 16 KiB.
        let mut old = alloc::vec![0u8; LOG_MAX + 1024];
        let n = match read_file(AUTH_LOG, &mut old) {
            Ok(n) => n,
            Err(_) => return false,
        };
        write_file(AUTH_LOG_OLD, REWRITE, &old[..n]).is_ok()
            && write_file(AUTH_LOG, REWRITE, b"").is_ok()
    }
}

impl Host {
    fn fill(&self, out: &mut [u8]) {
        if sys::dev::entropy_read(self.entropy, out).is_err() {
            // Never go on with a key that is not random.
            put("[sshd] the entropy pool stopped answering: exiting\n");
            sys::exit(2);
        }
    }

    fn log(&mut self, line: &[u8]) {
        let mut rec = line.to_vec();
        rec.push(b'\n');
        let _ = sys::console_write(sys::STDOUT, b"[sshd] ");
        let _ = sys::console_write(sys::STDOUT, &rec);
        // Ring 3 cannot write the kernel decision journal.
        // This file is the only copy. `Trail` will not cut it unless the old bytes were saved.
        self.trail.record(&mut FatLog, &rec);
    }
}

impl Host {
    /// Count a refused connection. The window writes one record.
    fn connection_refused(&mut self, now: u64) {
        if let Some(n) = self.refusals.refused(now) {
            self.refusals_record(n);
        }
    }

    /// Write refusal, probe, and kex counts whose windows have elapsed.
    fn refusals_flush(&mut self, now: u64) {
        if let Some(n) = self.refusals.flush_due(now) {
            self.refusals_record(n);
        }
        if let Some(n) = self.probes.flush_due(now) {
            self.probes_record(n);
        }
        if let Some(n) = self.kex_refusals.flush_due(now) {
            let d = Decision {
                rule: server::Rule::Kex,
                verdict: server::Verdict::Refuse,
                subject: format!("{n} key exchange(s)").into_bytes(),
                key: None,
                why: "key exchange refused (counted)",
                report: Some(server::Report { reason: 3, attempt: n, user: Vec::new(), proof: None }).filter(|_| azos_limits::SSHD_SEALED_REFUSALS),
            };
            let _ = self.report(&d);
            self.log(&d.line());
        }
    }

    /// Pass `d` to the kernel when it carries a report. `false` only if the kernel refused.
    fn report(&mut self, d: &Decision) -> bool {
        let Some(r) = &d.report else { return true };
        let kind = match d.rule {
            Rule::Login => sys::dev::keys::report_kind::KEY,
            Rule::Kex => sys::dev::keys::report_kind::KEX,
            Rule::Session => sys::dev::keys::report_kind::REQUEST,
        };
        if let (Some(p), Some(key)) = (&r.proof, d.key) {
            // A refused proof is not the end of it: the report that follows is refused by the kernel and recorded.
            let _ = sys::dev::keys_login_prove(self.keys, &r.user, &key, &p.session_id, &p.signature);
        }
        sys::dev::keys_login_report(self.keys, kind, d.verdict == Verdict::Admit, r.attempt, r.reason, &r.user).is_ok()
    }

    fn probes_record(&mut self, n: u32) {
        self.decision(Decision {
            rule: server::Rule::Login,
            verdict: server::Verdict::Refuse,
            subject: format!("{n} key query(ies)").into_bytes(),
            key: None,
            why: "key is not authorized (unsigned queries, counted)",
            report: None,
        });
    }

    fn refusals_record(&mut self, n: u32) {
        self.decision(Decision {
            rule: server::Rule::Session,
            verdict: server::Verdict::Refuse,
            subject: format!("{n} connection(s)").into_bytes(),
            key: None,
            why: "one connection at a time",
            report: None,
        });
    }
}

impl Env for Host {
    fn random(&mut self, out: &mut [u8]) {
        self.fill(out);
    }

    fn probe_refused(&mut self, _user: &[u8], _key: [u8; 32]) {
        if let Some(n) = self.probes.refused(sys::vdso_uptime_ms()) {
            self.probes_record(n);
        }
    }

    fn kex_cookie(&mut self) -> Option<[u8; 16]> {
        sys::dev::keys_kex_cookie(self.keys).ok()
    }

    fn sign_kex(&mut self, input: &[u8]) -> Option<[u8; 64]> {
        sys::dev::keys_sign_kex(self.keys, self.host_key, input).ok()
    }

    fn sign_host(&mut self, msg: &[u8]) -> Option<[u8; 64]> {
        sys::dev::keys_sign(self.keys, self.host_key, msg).ok()
    }

    fn decision(&mut self, mut d: Decision) {
        // Anyone who can connect can refuse a key exchange, before any work. One record per window, here and in the kernel log. The rest are counted.
        if d.rule == Rule::Kex && d.verdict == Verdict::Refuse {
            match self.kex_refusals.refused(sys::vdso_uptime_ms()) {
                None => return,
                Some(n) => {
                    if let Some(r) = &mut d.report {
                        r.attempt = n;
                    }
                }
            }
        }
        // A decision that carries a report is also the kernel's record, in the sealed log.
        let _ = self.report(&d);
        self.log(&d.line());
    }

    fn admit(&mut self, d: Decision) -> bool {
        let recorded = self.report(&d);
        self.log(&d.line());
        recorded
    }
}

/// Keystore name as two little-endian words. The name field is sixteen bytes.
fn host_key_name() -> [u64; sys::dev::keys::NAME_WORDS] {
    let mut b = [0u8; 16];
    b[..HOST_KEY_NAME.len()].copy_from_slice(HOST_KEY_NAME);
    [u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
     u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]])]
}

/// Handle and public key. Prefer image-bound `sshd.host`: stable for this measurement, different after the image changes.
/// If nothing can be derived (no board key sector, or the loader did not measure us), use a key that lives for this boot only, owner-wide, because an unmeasured image has no image to bind. `None`: no right on the endpoint, or the pool has no seed.
fn open_host_key(ep: azos_abi::cap::HandleWord) -> Option<(u32, [u8; 32])> {
    use sys::dev::KeysCall;
    // Not a `use` of `sys::dev::keys`. The seccomp scanner reads that path as a libsys function named `keys`.
    type Policy = sys::dev::keys::Policy;
    let mut c = sys::dev::KeysClient::new(sys::dev::Ep(ep));
    let derived = Policy {
        purpose: sys::dev::keys::purpose::SIGN,
        envelope: sys::dev::keys::envelope::IMAGE,
        backend: sys::dev::keys::backend::BOOT,
        ..Policy::default()
    };
    let key = match sys::dev::value(c.generate(host_key_name(), derived)) {
        Ok(k) => {
            put("[sshd] host key from the keystore (derived for this image on this board)\n");
            k
        }
        Err(sys::dev::outcome::NOT_READY) => {
            let ephemeral = Policy {
                purpose: sys::dev::keys::purpose::SIGN,
                envelope: sys::dev::keys::envelope::OWNER,
                backend: sys::dev::keys::backend::VOLATILE,
                ..Policy::default()
            };
            let k = sys::dev::value(c.generate([0; 2], ephemeral)).ok()?;
            put("[sshd] the keystore derives this image no key (no board key sector, or this image was not measured): using a host key of this boot only\n");
            k
        }
        Err(rc) => {
            put(&format!("[sshd] the keystore refused the host key (outcome {rc})\n"));
            return None;
        }
    };
    let words = sys::dev::value(c.public(key)).ok()?;
    let mut pk = [0u8; 32];
    for (c, w) in pk.chunks_exact_mut(8).zip(words.iter()) {
        c.copy_from_slice(&w.to_le_bytes());
    }
    Some((key, pk))
}

/// Logins view, mapped on first use. A task maps a region once, so later connections re-read this mapping.
struct ViewCell(core::cell::UnsafeCell<Option<Inspector<'static>>>);
// SAFETY: only the main thread reads the logins.
unsafe impl Sync for ViewCell {}
static LOGINS_VIEW: ViewCell = ViewCell(core::cell::UnsafeCell::new(None));

/// Keys from the signed topology, `inspect.logins` at `logins/<n>/{user, key}`. Read again on every connection.
fn load_keys() -> auth::Parsed {
    let mut out = auth::Parsed::default();
    // SAFETY: the main thread's alone (see `ViewCell`).
    let cell = unsafe { &mut *LOGINS_VIEW.0.get() };
    if cell.is_none() {
        let tree = sys::inspect_map(azos_abi::cap::SHM_INSPECT_LOGINS)
            .map_err(|e| e.word())
            // SAFETY: the mapping lives as long as the task, read-only, and the kernel writes it only with aligned 64-bit stores.
            .and_then(|m| unsafe { Inspector::from_mapped(m, None) }.map_err(|_| -1));
        match tree {
            Ok(t) => *cell = Some(t),
            Err(rc) => {
                put(&format!("[sshd] cannot read the logins view (rc {rc}): no key can log in\n"));
                return out;
            }
        }
    }
    let Some(tree) = cell.as_mut() else { return out };
    let _ = tree.with(Source::Public, |r| {
        out = auth::Parsed::default();
        let Some(dir) = r.lookup("logins")? else { return Ok(()) };
        r.children(dir, &mut |info, _| match (str_in(r, info.id, "user"), str_in(r, info.id, "key")) {
            (Ok(Some(u)), Ok(Some(k))) => out.add(u.as_bytes(), k.as_bytes()),
            _ => out.skipped += 1,
        })
    });
    out
}

struct Spawner {
    /// `keys` endpoint. It arms the one-shot grant that starts a command as the user.
    keys: azos_abi::cap::HandleWord,
    /// Command id. 0 until the first spawn.
    tid: u32,
    /// Domain handle used to stop and to wait. Closed once the command is reaped. 0 if we have none.
    domain: azos_abi::cap::HandleWord,
    /// Ends this task keeps: write side of the command's stdin, read side of its stdout/stderr.
    stdin: Option<sys::pipe::PipeEnd>,
    stdout: Option<sys::pipe::PipeEnd>,
    /// The command's own pipe ends, held open here until it is over.
    /// Dropped at spawn, the pipe has no peer until the command runs: a write is refused and a read looks like EOF.
    held: [Option<sys::pipe::PipeEnd>; 2],
    status: Option<i32>,
}

impl Spawner {
    const fn new(keys: azos_abi::cap::HandleWord) -> Self {
        Self { keys, tid: 0, domain: 0, stdin: None, stdout: None, held: [None; 2], status: None }
    }

    /// Drop the ends the command is finished with. Keep its output end: bytes it wrote before exit are still unread.
    fn release_input(&mut self) {
        if self.domain != 0 {
            let _ = sys::caps::close(self.domain);
            self.domain = 0;
        }
        for t in self.held.iter_mut().chain([&mut self.stdin]) {
            if let Some(t) = t.take() {
                let _ = sys::pipe::close(t);
            }
        }
    }

    fn release(&mut self) {
        self.release_input();
        if let Some(t) = self.stdout.take() {
            let _ = sys::pipe::close(t);
        }
    }

    fn image(name: &[u8], out: &mut [u8; path::PATH_MAX + 1]) -> Result<usize, &'static str> {
        if let Some(img) = path::applet_image(name) {
            if img == path::COREUTIL && !azos_limits::SSHD_COREUTIL_EXEC {
                return Err("not offered over ssh (the server's row does not start COREUTIL.ELF)");
            }
            out[..img.len()].copy_from_slice(img);
            out[img.len()] = 0;
            return Ok(img.len());
        }
        if name.contains(&b'/') {
            return Err("name an image, not a path");
        }
        let mut file = [0u8; 12];
        let n = path::elf_name(name, &mut file).map_err(|e| core::str::from_utf8(e.message()).unwrap_or("bad name"))?;
        let dir = b"/fat/";
        out[..dir.len()].copy_from_slice(dir);
        out[dir.len()..dir.len() + n].copy_from_slice(&file[..n]);
        let len = dir.len() + n;
        out[len] = 0;
        match open_path(&out[..len + 1], sys::OpenFlags::READ) {
            Ok(_image) => Ok(len),
            Err(_) => Err("command not found"),
        }
    }
}

impl Runner for Spawner {
    fn spawn(&mut self, argv: &[Vec<u8>], user: &[u8]) -> Result<(), &'static str> {
        let mut image = [0u8; path::PATH_MAX + 1];
        let il = Self::image(&argv[0], &mut image)?;
        let mut rb = ReqBuilder::new();
        for a in argv {
            if !rb.arg(a) {
                return Err("arguments too long");
            }
        }
        let stdin = sys::pipe::create().map_err(|_| "no pipe available")?;
        let stdout = match sys::pipe::create() {
            Ok(p) => p,
            Err(_) => {
                let _ = sys::pipe::close(stdin[0]);
                let _ = sys::pipe::close(stdin[1]);
                return Err("no pipe available");
            }
        };
        let close_all = || {
            for t in [stdin[0], stdin[1], stdout[0], stdout[1]] {
                let _ = sys::pipe::close(t);
            }
        };
        let (Ok((cap_in, _)), Ok((cap_out, _))) = (sys::pipe::region_of(stdin[0]), sys::pipe::region_of(stdout[1])) else {
            close_all();
            return Err("cannot share the pipes with the command");
        };
        rb.role(sys::Role::In, Lend::Handle(cap_in));
        rb.role(sys::Role::Out, Lend::Handle(cap_out));
        rb.role(sys::Role::Log, Lend::Handle(cap_out));
        // The command's Domain is the user's before it runs. The kernel arms a one-shot grant for the user we let in, and spawn spends it.
        let user_session = azos_limits::SSHD_USER_SESSION;
        let mut flags = sys::SPAWN_F_DIE_WITH_PARENT | sys::SPAWN_F_DOMAIN_CAP;
        if user_session {
            if sys::dev::keys_login_grant(self.keys, user).is_err() {
                close_all();
                return Err("the kernel would not start a session for this user");
            }
            flags |= azos_abi::ushell::SPAWN_F_USER;
        }
        let mut storage = alloc::vec![0; req::REQUEST_CAPACITY];
        let r = rb.finish(flags, &mut storage);
        let started = match r {
            Some(req) => sys::domain::launch_for(&image[..il]).and_then(|launch| sys::domain::spawn(launch, &image[..il + 1], Some(req))),
            None => Err(sys::call_error::SpawnError::Invalid),
        };
        let tid = started.as_ref().map_or_else(|e| e.word(), |child| child.id as isize);
        if tid <= 0 {
            if user_session {
                // Spawn never got far enough to spend the grant.
                let _ = sys::dev::keys_login_drop(self.keys, false);
            }
            close_all();
            return Err(match tid {
                r if r == -(sys::Status::Denied as isize) => "not permitted (no launch grant for this image)",
                r if r == -(sys::Status::Quota as isize) => "image exceeds its topology memory budget",
                _ => "could not start",
            });
        }
        self.release();
        self.tid = tid as u32;
        self.domain = started.ok().and_then(|child| child.task).map_or(0, sys::Cap::into_raw);
        self.stdin = Some(stdin[1]);
        self.stdout = Some(stdout[0]);
        self.held = [Some(stdin[0]), Some(stdout[1])];
        self.status = None;
        Ok(())
    }

    fn write_stdin(&mut self, data: &[u8]) -> usize {
        let Some(t) = self.stdin else { return data.len() };
        match sys::pipe::try_write(t, data) {
            Ok(n) if n > 0 => n,
            // Full pipe: try again. Any other error means the command is gone or closed its input, so the bytes have nowhere to go.
            Err(sys::call_error::IoError::Again) => 0,
            _ => data.len(),
        }
    }

    fn close_stdin(&mut self) {
        if let Some(t) = self.stdin.take() {
            let _ = sys::pipe::close(t);
        }
    }

    fn read_output(&mut self, buf: &mut [u8]) -> Read {
        let Some(t) = self.stdout else { return Read::Eof };
        match sys::pipe::try_read(t, buf) {
            Ok(0) => Read::Eof,
            Ok(n) => Read::Data(n),
            Err(sys::call_error::IoError::Again) => Read::Empty,
            Err(_) => Read::Eof,
        }
    }

    fn exit_status(&mut self) -> Option<i32> {
        if self.status.is_none() && self.tid != 0 {
            match sys::CapRef::<sys::targets::Domain>::from_raw(self.domain).map(|d| sys::domain::wait(d, 0)) {
                // `exit-status` wants an exit code. A stop, a fault, or a breach is not one, so it reads as 255.
                Some(Ok(azos_abi::exit_note::ExitNote::Exited(c))) => self.status = Some(i32::from(c)),
                Some(Ok(_)) => self.status = Some(255),
                // Reaped somewhere else, or no handle left to wait on. Gone.
                Some(Err(sys::call_error::WaitError::NotHeld)) | None => self.status = Some(127),
                Some(Err(_)) => {}
            }
            if self.status.is_some() && self.domain != 0 {
                let _ = sys::caps::close(self.domain);
                self.domain = 0;
            }
        }
        if self.status.is_some() {
            self.release_input();
        }
        self.status
    }

    fn stop(&mut self, force: bool) {
        if self.tid != 0 && self.status.is_none() {
            let how = sys::domain::Stop::new(force, sys::StopReason::OPERATOR).subtree();
            let _ = sys::domain::stop(self.domain, how);
        }
    }
}

impl Drop for Spawner {
    fn drop(&mut self) {
        self.release();
    }
}

fn listen(port: u16) -> Option<azos_abi::cap::HandleWord> {
    sys::net::listen(&sys::SockAddr::v4([0, 0, 0, 0], port), 0).ok().map(sys::Cap::into_raw)
}

fn flush(sock: azos_abi::cap::HandleWord, srv: &mut Server) -> bool {
    let mut moved = false;
    loop {
        let p = srv.pending();
        if p.is_empty() {
            return moved;
        }
        let Ok(n @ 1..) = sys::net::send(sock, p) else { return moved };
        srv.advance(n);
        moved = true;
    }
}

fn serve(host: &mut Host, listener: azos_abi::cap::HandleWord, sock: azos_abi::cap::HandleWord, cfg: &Config) {
    host.trail.begin_connection();
    let mut srv = alloc::boxed::Box::new(Server::new(cfg, host));
    let mut sess: Option<alloc::boxed::Box<Session<Spawner>>> = None;
    let started = sys::vdso_uptime_ms();
    let mut closing_since: Option<u64> = None;
    let mut finishing = false;
    let mut finished_at: Option<u64> = None;
    let mut buf = alloc::vec![0u8; 2048];
    let mut idle = 0u32;
    loop {
        let now = sys::vdso_uptime_ms();
        let mut moved = false;

        if closing_since.is_none() && srv.wants_input() {
            match sys::net::recv(sock, &mut buf) {
                Ok(0) => {}
                Ok(n) => {
                    srv.feed(host, &buf[..n]);
                    moved = true;
                }
                Err(_) => {
                    if let Some(s) = &mut sess {
                        s.on_close();
                    }
                    break;
                }
            }
        }

        while let Some(ev) = srv.pop_event() {
            moved = true;
            match ev {
                // The server already wrote the login decision.
                Event::Authenticated { user, .. } => sess = Some(alloc::boxed::Box::new(Session::new(Spawner::new(host.keys), user))),
                Event::Pty { cols, rows, .. } => {
                    if let Some(s) = &mut sess {
                        s.on_pty(cols, rows);
                    }
                }
                Event::Resize { cols, rows } => {
                    if let Some(s) = &mut sess {
                        s.on_resize(cols, rows);
                    }
                }
                Event::Shell => {
                    if let Some(s) = &mut sess {
                        s.on_shell();
                    }
                }
                Event::Exec(cmd) => {
                    if let Some(s) = &mut sess {
                        s.on_exec(&cmd, now);
                    }
                }
                Event::Data(d) => {
                    if let Some(s) = &mut sess {
                        s.on_data(&d, now);
                    }
                }
                Event::Eof => {
                    if let Some(s) = &mut sess {
                        s.on_eof(now);
                    }
                }
                Event::Closed => {
                    if let Some(s) = &mut sess {
                        s.on_close();
                    }
                    finishing = true;
                }
            }
        }

        if let Some(s) = &mut sess {
            if s.pump(now) {
                moved = true;
            }
            while !s.output().is_empty() && srv.backlog() < 16 * 1024 {
                let n = srv.write(s.output());
                if n == 0 {
                    break;
                }
                s.consumed(n);
                moved = true;
            }
            if let Some(status) = s.finished() {
                if !finishing {
                    srv.finish(status);
                    finishing = true;
                    finished_at = Some(now);
                    moved = true;
                }
            }
        }

        if flush(sock, &mut srv) {
            moved = true;
        }

        if !srv.is_authenticated() && !srv.is_closed() && now.saturating_sub(started) > LOGIN_GRACE_MS {
            host.log(b"login refuse why=no login within the grace time");
            srv.disconnect(wire::DISCONNECT_BY_APPLICATION, "login grace time exceeded");
        }
        // The command is over and the client was told. It should close the channel. One that does not is dropped.
        if finished_at.is_some_and(|t| now.saturating_sub(t) > CLOSE_WAIT_MS) && !srv.is_closed() {
            srv.disconnect(wire::DISCONNECT_BY_APPLICATION, "session over");
        }
        if srv.is_closed() {
            if closing_since.is_none() {
                closing_since = Some(now);
                if let Some(s) = &mut sess {
                    s.on_close();
                }
            }
            if srv.pending().is_empty() || now.saturating_sub(closing_since.unwrap_or(now)) > FLUSH_MS {
                break;
            }
        }

        if let Ok(extra) = sys::net::accept(listener) {
            host.connection_refused(now);
            drop(extra);
            moved = true;
        }

        if moved {
            idle = 0;
            sys::sleep(BUSY_MS);
        } else {
            idle = idle.saturating_add(1);
            sys::sleep(if idle > 50 { IDLE_MS } else { BUSY_MS });
        }
    }
    // Whatever the session started dies with the connection, and so does the kernel's record of whose session it was.
    if let Some(s) = &mut sess {
        s.on_close();
    }
    let _ = sys::dev::keys_login_drop(host.keys, true);
    host.refusals_flush(sys::vdso_uptime_ms());
}

fn lossy(b: &[u8]) -> alloc::string::String {
    b.iter().take(96).map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '?' }).collect()
}

/// Print where, then exit 70. The supervisor restarts that status. A daemon that dies without a line cannot be diagnosed.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    use core::fmt::Write;
    struct Line {
        b: [u8; 256],
        n: usize,
    }
    impl Write for Line {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let k = s.len().min(self.b.len() - self.n);
            self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
            self.n += k;
            Ok(())
        }
    }
    let mut l = Line { b: [0; 256], n: 0 };
    let _ = write!(l, "[sshd] panic");
    if let Some(loc) = info.location() {
        let _ = write!(l, " at {}:{}", loc.file(), loc.line());
    }
    let _ = write!(l, "\n");
    let _ = sys::console_write(sys::STDOUT, &l.b[..l.n]);
    sys::exit(70)
}

/// A host key is made from the pool, so nothing is made before the pool has its seed. The port stays closed meanwhile.
fn wait_for_seed() {
    use policy::SeedStep;
    let mut wait = policy::SeedWait::new();
    loop {
        let seeded = sys::rand::fill(&mut [0u8; 1]).is_ok();
        match wait.step(sys::vdso_uptime_ms(), seeded) {
            SeedStep::Go => return,
            SeedStep::Note => put("[sshd] the entropy pool is not seeded: no host key until it is\n"),
            SeedStep::Wait => {}
        }
        sys::sleep(SEED_POLL_MS);
    }
}

#[sys::main]
fn main() -> ! {
    put("[sshd] AzOS SSH server\n");
    watch_memory();
    let Some(ep) = sys::dev::lookup(sys::dev::key::ENTROPY, 0) else {
        put("[sshd] no entropy endpoint in the row: no host key, refusing to run\n");
        sys::exit(2);
    };
    let Some(keys_ep) = sys::dev::lookup(sys::dev::key::KEYS, 0) else {
        put("[sshd] no keys endpoint in the row: no host key, refusing to run\n");
        sys::exit(2);
    };
    wait_for_seed();
    let Some((host_key, host_public)) = open_host_key(keys_ep) else {
        put("[sshd] no host key from the keystore: refusing to run\n");
        sys::exit(2);
    };
    let mut host = Host {
        entropy: ep,
        keys: keys_ep,
        host_key,
        trail: policy::Trail::new(LOG_MAX, azos_limits::SSHD_LOG_RETRY),
        refusals: policy::Refusals::new(REFUSAL_WINDOW_MS),
        kex_refusals: policy::Refusals::new(REFUSAL_WINDOW_MS),
        probes: policy::Refusals::new(azos_limits::SSHD_PROBE_WINDOW_MS as u64),
    };
    // Size of the log as it stands. It is cut once it grows past the limit.
    host.trail.set_len(file_len(AUTH_LOG, LOG_MAX));
    let keys = load_keys();
    if keys.skipped != 0 {
        put(&format!("[sshd] {} login(s) of the view skipped (not a user and a 32-byte key)\n", keys.skipped));
    }
    let mut cfg = Config::new(host_public, keys.keys);
    cfg.require_strict_kex = azos_limits::SSHD_REQUIRE_STRICT_KEX;
    cfg.aggregate_probes = azos_limits::SSHD_PROBE_WINDOW_MS != 0;
    cfg.seal_refusals = azos_limits::SSHD_SEALED_REFUSALS;
    put(&format!(
        "[sshd] host key {}\n",
        lossy(&kex::fingerprint(&cfg.host_public))
    ));
    if !policy::may_listen(cfg.authorized.len()) {
        put("[sshd] no [login.NAME] row in the signed topology: the port stays closed\n");
        sys::exit(0);
    }
    let port = azos_limits::SSHD_PORT as u16;
    let Some(listener) = listen(port) else {
        // No stack, or the port is taken. Nothing to serve. Exit 0: the supervisor restarts a failure, not this.
        put(&format!("[sshd] cannot listen on port {port}: exiting\n"));
        sys::exit(0);
    };
    put(&format!("[sshd] listening on port {port}, {} authorized key(s)\n", cfg.authorized.len()));
    loop {
        let Ok(c) = sys::net::accept(listener) else {
            host.refusals_flush(sys::vdso_uptime_ms());
            sys::sleep(LISTEN_MS);
            continue;
        };
        // Read the keys again. A topology change applies on the next connection.
        let keys: Vec<AuthKey> = load_keys().keys;
        cfg.authorized = keys;
        serve(&mut host, listener, c.raw(), &cfg);
    }
}
