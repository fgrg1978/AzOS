// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A few connections before the login and one session after it, each in a thread of its own. Logins are keys the signed topology lists, or the one the device's own user has. The host secret never reaches this program.

#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(azos_ext))]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

#[cfg(target_os = "azos")]
extern crate azos_random_hook as _;

extern crate alloc;

mod auth;
#[expect(dead_code, reason = "The SSH session uses the shared line discipline without the local terminal controls")]
#[path = "../../termd/src/disc.rs"]
mod disc;
#[expect(dead_code, reason = "The SSH session uses the shared editor without the local terminal inspection helpers")]
#[path = "../../termd/src/edit.rs"]
mod edit;
mod policy;
#[expect(dead_code, reason = "The SSH session shares path resolution without the full shell applet interface")]
#[path = "../../sh/src/path.rs"]
mod path;
#[expect(dead_code, reason = "The SSH session shares spawn request encoding without all shell descriptor options")]
#[path = "../../sh/src/req.rs"]
mod req;
mod server;
mod session;

use auth::AuthKey;
use core::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use azos_abi::ssh_orders;
use azos_crypto::ct::{scrub_stack, secure_zero};
use azos_crypto::keystore::order_mark;
use azos_inspect_lib::{str_in, Error, Inspector, Source};
use azos_libsys as sys;
use azos_libsys::spawn;
use sys::call_error::FsError;
use req::{Lend, ReqBuilder};
use server::{Config, Decision, Env, Event, Rule, Sent, Server, Verdict};
use session::{Exit, Read, Runner, Session, Typed, Unread, Waiting};

const _: () = assert!(session::PASSPHRASE_MAX == azos_login::PASSPHRASE_MAX);
/// The kernel's own judgement has these too.
const ORDERS: ssh_orders::Options = ssh_orders::Options {
    passphrase: azos_limits::SSHD_ADMIN_PASSPHRASE,
    remove: azos_limits::SSHD_ADMIN_PKG_REMOVE,
    admit: azos_limits::SSHD_ADMIN_PKG_ADMIT,
};
const CODE_PLACE: azos_login::CodePlace = azos_login::CodePlace { screen: azos_limits::HMI_TRUSTED_PLANE, wired: azos_limits::UART_CONSOLE_WIRED };

/// Kernel port for this Domain's memory pressure. 0 means there is none.
static PRESSURE_PORT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static PRESSURE: policy::Pressure = policy::Pressure::new();

/// Next queued pressure level, or `None` when the port is empty. Do not allocate: the allocator calls this with its lock held.
fn next_pressure_level() -> Option<u8> {
    let port = sys::CapRef::<sys::targets::Port>::from_raw(PRESSURE_PORT.load(Ordering::Relaxed))?;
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
    std::os::azos::alloc::watch_pressure(memory_short);
}

/// Keystore name of the host key. Sixteen bytes is the field's limit.
const HOST_KEY_NAME: &[u8] = b"sshd.host";
const _: () = assert!(HOST_KEY_NAME.len() <= 16);
/// The only directory tree this row is allowed to touch.
const OWN: &[u8] = b"/fat";
/// A log and what it held before the last rotation.
const LOGIN_LOG: FatLog = FatLog { log: b"/fat/SSHLOGIN.LOG\0", old: b"/fat/SSHLOGIN.OLD\0" };
const LOGINS_ARE: &[u8] = b"logins are in /fat/SSHLOGIN.LOG\n";
const REFUSAL_LOG: FatLog = FatLog { log: b"/fat/SSHAUTH.LOG\0", old: b"/fat/SSHAUTH.OLD\0" };
/// A log is rotated once it reaches this many bytes.
const LOG_MAX: usize = 32 * 1024;
/// First window, in ms. Refusals of one kind, and connections that got or kept no place, are written once per window, so a flood cannot wear the flash.
const REFUSAL_WINDOW_MS: u64 = 10_000;
/// Milliseconds a closing connection gets to send what it still has.
const FLUSH_MS: u64 = 2_000;
/// Loop sleep, in ms, while the connection is busy. `IDLE_MS` is the sleep after it has been quiet.
const BUSY_MS: u64 = 1;
const IDLE_MS: u64 = 5;
/// Pause between accept attempts.
const LISTEN_MS: u64 = 20;
/// Connections looked at before the rest of the turn.
const ACCEPT_BURST: usize = 16;
/// The stack of a connection, as large as the one the image asks for.
const STACK: usize = 64 * 1024;
/// How often the keys are looked at for one that came or went, in ms.
const KEYS_MS: u64 = 1000;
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

/// What the connections share.
struct Host {
    /// Kernel `keys` endpoint. `host_key` is this host key's handle on it.
    keys: azos_abi::cap::HandleWord,
    host_key: u32,
    door: Mutex<policy::Door>,
    books: Mutex<Books>,
}

/// A panic ends the program, so no lock is ever left poisoned.
fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One connection, for the server that decides about it.
struct Caller<'h> {
    host: &'h Host,
    id: u32,
}

/// What is written about the connections.
struct Books {
    keys: azos_abi::cap::HandleWord,
    logs: policy::Logs<FatLog>,
    records: policy::Records,
    /// Connections that got no place or lost it, counted per window.
    extra: policy::Refusals,
    /// Unsigned probes for keys we do not list, counted per window.
    probes: policy::Refusals,
}

struct FatLog {
    log: &'static [u8],
    old: &'static [u8],
}

impl policy::Volume for FatLog {
    fn append(&mut self, rec: &[u8]) -> bool {
        write_file(self.log, APPEND, rec).is_ok()
    }

    /// Copy the log to `.OLD` and start empty. `false` leaves the current log where it is.
    fn rotate(&mut self) -> bool {
        // Heap, not the stack, which has 64 KiB.
        let mut old = alloc::vec![0u8; LOG_MAX + 1024];
        let n = match read_file(self.log, &mut old) {
            Ok(n) => n,
            Err(_) => return false,
        };
        write_file(self.old, REWRITE, &old[..n]).is_ok()
            && write_file(self.log, REWRITE, b"").is_ok()
    }
}

impl Books {
    /// `verdict`: of the login that `line` is about, or of the refusal it is.
    fn log(&mut self, verdict: Verdict, line: &[u8]) {
        let mut rec = line.to_vec();
        rec.push(b'\n');
        let _ = sys::console_write(sys::STDOUT, b"[sshd] ");
        let _ = sys::console_write(sys::STDOUT, &rec);
        // Ring 3 cannot write the kernel decision journal.
        // This file is the only copy. `Trail` will not cut it unless the old bytes were saved.
        self.logs.record(verdict, &rec);
    }

    /// Count a connection with no place. The window writes one record.
    fn connection_refused(&mut self, now: u64) {
        if let Some(n) = self.extra.refused(now) {
            self.refusals_record(n);
        }
    }

    /// Write the counts whose windows have elapsed.
    fn refusals_flush(&mut self, now: u64) {
        if let Some(n) = self.extra.flush_due(now) {
            self.refusals_record(n);
        }
        if let Some(n) = self.probes.flush_due(now) {
            self.probes_record(n);
        }
        while let Some(d) = self.records.due(now) {
            self.write(&d);
        }
    }

    /// A refusal that carries a report is also the kernel's record, in the sealed log. The kernel has that of a login since [`Env::admit`].
    fn write(&mut self, d: &Decision) {
        if d.verdict == Verdict::Refuse {
            let _ = report(self.keys, d);
        }
        self.log(d.verdict, &d.line());
    }

    fn probes_record(&mut self, n: u32) {
        self.write(&Decision {
            rule: Rule::Login,
            verdict: Verdict::Refuse,
            subject: b"(key query)".to_vec(),
            key: None,
            why: "key is not authorized (unsigned queries, counted)",
            count: n,
            report: None,
        });
    }

    fn refusals_record(&mut self, n: u32) {
        self.write(&Decision {
            rule: Rule::Session,
            verdict: Verdict::Refuse,
            subject: b"(connection)".to_vec(),
            key: None,
            why: "every place before the login is taken, a session is open, or its network is not known",
            count: n,
            report: None,
        });
    }
}

/// Pass `d` to the kernel when it carries a report. `false` only if the kernel refused.
fn report(keys: azos_abi::cap::HandleWord, d: &Decision) -> bool {
    let Some(r) = &d.report else { return true };
    let kind = match d.rule {
        Rule::Login => sys::dev::keys::report_kind::KEY,
        Rule::Kex => sys::dev::keys::report_kind::KEX,
        Rule::Session => sys::dev::keys::report_kind::REQUEST,
    };
    if let (Some(p), Some(key)) = (&r.proof, d.key) {
        // A refused proof is not the end of it: the report that follows is refused by the kernel and recorded.
        let _ = sys::dev::keys_login_prove(keys, &r.user, &key, &p.session_id, &p.signature);
    }
    sys::dev::keys_login_report(keys, kind, d.verdict == Verdict::Admit, r.attempt, r.reason, &r.user).is_ok()
}

impl Env for Caller<'_> {
    fn probe_refused(&mut self, _user: &[u8], _key: [u8; 32]) {
        let mut books = locked(&self.host.books);
        if let Some(n) = books.probes.refused(sys::vdso_uptime_ms()) {
            books.probes_record(n);
        }
    }

    fn kex_cookie(&mut self) -> Option<[u8; 16]> {
        sys::dev::keys_kex_cookie(self.host.keys).ok()
    }

    fn sign_kex(&mut self, input: &[u8]) -> Option<[u8; 64]> {
        ed25519_signature(sys::dev::keys_sign_kex(self.host.keys, self.host.host_key, input).ok()?)
    }

    fn sign_host(&mut self, msg: &[u8]) -> Option<[u8; 64]> {
        ed25519_signature(sys::dev::keys_sign(self.host.keys, self.host.host_key, msg).ok()?)
    }

    fn decision(&mut self, d: Decision) {
        let mut books = locked(&self.host.books);
        if let Some(d) = books.records.record(d, sys::vdso_uptime_ms()) {
            books.write(&d);
        }
    }

    fn admit(&mut self, d: &Decision) -> Result<(), &'static str> {
        if !locked(&self.host.door).enter(self.id) {
            return Err(server::SESSION_OPEN);
        }
        if report(self.host.keys, d) { Ok(()) } else { Err(server::KERNEL_REFUSED) }
    }

    fn end_login(&mut self) {
        let _ = sys::dev::keys_login_drop(self.host.keys, true);
    }
}

/// Keystore name as two little-endian words. The name field is sixteen bytes.
fn host_key_name() -> [u64; sys::dev::keys::NAME_WORDS] {
    let mut b = [0u8; 16];
    b[..HOST_KEY_NAME.len()].copy_from_slice(HOST_KEY_NAME);
    [u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
     u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]])]
}

/// The host key is an ssh-ed25519 one (RFC 8709): any other length is no signature of it.
fn ed25519_signature((sig, n): ([u8; sys::dev::keys::SIG_MAX], usize)) -> Option<[u8; 64]> {
    sig.get(..n)?.try_into().ok()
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
        alg: sys::dev::keys::alg::ED25519,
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
                alg: sys::dev::keys::alg::ED25519,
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
static LOGINS_VIEW: sys::Lock<Option<Inspector<'static>>> = sys::Lock::new(None);

/// Keys from the signed topology, `inspect.logins` at `logins/<n>/{user, key}`, and the one the device's own user set at the
/// console, `first/{user, key}`. Read again on every connection. `None`: the view could not be read, which says nothing about the keys.
fn load_keys() -> Option<auth::Parsed> {
    let mut out = auth::Parsed::default();
    let mut cell = LOGINS_VIEW.lock();
    if cell.is_none() {
        let tree = sys::inspect_map(azos_abi::cap::SHM_INSPECT_LOGINS)
            .map_err(|e| e.word())
            .and_then(|m| Inspector::from_words(m, None).map_err(|_| -1));
        match tree {
            Ok(t) => *cell = Some(t),
            Err(rc) => {
                put(&format!("[sshd] cannot read the logins view (rc {rc}): the keys stay as they were\n"));
                return None;
            }
        }
    }
    let read = cell.as_mut()?.with(Source::Public, |r| {
        out = auth::Parsed::default();
        if let Some(first) = r.lookup("first")? {
            if let (Some(u), Some(k)) = (str_in(r, first, "user")?, str_in(r, first, "key")?) {
                // An empty name says that nobody has one.
                if !u.as_bytes().is_empty() {
                    out.add(u.as_bytes(), k.as_bytes());
                }
            }
        }
        let Some(dir) = r.lookup("logins")? else { return Ok(()) };
        let mut moved = Ok(());
        r.children(dir, &mut |info, _| match (str_in(r, info.id, "user"), str_in(r, info.id, "key")) {
            (Ok(Some(u)), Ok(Some(k))) => out.add(u.as_bytes(), k.as_bytes()),
            (Err(e @ (Error::Restructured | Error::Contended)), _) | (_, Err(e @ (Error::Restructured | Error::Contended))) => moved = Err(e),
            _ => out.skipped += 1,
        })?;
        moved
    });
    read.ok().map(|()| out)
}

/// The view `inspect.usb`, mapped by the first `usb`.
static USB_VIEW: sys::Lock<Option<Inspector<'static>>> = sys::Lock::new(None);
/// The most devices one `usb` lists.
const USB_LISTED: usize = 32;

fn waiting_usb() -> Result<Vec<Waiting>, Unread> {
    let mut all: Vec<Waiting> = Vec::new();
    let mut past = Vec::new();
    let mut view = USB_VIEW.lock();
    if view.is_none() {
        *view = sys::inspect_map(azos_abi::cap::SHM_INSPECT_USB).ok().and_then(|m| Inspector::from_words(m, None).ok());
    }
    let tree = view.as_mut().ok_or(Unread)?;
    while past.len() < USB_LISTED {
        let Some(d) = tree.waiting_usb(&past, &[]).map_err(|_| Unread)? else { break };
        let words: String = d.own_words().collect();
        let text = format!("{} on USB {}, port {}: \"{words}\" ({:04x}:{:04x})", d.can_do(), d.controller, d.root_port, d.vendor, d.product);
        past.push(d.claim);
        all.push(Waiting { claim: d.claim, text });
    }
    Ok(all)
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
    stdin_capacity: usize,
    /// What the last command says it left in its stdin.
    unread: usize,
    status: Option<Exit>,
}

impl Spawner {
    const fn new(keys: azos_abi::cap::HandleWord) -> Self {
        Self { keys, tid: 0, domain: 0, stdin: None, stdout: None, held: [None; 2], stdin_capacity: 0, unread: 0, status: None }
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
    fn spawn(&mut self, argv: &[Typed], user: &[u8], passphrase: Option<&[u8]>) -> Result<(), &'static str> {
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
            let armed = match passphrase {
                Some(passphrase) => as_order(argv, order_mark)
                    .ok_or(sys::dev::outcome::BAD_ARGUMENT)
                    .and_then(|order| with_credential(user, passphrase, |words| sys::dev::keys_login_confirm(self.keys, user, order, words)))
                    .map_err(not_confirmed),
                None => sys::dev::keys_login_grant(self.keys, user).map(|_| ()).map_err(|_| "the kernel would not start a session for this user"),
            };
            if let Err(why) = armed {
                close_all();
                return Err(why);
            }
            flags |= azos_abi::ushell::SPAWN_F_USER;
        }
        // The arguments are in it.
        let mut storage = Typed::from(alloc::vec![0; req::REQUEST_CAPACITY]);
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
                r if r == -(sys::Status::Denied as isize) => "not permitted over ssh, for this user or with these words",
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
        self.stdin_capacity = sys::pipe::capacity(stdin[1]);
        self.unread = 0;
        self.status = None;
        Ok(())
    }

    fn asks_passphrase(&self, argv: &[Typed]) -> bool {
        azos_limits::SSHD_ADMIN_TOOLS
            && as_order(argv, |file, words| ssh_orders::judge(ORDERS, file, words)) == Some(ssh_orders::Judged::WithPassphrase)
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

    fn exit_status(&mut self) -> Option<Exit> {
        if self.status.is_none() && self.tid != 0 {
            match sys::CapRef::<sys::targets::Domain>::from_raw(self.domain).map(|d| sys::domain::wait(d, 0)) {
                // `exit-status` wants an exit code. A stop, a fault, or a breach is not one, so it reads as 255.
                Some(Ok(azos_abi::exit_note::ExitNote::Exited(c))) => self.status = Some(Exit::Code(i32::from(c))),
                Some(Ok(_)) => self.status = Some(Exit::Broken(255)),
                // Reaped somewhere else, or no handle left to wait on. Gone.
                Some(Err(sys::call_error::WaitError::NotHeld)) | None => self.status = Some(Exit::Broken(127)),
                Some(Err(_)) => {}
            }
            if self.status.is_some() && self.domain != 0 {
                let _ = sys::caps::close(self.domain);
                self.domain = 0;
            }
        }
        if self.status.is_some() {
            if let Some(t) = self.held[0] {
                self.unread = sys::pipe::claimed(t);
            }
            self.release_input();
        }
        self.status
    }

    fn stdin_capacity(&self) -> usize {
        self.stdin_capacity
    }

    fn unread(&mut self) -> usize {
        self.unread
    }

    fn stop(&mut self, force: bool) {
        if self.tid != 0 && self.status.is_none() {
            let how = sys::domain::Stop::new(force, sys::StopReason::OPERATOR).subtree();
            let _ = sys::domain::stop(self.domain, how);
        }
    }

    fn waiting_usb(&mut self) -> Option<Result<Vec<Waiting>, Unread>> {
        azos_limits::SSHD_USB_APPROVE.then(waiting_usb)
    }

    fn answer_usb(&mut self, user: &[u8], passphrase: &[u8], claim: u64, yes: bool) -> &'static str {
        use sys::dev::outcome;
        match with_credential(user, passphrase, |words| sys::dev::keys_device_answer(self.keys, user, words, claim, yes)) {
            Ok(()) if yes => CODE_PLACE.allowed_usb(),
            Ok(()) => "Refused until it is unplugged",
            Err(outcome::NOT_READY) => CODE_PLACE.contained_usb(),
            Err(outcome::GONE | outcome::NO_RESOURCE) => "That device left or was answered already. Nothing changed",
            Err(e) => not_confirmed(e),
        }
    }
}

/// `f` on `argv` as the kernel judges an order: the file its first word names, and the other words. `None`: an applet, or no name of a file.
fn as_order<T>(argv: &[Typed], f: impl FnOnce(&[u8], &[&[u8]]) -> T) -> Option<T> {
    let mut file = [0u8; 12];
    let (name, words) = argv.split_first().filter(|(name, _)| path::applet_image(name).is_none())?;
    let n = path::elf_name(name, &mut file).ok()?;
    let words: Vec<&[u8]> = words.iter().map(|w| &w[..]).collect();
    Some(f(&file[..n], &words))
}

/// `f` on the credential of `user` that `passphrase` makes. `f` wipes it, and no copy of it stays on the stack.
fn with_credential<T>(user: &[u8], passphrase: &[u8], f: impl FnOnce(&mut [u64; azos_login::CREDENTIAL_WORDS]) -> T) -> T {
    let mut credential = azos_login::credential(user, passphrase);
    let mut words = azos_login::pack_credential(&credential);
    secure_zero(&mut credential);
    let r = f(&mut words);
    scrub_stack();
    r
}

/// Why the kernel did not take a passphrase, for the client.
fn not_confirmed(outcome: u32) -> &'static str {
    match outcome {
        sys::dev::outcome::REFUSED => "Wrong passphrase, or locked for a while after too many. Nothing changed",
        sys::dev::outcome::DENIED => "You are not an administrator of this machine. Nothing changed",
        _ => "Not possible now. Nothing changed",
    }
}

impl Drop for Spawner {
    fn drop(&mut self) {
        self.release();
    }
}

fn listen(port: u16) -> Option<sys::Cap<sys::targets::NetListener>> {
    sys::net::listen(&sys::SockAddr::v4([0, 0, 0, 0], port), 0).ok()
}

fn serve(host: &Host, id: u32, sock: azos_abi::cap::HandleWord, cfg: &Config) {
    locked(&host.books).logs.begin_connection();
    let mut caller = Caller { host, id };
    let mut srv = alloc::boxed::Box::new(Server::new(cfg, &mut caller));
    let mut sess: Option<alloc::boxed::Box<Session<Spawner>>> = None;
    let mut mine: Option<AuthKey> = None;
    let started = sys::vdso_uptime_ms();
    let mut looked = started;
    let mut clock = policy::Clock::new(started);
    let mut line = policy::Line::default();
    let mut closing_since: Option<u64> = None;
    let mut finishing = false;
    let mut buf = alloc::vec![0u8; 2048];
    let mut idle = 0u32;
    loop {
        let now = sys::vdso_uptime_ms();
        let mut moved = false;

        // Someone else has the place now, and waits for this end.
        if !locked(&host.door).holds(id) {
            locked(&host.books).connection_refused(now);
            srv.disconnect(server::DISCONNECT_BY_APPLICATION, server::SESSION_OPEN);
            let _ = srv.flush(|p| policy::sent(sys::net::send(sock, p)));
            break;
        }

        if closing_since.is_none() {
            let mut got = 0;
            let mut quiet = false;
            if srv.wants_input() {
                match sys::net::recv(sock, &mut buf) {
                    Ok(n) => (got, quiet) = (n, n == 0 && srv.is_caught_up()),
                    Err(_) => {
                        if let Some(s) = &mut sess {
                            s.on_close();
                        }
                        break;
                    }
                }
            }
            if got != 0 || srv.has_input() {
                srv.feed(&mut caller, &buf[..got]);
                moved = true;
            }
            // Before this pass's events: one of them may take long, and what comes meanwhile is still in the socket.
            if let Some(s) = sess.as_mut().filter(|_| quiet) {
                moved |= s.on_quiet();
            }
        }

        loop {
            if srv.has_data() && sess.as_ref().is_some_and(|s| !s.takes_data()) {
                break;
            }
            let Some(ev) = srv.pop_event() else { break };
            moved = true;
            match ev {
                // The server already wrote the login decision.
                Event::Authenticated { user, key } => {
                    clock.reach(policy::Stage::Idle, now);
                    mine = Some(AuthKey { user: user.clone(), key });
                    sess = Some(alloc::boxed::Box::new(Session::new(Spawner::new(host.keys), user)));
                }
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
                    clock.reach(policy::Stage::Session, now);
                    if let Some(s) = &mut sess {
                        s.on_shell();
                    }
                }
                Event::Exec(cmd) => {
                    clock.reach(policy::Stage::Session, now);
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
                    clock.reach(policy::Stage::Over, now);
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
                    clock.reach(policy::Stage::Over, now);
                    moved = true;
                }
            }
        }

        let (sent, last) = srv.flush(|p| policy::sent(sys::net::send(sock, p)));
        moved |= sent;
        if line.is_gone(now, last == Sent::Failed) {
            break;
        }
        if line.is_probe_due(now, srv.is_deaf()) {
            srv.probe();
        }

        if let Some(stage) = clock.overdue(now).filter(|_| !srv.is_closed()) {
            let why = match stage {
                policy::Stage::Login => {
                    caller.decision(Decision {
                        rule: Rule::Login,
                        verdict: Verdict::Refuse,
                        subject: Vec::new(),
                        key: None,
                        why: "no login within the grace time",
                        count: 1,
                        report: None,
                    });
                    "login grace time exceeded"
                }
                policy::Stage::Idle => "no session asked for",
                policy::Stage::Session | policy::Stage::Over => "session over",
            };
            srv.disconnect(server::DISCONNECT_BY_APPLICATION, why);
        }
        if now.saturating_sub(looked) >= KEYS_MS {
            looked = now;
            if mine.as_ref().is_some_and(|k| load_keys().is_some_and(|read| !read.keys.contains(k))) && !srv.is_closed() {
                locked(&host.books).log(Verdict::Admit, b"session end why=the key was removed");
                srv.disconnect(server::DISCONNECT_BY_APPLICATION, "the key was removed");
            }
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

        if moved {
            idle = 0;
            sys::sleep(BUSY_MS);
        } else {
            idle = idle.saturating_add(1);
            sys::sleep(if idle > 50 { IDLE_MS } else { BUSY_MS });
        }
    }
    // Whatever the session started dies with the connection.
    if let Some(s) = &mut sess {
        s.on_close();
    }
}

fn lossy(b: &[u8]) -> alloc::string::String {
    b.iter().take(96).map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '?' }).collect()
}

/// Print where, then exit 70. The supervisor restarts that status. A daemon that dies without a line cannot be diagnosed.
fn name_panics() {
    std::panic::set_hook(Box::new(|info| {
        match info.location() {
            Some(at) => put(&format!("[sshd] panic at {}:{}\n", at.file(), at.line())),
            None => put("[sshd] panic\n"),
        }
        sys::exit(70)
    }));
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

fn main() -> ! {
    name_panics();
    put("[sshd] AzOS SSH server\n");
    watch_memory();
    if sys::dev::lookup(sys::dev::key::ENTROPY, 0).is_none() {
        put("[sshd] no entropy endpoint in the row: no host key, refusing to run\n");
        sys::exit(2);
    }
    let Some(keys_ep) = sys::dev::lookup(sys::dev::key::KEYS, 0) else {
        put("[sshd] no keys endpoint in the row: no host key, refusing to run\n");
        sys::exit(2);
    };
    wait_for_seed();
    let Some((host_key, host_public)) = open_host_key(keys_ep) else {
        put("[sshd] no host key from the keystore: refusing to run\n");
        sys::exit(2);
    };
    let mut books = Books {
        keys: keys_ep,
        logs: policy::Logs::new(LOG_MAX, azos_limits::SSHD_LOG_RETRY, LOGIN_LOG, REFUSAL_LOG, LOGINS_ARE),
        records: policy::Records::new(REFUSAL_WINDOW_MS),
        extra: policy::Refusals::new(REFUSAL_WINDOW_MS),
        probes: policy::Refusals::new(azos_limits::SSHD_PROBE_WINDOW_MS as u64),
    };
    // Size of each log as it stands. It is cut once it grows past the limit.
    books.logs.set_len(file_len(LOGIN_LOG.log, LOG_MAX), file_len(REFUSAL_LOG.log, LOG_MAX));
    let host = Arc::new(Host { keys: keys_ep, host_key, door: Mutex::new(policy::Door::new()), books: Mutex::new(books) });
    let keys = policy::first_read(load_keys, || sys::sleep(KEYS_MS));
    if keys.skipped != 0 {
        put(&format!("[sshd] {} login(s) of the view skipped (not a user and a 32-byte key)\n", keys.skipped));
    }
    let mut cfg = Config::new(host_public, keys.keys);
    cfg.require_strict_kex = azos_limits::SSHD_REQUIRE_STRICT_KEX;
    cfg.aggregate_probes = azos_limits::SSHD_PROBE_WINDOW_MS != 0;
    cfg.seal_refusals = azos_limits::SSHD_SEALED_REFUSALS;
    put(&format!(
        "[sshd] host key {}\n",
        lossy(&auth::fingerprint(&cfg.host_public))
    ));
    let number = azos_limits::SSHD_PORT as u16;
    let mut port = policy::Port::new();
    let mut serving = Serving::new();
    if !policy::may_listen(cfg.authorized.len()) {
        nobody_has_a_key();
    }
    let mut looked = sys::vdso_uptime_ms();
    loop {
        match port.follow(cfg.authorized.len(), || listen(number)) {
            policy::Turn::Opened => put(&format!("[sshd] listening on port {number}, {} authorized key(s)\n", cfg.authorized.len())),
            policy::Turn::Closed => {
                nobody_has_a_key();
                // Each of them finds its key gone, or its time to log in over.
                for (_, t) in serving.drain(..) {
                    let _ = t.join();
                }
            }
            // The kernel makes no listener once the last key is gone, and it knows that before the view says it.
            policy::Turn::Again => read_again(&mut cfg),
            policy::Turn::Failed => {
                // No stack, or the port is taken. Nothing to serve. Exit 0: the supervisor restarts a failure, not this.
                put(&format!("[sshd] cannot listen on port {number}: exiting\n"));
                sys::exit(0);
            }
            policy::Turn::Same => {}
        }
        if let Some(listener) = port.listener() {
            for _ in 0..ACCEPT_BURST {
                let Ok((stream, from)) = sys::net::accept_from(listener.raw()) else { break };
                arrive(&host, &mut serving, stream, from, &mut cfg);
            }
        }
        reap(&host, &mut serving);
        let now = sys::vdso_uptime_ms();
        locked(&host.books).refusals_flush(now);
        if now.saturating_sub(looked) >= KEYS_MS {
            looked = now;
            read_again(&mut cfg);
        }
        sys::sleep(if port.listener().is_some() { LISTEN_MS } else { KEYS_MS });
    }
}

/// The keys as they are now, or as they were when the view cannot be read.
fn read_again(cfg: &mut Config) {
    if let Some(read) = load_keys() {
        cfg.authorized = read.keys;
    }
}

/// Say why the port is closed. Where no one can set a key at the console none will come, and the server ends.
fn nobody_has_a_key() {
    if !azos_limits::CONSOLE_FIRST_USER {
        put("[sshd] no [login.NAME] row in the signed topology: the port stays closed\n");
        sys::exit(0);
    }
    put("[sshd] no key is enrolled: the port stays closed until the console sets one\n");
}

type Serving = Vec<(u32, JoinHandle<()>)>;

/// Wait for the threads of the connections that have no place any more. They end at their next turn.
fn reap(host: &Host, serving: &mut Serving) {
    let mut at = 0;
    while at < serving.len() {
        if locked(&host.door).holds(serving[at].0) {
            at += 1;
        } else {
            let _ = serving.swap_remove(at).1.join();
        }
    }
}

/// Serve one that just came in a thread of its own, if there is a place: the kernel keeps one key exchange and one login for each task.
fn arrive(host: &Arc<Host>, serving: &mut Serving, stream: sys::Cap<sys::targets::NetStream>, from: u64, cfg: &mut Config) {
    let now = sys::vdso_uptime_ms();
    let arrival = locked(&host.door).arrive(from, now);
    let policy::Arrival::In(id) = arrival else {
        locked(&host.books).connection_refused(now);
        return;
    };
    // The one that lost its place first: the memory of the row is for as many as there are places.
    reap(host, serving);
    // Read the keys again. A change applies on the next connection.
    read_again(cfg);
    let (theirs, cfg) = (host.clone(), cfg.clone());
    let thread = thread::Builder::new().stack_size(STACK).spawn(move || {
        serve(&theirs, id, stream.raw(), &cfg);
        drop(stream);
        locked(&theirs.door).leave(id, &mut Caller { host: &theirs, id });
    });
    match thread {
        Ok(t) => serving.push((id, t)),
        Err(_) => {
            locked(&host.door).leave(id, &mut Caller { host, id });
            locked(&host.books).connection_refused(now);
        }
    }
}
