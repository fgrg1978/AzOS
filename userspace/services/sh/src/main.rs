// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `SH.ELF`, the AzOS user shell. It runs in ring 3 and holds no hardware authority.
//! It never reads the console. `TERMD.ELF` owns input, line editing, echo, and
//! history, and serves a `Terminal` on `endpoint.term`. This process is a client
//! of that object and holds `WRITE` on it.
//!
//! Each command is its own child (`SYS_SPAWN_EX`), with its own seccomp profile
//! and topology row. The shell can start only images its row holds a `Cap<Launch>`
//! for, and it lends only descriptors and pipe ends it moves or shares. `^C`
//! arrives as an `Interrupt` naming the foreground job. The shell asks that job
//! to stop (`SYS_STOP`) and forces it after 300 ms, or on a second `^C`.
//!
//! Syscalls are written `sys::name(..)`, which is how `tests/host/seccomp-tests`
//! derives this image's profile from these sources.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod ident;
mod jail;
mod parse;
mod path;
#[expect(dead_code, reason = "The shell shares its spawn-request builder with other launchers")]
mod req;

use azos_idl as idl;
use azos_libsys as sys;
use sys::call_error::FsError;
use azos_names::{Call, NamesCall, NamesClient, Renewing};
use azos_term::{
    pack_bytes, unpack_chunk, unpack_event, unpack_size, Event, Kind, MsgDesc, TerminalCall, TerminalClient,
    Transport, CHUNK_BYTES, LINE_MAX, PROMPT_WORDS, WAIT_FOREVER,
};
use parse::{parse, Pipeline, Redir, Vars};
use req::{Lend, ReqBuilder};
use sys::Role;

/// Prompt text. Distinct from the kernel recovery console's `<preset>> `.
const PROMPT: &[u8] = b"azos$ ";
/// Environment strings kept, and the bytes those strings share.
const ENV_MAX: usize = 16;
const ENV_BYTES: usize = 1024;
/// Background jobs the shell still tracks.
const JOBS: usize = 8;
/// Milliseconds a stop request gets before `^C` forces the job.
const GRACE_MS: u64 = 300;
/// Foreground poll interval. The wait doubles from the smaller bound to the larger.
/// A call blocked in the terminal server does not wake when a child exits,
/// so the shell times out and looks at its jobs between polls.
const POLL_MIN_MS: u32 = 1;
const POLL_MAX_MS: u32 = 32;
/// Poll interval at the prompt while a background job is still alive.
const BG_POLL_MS: u32 = 100;
/// Idle-prompt poll. This shell is a child subreaper, so it adopts orphans, and a
/// blocked terminal call does not wake when a child exits. An orphan still around
/// after `ORPHAN_POLLS` polls is reaped and reported on the next poll, or at the next job.
const ORPHAN_POLL_MS: u32 = 250;
const ORPHAN_POLLS: u32 = 40;
/// How long to wait for the terminal server's first answer. It starts after the
/// shell and only then claims its endpoint.
const CONNECT_MS: u64 = 20_000;



fn out(b: &[u8]) {
    let _ = sys::console_write(sys::STDOUT, b);
}

fn out_num(v: i64) {
    let mut d = [0u8; 21];
    let mut i = d.len();
    let neg = v < 0;
    let mut u = v.unsigned_abs();
    loop {
        i -= 1;
        d[i] = b'0' + (u % 10) as u8;
        u /= 10;
        if u == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        d[i] = b'-';
    }
    out(&d[i..]);
}

/// Text for `$?` and the job lines. A normal exit is the code. Anything else
/// names itself (`forced operator`, `stopped supervisor`, `fault segv`,
/// `breach`, `limit pages`).
fn fmt_status(code: i32, buf: &mut [u8; 21]) -> usize {
    use azos_abi::exit_note::{ExitNote, FaultKind};
    let mut put = |parts: &[&[u8]]| {
        let mut n = 0;
        for p in parts {
            let k = p.len().min(buf.len() - n);
            buf[n..n + k].copy_from_slice(&p[..k]);
            n += k;
        }
        n
    };
    match ExitNote::from_code(code) {
        ExitNote::Exited(c) => fmt_num(i64::from(c), buf),
        ExitNote::Stopped { forced, reason } => {
            let why: &[u8] = match reason.code() {
                1 => b"operator",
                2 => b"supervisor",
                3 => b"shutdown",
                4 => b"parent-ended",
                5 => b"deadline",
                6 => b"resource",
                _ => b"test",
            };
            put(&[if forced { b"forced " } else { b"stopped " }, why])
        }
        ExitNote::Faulted(k) => put(&[b"fault ", match k {
            FaultKind::Segv => b"segv",
            FaultKind::Ill => b"ill",
            FaultKind::Trap => b"trap",
            FaultKind::Align => b"align",
            FaultKind::Kernel => b"kernel",
            _ => b"other",
        }]),
        ExitNote::Breach { .. } => put(&[b"breach"]),
        ExitNote::Limit(_) => put(&[b"limit pages"]),
        _ => fmt_num(i64::from(code), buf),
    }
}

/// Status `exit` uses with no argument: the last job's exit code, or 1 when
/// that job did not exit.
fn exit_code_of(code: i32) -> i32 {
    match azos_abi::exit_note::ExitNote::from_code(code) {
        azos_abi::exit_note::ExitNote::Exited(c) => i32::from(c),
        _ => 1,
    }
}

fn fmt_num(v: i64, buf: &mut [u8; 21]) -> usize {
    let mut d = [0u8; 21];
    let mut i = d.len();
    let neg = v < 0;
    let mut u = v.unsigned_abs();
    loop {
        i -= 1;
        d[i] = b'0' + (u % 10) as u8;
        u /= 10;
        if u == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        d[i] = b'-';
    }
    let n = d.len() - i;
    buf[..n].copy_from_slice(&d[i..]);
    n
}

fn err_line(what: &[u8], why: &[u8]) {
    out(b"sh: ");
    out(what);
    out(b": ");
    out(why);
    out(b"\n");
}

/// Where a builtin's standard output is written.
#[derive(Clone, Copy)]
enum Sink<'f> {
    Console,
    File(sys::CapRef<'f, sys::targets::File>),
}

impl Sink<'_> {
    fn put(self, b: &[u8]) {
        match self {
            Sink::Console => out(b),
            Sink::File(f) => {
                let _ = sys::fs::write(f, b);
            }
        }
    }
}

struct Env {
    buf: [u8; ENV_BYTES],
    len: usize,
    n: usize,
}

impl Env {
    const fn new() -> Self {
        Self { buf: [0; ENV_BYTES], len: 0, n: 0 }
    }

    fn entries(&self) -> impl Iterator<Item = &[u8]> {
        self.buf[..self.len].split(|&b| b == 0).take(self.n)
    }

    fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.entries().find_map(|kv| kv.strip_prefix(key).and_then(|r| r.strip_prefix(b"=")))
    }

    fn unset(&mut self, key: &[u8]) {
        let mut copy = [0u8; ENV_BYTES];
        let mut len = 0;
        let mut n = 0;
        for kv in self.buf[..self.len].split(|&b| b == 0).take(self.n) {
            if kv.strip_prefix(key).is_some_and(|r| r.first() == Some(&b'=')) {
                continue;
            }
            copy[len..len + kv.len()].copy_from_slice(kv);
            len += kv.len() + 1;
            n += 1;
        }
        self.buf = copy;
        self.len = len;
        self.n = n;
    }

    fn set(&mut self, key: &[u8], val: &[u8]) -> bool {
        if key.is_empty() || key.contains(&b'=') || key.contains(&0) || val.contains(&0) {
            return false;
        }
        self.unset(key);
        let need = key.len() + 1 + val.len() + 1;
        if self.n == ENV_MAX || self.len + need > ENV_BYTES {
            return false;
        }
        let at = self.len;
        self.buf[at..at + key.len()].copy_from_slice(key);
        self.buf[at + key.len()] = b'=';
        self.buf[at + key.len() + 1..at + need - 1].copy_from_slice(val);
        self.buf[at + need - 1] = 0;
        self.len += need;
        self.n += 1;
        true
    }
}

/// Bindings `$VAR` expands: the environment, and `$?`.
struct Scope<'a> {
    env: &'a Env,
    status: &'a [u8],
}

impl Vars for Scope<'_> {
    fn get(&self, name: &[u8]) -> Option<&[u8]> {
        if name == b"?" { Some(self.status) } else { self.env.get(name) }
    }
}

#[derive(Clone, Copy)]
struct Job {
    used: bool,
    /// Terminal id for this job: the focus it is given, and the badge on the
    /// terminal lent to it.
    id: u32,
    /// Kernel name of each stage. Printed by `jobs` and by the job line.
    tids: [u32; parse::MAX_STAGES],
    /// Domain handle passed to stop and to wait. 0 after the stage is reaped and
    /// the handle is closed.
    doms: [u32; parse::MAX_STAGES],
    done: [bool; parse::MAX_STAGES],
    n: usize,
    /// Exit note of the last stage, recorded once that stage is reaped.
    status: i32,
}

const NO_JOB: Job =
    Job {
        used: false,
        id: 0,
        tids: [0; parse::MAX_STAGES],
        doms: [0; parse::MAX_STAGES],
        done: [false; parse::MAX_STAGES],
        n: 0,
        status: 0,
    };

impl Job {
    fn finished(&self) -> bool {
        self.done[..self.n].iter().all(|&d| d)
    }

    /// Reap stages of this job that have exited. `true` when any did.
    fn reap(&mut self) -> bool {
        let mut any = false;
        for i in 0..self.n {
            if self.done[i] {
                continue;
            }
            let Some(dom) = sys::CapRef::<sys::targets::Domain>::from_raw(self.doms[i]) else {
                self.done[i] = true;
                continue;
            };
            let st = match sys::domain::wait(dom, 0) {
                Ok(note) => note.code(),
                // NotHeld: already reaped somewhere else. Count the stage done.
                Err(sys::call_error::WaitError::NotHeld) => 127,
                Err(_) => continue,
            };
            self.done[i] = true;
            if self.doms[i] != 0 {
                let _ = sys::close_typed(self.doms[i]);
                self.doms[i] = 0;
            }
            if i == self.n - 1 {
                self.status = st;
            }
            any = true;
        }
        any
    }

    fn stop(&self, force: bool) {
        for i in 0..self.n {
            if !self.done[i] && self.doms[i] != 0 {
                let how = if force { sys::KILL_FORCE } else { sys::KILL_REQUEST };
                let _ = sys::domain_stop(self.doms[i], how, sys::StopReason::OPERATOR, sys::KILL_SUBTREE);
            }
        }
    }
}

struct Shell {
    /// Root `Cap<Dir>` the row granted. Redirections and `cat` open beneath it.
    /// `None` when the row granted nothing, in which case nothing opens.
    root: Option<sys::CapRef<'static, sys::targets::Dir>>,
    env: Env,
    cwd: [u8; path::PATH_MAX],
    cwd_len: usize,
    status: i32,
    jobs: [Job; JOBS],
    line: Pipeline,
    /// `Terminal` on the endpoint the name server lends. Looked up again when the
    /// lease lapses.
    term: TerminalClient<Renewing<SysCall>>,
    /// Id the next job receives. Never 0, which is the shell's own focus.
    next_job: u32,
    /// Last line the terminal delivered.
    text: [u8; LINE_MAX],
    text_len: usize,
}

/// Transport for the `Terminal` client: a v2 call on the `Cap<Endpoint>`
/// `endpoint.term`.
struct Ep(u32);

impl Transport for Ep {
    fn call(&self, msg: &mut MsgDesc) -> idl::Result {
        azos_idl::Transport::call(&sys::dev::Ep(self.0), msg)
    }
}

/// v2 call and handle close, for [`Renewing`].
struct SysCall;

impl Call for SysCall {
    fn call(&self, handle: u32, msg: &mut MsgDesc) -> isize {
        sys::ipc::call_word(handle, msg).map_or_else(|e| e.word(), |()| 0)
    }

    fn close(&self, handle: u32) {
        let _ = sys::close_typed(handle);
    }
}

/// This row's call right on `endpoint.names`. The kernel gives it to a row that
/// has `imports`, stamped with the row's identity, and it is the only endpoint
/// present at start. Ring 3 has no by-name lookup, so the pool indexes are
/// scanned. Later endpoints come from the name server.
fn find_names_endpoint() -> Option<u32> {
    (0..16u32).find_map(|i| {
        let h = sys::cap_lookup(sys::ty::ENDPOINT.raw(), i);
        (h > 0).then_some(h as u32)
    })
}

/// What the name server said about the terminal.
enum Lookup {
    /// Derived, call-only right on the terminal server.
    Lent(u32),
    /// The name server answered and lent nothing. The row's `imports` omit the
    /// name, or the server does not hold it. Do not retry.
    Refused,
    /// No answer. The name server may not be serving yet.
    Unreachable,
}

fn lookup_terminal(names: u32) -> Lookup {
    let Some(name) = azos_names::pack_name(b"term") else { return Lookup::Refused };
    match NamesClient::new(Ep(names)).lookup(name) {
        Ok(l) => l.get().map_or(Lookup::Refused, |c| Lookup::Lent(c.raw())),
        Err(_) => Lookup::Unreachable,
    }
}

impl Shell {
    fn cwd(&self) -> &[u8] {
        &self.cwd[..self.cwd_len]
    }

    fn absolute(&self, p: &[u8], buf: &mut [u8; path::PATH_MAX]) -> Option<usize> {
        path::join(self.cwd(), p, buf).ok()
    }

    /// The terminal call failed, so there is nothing left to read. Exit non-zero
    /// and the supervisor restarts the shell against the new server. Exit 0 would
    /// leave a console whose server has no client.
    fn terminal_gone(&mut self) -> ! {
        out(b"sh: the terminal server is gone\n");
        sys::exit(1)
    }

    fn next_event(&mut self, ms: u32) -> Event {
        match self.term.read_event(ms) {
            Ok(w) => unpack_event(&w).unwrap_or(Event::new(Kind::Timeout)),
            Err(_) => self.terminal_gone(),
        }
    }

    /// Tell the terminal the status, then exit. `exit 1` fails the session, so
    /// the supervisor restarts the server with the shell. `exit 0` hands the
    /// console back to the kernel.
    fn quit(&mut self, code: i32) -> ! {
        let _ = self.term.hangup(code);
        sys::exit(code)
    }

    /// Finish a line the terminal already started. `first` holds the inline
    /// bytes; `line_chunk` supplies the rest.
    fn line_of(&mut self, first: &Event, buf: &mut [u8; LINE_MAX]) -> usize {
        let total = (first.len as usize).min(LINE_MAX);
        let inline = first.inline();
        let mut got = inline.len().min(total);
        buf[..got].copy_from_slice(&inline[..got]);
        while got < total {
            let c = match self.term.line_chunk(got as u32) {
                Ok(w) => unpack_chunk(&w),
                Err(_) => self.terminal_gone(),
            };
            if !c.valid {
                break;
            }
            let n = (total - got).min(CHUNK_BYTES);
            buf[got..got + n].copy_from_slice(&c.data[..n]);
            got += n;
        }
        got
    }

    /// History entry `back`, counting the newest as 0. `None` when there is none.
    fn history_line(&mut self, back: u32, buf: &mut [u8; LINE_MAX]) -> Option<usize> {
        let mut got = 0usize;
        let mut total = LINE_MAX;
        loop {
            let c = match self.term.history(back, got as u32) {
                Ok(w) => unpack_chunk(&w),
                Err(_) => self.terminal_gone(),
            };
            if !c.valid {
                return (got > 0 || total == 0).then_some(got);
            }
            if got == 0 {
                total = (c.total as usize).min(LINE_MAX);
            }
            let n = (total - got).min(CHUNK_BYTES);
            buf[got..got + n].copy_from_slice(&c.data[..n]);
            got += n;
            if got >= total {
                return Some(got);
            }
        }
    }

    /// One line from the terminal. `None` at end of input (`^D` on an empty line).
    fn read_line(&mut self) -> Option<()> {
        let _ = self.term.begin_line();
        let mut orphan_polls = ORPHAN_POLLS;
        loop {
            let ms = if self.jobs.iter().any(|j| j.used) {
                BG_POLL_MS
            } else if orphan_polls > 0 {
                ORPHAN_POLL_MS
            } else {
                WAIT_FOREVER
            };
            let ev = self.next_event(ms);
            match ev.kind {
                Kind::Line => {
                    let mut buf = [0u8; LINE_MAX];
                    let n = self.line_of(&ev, &mut buf);
                    self.text[..n].copy_from_slice(&buf[..n]);
                    self.text_len = n;
                    return Some(());
                }
                // The terminal already drew `^C` and cleared the line.
                Kind::Interrupt => {
                    self.status = 130;
                    let _ = self.term.begin_line();
                }
                Kind::Eof => {
                    out(b"exit\n");
                    return None;
                }
                Kind::Timeout | Kind::Bytes => {
                    orphan_polls = orphan_polls.saturating_sub(1);
                    if self.reap_background() {
                        let _ = self.term.redraw();
                    }
                }
            }
        }
    }

    /// Reap background jobs that have finished, and print each. `true` when one did.
    fn reap_background(&mut self) -> bool {
        let mut said = false;
        for (j, job) in self.jobs.iter_mut().enumerate() {
            if job.used && job.reap() && job.finished() {
                if !said {
                    out(b"\n");
                }
                out(b"[");
                out_num(j as i64 + 1);
                out(b"] done, status ");
                let mut b = [0u8; 21];
                let n = fmt_status(job.status, &mut b);
                out(&b[..n]);
                out(b"\n");
                job.used = false;
                said = true;
            }
        }
        // A child nobody is waiting on: a job we gave up, or an orphan this
        // subreaper adopted. Reap it so the notice does not wake every later
        // wait, and print a line.
        while let Ok((t, st)) = sys::domain::reap_any(0) {
            if !said {
                out(b"\n");
            }
            out(b"[reaped] tid ");
            out_num(t.raw() as i64);
            out(b", status ");
            let mut b = [0u8; 21];
            let n = fmt_status(st.code(), &mut b);
            out(&b[..n]);
            out(b"\n");
            said = true;
        }
        said
    }

    fn run_line(&mut self) {
        let mut status_buf = [0u8; 21];
        let sn = fmt_status(self.status, &mut status_buf);
        let mut line = [0u8; LINE_MAX];
        let ll = self.text_len;
        line[..ll].copy_from_slice(&self.text[..ll]);
        let scope = Scope { env: &self.env, status: &status_buf[..sn] };
        let mut p = Pipeline::new();
        if let Err(e) = parse(&line[..ll], &scope, &mut p) {
            err_line(b"syntax", e.message());
            self.status = 2;
            return;
        }
        if p.n == 0 {
            return;
        }
        self.line = p;
        let name = self.line.arg(0, 0);
        if self.line.n == 1 && !self.line.background && is_builtin(name) {
            self.status = self.builtin_with_redirect();
            return;
        }
        self.status = self.run_pipeline();
    }

    /// Open a redirection, or a file `cat` reads, under the root directory.
    /// `p` is resolved against the working directory, then `NODE_OPENAT` uses
    /// that path with the leading `/` removed.
    fn open_redirect(&self, p: &[u8], write: bool, append: bool) -> Result<sys::Cap<sys::targets::File>, FsError> {
        let mut abs = [0u8; path::PATH_MAX + 1];
        let mut tmp = [0u8; path::PATH_MAX];
        let n = self.absolute(p, &mut tmp).ok_or(FsError::Invalid)?;
        abs[..n].copy_from_slice(&tmp[..n]);
        abs[n] = 0;
        let flags = if write {
            sys::OpenFlags::WRITE | sys::OpenFlags::CREATE | if append { sys::OpenFlags::APPEND } else { sys::OpenFlags::TRUNCATE }
        } else {
            sys::OpenFlags::READ
        };
        let root = self.root.ok_or(FsError::NotFound)?;
        sys::fs::open_at(root, sys::below_root(&abs[..n + 1]), flags)
    }

    fn builtin_with_redirect(&mut self) -> i32 {
        let c = self.line.cmds[0];
        let mut opened = None;
        if let Redir::File { path, append } = c.stdout {
            let mut pb = [0u8; path::PATH_MAX];
            let w = self.line.word(path);
            pb[..w.len()].copy_from_slice(w);
            match self.open_redirect(&pb[..w.len()], true, append) {
                Ok(f) => opened = Some(f),
                Err(e) => {
                    err_line(w, b"cannot open for writing");
                    return if e == FsError::Denied { 126 } else { 1 };
                }
            }
        }
        self.builtin(opened.as_ref().map_or(Sink::Console, |f| Sink::File(f.as_ref())))
    }

    fn arg(&self, i: usize) -> &[u8] {
        self.line.arg(0, i)
    }

    fn builtin(&mut self, o: Sink) -> i32 {
        let argc = self.line.cmds[0].argc;
        let mut name = [0u8; 16];
        let nl = self.arg(0).len().min(16);
        name[..nl].copy_from_slice(&self.arg(0)[..nl]);
        match &name[..nl] {
            b"help" => {
                o.put(b"builtins: help echo cd pwd exit export unset env jobs wait kill history\n\
                        \x20         true false ls cat uptime type\n\
                        tools (TOOLBOX.ELF): args beep cat echo false host input inspect log ls ntp ps sleep spin true vm wc window yes\n\
                        basic utilities (COREUTIL.ELF): cp mv rm mkdir rmdir touch stat du df find head tail grep sort uniq tr cut tee\n\
                        \x20         date env pwd basename dirname seq printf\n\
                        refused (no native meaning, they say what to use): chmod chown chgrp umask ln kill mkfifo\n\
                        privileged tools: power flight behavior config ota (own row each)\n\
                        other commands: /fat/<NAME>.ELF (8.3 names), run under their own row\n\
                        syntax: a | b | c, < f, > f, >> f, 2> f, 2>&1, &, 'quotes', \"$VAR\", $?\n");
                0
            }
            b"echo" => {
                for i in 1..argc {
                    if i > 1 {
                        o.put(b" ");
                    }
                    o.put(self.arg(i));
                }
                o.put(b"\n");
                0
            }
            b"true" => 0,
            b"false" => 1,
            b"pwd" => {
                o.put(self.cwd());
                o.put(b"\n");
                0
            }
            b"cd" => {
                let target: &[u8] = if argc > 1 { self.arg(1) } else { b"/" };
                let mut abs = [0u8; path::PATH_MAX];
                let Some(n) = self.absolute(target, &mut abs) else {
                    err_line(target, b"path too long");
                    return 1;
                };
                if n > azos_abi::ushell::SPAWN_CWD_MAX {
                    err_line(target, b"path too long");
                    return 1;
                }
                if !is_dir(&abs[..n]) {
                    err_line(target, b"not a directory");
                    return 1;
                }
                self.cwd[..n].copy_from_slice(&abs[..n]);
                self.cwd_len = n;
                0
            }
            b"exit" => {
                let code = if argc > 1 { parse_num(self.arg(1)).unwrap_or(2) as i32 } else { exit_code_of(self.status) };
                self.quit(code)
            }
            b"export" => {
                for i in 1..argc {
                    let mut kv = [0u8; 128];
                    let a = self.arg(i);
                    let n = a.len().min(kv.len());
                    kv[..n].copy_from_slice(&a[..n]);
                    let kv = &kv[..n];
                    let ok = match kv.iter().position(|&b| b == b'=') {
                        Some(eq) => self.env.set(&kv[..eq], &kv[eq + 1..]),
                        None => self.env.get(kv).is_some() || self.env.set(kv, b""),
                    };
                    if !ok {
                        err_line(kv, b"environment full or bad name");
                        return 1;
                    }
                }
                0
            }
            b"unset" => {
                for i in 1..argc {
                    let mut k = [0u8; 64];
                    let a = self.arg(i);
                    let n = a.len().min(k.len());
                    k[..n].copy_from_slice(&a[..n]);
                    self.env.unset(&k[..n]);
                }
                0
            }
            b"env" => {
                for kv in self.env.entries() {
                    o.put(kv);
                    o.put(b"\n");
                }
                0
            }
            b"history" => {
                // The terminal stores newest first. Collect the lines, then print oldest first.
                let mut buf = [0u8; LINE_MAX];
                let mut n = 0u32;
                while n < 64 && self.history_line(n, &mut buf).is_some() {
                    n += 1;
                }
                for back in (0..n).rev() {
                    if let Some(l) = self.history_line(back, &mut buf) {
                        o.put(&buf[..l]);
                        o.put(b"\n");
                    }
                }
                0
            }
            b"jobs" => {
                for (j, job) in self.jobs.iter().enumerate() {
                    if job.used {
                        out(b"[");
                        out_num(j as i64 + 1);
                        out(b"] running, tids");
                        for i in 0..job.n {
                            out(b" ");
                            out_num(job.tids[i] as i64);
                        }
                        out(b"\n");
                    }
                }
                0
            }
            b"wait" => {
                let mut st = 0;
                for j in 0..JOBS {
                    if self.jobs[j].used {
                        st = self.wait_job(j);
                        self.jobs[j].used = false;
                    }
                }
                st
            }
            b"kill" => self.kill_builtin(),
            b"uptime" => {
                let ms = sys::vdso_uptime_ms();
                out(b"up ");
                out_num((ms / 1000) as i64);
                out(b".");
                let frac = ms % 1000;
                if frac < 100 {
                    out(b"0");
                }
                if frac < 10 {
                    out(b"0");
                }
                out_num(frac as i64);
                out(b" s\n");
                0
            }
            b"ls" => {
                let target: &[u8] = if argc > 1 { self.arg(1) } else { b"." };
                let mut abs = [0u8; path::PATH_MAX + 1];
                let mut tmp = [0u8; path::PATH_MAX];
                let Some(n) = self.absolute(target, &mut tmp) else { return 1 };
                abs[..n].copy_from_slice(&tmp[..n]);
                abs[n] = 0;
                let mut idx = 0u32;
                let Ok((root, dir)) = sys::fs::beneath_root(&abs[..n + 1]) else { return 1 };
                loop {
                    let mut nm = [0u8; sys::READDIR_NAME_BYTES];
                    let Ok(Some(entry)) = sys::fs::readdir_at(root, dir, idx, &mut nm) else { break };
                    let l = nm.iter().position(|&b| b == 0).unwrap_or(nm.len());
                    o.put(&nm[..l]);
                    if entry.is_dir {
                        o.put(b"/");
                    }
                    o.put(b"\n");
                    idx += 1;
                }
                if idx == 0 && !is_dir(&abs[..n]) {
                    err_line(target, b"no such directory");
                    return 1;
                }
                0
            }
            b"cat" => {
                let mut st = 0;
                for i in 1..argc {
                    let mut pb = [0u8; path::PATH_MAX];
                    let a = self.arg(i);
                    let al = a.len().min(pb.len());
                    pb[..al].copy_from_slice(&a[..al]);
                    match self.open_redirect(&pb[..al], false, false) {
                        Ok(f) => {
                            let mut b = [0u8; 512];
                            while let Ok(r @ 1..) = sys::fs::read(f.as_ref(), &mut b) {
                                o.put(&b[..r]);
                            }
                        }
                        Err(_) => {
                            err_line(&pb[..al], b"no such file");
                            st = 1;
                        }
                    }
                }
                st
            }
            b"type" => {
                for i in 1..argc {
                    let a = self.arg(i);
                    o.put(a);
                    if is_builtin(a) {
                        o.put(b": builtin\n");
                    } else if path::is_applet(a) {
                        o.put(if path::applet_image(a) == Some(path::COREUTIL) {
                            &b": COREUTIL.ELF applet\n"[..]
                        } else {
                            &b": TOOLBOX.ELF applet\n"[..]
                        });
                    } else {
                        let mut pb = [0u8; path::PATH_MAX];
                        match self.resolve(a, &mut pb) {
                            Ok(n) => {
                                o.put(b": ");
                                o.put(&pb[..n]);
                                o.put(b"\n");
                            }
                            Err(e) => {
                                o.put(b": ");
                                o.put(e.message());
                                o.put(b"\n");
                            }
                        }
                    }
                }
                0
            }
            _ => 127,
        }
    }

    /// Domain handle of the live stage whose TID is `tid`. The shell can stop
    /// only a process it spawned and has not reaped.
    fn domain_of(&self, tid: u32) -> Option<u32> {
        self.jobs.iter().filter(|j| j.used).find_map(|j| {
            (0..j.n).find(|&i| !j.done[i] && j.tids[i] == tid).map(|i| j.doms[i]).filter(|&d| d != 0)
        })
    }

    fn kill_builtin(&mut self) -> i32 {
        let argc = self.line.cmds[0].argc;
        let mut force = false;
        let mut first = 1;
        if argc > 1 && (self.arg(1) == b"-9" || self.arg(1) == b"-KILL") {
            force = true;
            first = 2;
        }
        let mut st = 0;
        for i in first..argc {
            let a = self.arg(i);
            if let Some(j) = a.strip_prefix(b"%") {
                match parse_num(j).filter(|&j| j >= 1 && (j as usize) <= JOBS && self.jobs[j as usize - 1].used) {
                    Some(j) => self.jobs[j as usize - 1].stop(force),
                    None => {
                        err_line(a, b"no such job");
                        st = 1;
                    }
                }
                continue;
            }
            match parse_num(a) {
                Some(t) if t > 0 => {
                    let how = if force { sys::KILL_FORCE } else { sys::KILL_REQUEST };
                    let stopped = self.domain_of(t as u32).map(|d| sys::domain_stop(d, how, sys::StopReason::OPERATOR, sys::KILL_SUBTREE));
                    if stopped.is_none_or(|n| n < 0) {
                        err_line(a, b"no such descendant (only the shell's own children can be stopped)");
                        st = 1;
                    }
                }
                _ => {
                    err_line(a, b"not a TID or %job");
                    st = 1;
                }
            }
        }
        st
    }

    fn resolve(&self, name: &[u8], out_path: &mut [u8; path::PATH_MAX]) -> Result<usize, path::PathError> {
        let pv: &[u8] = self.env.get(b"PATH").unwrap_or(path::DEFAULT_PATH);
        let mut pvb = [0u8; 128];
        let pl = pv.len().min(pvb.len());
        pvb[..pl].copy_from_slice(&pv[..pl]);
        let mut exists = |p: &[u8]| is_file(p);
        path::resolve(name, self.cwd(), &pvb[..pl], &mut exists, out_path)
    }

    /// `dir`, resolved against the working directory, taken from the shell's
    /// root as a `Cap<Dir>` carrying `rights`.
    fn mint_jail(&self, dir: &[u8], rights: sys::CapPerms) -> Result<sys::Cap<sys::targets::Dir>, FsError> {
        let mut abs = [0u8; path::PATH_MAX + 1];
        let mut tmp = [0u8; path::PATH_MAX];
        let n = self.absolute(dir, &mut tmp).ok_or(FsError::Invalid)?;
        abs[..n].copy_from_slice(&tmp[..n]);
        abs[n] = 0;
        let root = self.root.ok_or(FsError::NotFound)?;
        sys::fs::subdir(root, sys::below_root(&abs[..n + 1]), rights)
    }

    fn job_id(&mut self) -> u32 {
        let id = self.next_job;
        self.next_job = self.next_job.checked_add(1).unwrap_or(1);
        id
    }

    fn run_pipeline(&mut self) -> i32 {
        let n = self.line.n;
        let id = self.job_id();
        let mut tids = [0u32; parse::MAX_STAGES];
        let mut doms = [0u32; parse::MAX_STAGES];
        let mut spawned = 0usize;
        let mut prev_read: Option<u32> = None;
        let mut failure = 0i32;
        for s in 0..n {
            let c = self.line.cmds[s];
            // `jail [-w] DIR command` runs with the minted directory as its root
            // (`Role::Dir`).
            let mut words = [&b""[..]; parse::MAX_ARGS];
            let nwords = c.argc.min(words.len());
            for (i, w) in words.iter_mut().enumerate().take(nwords) {
                *w = self.line.arg(s, i);
            }
            let mut skip = 0;
            let mut jailed: Option<sys::Cap<sys::targets::Dir>> = None;
            if words[0] == b"jail" {
                match jail::split(&words[..nwords]) {
                    Ok(j) => match self.mint_jail(j.dir, j.rights) {
                        Ok(d) => {
                            skip = j.skip;
                            jailed = Some(d);
                        }
                        Err(e) => {
                            err_line(j.dir, if e == FsError::Denied || matches!(e, FsError::Cap(_)) { b"not permitted" } else if e == FsError::Unsupported { b"not supported by this build" } else { b"cannot make a root of it" });
                            failure = 1;
                            break;
                        }
                    },
                    Err(e) => {
                        err_line(b"jail", e.message());
                        failure = 2;
                        break;
                    }
                }
            }
            let name = self.line.arg(s, skip);
            let mut image = [0u8; path::PATH_MAX + 1];
            let il;
            if let Some(img) = path::applet_image(name) {
                il = img.len();
                image[..il].copy_from_slice(img);
            } else if is_builtin(name) {
                err_line(name, b"builtin cannot run in a pipeline or in the background");
                failure = 2;
                break;
            } else {
                let mut pb = [0u8; path::PATH_MAX];
                match self.resolve(name, &mut pb) {
                    Ok(len) => {
                        image[..len].copy_from_slice(&pb[..len]);
                        il = len;
                    }
                    Err(e) => {
                        err_line(name, e.message());
                        failure = 127;
                        break;
                    }
                }
            }
            image[il] = 0;

            let mut rb = ReqBuilder::new();
            for i in skip..c.argc {
                if !rb.arg(self.line.arg(s, i)) {
                    err_line(name, b"arguments too long");
                    failure = 2;
                    break;
                }
            }
            if failure != 0 {
                break;
            }
            for kv in self.env.entries() {
                let _ = rb.env(kv);
            }
            // A jailed command starts at `/`. The shell's directory is not a name
            // inside that root.
            rb.cwd(if jailed.is_some() { b"/" } else { self.cwd() });
            if let Some(d) = &jailed {
                rb.role(Role::Dir, Lend::Handle(d.raw()));
            }

            let mut opened: [Option<u32>; 3] = [None; 3];
            // Pipe ends this stage shares. They are not moved. The kernel counts
            // them for the child at spawn; we keep ours and close them once the
            // child is running.
            // `stdout_h` is what `Out` names, so `2>&1` can reuse it.
            let mut shared_in: Option<u32> = None;
            let mut shared_out: Option<u32> = None;
            let mut stdout_h: Option<u32> = None;
            if let Some(r) = prev_read.take() {
                match sys::pipe::region_of(r) {
                    Ok((cap, _)) => {
                        rb.role(Role::In, Lend::Handle(cap));
                        shared_in = Some(r);
                    }
                    Err(_) => {
                        err_line(b"pipe", b"cannot share the pipe with the next stage");
                        failure = 1;
                        let _ = sys::pipe::close(r);
                        break;
                    }
                }
            } else if let Some(sp) = c.stdin {
                let mut pb = [0u8; path::PATH_MAX];
                let w = self.line.word(sp);
                pb[..w.len()].copy_from_slice(w);
                match self.open_redirect(&pb[..w.len()], false, false).map(sys::Cap::into_raw) {
                    Ok(h) => {
                        rb.role(Role::In, Lend::Handle(h));
                        opened[0] = Some(h);
                    }
                    Err(_) => {
                        err_line(w, b"cannot open for reading");
                        failure = 1;
                        break;
                    }
                }
            }
            let mut next_read = None;
            if s + 1 < n {
                let ends = match sys::pipe::create() {
                    Ok(e) => e,
                    Err(_) => {
                        err_line(b"pipe", b"no pipe available");
                        failure = 1;
                        if let Some(h) = opened[0] {
                            let _ = sys::close_typed(h);
                        }
                        if let Some(r) = shared_in {
                            let _ = sys::pipe::close(r);
                        }
                        break;
                    }
                };
                match sys::pipe::region_of(ends[1]) {
                    Ok((cap, _)) => {
                        rb.role(Role::Out, Lend::Handle(cap));
                        stdout_h = Some(cap);
                        shared_out = Some(ends[1]);
                    }
                    Err(_) => {
                        err_line(b"pipe", b"cannot share the pipe with the stage");
                        failure = 1;
                        let _ = sys::pipe::close(ends[0]);
                        let _ = sys::pipe::close(ends[1]);
                        if let Some(h) = opened[0] {
                            let _ = sys::close_typed(h);
                        }
                        if let Some(r) = shared_in {
                            let _ = sys::pipe::close(r);
                        }
                        break;
                    }
                }
                next_read = Some(ends[0]);
            } else if let Redir::File { path: sp, append } = c.stdout {
                let mut pb = [0u8; path::PATH_MAX];
                let w = self.line.word(sp);
                pb[..w.len()].copy_from_slice(w);
                match self.open_redirect(&pb[..w.len()], true, append).map(sys::Cap::into_raw) {
                    Ok(h) => {
                        rb.role(Role::Out, Lend::Handle(h));
                        opened[1] = Some(h);
                        stdout_h = Some(h);
                    }
                    Err(_) => {
                        err_line(w, b"cannot open for writing");
                        failure = 1;
                        if let Some(h) = opened[0] {
                            let _ = sys::close_typed(h);
                        }
                        if let Some(r) = shared_in {
                            let _ = sys::pipe::close(r);
                        }
                        break;
                    }
                }
            } else {
                rb.console();
            }
            match c.stderr {
                Redir::ToStdout => {
                    match stdout_h {
                        Some(h) => rb.role(Role::Log, Lend::Handle(h)),
                        None => rb.console(),
                    };
                }
                Redir::File { path: sp, append } => {
                    let mut pb = [0u8; path::PATH_MAX];
                    let w = self.line.word(sp);
                    pb[..w.len()].copy_from_slice(w);
                    match self.open_redirect(&pb[..w.len()], true, append).map(sys::Cap::into_raw) {
                        Ok(h) => {
                            rb.role(Role::Log, Lend::Handle(h));
                            opened[2] = Some(h);
                        }
                        Err(_) => {
                            err_line(w, b"cannot open for writing");
                            rb.console();
                        }
                    }
                }
                Redir::None => {
                    rb.console();
                }
            }

            // Foreground, first stage, no `<`: it reads the terminal. The console
            // stays lent until the stage exits, and the kernel only does that
            // lend for a Linux image.
            let console_in = !self.line.background && spawned == 0 && c.stdin.is_none();
            // A native stage is offered its own terminal as `In`: a call right
            // badged with the job. The kernel moves that right only into a row
            // that receives `term`. Any other row starts with no `In`, and our
            // copy dies with the lend. Focus moves to the job before it runs,
            // so the first call is answered. When focus returns, the terminal
            // server revokes the right wherever it landed.
            if console_in {
                if let Some(t) = self.term.lend_job(id).ok().and_then(|l| l.get()) {
                    rb.role(Role::In, Lend::Terminal(t.raw()));
                    let _ = self.term.set_foreground(id);
                }
            }
            let mut r = rb.finish(
                sys::SPAWN_F_DIE_WITH_PARENT | sys::SPAWN_F_DOMAIN_CAP | if console_in { sys::SPAWN_F_CONSOLE_IN } else { 0 },
            );
            let tid = match sys::domain::launch_for(&image[..il]) {
                Ok(launch) => sys::spawn_ex(launch, &image[..il + 1], Some(&mut r)),
                Err(e) => e.word(),
            };
            // On success the directory belongs to the child. Our handle is stale,
            // and dropping it would close a stale word. A refused spawn leaves
            // the directory ours, so the drop closes it.
            if tid > 0 {
                if let Some(d) = jailed.take() {
                    let _ = d.into_raw();
                }
            }
            if tid <= 0 {
                spawn_error(name, tid);
                failure = match tid {
                    r if r == -(sys::Status::Denied as isize) => 126,
                    _ => 127,
                };
                // Nothing moved. The files and pipe ends are still ours. A refused
                // spawn counted no pipe ends for the child.
                for h in opened.iter().flatten() {
                    let _ = sys::close_typed(*h);
                }
                for t in [shared_in, shared_out].into_iter().flatten() {
                    let _ = sys::pipe::close(t);
                }
                if let Some(nr) = next_read {
                    let _ = sys::pipe::close(nr);
                }
                break;
            }
            // The child has its ends. Close ours. A write end left here would
            // hold the next stage's input open.
            for t in [shared_in, shared_out].into_iter().flatten() {
                let _ = sys::pipe::close(t);
            }
            tids[spawned] = tid as u32;
            doms[spawned] = r.domain_cap;
            spawned += 1;
            prev_read = next_read;
        }
        if let Some(r) = prev_read {
            let _ = sys::pipe::close(r);
        }
        let mut job = NO_JOB;
        job.used = true;
        job.id = id;
        job.n = spawned;
        job.tids = tids;
        job.doms = doms;
        if failure != 0 {
            // Stop the stages that did start. The ones after them are not coming.
            job.stop(true);
            let _ = self.wait_job_inline(&mut job);
            return failure;
        }
        if self.line.background {
            match self.jobs.iter().position(|j| !j.used) {
                Some(j) => {
                    self.jobs[j] = job;
                    out(b"[");
                    out_num(j as i64 + 1);
                    out(b"]");
                    for i in 0..spawned {
                        out(b" ");
                        out_num(tids[i] as i64);
                    }
                    out(b"\n");
                    0
                }
                None => {
                    out(b"sh: job table full; running in the foreground\n");
                    self.wait_job_inline(&mut job)
                }
            }
        } else {
            self.wait_job_inline(&mut job)
        }
    }

    fn wait_job(&mut self, j: usize) -> i32 {
        let mut job = self.jobs[j];
        let st = self.wait_job_inline(&mut job);
        self.jobs[j] = job;
        st
    }

    /// Wait while this job holds the terminal focus. `^C` arrives as an
    /// `Interrupt` for it: ask it to stop, then force it after the grace or a
    /// second `^C`. Other keystrokes stay with the terminal as type-ahead.
    fn wait_job_inline(&mut self, job: &mut Job) -> i32 {
        let mut asked_at: Option<u64> = None;
        let mut forced = false;
        let mut poll = POLL_MIN_MS;
        let _ = self.term.set_foreground(job.id);
        loop {
            job.reap();
            if job.finished() {
                break;
            }
            let ev = self.next_event(poll);
            match ev.kind {
                Kind::Interrupt => {
                    if asked_at.is_none() {
                        job.stop(false);
                        asked_at = Some(sys::vdso_uptime_ms());
                    } else if !forced {
                        job.stop(true);
                        forced = true;
                    }
                    poll = POLL_MIN_MS;
                }
                _ => poll = (poll * 2).min(POLL_MAX_MS),
            }
            if let Some(t) = asked_at {
                if !forced && sys::vdso_uptime_ms().saturating_sub(t) >= GRACE_MS {
                    job.stop(true);
                    forced = true;
                }
            }
        }
        let _ = self.term.set_foreground(0);
        job.status
    }
}

fn spawn_error(name: &[u8], rc: isize) {
    let why: &[u8] = match rc {
        r if r == -(sys::Status::Denied as isize) => b"not permitted (no profile, no topology row, or no launch grant for this image)",
        r if r == -(sys::Status::CapKind as isize) => b"a redirection named the wrong kind of handle",
        r if r == -(sys::Status::CapPerms as isize) => b"a redirection asked for rights the shell does not hold",
        r if r == -(sys::Status::CapStale as isize) => b"a redirection's handle is stale",
        r if r == -(sys::Status::TableFull as isize) => b"too many handles for the child",
        r if r == -(sys::Status::Invalid as isize) => b"bad request",
        r if r == -(sys::Status::NoMemory as isize) => b"no room for the arguments",
        _ => b"could not start",
    };
    err_line(name, why);
}

const BUILTINS: &[&[u8]] = &[
    b"help", b"echo", b"cd", b"pwd", b"exit", b"export", b"unset", b"env", b"jobs", b"wait", b"kill",
    b"history", b"true", b"false", b"ls", b"cat", b"uptime", b"type",
];

fn is_builtin(name: &[u8]) -> bool {
    BUILTINS.iter().any(|b| *b == name)
}

fn parse_num(s: &[u8]) -> Option<i64> {
    if s.is_empty() || s.len() > 18 {
        return None;
    }
    let mut v: i64 = 0;
    for &c in s {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as i64;
    }
    Some(v)
}

fn stat(p: &[u8]) -> Option<sys::Stat> {
    let mut z = [0u8; path::PATH_MAX + 1];
    let n = p.len().min(path::PATH_MAX);
    z[..n].copy_from_slice(&p[..n]);
    let (root, name) = sys::fs::beneath_root(&z[..n + 1]).ok()?;
    sys::fs::stat_at(root, name).ok()
}

fn is_dir(p: &[u8]) -> bool {
    p == b"/" || stat(p).is_some_and(|s| s.is_dir())
}

fn is_file(p: &[u8]) -> bool {
    stat(p).is_some_and(|s| !s.is_dir())
}

static SHELL: sys::Lock<Shell> = sys::Lock::new(Shell {
    root: None,
    env: Env::new(),
    cwd: [0; path::PATH_MAX],
    cwd_len: 0,
    status: 0,
    jobs: [NO_JOB; JOBS],
    line: Pipeline::new(),
    term: TerminalClient::new(Renewing::new(SysCall, 0, [0; azos_names::NAME_WORDS], 0)),
    next_job: 1,
    text: [0; LINE_MAX],
    text_len: 0,
});

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    // One reference, held for the life of the program.
    let sh = SHELL.lock().leak();
    // Where the spawner placed the shell. Every path opens under this directory,
    // and `cd` starts at the place inside it.
    let here = sys::fs::here().ok();
    sh.root = here.map(|h| h.dir);
    let start = here.map_or(&b"/"[..], |h| h.at);
    sh.cwd[..start.len()].copy_from_slice(start);
    sh.cwd_len = start.len();
    let _ = sh.env.set(b"PATH", path::DEFAULT_PATH);
    // Console login stores the user's name on the session. A system shell has none.
    let user = sys::config(b"USER");
    if let Some(u) = user {
        let _ = sh.env.set(b"USER", u);
    }
    // Child subreaper (`DOMAIN_SUBREAPER`). A process a job leaves behind is
    // adopted here and reaped in `reap_background`, so it still has a parent.
    let _ = sys::domain::subreaper(sys::domain::Subreaper::Set);

    // `term` is an endpoint the name server lends, and the server behind it.
    // The name server is supposed to be up first. Ask again until it answers;
    // it may not have run yet.
    let Some(names) = find_names_endpoint() else {
        out(b"sh: no name service (the row imports nothing)\n");
        sys::exit(1);
    };
    let t0 = sys::vdso_uptime_ms();
    let ep = loop {
        match lookup_terminal(names) {
            Lookup::Lent(ep) => break ep,
            Lookup::Refused => {
                out(b"sh: the name server lends no terminal (is `term` in this row's imports?)\n");
                sys::exit(1);
            }
            Lookup::Unreachable if sys::vdso_uptime_ms().saturating_sub(t0) < CONNECT_MS => sys::sleep(10),
            Lookup::Unreachable => {
                out(b"sh: the name server did not answer\n");
                sys::exit(1);
            }
        }
    };
    let Some(term_name) = azos_names::pack_name(b"term") else { sys::exit(1) };
    sh.term = TerminalClient::new(Renewing::new(SysCall, names, term_name, ep));
    let t0 = sys::vdso_uptime_ms();
    let size = loop {
        match sh.term.size() {
            Ok(v) => break v,
            Err(_) if sys::vdso_uptime_ms().saturating_sub(t0) < CONNECT_MS => sys::sleep(10),
            Err(_) => {
                out(b"sh: the terminal server did not answer\n");
                sys::exit(1);
            }
        }
    };
    let (cols, rows) = unpack_size(size);
    let mut nb = [0u8; 21];
    let n = fmt_num(cols as i64, &mut nb);
    let _ = sh.env.set(b"COLUMNS", &nb[..n]);
    let n = fmt_num(rows as i64, &mut nb);
    let _ = sh.env.set(b"LINES", &nb[..n]);
    // The terminal outlives a shell that died. Set it back to cooked, echoing,
    // with this shell in focus.
    let _ = sh.term.set_mode(false);
    let _ = sh.term.set_echo(true);
    let _ = sh.term.set_foreground(0);
    let mut text = [0u8; 32];
    let plen = ident::prompt(user, PROMPT, &mut text);
    let mut prompt = [0u64; PROMPT_WORDS];
    pack_bytes(&text[..plen], &mut prompt);
    let _ = sh.term.set_prompt(plen as u32, prompt);

    out(b"[sh] AzOS user shell; 'help' lists what it runs\n");
    loop {
        if sh.read_line().is_none() {
            sh.quit(0);
        }
        sh.run_line();
    }
}
