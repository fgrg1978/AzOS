// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Terminal server for one client. Accept blocks, so [`Terminal::read_event`] waits on the console inside the call.
//! With a login gate, the secure-attention key ends the session before the prompt is drawn. Badge 0 is the client. A lent job may call [`JOB_OPS`] only while it has the focus.

use crate::disc::{Discipline, Event as DEvent};
use crate::input::Input;
use crate::mouse::Sink;
use crate::secure::{wipe, wipe_words, Echo, Prompt, Step};
use azos_login::{pack_credential, pack_name, state, status, CREDENTIAL_WORDS, NAME_WORDS};
use azos_rings::region::SpscRing;
use azos_term::{
    pack_chunk, pack_event, pack_size, unpack_bytes, Event, EventWords, JobTerminal, Kind, Lent, MsgDesc, Terminal,
    TerminalIdl, CHUNK_BYTES, JOB_OPS, JOB_WAIT_MAX_MS, LENT_JOB_RIGHTS, PROMPT_MAX, PROMPT_WORDS, WAIT_FOREVER,
};

/// The kernel's RX owner side of the console.
pub trait Console {
    /// At most `buf.len()` typed bytes, waiting up to `timeout_ns` (`None`: until some arrive).
    /// The count read, 0 on timeout, negative if the console cannot be read.
    fn read(&mut self, buf: &mut [u8], timeout_ns: Option<u64>) -> isize;
    fn write(&mut self, b: &[u8]);
    /// Monotonic nanoseconds for the double-click clock and wait deadlines. No system call: the vDSO page.
    fn now_ns(&self) -> u64;
    /// Ask the renderer to draw the overlay. The byte itself is not drawn.
    fn refresh(&mut self);
    /// A call capability on the terminal endpoint, badged `job`, minted from the server's own. Its handle, or `None`.
    fn mint_job(&mut self, job: u32) -> Option<u32>;
    /// Revoke what [`Console::mint_job`] made, and anything derived or lent from it, wherever it sits.
    fn revoke_job(&mut self, handle: u32);
}

pub trait Gate {
    /// [`state::OPEN`] (nobody enrolled), [`state::LOCKED`], or [`state::SESSION`]. A service that cannot be reached is `LOCKED`.
    /// Asked only on a gated console (the call right is minted for none other: `azos_topology::builder::login_call_withheld`).
    fn state(&mut self) -> u32;
    fn login(&mut self, user: [u64; NAME_WORDS], credential: [u64; CREDENTIAL_WORDS]) -> u32;
    /// Stop the shell and everything beneath it. `true` only when the service says none is left (`ended::OK`).
    /// A shell that survived, or a service that cannot be asked, is `false`: the prompt is not drawn while something of the last user may still run.
    fn end(&mut self) -> bool;
}

/// Lookup of the call right on the login service, by the endpoint it names (`CAP_INFO_ENDPOINT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginRight {
    /// Held: the console is gated, ask the service.
    Held(u32),
    /// The row grants none (withheld where nobody is enrolled). No gate.
    NotGranted,
    /// Granted and not held. The console is gated, the service cannot be asked, and nobody is let in.
    Missing,
}

impl LoginRight {
    /// A positive handle is held. `NotFound` means none was granted. Anything else was granted and is not held, or the lookup failed.
    pub fn of(rc: isize) -> Self {
        if rc > 0 {
            LoginRight::Held(rc as u32)
        } else if rc == azos_abi::error::Status::NotFound.to_syscall_ret() as isize {
            LoginRight::NotGranted
        } else {
            LoginRight::Missing
        }
    }
}

pub fn gate_state(right: LoginRight, ask: impl FnOnce(u32) -> Option<u32>) -> u32 {
    match right {
        LoginRight::NotGranted => state::OPEN,
        LoginRight::Missing => state::LOCKED,
        LoginRight::Held(ep) => ask(ep).unwrap_or(state::LOCKED),
    }
}

/// No login service: nobody is enrolled, the console is the system's.
pub struct NoGate;

impl Gate for NoGate {
    fn state(&mut self) -> u32 {
        state::OPEN
    }
    fn login(&mut self, _: [u64; NAME_WORDS], _: [u64; CREDENTIAL_WORDS]) -> u32 {
        status::NOT_NOW
    }
    fn end(&mut self) -> bool {
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// No gate: the shell is served.
    Open,
    /// Gated, nobody logged in. Nothing is served.
    Locked,
    /// Gated, and a user's shell is the client.
    Session,
}

struct Typed<'a> {
    d: &'a mut Discipline,
    attention: &'a mut bool,
}

impl Sink for Typed<'_> {
    fn push(&mut self, bytes: &[u8]) {
        self.d.push(bytes);
    }

    /// A mouse report is the client's. While a job has the focus nothing reads it, and holding it would replay it into the line editor when the job ends.
    fn report(&mut self, bytes: &[u8]) {
        if self.d.foreground() == 0 {
            self.d.push(bytes);
        }
    }

    fn attention(&mut self) {
        *self.attention = true;
    }
}

/// Sink while the secure prompt or the locked wait owns the input. Key and mouse bytes are ignored. The chord restarts it.
struct Quiet<'a>(&'a mut bool);

impl Sink for Quiet<'_> {
    fn push(&mut self, _: &[u8]) {}

    fn report(&mut self, _: &[u8]) {}

    fn attention(&mut self) {
        *self.0 = true;
    }
}

/// Bytes typed after the serial secure-attention key in the same read, kept for the prompt.
const CARRY_MAX: usize = 64;

/// The canary's sink: bytes go nowhere.
#[cfg(feature = "canary-drop-input")]
struct Nothing;

#[cfg(feature = "canary-drop-input")]
impl Sink for Nothing {
    fn push(&mut self, _: &[u8]) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobLend {
    /// The job, and the badge of the capability.
    pub job: u32,
    /// The server's badged copy: the root of what was lent.
    handle: u32,
    /// The client's mode and echo when it lent the terminal.
    raw: bool,
    echo: bool,
}

/// Serve one request into `rep`. The caller is the badge the kernel stamped ([`Service::caller`]).
/// No badge word (the register form), or a call [`Service::admits`] refuses, gets `IdlError::Refused` and changes nothing.
pub fn serve<C: Console, G: Gate>(svc: &mut Service<C, G>, req: &MsgDesc, rep: &mut MsgDesc) {
    let op = azos_idl::header_op(req.words[0]);
    let badged = req.flags & azos_abi::ipc_msg::MSG_BADGED != 0;
    svc.caller = req.badge as u32;
    if !badged || !svc.admits(op) {
        azos_idl::refuse(rep);
        return;
    }
    let _ = TerminalIdl::dispatch(svc, req, rep);
}

pub struct Service<C: Console, G: Gate = NoGate> {
    pub d: Discipline,
    pub con: C,
    /// The client hung up with this status: the server ends after answering.
    pub hung_up: Option<i32>,
    pub inp: Option<Input<SpscRing>>,
    pub gate: G,
    pub mode: Mode,
    /// Serial secure-attention byte. 0 means none (a keyboard chord only).
    pub sak_serial: u8,
    prompt: Prompt,
    /// The chord was pressed (set by the input sink).
    attention: bool,
    carry: [u8; CARRY_MAX],
    carry_len: usize,
    /// The badge of the call being served: 0 for the client.
    pub caller: u32,
    pub lent: Option<JobLend>,
}

#[cfg(test)]
impl<C: Console> Service<C, NoGate> {
    pub const fn new(con: C) -> Self {
        Self::with_gate(con, NoGate)
    }
}

impl<C: Console, G: Gate> Service<C, G> {
    pub const fn with_gate(con: C, gate: G) -> Self {
        Self {
            d: Discipline::new(),
            con,
            hung_up: None,
            inp: None,
            gate,
            mode: Mode::Open,
            sak_serial: 0,
            prompt: Prompt::new(),
            attention: false,
            carry: [0; CARRY_MAX],
            carry_len: 0,
            caller: 0,
            lent: None,
        }
    }

    /// Badge 0 may call everything. The lent job may call [`JOB_OPS`] while it has the focus. Any other badge, nothing.
    pub fn admits(&self, op: u16) -> bool {
        if self.caller == 0 {
            return true;
        }
        self.lent.is_some_and(|l| l.job == self.caller)
            && self.d.foreground() == self.caller
            && JOB_OPS.contains(&op)
    }

    /// End the lend, if any. Revoke the job's capability and put back the client's mode and echo.
    fn end_lend(&mut self) {
        if let Some(l) = self.lent.take() {
            self.con.revoke_job(l.handle);
            self.d.forget_delivered();
            #[cfg(not(feature = "canary-keep-mode"))]
            {
                self.d.set_raw(l.raw);
                self.d.set_echo(l.echo);
            }
        }
    }

    fn pump_input(&mut self) {
        let Some(inp) = self.inp.as_mut() else { return };
        // The canary takes the events and hands the terminal input nothing. Leaving them would keep the server from sleeping.
        let now = self.con.now_ns();
        #[cfg(feature = "canary-drop-input")]
        inp.pump(now, &mut Nothing);
        #[cfg(not(feature = "canary-drop-input"))]
        inp.pump(now, &mut Typed { d: &mut self.d, attention: &mut self.attention });
        if inp.flush_overlay() {
            self.con.refresh();
        }
    }

    fn flush(&mut self) {
        let o = self.d.take_output();
        if !o.is_empty() {
            self.con.write(o);
        }
    }

    fn event_of(&self, ev: DEvent) -> Event {
        let mut e;
        match ev {
            DEvent::Line => {
                e = Event::new(Kind::Line);
                let l = self.d.line();
                e.len = l.len() as u16;
                let n = l.len().min(CHUNK_BYTES);
                e.data[..n].copy_from_slice(&l[..n]);
            }
            DEvent::Bytes(n) => {
                e = Event::new(Kind::Bytes);
                e.len = n as u16;
                e.data[..n].copy_from_slice(&self.d.raw()[..n]);
            }
            DEvent::Interrupt(job) => {
                e = Event::new(Kind::Interrupt);
                e.job = job;
            }
            DEvent::Eof => e = Event::new(Kind::Eof),
        }
        e
    }
}

impl<C: Console, G: Gate> Service<C, G> {
    /// Call once, before serving.
    pub fn gate_up(&mut self) {
        self.mode = match self.gate.state() {
            state::OPEN => Mode::Open,
            state::SESSION => Mode::Session,
            _ => Mode::Locked,
        };
    }

    pub fn guarded(&self) -> bool {
        self.mode != Mode::Open
    }

    pub fn locked(&self) -> bool {
        self.mode == Mode::Locked
    }

    /// End the session. `false` leaves it, and `mode`, unchanged, and the person is told.
    fn end_session(&mut self) -> bool {
        if self.gate.end() {
            self.end_lend();
            self.mode = Mode::Locked;
            return true;
        }
        self.say(b"\n[AzOS] the session's shell did not stop: no login is taken until it does\n");
        false
    }

    /// The session's client hung up: end the session and lock.
    /// While the shell survives the forced stop, the console stays unserved and the secure-attention key asks again. `false`: the console cannot be read, and the caller ends with the session still recorded.
    pub fn session_ended(&mut self) -> bool {
        self.hung_up = None;
        while !self.end_session() {
            if !self.await_attention() {
                return false;
            }
        }
        true
    }

    fn say(&mut self, text: &[u8]) {
        self.con.write(text);
    }

    fn banner(&mut self) {
        self.say(b"\n[AzOS] press Ctrl+Alt+Del");
        if self.sak_serial != 0 {
            let key = [self.sak_serial.wrapping_add(0x40)];
            self.say(b" (or ^");
            self.con.write(&key);
            self.say(b" on a serial line)");
        }
        self.say(b" to log in\n");
    }

    fn pump_quiet(&mut self) {
        let Some(inp) = self.inp.as_mut() else { return };
        let now = self.con.now_ns();
        inp.pump(now, &mut Quiet(&mut self.attention));
        if inp.flush_overlay() {
            self.con.refresh();
        }
    }

    /// Bytes for the prompt or the locked wait: leftovers after the serial key, else a console wait.
    /// The ring is pumped as events arrive (the chord sets `attention`). `Ok(0)` is such an event. `Err`: the console cannot be read.
    fn secure_read(&mut self, buf: &mut [u8; 64]) -> Result<usize, ()> {
        loop {
            if self.carry_len > 0 {
                let n = self.carry_len;
                buf[..n].copy_from_slice(&self.carry[..n]);
                wipe(&mut self.carry);
                self.carry_len = 0;
                return Ok(n);
            }
            self.pump_quiet();
            if self.attention {
                return Ok(0);
            }
            if self.inp.as_mut().is_some_and(|i| !i.announce()) {
                continue;
            }
            let n = self.con.read(buf, None);
            if let Some(inp) = self.inp.as_mut() {
                inp.woke();
                if n > 0 {
                    inp.console_key();
                }
            }
            if n < 0 {
                return Err(());
            }
            if n > 0 {
                return Ok(n as usize);
            }
            // A wait nudged for the ring: look at it.
        }
    }

    fn keep_after(&mut self, bytes: &[u8], at: usize) {
        let rest = &bytes[at + 1..];
        let n = rest.len().min(CARRY_MAX);
        self.carry[..n].copy_from_slice(&rest[..n]);
        self.carry_len = n;
    }

    fn sak_in(&self, bytes: &[u8]) -> Option<usize> {
        (self.sak_serial != 0).then(|| bytes.iter().position(|&b| b == self.sak_serial)).flatten()
    }

    /// Serve nobody, and let nothing through but the secure-attention key, then the prompt.
    /// Returns in `Session`, or `Locked` after the person gave up, or with the console unreadable (the caller ends).
    pub fn locked_loop(&mut self) {
        while self.mode == Mode::Locked {
            self.banner();
            if !self.await_attention() {
                return;
            }
            self.secure_prompt();
        }
    }

    /// Wait for the secure-attention key and drop everything else. `false`: the console cannot be read.
    fn await_attention(&mut self) -> bool {
        self.attention = false;
        loop {
            let mut buf = [0u8; 64];
            let r = self.secure_read(&mut buf);
            let n = match r {
                Ok(n) => n,
                Err(()) => return false,
            };
            if core::mem::take(&mut self.attention) {
                wipe(&mut buf);
                return true;
            }
            let at = self.sak_in(&buf[..n]);
            if let Some(at) = at {
                let typed = buf;
                self.keep_after(&typed[..n], at);
                wipe(&mut buf);
                return true;
            }
            wipe(&mut buf);
        }
    }

    /// The key came during a session. The shell is gone before the prompt, so no user program is left to draw over it or read it.
    /// A shell that does not stop keeps the session: no prompt, the same user's shell is served, and the next key asks again.
    fn take_over(&mut self) {
        if self.end_session() {
            self.secure_prompt();
        } else {
            // What came after the key was for a prompt that is not drawn. It is not kept for the next one.
            wipe(&mut self.carry);
            self.carry_len = 0;
        }
    }

    /// Returns in `Session` with a fresh discipline (one user's history is not the next one's), or stays `Locked` if the person gave up.
    pub fn secure_prompt(&mut self) {
        let mut echo = Echo::new();
        'prompt: loop {
            self.prompt.reset();
            self.attention = false;
            self.say(b"\nAzOS login\nlogin: ");
            loop {
                let mut buf = [0u8; 64];
                let n = match self.secure_read(&mut buf) {
                    Ok(n) => n,
                    Err(()) => {
                        self.prompt.reset();
                        return;
                    }
                };
                if core::mem::take(&mut self.attention) {
                    wipe(&mut buf);
                    continue 'prompt;
                }
                for i in 0..n {
                    let b = buf[i];
                    if self.sak_serial != 0 && b == self.sak_serial {
                        wipe(&mut buf);
                        continue 'prompt;
                    }
                    let step = self.prompt.feed(b, &mut echo);
                    let shown = echo.take();
                    if !shown.is_empty() {
                        self.con.write(shown);
                    }
                    match step {
                        Step::More => {}
                        Step::Passphrase => self.say(b"passphrase: "),
                        Step::Cancel => {
                            wipe(&mut buf);
                            self.prompt.reset();
                            self.say(b"\n");
                            return;
                        }
                        Step::Submit => {
                            wipe(&mut buf);
                            if self.submit() {
                                return;
                            }
                            continue 'prompt;
                        }
                    }
                }
                wipe(&mut buf);
            }
        }
    }

    /// Build the credential, wipe the passphrase, and ask the login service. `true`: the user's shell started.
    fn submit(&mut self) -> bool {
        let Some(name) = pack_name(self.prompt.user()) else {
            self.prompt.reset();
            return false;
        };
        let mut cred = azos_login::credential(self.prompt.user(), self.prompt.passphrase());
        self.prompt.reset();
        let mut words = pack_credential(&cred);
        wipe(&mut cred);
        let rc = self.gate.login(name, words);
        wipe_words(&mut words);
        match rc {
            status::STARTED => {
                // A new user, a new terminal: not the last one's history, size or mode.
                self.d.reset();
                self.mode = Mode::Session;
                self.say(b"\n");
                true
            }
            status::NOT_NOW => {
                self.say(b"\nlogin: not available now\n");
                false
            }
            status::NOT_READY => {
                self.say(b"\nlogin: this board cannot verify a login\n");
                false
            }
            status::NO_SESSION => {
                self.say(b"\nlogin: the shell did not start\n");
                false
            }
            _ => {
                self.say(b"\nLogin incorrect\n");
                false
            }
        }
    }
}

impl<C: Console, G: Gate> Terminal for Service<C, G> {
    fn size(&self) -> u32 {
        let (c, r) = self.d.size();
        pack_size(c, r)
    }

    fn set_size(&mut self, cols: u16, rows: u16) {
        self.d.set_size(cols, rows);
    }

    fn set_mode(&mut self, raw: bool) {
        self.d.set_raw(raw);
    }

    fn set_echo(&mut self, on: bool) {
        self.d.set_echo(on);
    }

    fn set_foreground(&mut self, job: u32) {
        if self.lent.is_some_and(|l| l.job != job) {
            self.end_lend();
        }
        self.d.set_foreground(job);
        if job == 0 {
            if let Some(inp) = self.inp.as_mut() {
                inp.job_ended();
            }
        }
    }

    fn set_prompt(&mut self, len: u32, text: [u64; PROMPT_WORDS]) {
        let mut b = [0u8; PROMPT_MAX];
        unpack_bytes(&text, &mut b);
        self.d.set_prompt(&b[..(len as usize).min(PROMPT_MAX)]);
    }

    fn begin_line(&mut self) {
        self.d.begin_line();
        self.flush();
    }

    fn redraw(&mut self) {
        self.d.redraw();
        self.flush();
    }

    fn read_event(&mut self, timeout_ms: u32) -> EventWords {
        // A job waits at most JOB_WAIT_MAX_MS in one call. The server has one accept loop, and the client's calls wait behind a job's.
        let timeout_ms = if self.caller != 0 { timeout_ms.min(JOB_WAIT_MAX_MS) } else { timeout_ms };
        let deadline = (timeout_ms != WAIT_FOREVER).then(|| self.con.now_ns().saturating_add(timeout_ms as u64 * 1_000_000));
        loop {
            self.pump_input();
            if core::mem::take(&mut self.attention) && self.mode == Mode::Session {
                // The chord ends the session and the prompt takes the input. The client that was reading is gone, so its reply goes nowhere.
                self.take_over();
                return pack_event(&Event::new(Kind::Timeout));
            }
            // The job's read gives way to an interrupt key. The client, whose call waits behind this one, hears it at once.
            if self.caller != 0 && self.d.interrupt_pending() {
                return pack_event(&Event::new(Kind::Timeout));
            }
            let ev = if self.caller != 0 { self.d.step_job() } else { self.d.step() };
            self.flush();
            if let Some(ev) = ev {
                return pack_event(&self.event_of(ev));
            }
            // About to sleep, so tell the ring. An event that came meanwhile is taken first.
            if self.inp.as_mut().is_some_and(|i| !i.announce()) {
                continue;
            }
            let wait = deadline.map(|d| d.saturating_sub(self.con.now_ns()));
            let mut buf = [0u8; 64];
            let n = self.con.read(&mut buf, wait);
            if let Some(inp) = self.inp.as_mut() {
                inp.woke();
            }
            if n > 0 {
                let got = n as usize;
                if self.mode == Mode::Session {
                    if let Some(at) = self.sak_in(&buf[..got]) {
                        // The serial key. What was typed before it is dropped. What came after it is for the prompt.
                        self.keep_after(&buf[..got], at);
                        wipe(&mut buf);
                        self.take_over();
                        return pack_event(&Event::new(Kind::Timeout));
                    }
                }
                self.d.push(&buf[..got]);
                if let Some(inp) = self.inp.as_mut() {
                    inp.console_key();
                }
                continue;
            }
            // A wait that ended before the caller's deadline was nudged for the ring. Go round and look at it.
            if n == 0 && deadline.map_or(true, |d| self.con.now_ns() < d) && self.inp.is_some() {
                continue;
            }
            return pack_event(&Event::new(Kind::Timeout));
        }
    }

    fn line_chunk(&self, off: u32) -> EventWords {
        pack_chunk(Some(self.d.line()), off as usize)
    }

    fn history(&self, back: u32, off: u32) -> EventWords {
        pack_chunk(self.d.history(back as usize), off as usize)
    }

    fn hangup(&mut self, status: i32) {
        self.hung_up = Some(status);
    }

    fn lend_job(&mut self, job: u32) -> Lent<JobTerminal> {
        if job == 0 {
            return Lent::none();
        }
        self.end_lend();
        self.d.forget_delivered();
        let Some(handle) = self.con.mint_job(job) else { return Lent::none() };
        self.lent = Some(JobLend { job, handle, raw: self.d.is_raw(), echo: self.d.echo() });
        Lent::dup(handle, LENT_JOB_RIGHTS)
    }
}
