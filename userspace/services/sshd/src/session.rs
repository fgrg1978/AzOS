// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One command, or a prompt that runs one command per line. Pipelines, redirections, variables, and jobs are refused: a session does not own the console.
//! On a pty, `^C` stops the command, `^D` on an empty line ends its input, and `\n` is sent as `\r\n`. Without a pty, bytes pass through.
//! `usb` at the prompt of a pty is the session's own: it lists the USB devices that wait and asks for the passphrase that answers for one.
//! An order that needs the passphrase of an administrator asks for it the same way, there and nowhere else.

use crate::disc::{Discipline, Event as DEvent, HELD_MAX};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use azos_crypto::ct::secure_zero;

pub const PROMPT: &[u8] = b"azos-ssh$ ";
/// Output held for the channel before the command is made to wait.
pub const OUT_HIGH: usize = 32 * 1024;
/// How long a stop request has before `^C` forces the command, in ms.
pub const GRACE_MS: u64 = 300;
pub const MAX_ARGS: usize = 15;
/// The longest passphrase a user has (`azos_login::PASSPHRASE_MAX`; main.rs holds them equal).
pub const PASSPHRASE_MAX: usize = 128;

/// Result of one non-blocking read of the command's output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    Data(usize),
    Empty,
    /// The command closed its output.
    Eof,
}

/// How a command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// By itself, with this code.
    Code(i32),
    /// It was stopped, faulted or was lost. The status told to the client.
    Broken(i32),
}

/// A USB device that waits for an administrator.
pub struct Waiting {
    /// This device in this plug.
    pub claim: u64,
    /// One line about it.
    pub text: String,
}

/// The list of the USB devices that wait could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unread;

pub trait Runner {
    /// Start `argv` as `user`, with pipes for stdin and stdout/stderr.
    /// `passphrase`: what they typed for an order that [`Runner::asks_passphrase`].
    /// `Err` is text for the client: not found, not allowed, a wrong passphrase, or no pipe.
    fn spawn(&mut self, argv: &[Typed], user: &[u8], passphrase: Option<&[u8]>) -> Result<(), &'static str>;
    /// Is `argv` an order that starts only with the user's passphrase? The kernel decides that, and refuses one without it.
    fn asks_passphrase(&self, argv: &[Typed]) -> bool;
    /// Non-blocking write to the command's stdin. Returns how many bytes it took.
    fn write_stdin(&mut self, data: &[u8]) -> usize;
    /// Close the command's stdin. Its next read is EOF.
    fn close_stdin(&mut self);
    /// Non-blocking read of the command's stdout and stderr.
    fn read_output(&mut self, buf: &mut [u8]) -> Read;
    /// `None` until the command has ended.
    fn exit_status(&mut self) -> Option<Exit>;
    /// The most bytes the command's stdin holds.
    fn stdin_capacity(&self) -> usize;
    /// How many bytes a command that ended left in its stdin. It is the command's word, any number: it could write the pipe.
    fn unread(&mut self) -> usize;
    /// Ask the command to stop. `force` kills it.
    fn stop(&mut self, force: bool);
    /// The USB devices that wait. `None`: this server answers for none.
    fn waiting_usb(&mut self) -> Option<Result<Vec<Waiting>, Unread>>;
    /// Answer for the device `claim` as `user`, with the passphrase they typed. What came of it, for the client.
    fn answer_usb(&mut self, user: &[u8], passphrase: &[u8], claim: u64, yes: bool) -> &'static str;
}

/// What the client typed, or its echo, in order. It may be a password, so it is wiped as it is taken, and with the buffer.
#[derive(Default)]
pub struct Typed {
    pub(crate) buf: Vec<u8>,
    from: usize,
    to: usize,
}

impl Typed {
    pub fn extend(&mut self, bytes: &[u8]) {
        if self.buf.len() - self.to < bytes.len() {
            let n = self.len();
            // Moving more than half to make a little room would be done again at once, for each few bytes.
            if 2 * n <= self.buf.len() && n + bytes.len() <= self.buf.len() {
                self.buf.copy_within(self.from..self.to, 0);
                secure_zero(&mut self.buf[n..self.to]);
            } else {
                let mut next = alloc::vec![0; 2 * (n + bytes.len())];
                next[..n].copy_from_slice(self);
                self.wipe();
                self.buf = next;
            }
            (self.from, self.to) = (0, n);
        }
        self.buf[self.to..][..bytes.len()].copy_from_slice(bytes);
        self.to += bytes.len();
    }

    /// The first `n` bytes are done with.
    pub fn take(&mut self, n: usize) {
        let end = self.from + n.min(self.len());
        secure_zero(&mut self.buf[self.from..end]);
        self.from = end;
        if self.from == self.to {
            (self.from, self.to) = (0, 0);
        }
    }

    /// Take the last byte back.
    pub fn pop(&mut self) -> Option<u8> {
        let last = *self.last()?;
        self.to -= 1;
        secure_zero(&mut self.buf[self.to..=self.to]);
        Some(last)
    }

    pub fn wipe(&mut self) {
        secure_zero(&mut self.buf);
        (self.from, self.to) = (0, 0);
    }
}

impl Deref for Typed {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf[self.from..self.to]
    }
}

impl DerefMut for Typed {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.from..self.to]
    }
}

impl From<Vec<u8>> for Typed {
    fn from(buf: Vec<u8>) -> Self {
        let to = buf.len();
        Self { buf, from: 0, to }
    }
}

impl PartialEq for Typed {
    fn eq(&self, other: &Self) -> bool {
        self[..] == other[..]
    }
}

impl core::fmt::Debug for Typed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} typed bytes", self.len())
    }
}

impl Drop for Typed {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// The last bytes a command was given, as many as its stdin holds. What it left unread is taken from here, never from the pipe:
/// the command could write there, and a line of its own would run as the user's.
#[derive(Default)]
pub struct Given {
    pub(crate) ring: Vec<u8>,
    end: usize,
    len: usize,
}

impl Given {
    pub fn keep(&mut self, bytes: &[u8], capacity: usize) {
        if self.ring.len() != capacity {
            self.wipe();
            self.ring = alloc::vec![0; capacity];
        }
        let skip = bytes.len().saturating_sub(capacity);
        for &b in &bytes[skip..] {
            self.ring[self.end] = b;
            self.end = (self.end + 1) % capacity;
            self.len = (self.len + 1).min(capacity);
        }
    }

    /// The last `n` bytes, or all there are.
    pub fn last(&self, n: usize) -> impl Iterator<Item = u8> + '_ {
        let n = n.min(self.len);
        let from = self.end + self.ring.len() - n;
        (from..from + n).map(move |i| self.ring[i % self.ring.len()])
    }

    /// They may hold a password.
    pub fn wipe(&mut self) {
        secure_zero(&mut self.ring);
        (self.end, self.len) = (0, 0);
    }
}

impl Drop for Given {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// What the passphrase is asked for.
#[derive(Clone, Copy)]
enum About {
    /// The answer about a USB device.
    Usb { claim: u64, yes: bool },
    /// The start of [`Session::order`].
    Order,
}

enum State {
    /// Waiting for `shell` or `exec`. Nothing is running.
    Idle,
    Prompt,
    /// A command is running. `interactive` returns to the prompt when it exits.
    Running { interactive: bool, stdin_open: bool, stop_at: Option<u64>, forced: bool, status: Option<Exit> },
    /// Before the question for a passphrase: what comes is dropped until [`Session::on_quiet`] asks.
    Ask(About),
    /// Reading that passphrase. Nothing typed here is shown or kept as a line.
    Secret(About),
    /// Enter was typed and this is the answer: what comes is dropped until [`Session::on_quiet`] prints it.
    Told(&'static str),
    /// Finished. The `u32` is the status told to the client.
    Done(u32),
}

pub struct Session<R: Runner> {
    runner: R,
    /// Login name the client authenticated as, used to authorize its commands.
    user: Vec<u8>,
    /// Heap, not stack. History and type-ahead are about 10 KiB, and ring 3 only has 16 KiB of stack.
    pub(crate) disc: Box<Discipline>,
    /// Typed, and not given to `disc` yet.
    pub(crate) typed: Typed,
    state: State,
    pty: bool,
    /// Bytes waiting for the channel, the echo among them. Newline translation is already done.
    out: Typed,
    /// Stdin the command has not accepted yet.
    pub(crate) stdin: Typed,
    /// What a command of the prompt has accepted.
    given: Given,
    client_eof: bool,
    /// The running command should see EOF. On a pty that is `^D`.
    cmd_eof: bool,
    /// The devices the last `usb` listed, by their number there.
    listed: Vec<u64>,
    /// The passphrase so far.
    pub(crate) secret: Typed,
    /// The line that waits for it.
    order: Typed,
    /// An order has started: what was typed before its user could see that is dropped until [`Session::on_quiet`].
    deaf: bool,
}

fn parse(line: &[u8]) -> Result<Vec<Typed>, &'static str> {
    let mut args: Vec<Typed> = Vec::new();
    let mut cur = Typed::default();
    let mut have = false;
    let mut i = 0;
    while i < line.len() {
        let c = line[i];
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => {
                if have {
                    args.push(core::mem::take(&mut cur));
                    have = false;
                }
            }
            b'\'' => {
                have = true;
                i += 1;
                loop {
                    match line.get(i) {
                        None => return Err("unterminated quote"),
                        Some(b'\'') => break,
                        Some(&q) => cur.extend(&[q]),
                    }
                    i += 1;
                }
            }
            b'"' => {
                have = true;
                i += 1;
                loop {
                    match line.get(i) {
                        None => return Err("unterminated quote"),
                        Some(b'"') => break,
                        Some(b'\\') if matches!(line.get(i + 1), Some(b'"' | b'\\')) => {
                            i += 1;
                            cur.extend(&line[i..=i]);
                        }
                        Some(&q) => cur.extend(&[q]),
                    }
                    i += 1;
                }
            }
            b'|' | b'&' | b';' | b'<' | b'>' | b'$' | b'`' | b'(' | b')' | b'*' | b'?' | b'\\' => {
                return Err(
                    "pipelines, redirection, variables, globbing and jobs belong to the shell on the console; a session runs one command",
                );
            }
            _ => {
                have = true;
                cur.extend(&[c]);
            }
        }
        i += 1;
    }
    if have {
        args.push(cur);
    }
    if args.len() > MAX_ARGS {
        return Err("too many arguments");
    }
    Ok(args)
}

impl<R: Runner> Drop for Session<R> {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl<R: Runner> Session<R> {
    pub fn new(runner: R, user: Vec<u8>) -> Self {
        Self {
            runner,
            user,
            disc: Box::new(const { Discipline::new() }),
            typed: Typed::default(),
            state: State::Idle,
            pty: false,
            out: Typed::default(),
            stdin: Typed::default(),
            given: Given::default(),
            client_eof: false,
            cmd_eof: false,
            listed: Vec::new(),
            secret: Typed::default(),
            order: Typed::default(),
            deaf: false,
        }
    }

    /// Nothing the client typed stays in memory: not the lines waiting, not their echo, not the history.
    pub fn wipe(&mut self) {
        self.typed.wipe();
        self.stdin.wipe();
        self.given.wipe();
        self.out.wipe();
        self.secret.wipe();
        self.order.wipe();
        self.disc.reset();
        // The box is freed next, so without a reader the compiler may leave the zeros out.
        core::hint::black_box(&mut *self.disc);
    }

    /// `pty-req`.
    pub fn on_pty(&mut self, cols: u32, rows: u32) {
        self.pty = true;
        self.disc.set_size(cols.min(u16::MAX as u32) as u16, rows.min(u16::MAX as u32) as u16);
    }

    pub fn on_resize(&mut self, cols: u32, rows: u32) {
        self.disc.set_size(cols.min(u16::MAX as u32) as u16, rows.min(u16::MAX as u32) as u16);
    }

    /// `shell`: the prompt.
    pub fn on_shell(&mut self) {
        if !matches!(self.state, State::Idle) {
            return;
        }
        self.disc.set_echo(self.pty);
        self.emit(b"AzOS console over ssh: one command per line (ls, cat, ps ...); help lists them, exit leaves\n");
        self.prompt();
    }

    /// `exec`: run this line, then end the session.
    pub fn on_exec(&mut self, line: &[u8], now_ms: u64) {
        if !matches!(self.state, State::Idle) {
            return;
        }
        self.disc.set_echo(self.pty);
        match self.start(line, now_ms, false, None) {
            Ok(()) => {}
            Err((msg, status)) => {
                self.say(msg);
                self.state = State::Done(status);
            }
        }
    }

    pub fn on_data(&mut self, bytes: &[u8], now_ms: u64) {
        if self.deaf {
            return;
        }
        match &self.state {
            State::Idle | State::Ask(_) | State::Told(_) | State::Done(_) => {}
            State::Prompt => {
                self.typed.extend(bytes);
                self.drain_prompt(now_ms);
            }
            State::Secret(_) => {
                self.typed.extend(bytes);
                self.drain_secret(now_ms);
            }
            State::Running { .. } => {
                self.typed.extend(bytes);
                self.feed(now_ms);
            }
        }
    }

    /// `false`: the command is behind with its input, or the client with the prompt's output, so the client's data waits.
    /// A command on a pty never makes it wait: a `^C` may be in it.
    pub fn takes_data(&self) -> bool {
        match self.state {
            State::Prompt => self.deaf || self.typed.is_empty() && self.out.len() < OUT_HIGH,
            State::Running { .. } => self.pty || self.stdin.len() < OUT_HIGH,
            State::Idle | State::Ask(_) | State::Secret(_) | State::Told(_) | State::Done(_) => true,
        }
    }

    pub fn on_eof(&mut self, now_ms: u64) {
        self.client_eof = true;
        match self.state {
            State::Prompt => self.drain_prompt(now_ms),
            // No Enter can come any more.
            State::Ask(_) | State::Secret(_) => {
                self.secret.wipe();
                self.state = State::Done(0);
            }
            State::Told(answer) => {
                self.tell(answer);
                self.state = State::Done(0);
            }
            _ => {}
        }
    }

    /// All that the client sent has been given to [`Session::on_data`], and nothing more has arrived. `true`: it was waited for.
    /// So neither the question for a passphrase nor its answer is printed over something typed before it was there to read.
    pub fn on_quiet(&mut self) -> bool {
        if core::mem::take(&mut self.deaf) {
            return true;
        }
        match self.state {
            State::Ask(about) => {
                self.state = State::Secret(about);
                self.emit(b"your passphrase: ");
            }
            State::Told(answer) => {
                self.tell(answer);
                self.prompt();
            }
            _ => return false,
        }
        true
    }

    /// The peer left. Stop the command if one is still running.
    pub fn on_close(&mut self) {
        if let State::Running { .. } = self.state {
            self.runner.stop(true);
        }
    }

    pub fn output(&self) -> &[u8] {
        &self.out
    }

    /// `n` bytes of [`Session::output`] have been sent. Drop them.
    pub fn consumed(&mut self, n: usize) {
        self.out.take(n);
    }

    /// Status to report once the session is over and [`Session::output`] is empty.
    pub fn finished(&self) -> Option<u32> {
        match self.state {
            State::Done(s) if self.out.is_empty() => Some(s),
            _ => None,
        }
    }

    /// Push stdin, pull output, notice exit. `true` if any of that happened.
    pub fn pump(&mut self, now_ms: u64) -> bool {
        let mut moved = false;
        if matches!(self.state, State::Prompt) && !self.typed.is_empty() && self.out.len() < OUT_HIGH {
            self.drain_prompt(now_ms);
            moved = true;
        }
        if let State::Running { interactive, stdin_open, status, .. } = self.state {
            if stdin_open && status.is_none() && !self.stdin.is_empty() {
                let n = self.runner.write_stdin(&self.stdin);
                if n > 0 {
                    if interactive {
                        self.given.keep(&self.stdin[..n], self.runner.stdin_capacity());
                    }
                    self.stdin.take(n);
                    moved = true;
                }
            }
            if (self.client_eof || self.cmd_eof) && self.stdin.is_empty() {
                if let State::Running { stdin_open, .. } = &mut self.state {
                    if *stdin_open {
                        *stdin_open = false;
                        self.runner.close_stdin();
                        moved = true;
                    }
                }
            }
            let mut buf = [0u8; 1024];
            while self.out.len() < OUT_HIGH {
                match self.runner.read_output(&mut buf) {
                    Read::Data(n) => {
                        self.emit(&buf[..n]);
                        moved = true;
                    }
                    Read::Empty | Read::Eof => break,
                }
            }
            if let State::Running { stop_at: Some(t), forced, .. } = &mut self.state {
                if !*forced && now_ms.saturating_sub(*t) >= GRACE_MS {
                    *forced = true;
                    self.runner.stop(true);
                }
            }
            if let State::Running { status, .. } = &mut self.state {
                if status.is_none() {
                    *status = self.runner.exit_status();
                }
            }
            let ended = matches!(self.state, State::Running { status: Some(_), .. });
            // Take what the command already wrote. Exit leaves those bytes sitting in the pipe.
            // Do not wait for the pipe to close: a child of the command may still hold the write end.
            if ended {
                let mut drained = false;
                while self.out.len() < OUT_HIGH {
                    match self.runner.read_output(&mut buf) {
                        Read::Data(n) => self.emit(&buf[..n]),
                        _ => {
                            drained = true;
                            break;
                        }
                    }
                }
                if drained {
                    self.command_over(now_ms);
                    moved = true;
                }
            }
        }
        moved
    }

    fn command_over(&mut self, now_ms: u64) {
        let State::Running { interactive, status, stop_at, .. } = self.state else { return };
        let (status, broken) = match status {
            Some(Exit::Code(c)) => (c, false),
            Some(Exit::Broken(c)) => (c, true),
            None => (0, false),
        };
        // What the command did not read is the prompt's. A `^C` drops it, as a terminal does, and so does a command on a pty that broke: its user has not seen that yet.
        let dropped = stop_at.is_some() || self.pty && broken;
        if interactive && !dropped {
            self.typed.wipe();
            for b in self.given.last(self.runner.unread()) {
                self.typed.extend(&[b]);
            }
            self.typed.extend(&self.stdin);
        }
        self.given.wipe();
        self.stdin.wipe();
        self.cmd_eof = false;
        if interactive {
            self.prompt();
            self.drain_prompt(now_ms);
        } else {
            self.state = State::Done(status as u32);
        }
    }

    /// Queue bytes for the channel. On a pty, a bare `\n` becomes `\r\n`.
    fn emit(&mut self, b: &[u8]) {
        if !self.pty {
            self.out.extend(b);
            return;
        }
        let mut prev = 0u8;
        for &c in b {
            if c == b'\n' && prev != b'\r' {
                self.out.extend(b"\r");
            }
            self.out.extend(&[c]);
            prev = c;
        }
    }

    fn say(&mut self, msg: &str) {
        self.emit(msg.as_bytes());
        self.emit(b"\n");
    }

    /// The echo of a client that does not read is dropped, as a terminal's is.
    fn flush_disc(&mut self) {
        let o = Typed::from(self.disc.take_output().to_vec());
        if self.out.len() < 2 * OUT_HIGH {
            self.emit(&o);
        }
    }

    /// Give `disc` the next line of what was typed, or as much of it as it holds: it drops the rest. `false`: there is no more.
    /// No byte after the line: that may be the input of the command it starts.
    /// Call it when `disc` has nothing left.
    fn refill(&mut self) -> bool {
        let end = self.typed.iter().take(HELD_MAX).position(|b| matches!(b, b'\n' | b'\r'));
        let n = end.map_or(self.typed.len().min(HELD_MAX), |i| i + 1);
        for &b in &self.typed[..n] {
            self.disc.push(&[b]);
        }
        self.typed.take(n);
        n != 0
    }

    /// The command and the prompt read one input, as with any shell: while a command runs, it is the command's.
    fn feed(&mut self, now_ms: u64) {
        if self.pty {
            self.drain_running(now_ms);
        } else {
            self.stdin.extend(&self.typed);
            self.typed.wipe();
        }
    }

    fn prompt(&mut self) {
        self.state = State::Prompt;
        self.disc.set_foreground(0);
        self.disc.set_prompt(if self.pty { PROMPT } else { b"" });
        self.disc.begin_line();
        self.flush_disc();
    }

    fn start(&mut self, line: &[u8], now_ms: u64, interactive: bool, passphrase: Option<&[u8]>) -> Result<(), (&'static str, u32)> {
        let _ = now_ms;
        let args = parse(line).map_err(|m| (m, 2))?;
        if args.is_empty() {
            return Err(("", 0));
        }
        if passphrase.is_none() && self.runner.asks_passphrase(&args) {
            return Err(("that asks for your passphrase: log in with a terminal and give the order at the prompt", 126));
        }
        let user: &[u8] = if cfg!(feature = "sshd-user-canary") { b"" } else { &self.user };
        self.runner.spawn(&args, user, passphrase).map_err(|m| (m, 127))?;
        self.stdin.wipe();
        self.cmd_eof = false;
        if self.pty {
            // The command is the terminal now: keep line editing, drop our prompt.
            self.disc.set_prompt(b"");
            self.disc.begin_line();
            self.flush_disc();
        }
        self.state = State::Running { interactive, stdin_open: true, stop_at: None, forced: false, status: None };
        Ok(())
    }

    fn drain_prompt(&mut self, now_ms: u64) {
        loop {
            let ev = self.disc.step();
            self.flush_disc();
            match ev {
                None => {
                    if self.out.len() < OUT_HIGH && self.refill() {
                        continue;
                    }
                    // Nothing typed is left waiting. If the client already sent EOF, the session ends.
                    if self.client_eof && self.typed.is_empty() && matches!(self.state, State::Prompt) {
                        self.state = State::Done(0);
                    }
                    return;
                }
                Some(DEvent::Line) => {
                    let line = Typed::from(self.disc.line().to_vec());
                    if self.line(&line, now_ms) {
                        if matches!(self.state, State::Running { .. }) {
                            self.feed(now_ms);
                        }
                        return;
                    }
                }
                Some(DEvent::Interrupt(_)) => {
                    self.disc.begin_line();
                    self.flush_disc();
                }
                Some(DEvent::Eof) => {
                    self.emit(b"logout\n");
                    self.state = State::Done(0);
                    return;
                }
                Some(DEvent::Bytes(_)) => {}
            }
        }
    }

    /// `true` when the line left the prompt: a command started, or the session ended.
    fn line(&mut self, line: &[u8], now_ms: u64) -> bool {
        let words = match parse(line) {
            Ok(w) => w,
            Err(m) => {
                self.say(m);
                self.prompt();
                return false;
            }
        };
        match words.first().map(|w| &w[..]) {
            None => {
                self.prompt();
                false
            }
            Some(b"exit") | Some(b"logout") => {
                let code = words.get(1).and_then(|c| core::str::from_utf8(c).ok()).and_then(|c| c.parse::<u32>().ok()).unwrap_or(0);
                self.state = State::Done(code);
                true
            }
            Some(b"help") => {
                if self.pty && self.runner.waiting_usb().is_some() {
                    self.say("usb lists the USB devices that wait for an administrator, and answers for one");
                }
                self.say("a command is cat, false or true, an applet of TOOLBOX.ELF (args echo inspect ls ps sleep spin wc yes) or another image the server's row may start (NAME or NAME.ELF); exit leaves");
                self.prompt();
                false
            }
            // Without a terminal nobody is there to be asked.
            Some(b"usb") if self.pty => self.usb(&words[1..]),
            Some(_) if self.pty && self.runner.asks_passphrase(&words) => {
                self.order = Typed::from(line.to_vec());
                self.ask(About::Order);
                true
            }
            Some(_) => match self.start(line, now_ms, true, None) {
                Ok(()) => true,
                Err((m, _)) => {
                    self.say(m);
                    self.prompt();
                    false
                }
            },
        }
    }

    /// `true` when the passphrase is asked for.
    fn usb(&mut self, words: &[Typed]) -> bool {
        let yes = match words.first().map(|w| &w[..]) {
            None => {
                self.list_usb();
                self.prompt();
                return false;
            }
            Some(b"allow") => Some(true),
            Some(b"refuse") => Some(false),
            Some(_) => None,
        };
        let number = words.get(1).and_then(|n| core::str::from_utf8(n).ok()).and_then(|n| n.parse::<usize>().ok());
        let claim = number.and_then(|n| n.checked_sub(1)).and_then(|n| self.listed.get(n)).copied();
        let (Some(yes), Some(claim), 2) = (yes, claim, words.len()) else {
            self.say("usb lists the devices that wait; then usb allow N or usb refuse N, with N from that list");
            self.prompt();
            return false;
        };
        self.ask(About::Usb { claim, yes });
        true
    }

    fn ask(&mut self, about: About) {
        self.typed.wipe();
        self.secret.wipe();
        self.state = State::Ask(about);
    }

    /// Start the order the passphrase was asked for. `Some`: why it did not start, for the client.
    fn give_order(&mut self, now_ms: u64) -> Option<&'static str> {
        let (order, secret) = (core::mem::take(&mut self.order), core::mem::take(&mut self.secret));
        if let Err((why, _)) = self.start(&order, now_ms, true, Some(&secret[..])) {
            return Some(why);
        }
        // The Enter that ended the passphrase was not shown.
        self.emit(b"\n");
        self.deaf = true;
        None
    }

    fn list_usb(&mut self) {
        self.listed.clear();
        let Some(waiting) = self.runner.waiting_usb() else {
            return self.say("this server answers for no USB device: do it at the console");
        };
        let Ok(waiting) = waiting else {
            return self.say("the list of USB devices could not be read, so one may wait: try again");
        };
        if waiting.is_empty() {
            return self.say("no USB device waits for an answer");
        }
        for (i, w) in waiting.iter().enumerate() {
            self.listed.push(w.claim);
            self.say(&format!("{}  {}", i + 1, w.text));
        }
        self.say("The words in quotes are the device's own, and they can be false. A device does nothing until an administrator answers: usb allow N or usb refuse N");
    }

    fn drain_secret(&mut self, now_ms: u64) {
        let State::Secret(about) = self.state else { return };
        while let Some(&b) = self.typed.first() {
            self.typed.take(1);
            let told = match b {
                b'\r' | b'\n' if self.secret.len() > PASSPHRASE_MAX => Some("that is too long for a passphrase. Nothing changed"),
                b'\r' | b'\n' => match about {
                    About::Usb { claim, yes } => Some(self.runner.answer_usb(&self.user, &self.secret, claim, yes)),
                    About::Order => self.give_order(now_ms),
                },
                // ^C, ^D
                3 | 4 => Some("Nothing changed"),
                8 | 0x7f => {
                    // A character may be several bytes.
                    while self.secret.pop().is_some_and(|b| b & 0xc0 == 0x80) {}
                    continue;
                }
                // ^U
                0x15 => {
                    self.secret.wipe();
                    continue;
                }
                0x20.. if self.secret.len() <= PASSPHRASE_MAX => {
                    self.secret.extend(&[b]);
                    continue;
                }
                _ => continue,
            };
            self.secret.wipe();
            // It could be the passphrase again, and the prompt shows what it reads.
            self.typed.wipe();
            self.order.wipe();
            let Some(told) = told else { return };
            self.state = State::Told(told);
            return;
        }
    }

    fn tell(&mut self, answer: &str) {
        self.emit(b"\n");
        self.say(answer);
    }

    fn drain_running(&mut self, now_ms: u64) {
        loop {
            let ev = self.disc.step();
            self.flush_disc();
            match ev {
                None if self.refill() => {}
                None => return,
                // What a command does not read is lost past the limit, as on a terminal.
                Some(DEvent::Line) if self.stdin.len() < OUT_HIGH => {
                    self.stdin.extend(self.disc.line());
                    self.stdin.extend(b"\n");
                }
                Some(DEvent::Line) => {}
                Some(DEvent::Interrupt(_)) => {
                    if let State::Running { stop_at, forced, .. } = &mut self.state {
                        if stop_at.is_none() {
                            *stop_at = Some(now_ms);
                            self.runner.stop(false);
                        } else if !*forced {
                            *forced = true;
                            self.runner.stop(true);
                        }
                    }
                    self.disc.begin_line();
                    self.flush_disc();
                }
                Some(DEvent::Eof) => self.cmd_eof = true,
                Some(DEvent::Bytes(_)) => {}
            }
        }
    }
}
