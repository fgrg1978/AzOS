// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One command, or a prompt that runs one command per line. Pipelines, redirections, variables, and jobs are refused: a session does not own the console.
//! On a pty, `^C` stops the command, `^D` on an empty line ends its input, and `\n` is sent as `\r\n`. Without a pty, bytes pass through.

use crate::disc::{Discipline, Event as DEvent, HELD_MAX};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use azos_crypto::ct::secure_zero;

pub const PROMPT: &[u8] = b"azos-ssh$ ";
/// Output held for the channel before the command is made to wait.
pub const OUT_HIGH: usize = 32 * 1024;
/// How long a stop request has before `^C` forces the command, in ms.
pub const GRACE_MS: u64 = 300;
pub const MAX_ARGS: usize = 15;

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

pub trait Runner {
    /// Start `argv` as `user`, with pipes for stdin and stdout/stderr.
    /// `Err` is text for the client: not found, not allowed, or no pipe.
    fn spawn(&mut self, argv: &[Vec<u8>], user: &[u8]) -> Result<(), &'static str>;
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

enum State {
    /// Waiting for `shell` or `exec`. Nothing is running.
    Idle,
    Prompt,
    /// A command is running. `interactive` returns to the prompt when it exits.
    Running { interactive: bool, stdin_open: bool, stop_at: Option<u64>, forced: bool, status: Option<Exit> },
    /// Finished. The `u32` is the status told to the client.
    Done(u32),
}

pub struct Session<R: Runner> {
    runner: R,
    /// Login name the client authenticated as, used to authorize its commands.
    user: Vec<u8>,
    /// Heap, not stack. History and type-ahead are about 10 KiB, and ring 3 only has 16 KiB of stack.
    disc: Box<Discipline>,
    /// Typed, and not given to `disc` yet.
    typed: VecDeque<u8>,
    state: State,
    pty: bool,
    /// Bytes waiting for the channel. Newline translation is already done.
    out: Vec<u8>,
    /// Stdin the command has not accepted yet.
    stdin: Vec<u8>,
    /// What a command of the prompt has accepted.
    given: Given,
    client_eof: bool,
    /// The running command should see EOF. On a pty that is `^D`.
    cmd_eof: bool,
}

fn parse(line: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
    let mut args: Vec<Vec<u8>> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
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
                        Some(&q) => cur.push(q),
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
                            cur.push(line[i]);
                        }
                        Some(&q) => cur.push(q),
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
                cur.push(c);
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

impl<R: Runner> Session<R> {
    pub fn new(runner: R, user: Vec<u8>) -> Self {
        Self {
            runner,
            user,
            disc: Box::new(const { Discipline::new() }),
            typed: VecDeque::new(),
            state: State::Idle,
            pty: false,
            out: Vec::new(),
            stdin: Vec::new(),
            given: Given::default(),
            client_eof: false,
            cmd_eof: false,
        }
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
        match self.start(line, now_ms, false) {
            Ok(()) => {}
            Err((msg, status)) => {
                self.say(msg);
                self.state = State::Done(status);
            }
        }
    }

    pub fn on_data(&mut self, bytes: &[u8], now_ms: u64) {
        match &self.state {
            State::Idle | State::Done(_) => {}
            State::Prompt => {
                self.typed.extend(bytes);
                self.drain_prompt(now_ms);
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
            State::Prompt => self.typed.is_empty() && self.out.len() < OUT_HIGH,
            State::Running { .. } => self.pty || self.stdin.len() < OUT_HIGH,
            State::Idle | State::Done(_) => true,
        }
    }

    pub fn on_eof(&mut self, now_ms: u64) {
        self.client_eof = true;
        if matches!(self.state, State::Prompt) {
            self.drain_prompt(now_ms);
        }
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
        self.out.drain(..n.min(self.out.len()));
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
                    self.stdin.drain(..n);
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
            self.typed = self.given.last(self.runner.unread()).collect();
            self.typed.extend(&self.stdin);
        }
        self.given.wipe();
        self.stdin.clear();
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
            self.out.extend_from_slice(b);
            return;
        }
        let mut prev = 0u8;
        for &c in b {
            if c == b'\n' && prev != b'\r' {
                self.out.push(b'\r');
            }
            self.out.push(c);
            prev = c;
        }
    }

    fn say(&mut self, msg: &str) {
        self.emit(msg.as_bytes());
        self.emit(b"\n");
    }

    /// The echo of a client that does not read is dropped, as a terminal's is.
    fn flush_disc(&mut self) {
        let o = self.disc.take_output().to_vec();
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
        for b in self.typed.drain(..n) {
            self.disc.push(&[b]);
        }
        n != 0
    }

    /// The command and the prompt read one input, as with any shell: while a command runs, it is the command's.
    fn feed(&mut self, now_ms: u64) {
        if self.pty {
            self.drain_running(now_ms);
        } else {
            self.stdin.extend(core::mem::take(&mut self.typed));
        }
    }

    fn prompt(&mut self) {
        self.state = State::Prompt;
        self.disc.set_foreground(0);
        self.disc.set_prompt(if self.pty { PROMPT } else { b"" });
        self.disc.begin_line();
        self.flush_disc();
    }

    fn start(&mut self, line: &[u8], now_ms: u64, interactive: bool) -> Result<(), (&'static str, u32)> {
        let _ = now_ms;
        let args = parse(line).map_err(|m| (m, 2))?;
        if args.is_empty() {
            return Err(("", 0));
        }
        let user: &[u8] = if cfg!(feature = "sshd-user-canary") { b"" } else { &self.user };
        self.runner.spawn(&args, user).map_err(|m| (m, 127))?;
        self.stdin.clear();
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
                    let line = self.disc.line().to_vec();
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
        match words.first().map(|w| w.as_slice()) {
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
                self.say("a command is cat, false or true, an applet of TOOLBOX.ELF (args echo inspect ls ps sleep spin wc yes) or another image the server's row may start (NAME or NAME.ELF); exit leaves");
                self.prompt();
                false
            }
            Some(_) => match self.start(line, now_ms, true) {
                Ok(()) => true,
                Err((m, _)) => {
                    self.say(m);
                    self.prompt();
                    false
                }
            },
        }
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
                    self.stdin.extend_from_slice(self.disc.line());
                    self.stdin.push(b'\n');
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
