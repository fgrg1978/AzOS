// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One SSH connection, as a state machine that does no I/O. The host feeds socket bytes, sends the queue, and acts on the events.
//! The protocol is the crate `sunset`; here is what this server decides: who logs in, what a session may ask, what is recorded, and the limits.

use crate::auth::{self, AuthKey};
use crate::session::Typed;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use sunset::packets::Ed25519PubKey;
use sunset::sshwire::Blob;
use sunset::{ChanData, ChanFail, ChanHandle, Error, OwnedSig, PubKey, Refusal, Refused, Runner, ServEvent, SignKey};

// RFC 4253 section 11.1.
const DISCONNECT_PROTOCOL_ERROR: u32 = 2;
const DISCONNECT_KEY_EXCHANGE_FAILED: u32 = 3;
pub const DISCONNECT_BY_APPLICATION: u32 = 11;
const DISCONNECT_NO_MORE_AUTH_METHODS: u32 = 14;

/// Bad logins before the connection is dropped.
pub const MAX_FAILURES: u32 = 6;
/// Userauth messages we will still answer, key queries included.
pub const MAX_REQUESTS: u32 = 24;
/// Output bytes, sent or not, since the output was last empty, before we stop reading the peer. The crate's buffer starts over only then, and it holds 35000.
pub const MAX_BACKLOG: usize = 32 * 1024;
/// Socket bytes kept while the protocol cannot take them.
pub const MAX_INBOX: usize = 4096;
/// Events the host has not taken, before we stop reading the peer. They wait behind data a command does not read.
pub const MAX_EVENTS: usize = 256;
/// Most channel data one packet carries. With the framing, that is about one TCP segment.
/// The ring-3 allocator maps anything over 2 KiB with guard pages, and a long run of those exhausts the address space.
pub const MAX_DATA: usize = 1400;
/// Room a data packet takes besides its data.
const FRAMING: usize = 64;

/// Why [`Env::admit`] keeps a good login out.
pub const KERNEL_REFUSED: &str = "the kernel refused the login";
pub const SESSION_OPEN: &str = "another session is open, or a newer connection took this place";

pub trait Env {
    /// The kernel's cookie for the first server KEXINIT. `None`: no key exchange on this connection.
    fn kex_cookie(&mut self) -> Option<[u8; 16]>;
    /// Sign the first exchange from its hash input: the kernel checks its cookie in our KEXINIT, hashes the input and keeps that hash as the only session id a login proof may name.
    fn sign_kex(&mut self, input: &[u8]) -> Option<[u8; 64]>;
    /// Sign the exchange hash of a rekey. We keep only [`Config::host_public`]; the secret stays in the keystore.
    /// `None` (here and in [`Env::sign_kex`]) means the keystore refused or is gone, and the exchange fails.
    fn sign_host(&mut self, msg: &[u8]) -> Option<[u8; 64]>;
    fn decision(&mut self, d: Decision);
    /// Give the login we are about to allow its place, and the kernel its record. `Err`: why it stays out. The [`Env::decision`] follows.
    fn admit(&mut self, d: &Decision) -> Result<(), &'static str>;
    /// The session is over: drop the kernel's record of whose it was, and the grant of its next command, which is the whole program's.
    fn end_login(&mut self);
    /// Unsigned query for a key we do not list. That is not a failed login, and anyone can send it again.
    /// With [`Config::aggregate_probes`], count them and write the count once per window, not a [`Decision`] each time.
    fn probe_refused(&mut self, user: &[u8], key: [u8; 32]);
}

/// What the socket did with the bytes it was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    Took(usize),
    /// None now: the client's window, or the queue, is full.
    Full,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    Kex,
    Login,
    Session,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Admit,
    Refuse,
}

/// Rule, verdict, subject, reason, and the rejected alternative, the same fields `azos_decision::RULES` carries.
/// Ring 3 cannot write the kernel journal. The line goes to the console and the volume log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub rule: Rule,
    pub verdict: Verdict,
    /// User name the client sent, or whatever the request named.
    pub subject: Vec<u8>,
    pub key: Option<[u8; 32]>,
    pub why: &'static str,
    /// Refusals this record stands for: itself, and those held back since the last one.
    pub count: u32,
    /// The kernel's copy, through `keys` `login_report`.
    /// `None` for an unsigned login, a key query anyone can repeat, or a kex or session refusal while [`Config::seal_refusals`] is off.
    pub report: Option<Report>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// 0 admitted, 1 wrong secret, 3 method not allowed (a kex, or a request we do not offer).
    pub reason: u32,
    /// Refusals already seen on this connection. For a record of several, [`Decision::count`] when that is more.
    pub attempt: u32,
    /// NAME from `[login.NAME]`. Empty when no user sits behind the decision. The kernel names the row when that name is listed.
    pub user: Vec<u8>,
    /// What the kernel needs to verify an admitted key login itself.
    pub proof: Option<Proof>,
}

/// The client's signature and the session id it covers; the key is the decision's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub session_id: [u8; 32],
    pub signature: [u8; 64],
}

impl Decision {
    /// This refusal, as the record of `n`.
    pub fn standing_for(mut self, n: u32) -> Self {
        self.count = n;
        if let Some(r) = self.report.as_mut().filter(|_| n > 1) {
            r.attempt = r.attempt.max(n);
        }
        self
    }

    /// A question about a key we do not list, asked without a signature.
    pub fn is_key_query(&self) -> bool {
        self.rule == Rule::Login && self.key.is_some() && self.report.is_none()
    }

    pub fn rejected(&self) -> &'static str {
        match (self.rule, self.verdict) {
            (Rule::Kex, Verdict::Refuse) => "negotiate down to an algorithm the server does not offer",
            (Rule::Kex, Verdict::Admit) => "-",
            (Rule::Login, Verdict::Refuse) => "log in: the request names an authorized key and a signature that verifies",
            (Rule::Login, Verdict::Admit) => "refuse: the key is not authorized, or its signature does not verify",
            (Rule::Session, Verdict::Refuse) => "serve the request: only an interactive session or a command is offered",
            (Rule::Session, Verdict::Admit) => "-",
        }
    }

    /// One log line. The caller supplies the newline.
    pub fn line(&self) -> Vec<u8> {
        let mut s = Vec::new();
        s.extend_from_slice(match self.rule {
            Rule::Kex => b"kex ",
            Rule::Login => b"login ",
            Rule::Session => b"session ",
        });
        s.extend_from_slice(match self.verdict {
            Verdict::Admit => b"admit",
            Verdict::Refuse => b"refuse",
        });
        s.extend_from_slice(b" user=");
        for &c in self.subject.iter().take(64) {
            s.push(if (0x20..0x7f).contains(&c) && c != b'=' { c } else { b'?' });
        }
        if let Some(k) = &self.key {
            s.extend_from_slice(b" key=");
            s.extend_from_slice(&auth::fingerprint(k));
        }
        if self.count > 1 {
            s.extend_from_slice(alloc::format!(" count={}", self.count).as_bytes());
        }
        s.extend_from_slice(b" why=");
        s.extend_from_slice(self.why.as_bytes());
        s.extend_from_slice(b" rejected=");
        s.extend_from_slice(self.rejected().as_bytes());
        s
    }
}

#[derive(Debug, PartialEq)]
pub enum Event {
    Authenticated { user: Vec<u8>, key: [u8; 32] },
    /// `pty-req`, for a terminal of this size.
    Pty { term: Vec<u8>, cols: u32, rows: u32 },
    /// `window-change`.
    Resize { cols: u32, rows: u32 },
    Shell,
    Exec(Typed),
    Data(Typed),
    Eof,
    /// Closed, by us or by the peer.
    Closed,
}

#[derive(Clone)]
pub struct Config {
    /// Public half of the host key. Signing goes through [`Env::sign_host`].
    pub host_public: [u8; 32],
    pub authorized: Vec<AuthKey>,
    /// Refuse a client whose first KEXINIT omits strict key exchange (`SSHD_REQUIRE_STRICT_KEX`).
    /// When this is off the client is still served, and that KEXINIT does not pin the sequence numbers.
    pub require_strict_kex: bool,
    /// Unsigned queries for unknown keys go to [`Env::probe_refused`], not one [`Decision`] apiece (`SSHD_PROBE_WINDOW_MS`).
    pub aggregate_probes: bool,
    /// Kex and session refusals carry a [`Report`] for the kernel's sealed log (`SSHD_SEALED_REFUSALS`).
    pub seal_refusals: bool,
}

impl Config {
    pub fn new(host_public: [u8; 32], authorized: Vec<AuthKey>) -> Self {
        Self { host_public, authorized, require_strict_kex: false, aggregate_probes: false, seal_refusals: false }
    }

    fn refusal_report(&self, user: &[u8]) -> Option<Report> {
        (self.seal_refusals && !cfg!(feature = "sshd-seal-canary")).then(|| Report { reason: 3, attempt: 0, user: user.to_vec(), proof: None })
    }
}

/// Why a connection ends.
enum Stop {
    /// Told to the client.
    Tell(u32, &'static str),
    /// Not SSH, or a packet that failed its tag: no answer.
    Silent,
}

fn tell<T>(code: u32, why: &'static str) -> Result<T, Stop> {
    Err(Stop::Tell(code, why))
}

/// Who asks, and what they already did.
#[derive(Default)]
struct Peer {
    user: Vec<u8>,
    authed: bool,
    failures: u32,
    requests: u32,
}

impl Peer {
    fn login_request(&mut self) -> Result<(), Stop> {
        self.requests += 1;
        if self.requests > MAX_REQUESTS {
            return tell(DISCONNECT_NO_MORE_AUTH_METHODS, "too many authentication requests");
        }
        Ok(())
    }

    /// Record a refused login. `counts`: it is a failed one, and too many of those end the connection.
    fn login_refused<E: Env>(&mut self, cfg: &Config, env: &mut E, user: &[u8], key: Option<[u8; 32]>, why: &'static str, counts: bool) -> Result<(), Stop> {
        if !counts && cfg.aggregate_probes && !cfg!(feature = "sshd-probe-canary") {
            if let Some(key) = key {
                env.probe_refused(user, key);
                return Ok(());
            }
        }
        // A signed key we refuse is a wrong secret. Any other refusal that counts is a method we do not allow.
        let reason = if key.is_some() { 1 } else { 3 };
        let report = counts.then(|| Report { reason, attempt: self.failures, user: user.to_vec(), proof: None });
        env.decision(Decision { rule: Rule::Login, verdict: Verdict::Refuse, subject: user.to_vec(), key, why, count: 1, report });
        self.failures += counts as u32;
        if self.failures >= MAX_FAILURES {
            return tell(DISCONNECT_NO_MORE_AUTH_METHODS, "too many authentication failures");
        }
        Ok(())
    }

    fn session_refused<E: Env>(&self, cfg: &Config, env: &mut E, subject: &[u8], why: &'static str) {
        let report = cfg.refusal_report(&self.user);
        env.decision(Decision { rule: Rule::Session, verdict: Verdict::Refuse, subject: subject.to_vec(), key: None, why, count: 1, report });
    }
}

const NOT_OFFERED: &str = "channel request not offered (pty, shell, exec and window-change only)";

struct Chan {
    handle: ChanHandle,
    /// The client's EOF was told to the host.
    eof: bool,
    /// Exit status to send, once there is room.
    status: Option<u32>,
    /// Nothing more goes to the client but the exit status.
    over: bool,
}

pub struct Server<'c> {
    cfg: &'c Config,
    ssh: Box<Runner<'static, sunset::Server>>,
    /// Bytes from the socket the protocol has not taken.
    inbox: Vec<u8>,
    /// Bytes of the output already sent, while some of it is still pending.
    sent: usize,
    closed: bool,
    /// The first exchange is signed.
    exchanged: bool,
    peer: Peer,
    chan: Option<Chan>,
    events: VecDeque<Event>,
}

impl<'c> Server<'c> {
    pub fn new<E: Env>(cfg: &'c Config, env: &mut E) -> Self {
        let mut s = Self {
            cfg,
            ssh: Box::new(Runner::new_server_owned()),
            inbox: Vec::new(),
            sent: 0,
            closed: false,
            exchanged: false,
            peer: Peer::default(),
            chan: None,
            events: VecDeque::new(),
        };
        let cookie = env.kex_cookie();
        if let Some(cookie) = cookie {
            s.ssh.set_kex_cookie(cookie);
        }
        // The version line. Our KEXINIT follows once it is sent.
        if s.ssh.set_auth_methods(false, true).is_err() || s.ssh.progress().is_err() {
            s.closed = true;
        }
        // Only a KEXINIT carrying the kernel's cookie can get the first exchange signed, so without one there is nothing to offer.
        if cookie.is_none() {
            s.disconnect(DISCONNECT_KEY_EXCHANGE_FAILED, "key exchange unavailable");
        }
        s
    }

    pub fn pending(&mut self) -> &[u8] {
        self.ssh.output_buf()
    }

    /// Bytes still owed to the peer.
    pub fn backlog(&mut self) -> usize {
        self.pending().len()
    }

    /// Stop reading once unsent replies or events could grow without bound. One unknown message becomes one UNIMPLEMENTED, and the socket window is what fills.
    /// Data nobody takes does not stop it: the channel window bounds that, and a client that leaves is still noticed.
    /// Test canary `sshd-backlog-canary`: always.
    pub fn wants_input(&mut self) -> bool {
        self.has_room() && (self.inbox.len() < MAX_INBOX || cfg!(feature = "sshd-backlog-canary"))
    }

    fn has_room(&mut self) -> bool {
        cfg!(feature = "sshd-backlog-canary") || (self.sent + self.backlog() < MAX_BACKLOG && self.events.len() < MAX_EVENTS)
    }

    /// Something was left over and the protocol takes it now: call [`Server::feed`], with no bytes if none came.
    pub fn has_input(&mut self) -> bool {
        !self.closed && (self.ssh.has_packet() && !self.ssh.is_output_pending() || self.takes_inbox())
    }

    /// Nothing that came from the client waits here. A packet that came in part is not counted.
    pub fn is_caught_up(&self) -> bool {
        self.inbox.is_empty() && self.events.is_empty() && !self.ssh.has_packet()
    }

    fn takes_inbox(&mut self) -> bool {
        !self.inbox.is_empty() && self.ssh.is_input_ready() && self.has_room()
    }

    pub fn advance(&mut self, n: usize) {
        self.ssh.consume_output(n);
        if self.ssh.is_output_pending() {
            self.sent += n;
            return;
        }
        self.sent = 0;
        // A KEXINIT of ours waits for the output to empty. A packet in hand may be an event, which is for `feed`.
        while !self.closed && !self.ssh.has_packet() {
            match self.ssh.progress() {
                Ok(sunset::Event::Progressed) => {}
                Ok(_) => break,
                Err(_) => self.closed = true,
            }
        }
        self.end_session();
    }

    /// Give `send` what is pending until it takes no more. `moved`: it took some. The last answer says whether it [`Sent::Failed`].
    pub fn flush(&mut self, mut send: impl FnMut(&[u8]) -> Sent) -> (bool, Sent) {
        let mut moved = false;
        while !self.pending().is_empty() {
            match send(self.pending()) {
                Sent::Took(n) => self.advance(n),
                stopped => return (moved, stopped),
            }
            moved = true;
        }
        (moved, Sent::Took(0))
    }

    /// It takes no input and has nothing to send, so it would not notice that the client is gone.
    pub fn is_deaf(&mut self) -> bool {
        !self.wants_input() && self.pending().is_empty()
    }

    /// Have something to send that asks nothing of the client.
    pub fn probe(&mut self) {
        // Strict key exchange allows no such message before the first keys, and a login comes after them.
        if self.peer.authed && !self.closed {
            let _ = self.ssh.send_ignore();
        }
    }

    /// The connection is over: we queued DISCONNECT, or the peer sent one. Send what is pending, then close the socket.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    #[cfg(test)]
    pub fn is_authenticated(&self) -> bool {
        self.peer.authed
    }

    /// The next event is channel data.
    pub fn has_data(&self) -> bool {
        matches!(self.events.front(), Some(Event::Data(_)))
    }

    /// Taking [`Event::Data`] gives the client its window back.
    pub fn pop_event(&mut self) -> Option<Event> {
        let ev = self.events.pop_front()?;
        if let (Event::Data(d), Some(c)) = (&ev, &self.chan) {
            if self.ssh.credit_channel(&c.handle, d.len()).is_err() {
                self.closed = true;
            }
        }
        Some(ev)
    }

    pub fn disconnect(&mut self, code: u32, why: &str) {
        if self.closed {
            return;
        }
        // An output too full for the reason is a client that is not reading it.
        let _ = self.ssh.disconnect(code, why);
        self.closed = true;
    }

    /// The server starts a key exchange: its KEXINIT is the next output.
    #[cfg(test)]
    pub fn rekey<E: Env>(&mut self, env: &mut E) {
        self.ssh.need_rekey();
        self.feed(env, &[]);
        self.feed(env, &[]);
    }

    #[cfg(test)]
    pub fn can_write(&self) -> bool {
        self.writable() > 0
    }

    /// Bytes of channel data the client and the protocol take now.
    fn writable(&self) -> usize {
        match &self.chan {
            Some(c) if !self.closed && !c.over => self.ssh.write_channel_ready(&c.handle, ChanData::Normal).ok().flatten().unwrap_or(0),
            _ => 0,
        }
    }

    /// Bytes taken. 0 when the client or the protocol takes none now. Never more than one packet.
    pub fn write(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.writable()).min(MAX_DATA);
        if n == 0 || self.sent + self.backlog() + n + FRAMING > MAX_BACKLOG {
            return 0;
        }
        let Some(c) = &self.chan else { return 0 };
        self.ssh.write_channel(&c.handle, ChanData::Normal, &data[..n]).unwrap_or(0)
    }

    pub fn finish(&mut self, status: u32) {
        if let Some(c) = &mut self.chan {
            if !c.over {
                c.over = true;
                c.status = Some(status);
            }
        }
        self.end_session();
    }

    /// Send the exit status that waits, if the keys are not changing and there is room.
    fn end_session(&mut self) {
        let Some(c) = &mut self.chan else { return };
        let Some(status) = c.status else { return };
        if self.closed {
            return;
        }
        match self.ssh.end_session(&c.handle, status) {
            Ok(true) => c.status = None,
            Ok(false) => {}
            Err(_) => self.closed = true,
        }
    }

    pub fn feed<E: Env>(&mut self, env: &mut E, bytes: &[u8]) {
        if self.closed {
            return;
        }
        self.inbox.extend_from_slice(bytes);
        if let Err(stop) = self.run(env) {
            match stop {
                Stop::Tell(code, why) => self.disconnect(code, why),
                Stop::Silent => self.closed = true,
            }
        }
        self.end_session();
    }

    fn run<E: Env>(&mut self, env: &mut E) -> Result<(), Stop> {
        loop {
            loop {
                match self.step(env) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(End::Stop(stop)) => return Err(stop),
                    Err(End::NotStrict) => {
                        self.kex_refused(env, "strict key exchange is required and the client did not offer it");
                        return tell(DISCONNECT_KEY_EXCHANGE_FAILED, "strict key exchange required");
                    }
                    Err(End::Ssh(e)) => return Err(self.failed(env, e)),
                }
            }
            if self.closed || !self.takes_inbox() {
                return Ok(());
            }
            match self.ssh.input(&self.inbox) {
                Ok(0) => return Ok(()),
                Ok(n) => drop(self.inbox.drain(..n)),
                Err(e) => return Err(self.failed(env, e)),
            }
        }
    }

    /// One packet, at most. `false`: nothing more to do without input.
    fn step<E: Env>(&mut self, env: &mut E) -> Result<bool, End> {
        let more = match self.ssh.progress()? {
            sunset::Event::None => false,
            sunset::Event::Serv(event) => {
                let mut on = On { cfg: self.cfg, env: &mut *env, peer: &mut self.peer, chan: &mut self.chan, events: &mut self.events, exchanged: &mut self.exchanged };
                self.closed = !on.event(event)?;
                true
            }
            _ => true,
        };
        if let Some(r) = self.ssh.take_refusal() {
            self.refused(env, &r)?;
        }
        self.channel()?;
        Ok(more && !self.closed)
    }

    /// What the last packet left on the channel: data, the client's EOF, its close.
    fn channel(&mut self) -> Result<(), Stop> {
        let Some(c) = &mut self.chan else { return Ok(()) };
        if let Some((_, _, n)) = self.ssh.read_channel_ready() {
            let mut data = Typed::from(alloc::vec![0; n]);
            if !matches!(self.ssh.read_channel_either(&c.handle, &mut data), Ok((got, _)) if got == n) {
                return tell(DISCONNECT_PROTOCOL_ERROR, "bad channel data");
            }
            match self.events.back_mut() {
                Some(Event::Data(last)) => last.extend(&data),
                _ => self.events.push_back(Event::Data(data)),
            }
        }
        if self.ssh.is_channel_closed(&c.handle) {
            if let Some(c) = self.chan.take() {
                let _ = self.ssh.channel_done(c.handle);
            }
            // The command is about to be stopped: what it did not read must not hold the close back.
            self.events.retain(|e| !matches!(e, Event::Data(_)));
            self.events.push_back(Event::Closed);
        } else if !c.eof && self.ssh.is_channel_eof(&c.handle) {
            c.eof = true;
            self.events.push_back(Event::Eof);
        }
        Ok(())
    }

    /// What the crate refused by itself.
    fn refused<E: Env>(&mut self, env: &mut E, r: &Refusal) -> Result<(), Stop> {
        let why = match r.what {
            Refused::NoMethod => {
                // The probe every client opens with. It was answered with the method that works.
                return self.peer.login_request();
            }
            Refused::ChannelType => "channel type not offered (session only: no forwarding)",
            Refused::ChannelPacketSize => "peer's maximum packet size is zero",
            Refused::ChannelRequest => NOT_OFFERED,
            Refused::Method => "method not offered (public keys only)",
            Refused::KeyType => "key type not accepted (ssh-ed25519 only)",
            Refused::Signature => "signature does not verify",
            Refused::Service => "service is not ssh-connection",
            Refused::UserName => "user name is too long, or changed between requests",
        };
        if matches!(r.what, Refused::ChannelType | Refused::ChannelPacketSize | Refused::ChannelRequest) {
            self.peer.session_refused(self.cfg, env, r.name(), why);
            return Ok(());
        }
        self.peer.login_request()?;
        self.peer.login_refused(self.cfg, env, r.name(), r.key, why, true)
    }

    fn kex_refused<E: Env>(&self, env: &mut E, why: &'static str) {
        let subject = self.ssh.client_version().unwrap_or_default().to_vec();
        env.decision(Decision { rule: Rule::Kex, verdict: Verdict::Refuse, subject, key: None, why, count: 1, report: self.cfg.refusal_report(b"") });
    }

    /// The end that an error of the crate means.
    fn failed<E: Env>(&mut self, env: &mut E, e: Error) -> Stop {
        if let Some(r) = self.ssh.take_refusal() {
            if let Err(stop) = self.refused(env, &r) {
                return stop;
            }
        }
        match e {
            Error::AlgoNoMatch { algo } => {
                let why = match algo {
                    "kex" => "no common key exchange (curve25519-sha256 only)",
                    "hostkey" => "no common host key algorithm (ssh-ed25519 only)",
                    "encryption" => "no common cipher (chacha20-poly1305@openssh.com only)",
                    _ => "compression none is not offered",
                };
                self.kex_refused(env, why);
                Stop::Tell(DISCONNECT_KEY_EXCHANGE_FAILED, "no common algorithms")
            }
            Error::BadKex => Stop::Tell(DISCONNECT_KEY_EXCHANGE_FAILED, "key exchange failed"),
            Error::NotSSH | Error::BadDecrypt | Error::BigPacket { .. } | Error::WrongPacketLength | Error::NoRoom { .. } => Stop::Silent,
            _ => Stop::Tell(DISCONNECT_PROTOCOL_ERROR, "protocol error"),
        }
    }
}

enum End {
    Stop(Stop),
    /// The client did not offer the strict key exchange that is required.
    NotStrict,
    Ssh(Error),
}

impl From<Stop> for End {
    fn from(stop: Stop) -> Self {
        End::Stop(stop)
    }
}

impl From<Error> for End {
    fn from(e: Error) -> Self {
        End::Ssh(e)
    }
}

/// The connection without its protocol state, which the event in hand borrows. An event dropped unanswered is a refusal.
struct On<'s, E> {
    cfg: &'s Config,
    env: &'s mut E,
    peer: &'s mut Peer,
    chan: &'s mut Option<Chan>,
    events: &'s mut VecDeque<Event>,
    exchanged: &'s mut bool,
}

impl<E: Env> On<'_, E> {
    /// `false`: the peer ended the connection.
    fn event(&mut self, event: ServEvent) -> Result<bool, End> {
        match event {
            ServEvent::Hostkeys(ask) => self.host_key(ask)?,
            ServEvent::PubkeyAuth(ask) => self.login(ask)?,
            ServEvent::OpenSession(ask) => {
                if self.chan.is_some() {
                    ask.reject(ChanFail::SSH_OPEN_RESOURCE_SHORTAGE)?;
                    self.peer.session_refused(self.cfg, self.env, b"session", "one session at a time");
                } else {
                    *self.chan = Some(Chan { handle: ask.accept()?, eof: false, status: None, over: false });
                }
            }
            ServEvent::SessionPty(ask) => {
                let p = ask.request()?;
                let event = Event::Pty { term: p.term.0.to_vec(), cols: p.cols, rows: p.rows };
                ask.succeed()?;
                self.events.push_back(event);
            }
            ServEvent::WindowChange { cols, rows, .. } => self.events.push_back(Event::Resize { cols, rows }),
            ServEvent::SessionShell(ask) => {
                ask.succeed()?;
                self.events.push_back(Event::Shell);
            }
            ServEvent::SessionExec(ask) => {
                let command = Typed::from(ask.raw_command()?.0.to_vec());
                ask.succeed()?;
                self.events.push_back(Event::Exec(command));
            }
            ServEvent::SessionSubsystem(ask) => {
                ask.fail()?;
                self.peer.session_refused(self.cfg, self.env, b"subsystem", NOT_OFFERED);
            }
            ServEvent::SessionEnv(ask) => {
                ask.fail()?;
                self.peer.session_refused(self.cfg, self.env, b"env", NOT_OFFERED);
            }
            ServEvent::Defunct => return Ok(false),
            // The refusal that comes with a first or a password request is recorded by `Server::refused`.
            ServEvent::FirstAuth(_) | ServEvent::PasswordAuth(_) | ServEvent::Authenticated | ServEvent::PollAgain => {}
        }
        Ok(true)
    }

    fn host_key(&mut self, ask: sunset::event::ServHostkeys) -> Result<(), End> {
        if !*self.exchanged && self.cfg.require_strict_kex && !ask.is_strict() && !cfg!(feature = "sshd-strict-kex-canary") {
            return Err(End::NotStrict);
        }
        let key = SignKey::from_agent_pubkey(&PubKey::Ed25519(Ed25519PubKey { key: Blob(self.cfg.host_public) }))?;
        let env = &mut *self.env;
        let mut refused = false;
        // The host key signs in the keystore; the first exchange through the kernel, which takes its hash as the session id.
        let done = ask.hostkeys_agent(&[&key], &mut |k| {
            let sig = if k.first { env.sign_kex(k.input) } else { env.sign_host(k.hash) };
            refused = sig.is_none();
            sig.map(OwnedSig::Ed25519)
        });
        if refused {
            return Ok(tell(DISCONNECT_KEY_EXCHANGE_FAILED, "host key unavailable")?);
        }
        if done.is_err() {
            return Ok(tell(DISCONNECT_KEY_EXCHANGE_FAILED, "key exchange failed")?);
        }
        *self.exchanged = true;
        Ok(())
    }

    /// A key the client asks about, or signed with. The signature, if there is one, verifies.
    fn login(&mut self, ask: sunset::event::ServPubkeyAuth) -> Result<(), End> {
        self.peer.login_request()?;
        let user = ask.raw_username()?.0.to_vec();
        let PubKey::Ed25519(key) = ask.pubkey()? else { return Ok(()) };
        let key = key.key.0;
        let signature = ask.signature()?;
        if !self.cfg.authorized.iter().any(|a| a.key == key && a.user == user) {
            // Asking about a key we do not list is not a bad signature. The client may have another. A signed attempt is a failure.
            ask.reject()?;
            return Ok(self.peer.login_refused(self.cfg, self.env, &user, Some(key), "key is not authorized", signature.is_some())?);
        }
        let Some(OwnedSig::Ed25519(signature)) = signature else { return Ok(ask.allow()?) };
        let session_id = <[u8; 32]>::try_from(ask.session_id()?).map_err(|_| Error::BadKex)?;
        let mut d = Decision {
            rule: Rule::Login,
            verdict: Verdict::Admit,
            subject: user.clone(),
            key: Some(key),
            why: "authorized key, signature verifies",
            count: 1,
            report: Some(Report { reason: 0, attempt: self.peer.failures, user: user.clone(), proof: Some(Proof { session_id, signature }) }),
        };
        let refused = self.env.admit(&d).err().filter(|_| !cfg!(feature = "sshd-admit-canary"));
        if let Some(why) = refused {
            // The kernel recorded what it refused. A login that found no place never got to it, and is in our log alone.
            (d.verdict, d.why, d.report) = (Verdict::Refuse, why, None);
        }
        self.env.decision(d);
        if let Some(why) = refused {
            return Ok(tell(DISCONNECT_NO_MORE_AUTH_METHODS, why)?);
        }
        ask.allow()?;
        self.peer.authed = true;
        self.peer.user = user.clone();
        self.events.push_back(Event::Authenticated { user, key });
        Ok(())
    }
}
