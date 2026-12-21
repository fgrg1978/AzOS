// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One SSH connection, as a state machine that does no I/O. The host feeds socket bytes, sends the queue, and acts on the events.
//! Before authentication only transport and userauth messages are accepted. A connection-layer message before login ends it.

use crate::auth::{self, AuthKey, Method};
use crate::kex::{self, Exchange, KexError, Proposal};
use crate::packet::{Key, PacketError, Rx, Tx};
use crate::wire::*;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use azos_crypto::x25519::{x25519_checked, BASEPOINT};

/// Bad logins before the connection is dropped.
pub const MAX_FAILURES: u32 = 6;
/// Userauth messages we will still answer, key queries included.
pub const MAX_REQUESTS: u32 = 24;
/// Unsent bytes, counting packets parked across a key exchange, before we stop reading the peer.
pub const MAX_BACKLOG: usize = 32 * 1024;
/// Channel data we let the client have in flight.
pub const LOCAL_WINDOW: u32 = 65536;
pub const LOCAL_MAX_PACKET: u32 = 16384;
/// Most channel data one packet carries. With the framing, that is about one TCP segment.
/// The ring-3 allocator maps anything over 2 KiB with guard pages, and a long run of those exhausts the address space.
pub const MAX_DATA: usize = 1400;
/// Longest version line RFC 4253 §4.2 allows.
const MAX_VERSION_LINE: usize = 255;

pub trait Env {
    fn random(&mut self, out: &mut [u8]);
    /// The kernel's cookie for the first server KEXINIT. `None`: no key exchange on this connection.
    fn kex_cookie(&mut self) -> Option<[u8; 16]>;
    /// Sign the first exchange from its hash input: the kernel checks its cookie in our KEXINIT, hashes the input and keeps that hash as the only session id a login proof may name.
    fn sign_kex(&mut self, input: &[u8]) -> Option<[u8; 64]>;
    /// Sign the exchange hash of a rekey. We keep only [`Config::host_public`]; the secret stays in the keystore.
    /// `None` (here and in [`Env::sign_kex`]) means the keystore refused or is gone, and the exchange fails.
    fn sign_host(&mut self, msg: &[u8]) -> Option<[u8; 64]>;
    fn decision(&mut self, d: Decision);
    /// A login we are about to allow. `false`: the kernel refused the report, so the client stays out.
    fn admit(&mut self, d: Decision) -> bool {
        self.decision(d);
        true
    }
    /// Unsigned query for a key we do not list. That is not a failed login, and anyone can send it again.
    /// With [`Config::aggregate_probes`], count them and write the count once per window, not a [`Decision`] each time.
    fn probe_refused(&mut self, user: &[u8], key: [u8; 32]);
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
    /// The kernel's copy, through `keys` `login_report`.
    /// `None` for an unsigned login, a key query anyone can repeat, or a kex or session refusal while [`Config::seal_refusals`] is off.
    pub report: Option<Report>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// 0 admitted, 1 wrong secret, 3 method not allowed (a kex, or a request we do not offer).
    pub reason: u32,
    /// Refusals already seen on this connection.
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
            s.extend_from_slice(&kex::fingerprint(k));
        }
        s.extend_from_slice(b" why=");
        s.extend_from_slice(self.why.as_bytes());
        s.extend_from_slice(b" rejected=");
        s.extend_from_slice(self.rejected().as_bytes());
        s
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Authenticated { user: Vec<u8>, key: [u8; 32] },
    /// `pty-req`, for a terminal of this size.
    Pty { term: Vec<u8>, cols: u32, rows: u32 },
    /// `window-change`.
    Resize { cols: u32, rows: u32 },
    Shell,
    Exec(Vec<u8>),
    Data(Vec<u8>),
    Eof,
    /// Closed, by us or by the peer.
    Closed,
}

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

enum Step {
    /// Our KEXINIT has been sent. The client's has not arrived.
    WaitKexInit,
    /// Both KEXINITs are in. The client's ECDH_INIT is next.
    WaitEcdhInit,
    /// Our NEWKEYS is sent. The client's is next, and this is the key it will install.
    WaitNewKeys(Key),
}

struct Kex {
    step: Step,
    ours: Vec<u8>,
    theirs: Vec<u8>,
    /// The next packet is the client's wrong guess. Drop it.
    skip: bool,
}

struct Chan {
    peer: u32,
    /// Bytes the client will still accept from us.
    peer_window: u64,
    peer_max_packet: u32,
    /// Bytes we will still accept from the client.
    local_window: u32,
    /// Window credit to return once the host has taken the data.
    returned: u32,
    sent_close: bool,
    sent_eof: bool,
}

pub struct Server<'c> {
    cfg: &'c Config,
    closed: bool,
    /// Version lines are done. What follows is packets.
    versioned: bool,
    ver_buf: Vec<u8>,
    client_version: Vec<u8>,
    rx: Rx,
    tx: Tx,
    out: Vec<u8>,
    /// Upper-layer packets parked until this key exchange finishes.
    held: Vec<Vec<u8>>,
    kex: Option<Kex>,
    strict: bool,
    /// The first exchange is finished. Both NEWKEYS have gone through.
    established: bool,
    session_id: Option<[u8; 32]>,
    service_ok: bool,
    user: Vec<u8>,
    authed: bool,
    failures: u32,
    requests: u32,
    chan: Option<Chan>,
    events: VecDeque<Event>,
}

type Fail = (u32, &'static str);

impl<'c> Server<'c> {
    pub fn new<E: Env>(cfg: &'c Config, env: &mut E) -> Self {
        let mut s = Self {
            cfg,
            closed: false,
            versioned: false,
            ver_buf: Vec::new(),
            client_version: Vec::new(),
            rx: Rx::new(),
            tx: Tx::new(),
            out: Vec::new(),
            held: Vec::new(),
            kex: None,
            strict: false,
            established: false,
            session_id: None,
            service_ok: false,
            user: Vec::new(),
            authed: false,
            failures: 0,
            requests: 0,
            chan: None,
            events: VecDeque::new(),
        };
        s.out.extend_from_slice(kex::VERSION);
        s.out.extend_from_slice(b"\r\n");
        // Only a KEXINIT carrying the kernel's cookie can get the first exchange signed, so without one there is nothing to offer.
        match env.kex_cookie() {
            Some(cookie) => {
                let ours = kex::server_kexinit(&cookie);
                s.send_now(&ours);
                s.kex = Some(Kex { step: Step::WaitKexInit, ours, theirs: Vec::new(), skip: false });
            }
            None => s.disconnect(DISCONNECT_KEY_EXCHANGE_FAILED, "key exchange unavailable"),
        }
        s
    }

    pub fn pending(&self) -> &[u8] {
        &self.out
    }

    /// Bytes still owed to the peer, parked packets included.
    pub fn backlog(&self) -> usize {
        self.out.len() + self.held.iter().map(|p| p.len()).sum::<usize>()
    }

    /// Stop reading once unsent replies could grow without bound. One unknown message becomes one UNIMPLEMENTED, and the socket window is what fills.
    /// Test canary `sshd-backlog-canary`: always.
    pub fn wants_input(&self) -> bool {
        cfg!(feature = "sshd-backlog-canary") || self.backlog() < MAX_BACKLOG
    }

    pub fn advance(&mut self, n: usize) {
        self.out.drain(..n.min(self.out.len()));
    }

    /// The connection is over: we queued DISCONNECT, or the peer sent one. Send what is pending, then close the socket.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn is_authenticated(&self) -> bool {
        self.authed
    }

    pub fn pop_event(&mut self) -> Option<Event> {
        let ev = self.events.pop_front()?;
        if let Event::Data(d) = &ev {
            // The host has the bytes, so return window credit, in batches.
            if let Some(c) = &mut self.chan {
                c.returned += d.len() as u32;
                if c.returned >= LOCAL_WINDOW / 4 && self.kex.is_none() {
                    let n = core::mem::take(&mut c.returned);
                    let peer = c.peer;
                    c.local_window += n;
                    let mut w = Writer::new(MSG_CHANNEL_WINDOW_ADJUST);
                    w.u32(peer).u32(n);
                    self.send(&w.buf);
                }
            }
        }
        Some(ev)
    }

    pub fn disconnect(&mut self, code: u32, why: &str) {
        if self.closed {
            return;
        }
        let mut w = Writer::new(MSG_DISCONNECT);
        w.u32(code).string(why.as_bytes()).string(b"");
        self.send_now(&w.buf);
        self.closed = true;
    }

    pub fn can_write(&self) -> bool {
        self.kex.is_none()
            && !self.closed
            && self.chan.as_ref().is_some_and(|c| !c.sent_eof && c.peer_window > 0)
    }

    /// Bytes taken. 0 when [`Server::can_write`] is false. Never more than one packet.
    pub fn write(&mut self, data: &[u8]) -> usize {
        if !self.can_write() {
            return 0;
        }
        let c = self.chan.as_mut().unwrap();
        let n = data.len().min(c.peer_window.min(u32::MAX as u64) as usize).min(c.peer_max_packet as usize).min(MAX_DATA);
        if n == 0 {
            return 0;
        }
        c.peer_window -= n as u64;
        let mut w = Writer::new(MSG_CHANNEL_DATA);
        w.u32(c.peer).string(&data[..n]);
        self.send(&w.buf);
        n
    }

    pub fn finish(&mut self, status: u32) {
        let Some(c) = &mut self.chan else { return };
        if c.sent_close {
            return;
        }
        let peer = c.peer;
        c.sent_eof = true;
        c.sent_close = true;
        let mut w = Writer::new(MSG_CHANNEL_REQUEST);
        w.u32(peer).string(b"exit-status").boolean(false).u32(status);
        self.send(&w.buf);
        let mut w = Writer::new(MSG_CHANNEL_EOF);
        w.u32(peer);
        self.send(&w.buf);
        let mut w = Writer::new(MSG_CHANNEL_CLOSE);
        w.u32(peer);
        self.send(&w.buf);
    }

    pub fn feed<E: Env>(&mut self, env: &mut E, bytes: &[u8]) {
        if self.closed {
            return;
        }
        let mut rest = bytes;
        if !self.versioned {
            self.ver_buf.extend_from_slice(rest);
            let Some(nl) = self.ver_buf.iter().position(|&c| c == b'\n') else {
                if self.ver_buf.len() > MAX_VERSION_LINE {
                    self.closed = true;
                }
                return;
            };
            if nl >= MAX_VERSION_LINE {
                self.closed = true;
                return;
            }
            let line = &self.ver_buf[..nl];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if !(line.starts_with(b"SSH-2.0-") || line.starts_with(b"SSH-1.99-")) {
                // Not an SSH-2 banner. Closing is the whole answer.
                self.closed = true;
                return;
            }
            self.client_version = line.to_vec();
            let tail = self.ver_buf[nl + 1..].to_vec();
            self.ver_buf = Vec::new();
            self.versioned = true;
            self.rx.push(&tail);
            rest = &[];
        }
        self.rx.push(rest);
        loop {
            if self.closed {
                return;
            }
            match self.rx.next() {
                Ok(None) => return,
                Ok(Some(p)) => {
                    if let Err((code, why)) = self.dispatch(env, &p) {
                        self.disconnect(code, why);
                        return;
                    }
                }
                Err(e) => {
                    let why = match e {
                        PacketError::Mac => "bad packet authentication",
                        PacketError::Malformed => "malformed packet",
                        PacketError::SeqExhausted => "sequence numbers used up",
                    };
                    // A forged or damaged packet gets no reply under the keys it already failed. Drop the connection.
                    let _ = why;
                    self.closed = true;
                    return;
                }
            }
        }
    }

    /// Transport messages go out immediately. They are not held for key exchange.
    fn send_now(&mut self, payload: &[u8]) {
        if self.tx.send(payload, &mut self.out).is_none() {
            self.closed = true;
        }
    }

    /// Queue an upper-layer packet. Hold it while keys are changing.
    fn send(&mut self, payload: &[u8]) {
        if self.kex.is_some() {
            self.held.push(payload.to_vec());
        } else {
            self.send_now(payload);
        }
    }

    fn dispatch<E: Env>(&mut self, env: &mut E, p: &[u8]) -> Result<(), Fail> {
        let msg = p[0];
        let index = self.rx.seq().wrapping_sub(1);
        if self.kex.as_ref().is_some_and(|k| k.skip) {
            self.kex.as_mut().unwrap().skip = false;
            return Ok(());
        }
        // Strict key exchange: in the first exchange, IGNORE or DEBUG is how Terrapin shifts sequence numbers.
        let initial = !self.established;
        if initial && self.strict && !matches!(msg, MSG_KEXINIT | MSG_KEX_ECDH_INIT | MSG_NEWKEYS | MSG_DISCONNECT) {
            return Err((DISCONNECT_PROTOCOL_ERROR, "unexpected message during strict key exchange"));
        }
        match msg {
            MSG_DISCONNECT => {
                self.closed = true;
                if self.chan.take().is_some() {
                    self.events.push_back(Event::Closed);
                }
                Ok(())
            }
            MSG_IGNORE | MSG_DEBUG => Ok(()),
            MSG_UNIMPLEMENTED => Ok(()),
            MSG_KEXINIT => self.on_kexinit(env, p, index),
            MSG_KEX_ECDH_INIT => self.on_ecdh_init(env, p),
            MSG_NEWKEYS => self.on_newkeys(),
            _ if self.kex.is_some() => Err((DISCONNECT_PROTOCOL_ERROR, "unexpected message during key exchange")),
            _ if self.session_id.is_none() => Err((DISCONNECT_PROTOCOL_ERROR, "message before key exchange")),
            MSG_SERVICE_REQUEST => self.on_service_request(p),
            MSG_USERAUTH_REQUEST => self.on_userauth(env, p),
            _ if !self.authed => Err((DISCONNECT_PROTOCOL_ERROR, "message before authentication")),
            MSG_GLOBAL_REQUEST => self.on_global_request(p),
            MSG_CHANNEL_OPEN => self.on_channel_open(env, p),
            MSG_CHANNEL_WINDOW_ADJUST => self.on_window_adjust(p),
            MSG_CHANNEL_DATA => self.on_channel_data(p, false),
            MSG_CHANNEL_EXTENDED_DATA => self.on_channel_data(p, true),
            MSG_CHANNEL_EOF => self.on_channel_eof(p),
            MSG_CHANNEL_CLOSE => self.on_channel_close(p),
            MSG_CHANNEL_REQUEST => self.on_channel_request(env, p),
            MSG_CHANNEL_SUCCESS | MSG_CHANNEL_FAILURE => Ok(()),
            _ => {
                // RFC 4253 §11.4: an unknown message number gets UNIMPLEMENTED and the sequence number we did not understand.
                let mut w = Writer::new(MSG_UNIMPLEMENTED);
                w.u32(index);
                self.send(&w.buf);
                Ok(())
            }
        }
    }

    fn on_kexinit<E: Env>(&mut self, env: &mut E, p: &[u8], index: u32) -> Result<(), Fail> {
        let initial = !self.established;
        let proposal: Proposal = match kex::negotiate(p) {
            Ok(x) => x,
            Err(e) => {
                env.decision(Decision {
                    rule: Rule::Kex,
                    verdict: Verdict::Refuse,
                    subject: self.client_version.clone(),
                    key: None,
                    why: e.why(),
                    report: self.cfg.refusal_report(b""),
                });
                return Err((
                    DISCONNECT_KEY_EXCHANGE_FAILED,
                    if e == KexError::Malformed { "malformed key exchange init" } else { "no common algorithms" },
                ));
            }
        };
        if initial {
            if self.cfg.require_strict_kex && !proposal.strict && !cfg!(feature = "sshd-strict-kex-canary") {
                env.decision(Decision {
                    rule: Rule::Kex,
                    verdict: Verdict::Refuse,
                    subject: self.client_version.clone(),
                    key: None,
                    why: "strict key exchange is required and the client did not offer it",
                    report: self.cfg.refusal_report(b""),
                });
                return Err((DISCONNECT_KEY_EXCHANGE_FAILED, "strict key exchange required"));
            }
            self.strict = proposal.strict;
            if self.strict && index != 0 {
                return Err((DISCONNECT_PROTOCOL_ERROR, "strict key exchange: KEXINIT was not the first packet"));
            }
            let k = self.kex.as_mut().ok_or((DISCONNECT_PROTOCOL_ERROR, "unexpected KEXINIT"))?;
            if !matches!(k.step, Step::WaitKexInit) {
                return Err((DISCONNECT_PROTOCOL_ERROR, "unexpected KEXINIT"));
            }
            k.theirs = p.to_vec();
            k.skip = proposal.skip_next;
            k.step = Step::WaitEcdhInit;
        } else {
            if self.kex.is_some() {
                return Err((DISCONNECT_PROTOCOL_ERROR, "unexpected KEXINIT"));
            }
            let mut cookie = [0u8; 16];
            env.random(&mut cookie);
            let ours = kex::server_kexinit(&cookie);
            self.send_now(&ours);
            self.kex = Some(Kex { step: Step::WaitEcdhInit, ours, theirs: p.to_vec(), skip: proposal.skip_next });
        }
        Ok(())
    }

    fn on_ecdh_init<E: Env>(&mut self, env: &mut E, p: &[u8]) -> Result<(), Fail> {
        let fail = (DISCONNECT_KEY_EXCHANGE_FAILED, "key exchange failed");
        let Some(k) = &self.kex else { return Err((DISCONNECT_PROTOCOL_ERROR, "unexpected ECDH_INIT")) };
        if !matches!(k.step, Step::WaitEcdhInit) {
            return Err((DISCONNECT_PROTOCOL_ERROR, "unexpected ECDH_INIT"));
        }
        let mut r = Reader::new(p);
        r.u8();
        let qc: [u8; 32] = r.string().and_then(|q| q.try_into().ok()).ok_or(fail)?;
        if r.remaining() != 0 {
            return Err(fail);
        }
        let mut secret = [0u8; 32];
        env.random(&mut secret);
        let qs = azos_crypto::x25519::x25519(&secret, &BASEPOINT);
        // A small-order public key collapses the shared secret to all zeros. Refuse it.
        let shared = x25519_checked(&secret, &qc);
        azos_crypto::ct::secure_zero(&mut secret);
        let mut shared = shared.ok_or(fail)?;

        let blob = kex::host_key_blob(&self.cfg.host_public);
        let mut input = kex::exchange_input(
            &Exchange {
                client_version: &self.client_version,
                server_version: kex::VERSION,
                client_kexinit: &k.theirs,
                server_kexinit: &k.ours,
                host_key: &blob,
                client_public: &qc,
                server_public: &qs,
            },
            &shared,
        );
        let h = kex::exchange_hash(&input);
        // The host key signs in the keystore; the first exchange through the kernel, which takes its hash as the session id. No signature means no identity to offer, so stop before either key is installed.
        let sig = if self.session_id.is_none() { env.sign_kex(&input) } else { env.sign_host(&h) };
        azos_crypto::ct::secure_zero(&mut input);
        let Some(sig) = sig else {
            azos_crypto::ct::secure_zero(&mut shared);
            return Err((DISCONNECT_KEY_EXCHANGE_FAILED, "host key unavailable"));
        };
        let session_id = *self.session_id.get_or_insert(h);
        let (c2s, s2c) = kex::derive_keys(&shared, &h, &session_id);
        azos_crypto::ct::secure_zero(&mut shared);

        let mut w = Writer::new(MSG_KEX_ECDH_REPLY);
        w.string(&blob).string(&qs).string(&kex::signature_blob(&sig));
        self.send_now(&w.buf);
        self.send_now(&[MSG_NEWKEYS]);
        self.tx.set_key(s2c);
        if self.strict {
            self.tx.reset_seq();
        }
        self.kex.as_mut().unwrap().step = Step::WaitNewKeys(c2s);
        Ok(())
    }

    fn on_newkeys(&mut self) -> Result<(), Fail> {
        let Some(k) = self.kex.take() else { return Err((DISCONNECT_PROTOCOL_ERROR, "unexpected NEWKEYS")) };
        let Step::WaitNewKeys(c2s) = k.step else {
            return Err((DISCONNECT_PROTOCOL_ERROR, "unexpected NEWKEYS"));
        };
        self.rx.set_key(c2s);
        if self.strict {
            self.rx.reset_seq();
        }
        self.established = true;
        // Exchange is over. Send what was queued during it.
        for p in core::mem::take(&mut self.held) {
            self.send_now(&p);
        }
        Ok(())
    }

    fn on_service_request(&mut self, p: &[u8]) -> Result<(), Fail> {
        let mut r = Reader::new(p);
        r.u8();
        let name = r.string().ok_or((DISCONNECT_PROTOCOL_ERROR, "malformed service request"))?;
        if name != b"ssh-userauth" {
            return Err((DISCONNECT_SERVICE_NOT_AVAILABLE, "service not available"));
        }
        self.service_ok = true;
        let mut w = Writer::new(MSG_SERVICE_ACCEPT);
        w.string(name);
        self.send(&w.buf);
        Ok(())
    }

    fn auth_failure(&mut self, partial: bool) {
        let mut w = Writer::new(MSG_USERAUTH_FAILURE);
        w.name_list(&["publickey"]).boolean(partial);
        self.send(&w.buf);
    }

    fn on_userauth<E: Env>(&mut self, env: &mut E, p: &[u8]) -> Result<(), Fail> {
        if !self.service_ok {
            return Err((DISCONNECT_PROTOCOL_ERROR, "authentication before service request"));
        }
        if self.authed {
            // RFC 4252 §5.1: once the user is in, further userauth requests are ignored.
            return Ok(());
        }
        self.requests += 1;
        if self.requests > MAX_REQUESTS {
            return Err((DISCONNECT_NO_MORE_AUTH_METHODS, "too many authentication requests"));
        }
        let Some((user, service, method)) = auth::parse_request(p) else {
            return Err((DISCONNECT_PROTOCOL_ERROR, "malformed authentication request"));
        };
        let user = user.to_vec();
        let refuse = |s: &mut Self, env: &mut E, key: Option<[u8; 32]>, why: &'static str, counts: bool| -> Result<(), Fail> {
            // A signed key we refuse is a wrong secret. Any other refusal that counts is a method we do not allow.
            let reason = if key.is_some() { 1 } else { 3 };
            if !counts && s.cfg.aggregate_probes && !cfg!(feature = "sshd-probe-canary") {
                if let Some(key) = key {
                    env.probe_refused(&user, key);
                    s.auth_failure(false);
                    return Ok(());
                }
            }
            let report = counts.then(|| Report { reason, attempt: s.failures, user: user.clone(), proof: None });
            env.decision(Decision { rule: Rule::Login, verdict: Verdict::Refuse, subject: user.clone(), key, why, report });
            if counts {
                s.failures += 1;
            }
            if s.failures >= MAX_FAILURES {
                return Err((DISCONNECT_NO_MORE_AUTH_METHODS, "too many authentication failures"));
            }
            s.auth_failure(false);
            Ok(())
        };
        if service != b"ssh-connection" {
            return refuse(self, env, None, "service is not ssh-connection", true);
        }
        match method {
            // The probe every client opens with. Answer with the method that works.
            Method::None => {
                self.auth_failure(false);
                Ok(())
            }
            Method::Other => refuse(self, env, None, "method not offered (public keys only)", true),
            Method::PublicKey(req) => {
                if req.alg != kex::HOSTKEY_ALG.as_bytes() {
                    return refuse(self, env, None, "key type not accepted (ssh-ed25519 only)", true);
                }
                let Some(key) = auth::key_of_blob(req.blob) else {
                    return refuse(self, env, None, "malformed public key", true);
                };
                let listed = self.cfg.authorized.iter().any(|a| a.key == key && a.user == user);
                if !listed {
                    // Asking about a key we do not list is not a bad signature. The client may have another. A signed attempt is a failure.
                    return refuse(self, env, Some(key), "key is not authorized", req.signed);
                }
                if !req.signed {
                    let mut w = Writer::new(MSG_USERAUTH_PK_OK);
                    w.string(req.alg).string(req.blob);
                    self.send(&w.buf);
                    return Ok(());
                }
                let sid = self.session_id.ok_or((DISCONNECT_PROTOCOL_ERROR, "no session id"))?;
                let Some(signature) = auth::signature_ok(&sid, &req, &key) else {
                    return refuse(self, env, Some(key), "signature does not verify", true);
                };
                let recorded = env.admit(Decision {
                    rule: Rule::Login,
                    verdict: Verdict::Admit,
                    subject: user.clone(),
                    key: Some(key),
                    why: "authorized key, signature verifies",
                    report: Some(Report { reason: 0, attempt: self.failures, user: user.clone(), proof: Some(Proof { session_id: sid, signature }) }),
                });
                if !recorded && !cfg!(feature = "sshd-admit-canary") {
                    return Err((DISCONNECT_NO_MORE_AUTH_METHODS, "login refused by the kernel"));
                }
                self.authed = true;
                self.user = user.clone();
                self.send(&[MSG_USERAUTH_SUCCESS]);
                self.events.push_back(Event::Authenticated { user, key });
                Ok(())
            }
        }
    }

    fn on_global_request(&mut self, p: &[u8]) -> Result<(), Fail> {
        let mut r = Reader::new(p);
        r.u8();
        let bad = (DISCONNECT_PROTOCOL_ERROR, "malformed global request");
        r.string().ok_or(bad)?;
        let want_reply = r.boolean().ok_or(bad)?;
        // Forwarding, keepalive, the rest of them: none of it is served.
        if want_reply {
            self.send(&[MSG_REQUEST_FAILURE]);
        }
        Ok(())
    }

    fn open_failure(&mut self, sender: u32, reason: u32, text: &str) {
        let mut w = Writer::new(MSG_CHANNEL_OPEN_FAILURE);
        w.u32(sender).u32(reason).string(text.as_bytes()).string(b"");
        self.send(&w.buf);
    }

    fn on_channel_open<E: Env>(&mut self, env: &mut E, p: &[u8]) -> Result<(), Fail> {
        let bad = (DISCONNECT_PROTOCOL_ERROR, "malformed channel open");
        let mut r = Reader::new(p);
        r.u8();
        let kind = r.string().ok_or(bad)?;
        let sender = r.u32().ok_or(bad)?;
        let window = r.u32().ok_or(bad)?;
        let max_packet = r.u32().ok_or(bad)?;
        let refuse = |s: &mut Self, env: &mut E, why: &'static str, reason: u32| {
            let report = s.cfg.refusal_report(&s.user);
            env.decision(Decision { rule: Rule::Session, verdict: Verdict::Refuse, subject: kind.to_vec(), key: None, why, report });
            s.open_failure(sender, reason, why);
        };
        if kind != b"session" {
            refuse(self, env, "channel type not offered (session only: no forwarding)", 3);
            return Ok(());
        }
        if self.chan.is_some() {
            refuse(self, env, "one session at a time", 4);
            return Ok(());
        }
        if max_packet == 0 {
            refuse(self, env, "peer's maximum packet size is zero", 2);
            return Ok(());
        }
        self.chan = Some(Chan {
            peer: sender,
            peer_window: window as u64,
            peer_max_packet: max_packet,
            local_window: LOCAL_WINDOW,
            returned: 0,
            sent_close: false,
            sent_eof: false,
        });
        let mut w = Writer::new(MSG_CHANNEL_OPEN_CONFIRMATION);
        w.u32(sender).u32(0).u32(LOCAL_WINDOW).u32(LOCAL_MAX_PACKET);
        self.send(&w.buf);
        Ok(())
    }

    /// The channel the message names. Ours is always 0.
    fn chan_of(&mut self, r: &mut Reader) -> Result<&mut Chan, Fail> {
        let id = r.u32().ok_or((DISCONNECT_PROTOCOL_ERROR, "malformed channel message"))?;
        match &mut self.chan {
            Some(c) if id == 0 => Ok(c),
            _ => Err((DISCONNECT_PROTOCOL_ERROR, "message for a channel that is not open")),
        }
    }

    fn on_window_adjust(&mut self, p: &[u8]) -> Result<(), Fail> {
        let mut r = Reader::new(p);
        r.u8();
        let c = self.chan_of(&mut r)?;
        let n = r.u32().ok_or((DISCONNECT_PROTOCOL_ERROR, "malformed window adjust"))?;
        // RFC 4254 §5.2: the window stays at or below 2^32 - 1.
        c.peer_window = (c.peer_window + n as u64).min(u32::MAX as u64);
        Ok(())
    }

    fn on_channel_data(&mut self, p: &[u8], extended: bool) -> Result<(), Fail> {
        let mut r = Reader::new(p);
        r.u8();
        let c = self.chan_of(&mut r)?;
        if extended {
            r.u32().ok_or((DISCONNECT_PROTOCOL_ERROR, "malformed extended data"))?;
        }
        let data = r.string().ok_or((DISCONNECT_PROTOCOL_ERROR, "malformed channel data"))?;
        if data.len() > LOCAL_MAX_PACKET as usize || data.len() as u32 > c.local_window {
            return Err((DISCONNECT_PROTOCOL_ERROR, "channel data over the window"));
        }
        c.local_window -= data.len() as u32;
        if extended {
            // A client has no stderr to send. Drop the bytes and give the window back.
            c.returned += data.len() as u32;
        } else if !data.is_empty() {
            self.events.push_back(Event::Data(data.to_vec()));
        }
        Ok(())
    }

    fn on_channel_eof(&mut self, p: &[u8]) -> Result<(), Fail> {
        let mut r = Reader::new(p);
        r.u8();
        self.chan_of(&mut r)?;
        self.events.push_back(Event::Eof);
        Ok(())
    }

    fn on_channel_close(&mut self, p: &[u8]) -> Result<(), Fail> {
        let mut r = Reader::new(p);
        r.u8();
        let c = self.chan_of(&mut r)?;
        let (peer, sent) = (c.peer, c.sent_close);
        if !sent {
            let mut w = Writer::new(MSG_CHANNEL_CLOSE);
            w.u32(peer);
            self.send(&w.buf);
        }
        self.chan = None;
        self.events.push_back(Event::Closed);
        Ok(())
    }

    fn on_channel_request<E: Env>(&mut self, env: &mut E, p: &[u8]) -> Result<(), Fail> {
        let bad = (DISCONNECT_PROTOCOL_ERROR, "malformed channel request");
        let mut r = Reader::new(p);
        r.u8();
        let peer = self.chan_of(&mut r)?.peer;
        let kind = r.string().ok_or(bad)?;
        let want_reply = r.boolean().ok_or(bad)?;
        let mut ok = true;
        match kind {
            b"pty-req" => {
                let term = r.string().ok_or(bad)?.to_vec();
                let cols = r.u32().ok_or(bad)?;
                let rows = r.u32().ok_or(bad)?;
                self.events.push_back(Event::Pty { term, cols, rows });
            }
            b"window-change" => {
                let cols = r.u32().ok_or(bad)?;
                let rows = r.u32().ok_or(bad)?;
                self.events.push_back(Event::Resize { cols, rows });
            }
            b"shell" => self.events.push_back(Event::Shell),
            b"exec" => {
                let cmd = r.string().ok_or(bad)?.to_vec();
                self.events.push_back(Event::Exec(cmd));
            }
            // Signals have nothing to act on here. Not a refusal, and no answer unless one was asked for.
            b"signal" | b"eow@openssh.com" => {}
            // Client environment variables are not handed to the command.
            b"env" => ok = false,
            _ => {
                ok = false;
                env.decision(Decision {
                    rule: Rule::Session,
                    verdict: Verdict::Refuse,
                    subject: kind.to_vec(),
                    key: None,
                    why: "channel request not offered (pty, shell, exec and window-change only)",
                    report: self.cfg.refusal_report(&self.user),
                });
            }
        }
        if want_reply {
            let mut w = Writer::new(if ok { MSG_CHANNEL_SUCCESS } else { MSG_CHANNEL_FAILURE });
            w.u32(peer);
            self.send(&w.buf);
        }
        Ok(())
    }
}
