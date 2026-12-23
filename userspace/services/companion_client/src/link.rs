// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Noise initiator: `Noise_IK` toward the companion static key the signed topology pins.
//! The ephemeral key is drawn per connection from the kernel entropy pool. With no pool the link does not run.
//! Handshake keys and the transport counter block a replay. There is no second MAC and no plaintext fallback or runtime switch: a file on the USB-exported FAT volume must not be an attacker-writable downgrade.
//! Rekey follows the module's generation limits and `rekey_interval_ns`. One message is one companion-protocol frame.

use azos_crypto::noise::StaticDh;
use azos_crypto::secure_channel as sc;
use azos_crypto::x25519::BASEPOINT;
use azos_libsys as sys;

/// Largest message accepted from the companion. Anything bigger is refused before it is read.
const RX_MSG_MAX: usize = 2048;
/// The receive side's body limit: a message and its tag.
const RX_BODY_MAX: usize = sc::max_body_for(RX_MSG_MAX);
/// One whole frame plus one read of the next, held between `recv` calls.
const RX_CARRY_MAX: usize = sc::FRAME_HEAD + RX_BODY_MAX + 512;
/// Largest sealed message: a camera frame (`camera::MSG_MAX`).
const TX_WIRE_MAX: usize = sc::sealed_len_max(crate::camera::MSG_MAX);

/// 10 ms polls for each handshake message: 5 s, the kernel's handshake deadline.
const HS_POLLS: u32 = 500;
const HS_POLL_MS: u64 = 10;

/// Session ids this process has seen. A repeat is refused.
const SESSION_IDS: usize = 8;

/// Why a session ended; printed by the caller.
#[derive(Clone, Copy)]
pub enum LinkEnd {
    Closed,
    Record(sc::RecordError),
}

struct Session {
    link: Option<sc::Link>,
    carry: [u8; RX_CARRY_MAX],
    carry_len: usize,
    wire: [u8; TX_WIRE_MAX],
    tx: crate::camera::Tx,
    /// Next wall-clock rekey, in `vdso_now_ns` nanoseconds (0: no clock).
    rekey_at_ns: u64,
    rekey_interval_ns: u64,
}

impl Session {
    const fn new() -> Self {
        Session {
            link: None,
            carry: [0; RX_CARRY_MAX],
            carry_len: 0,
            wire: [0; TX_WIRE_MAX],
            tx: crate::camera::Tx::new(),
            rekey_at_ns: 0,
            rekey_interval_ns: 0,
        }
    }
}

// .bss, not the 16 KiB user stack: ~5 KiB of buffers plus the link state.
static mut SESSION: Session = Session::new();
static mut SESSION_ID_CACHE: sc::SessionIdCache<SESSION_IDS> = sc::SessionIdCache::new();

fn session() -> &'static mut Session {
    // SAFETY: single-threaded process; no caller holds the reference across
    // another call that takes it.
    unsafe { &mut *core::ptr::addr_of_mut!(SESSION) }
}

/// The robot's static key as the kernel holds it (`LinkKey::link_dh` behind `ep`): the handshake gets Diffie-Hellman results and the public key, never the key.
pub struct LinkDh {
    ep: azos_abi::cap::HandleWord,
    public: [u8; 32],
}

impl LinkDh {
    /// `None` if the kernel will not answer, or answers a zero key.
    pub fn acquire(ep: azos_abi::cap::HandleWord) -> Option<Self> {
        let mut public = [0u8; 32];
        if sys::dev::link_dh(ep, &BASEPOINT, &mut public).is_err() || public.iter().all(|&b| b == 0) {
            return None;
        }
        Some(LinkDh { ep, public })
    }
}

impl StaticDh for LinkDh {
    fn public(&self) -> [u8; 32] {
        self.public
    }

    fn dh(&self, peer: &[u8; 32]) -> Option<[u8; 32]> {
        let mut shared = [0u8; 32];
        if sys::dev::link_dh(self.ep, peer, &mut shared).is_err() || shared.iter().all(|&b| b == 0) {
            wipe(&mut shared);
            return None;
        }
        Some(shared)
    }
}

/// Wipe `buf` in a way the optimiser may not drop.
pub(crate) fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid `&mut u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn recv_exact(sock: azos_abi::cap::HandleWord, buf: &mut [u8]) -> bool {
    let mut got = 0usize;
    let mut polls = 0u32;
    while got < buf.len() {
        let Ok(n) = sys::net::recv(sock, &mut buf[got..]) else { return false };
        if n == 0 {
            polls += 1;
            if polls >= HS_POLLS {
                return false;
            }
            sys::sleep(HS_POLL_MS);
            continue;
        }
        got += n;
    }
    true
}

fn send_all(sock: azos_abi::cap::HandleWord, buf: &[u8]) -> bool {
    let mut off = 0usize;
    let mut polls = 0u32;
    while off < buf.len() {
        let Ok(n) = sys::net::send(sock, &buf[off..]) else { return false };
        if n == 0 {
            polls += 1;
            if polls >= HS_POLLS {
                return false;
            }
            sys::sleep(HS_POLL_MS);
            continue;
        }
        off += n;
    }
    true
}

fn say(msg: &[u8]) {
    sys::println(msg);
}

fn say_num(prefix: &[u8], v: i64) {
    let mut line = crate::Line::new();
    line.push(prefix);
    line.push_i64(v);
    line.push(b"\n");
    sys::print(line.bytes());
}

/// `true` means [`seal_frame`] and [`feed`] may run.
/// Any failure is `false`: the caller closes the socket. There is no REJECT frame.
pub fn handshake(sock: azos_abi::cap::HandleWord, entropy_cap: azos_abi::cap::HandleWord, dh: LinkDh, pin: &[u8; 32], rekey_interval_ns: u64) -> bool {
    let s = session();
    s.link = None; // Drop wipes the previous session's keys.
    s.carry_len = 0;

    let mut eph = [0u8; 32];
    if let Err(outcome) = sys::dev::entropy_read(entropy_cap, &mut eph) {
        say_num(b"[companion_client] link: entropy read refused outcome=", outcome as i64);
        return false;
    }
    let ini = sc::Initiator::with_dh(dh, pin);
    let mut ini = match ini {
        Ok(i) => i,
        Err(_) => {
            wipe(&mut eph);
            say(b"[companion_client] link: cannot start the handshake");
            return false;
        }
    };

    let mut out = [0u8; sc::HANDSHAKE_OUT_MAX];
    let mut inb = [0u8; sc::FRAME_HEAD + sc::HANDSHAKE_MSG_MAX];
    let mut ok = false;
    let mut step = ini.step(None, &eph, &mut out);
    loop {
        let n = match step {
            Ok(n) => n,
            Err(_) => {
                let mut line = crate::Line::new();
                line.push(b"[companion_client] link: handshake refused (link v");
                line.push_i64(sc::LINK_VERSION as i64);
                line.push(b" expected)\n");
                sys::print(line.bytes());
                break;
            }
        };
        if n > 0 && !send_all(sock, &out[..n]) {
            say(b"[companion_client] link: handshake message not sent");
            break;
        }
        if ini.is_done() {
            ok = true;
            break;
        }
        let total = if recv_exact(sock, &mut inb[..sc::FRAME_HEAD]) {
            sc::frame_len(&inb[..sc::FRAME_HEAD], sc::HANDSHAKE_MSG_MAX).ok()
        } else {
            None
        };
        let Some(total) = total else {
            say(b"[companion_client] link: no answer from the companion");
            break;
        };
        if !recv_exact(sock, &mut inb[sc::FRAME_HEAD..total]) {
            say(b"[companion_client] link: no answer from the companion");
            break;
        }
        step = ini.step(Some(&inb[..total]), &eph, &mut out);
    }
    wipe(&mut eph);
    if !ok {
        return false;
    }
    let Ok(link) = ini.finish() else { return false };
    let sid = link.session_id();
    // SAFETY: single-threaded; see `session()`.
    if !unsafe { (*core::ptr::addr_of_mut!(SESSION_ID_CACHE)).insert_if_new(&sid) } {
        say(b"[companion_client] link: session id repeated - refused");
        return false;
    }
    s.link = Some(link);
    let now = sys::vdso_now_ns();
    s.rekey_interval_ns = rekey_interval_ns;
    s.rekey_at_ns = if now == 0 { 0 } else { now.saturating_add(rekey_interval_ns) };

    let mut line = crate::Line::new();
    line.push(b"[companion_client] link: Noise_IK session established sid=");
    for b in &sid[..4] {
        let hex = b"0123456789abcdef";
        line.push(&[hex[(b >> 4) as usize], hex[(b & 0xF) as usize]]);
    }
    line.push(b"\n");
    sys::print(line.bytes());
    true
}

/// `None` if the session cannot seal, or a message is still owed. A sealed message cannot be dropped: the peer takes the next record counter only.
fn seal(frame: &[u8]) -> Option<usize> {
    let s = session();
    let Session { link, wire, rekey_at_ns, rekey_interval_ns, tx, .. } = s;
    if tx.pending() {
        return None;
    }
    let l = link.as_mut()?;

    // The channel module has no clock. This is the wall-clock half of rekey.
    if *rekey_at_ns != 0 {
        let now = sys::vdso_now_ns();
        if now >= *rekey_at_ns {
            l.request_rekey();
            *rekey_at_ns = now.saturating_add(*rekey_interval_ns);
        }
    }

    let gen = l.tx_generation();
    let w = l.seal_message(frame, wire).ok()?;
    if l.tx_generation() != gen {
        say_num(b"[companion_client] link: REKEY sent, tx generation ", l.tx_generation() as i64);
    }
    Some(w)
}

/// `false` ends the session.
pub fn seal_frame(sock: azos_abi::cap::HandleWord, frame: &[u8]) -> bool {
    match seal(frame) {
        Some(w) => send_all(sock, &session().wire[..w]),
        None => false,
    }
}

/// `Ok(false)` if another message is still owed: dropped, not waited on. `Err` ends the session.
pub fn queue_frame(frame: &[u8], now_ms: u64) -> Result<bool, ()> {
    if session().tx.pending() {
        session().tx.dropped();
        return Ok(false);
    }
    let Some(w) = seal(frame) else { return Err(()) };
    session().tx.queue(w, now_ms);
    Ok(true)
}

pub fn tx_pending() -> bool {
    session().tx.pending()
}

pub fn tx_dropped() -> u32 {
    session().tx.dropped
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pump {
    /// Nothing is queued, or it all went out.
    Idle,
    /// The socket took what it could.
    Pending,
    /// The message has been owed for `camera::STALL_MS`, or the socket refused.
    Failed,
}

pub fn pump(sock: azos_abi::cap::HandleWord, now_ms: u64) -> Pump {
    let s = session();
    while s.tx.pending() {
        let Ok(n) = sys::net::send(sock, &s.wire[s.tx.off..s.tx.len]) else { return Pump::Failed };
        if n == 0 {
            break;
        }
        s.tx.advance(n);
    }
    if !s.tx.pending() {
        return Pump::Idle;
    }
    if s.tx.stalled(now_ms) { Pump::Failed } else { Pump::Pending }
}

/// Each whole message is passed to `on_frame`. `Err` ends the session.
pub fn feed(input: &[u8], mut on_frame: impl FnMut(&[u8])) -> Result<(), LinkEnd> {
    let s = session();
    let Session { link, carry, carry_len, .. } = s;
    let Some(l) = link.as_mut() else { return Err(LinkEnd::Closed) };
    let end = *carry_len + input.len();
    if end > carry.len() {
        return Err(LinkEnd::Record(sc::RecordError::BadHeader));
    }
    carry[*carry_len..end].copy_from_slice(input);
    *carry_len = end;

    let mut off = 0usize;
    let mut result = Ok(());
    loop {
        match l.open_frame(&mut carry[off..*carry_len], RX_BODY_MAX) {
            Ok(sc::Opened { kind: sc::RecordKind::Rekey, consumed }) => {
                off += consumed;
                say_num(b"[companion_client] link: peer REKEY, rx generation ", l.rx_generation() as i64);
            }
            Ok(sc::Opened { kind: sc::RecordKind::Data { len }, consumed }) => {
                let msg = &carry[off + sc::FRAME_HEAD..off + sc::FRAME_HEAD + len];
                off += consumed;
                on_frame(msg);
            }
            Err(sc::RecordError::Incomplete) => break,
            Err(e) => {
                result = Err(LinkEnd::Record(e));
                break;
            }
        }
    }
    carry.copy_within(off..*carry_len, 0);
    *carry_len -= off;
    result
}

/// `Link`'s `Drop` wipes the keys. The buffers are reset.
pub fn end() {
    let s = session();
    s.link = None;
    s.carry_len = 0;
    s.tx = crate::camera::Tx::new();
}

pub fn end_name(e: LinkEnd) -> &'static [u8] {
    match e {
        LinkEnd::Closed => b"closed",
        LinkEnd::Record(sc::RecordError::BadMac) => b"bad MAC",
        LinkEnd::Record(sc::RecordError::BadHeader) => b"bad frame length",
        LinkEnd::Record(sc::RecordError::RekeyOverdue) => b"rekey overdue",
        LinkEnd::Record(_) => b"frame refused",
    }
}
