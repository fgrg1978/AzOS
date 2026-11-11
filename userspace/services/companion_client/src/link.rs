// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The companion link, client side (Noise since owner
//! decision D9).
//!
//! Every connection runs the Noise handshake and transport of
//! `crates/core/crypto/src/secure_channel.rs`:
//!
//!   * this client is the TCP client and the Noise INITIATOR: it speaks
//!     first. `Noise_IK` toward the companion's static key pinned in the signed
//!     topology (`[peer.companion]`, read through the `linkkey` endpoint),
//!     `Noise_XX` with keys derived from the link key otherwise;
//!   * the ephemeral X25519 key is fresh bytes from the kernel entropy pool
//!     (the kernel-hosted `entropy` endpoint), drawn per connection; with no
//!     seeded pool the client does not run the link at all (`entropy_init` in
//!     `main.rs`);
//!   * session keys come from the handshake, so a frame from an earlier
//!     session fails the AEAD of the next one, and inside a session the
//!     transport's message counter refuses a replay: there is no second
//!     replay floor and no second MAC;
//!   * a message is one companion-protocol frame, in both directions;
//!   * rekey: the module's per-generation limits, plus a wall-clock trigger
//!     (`REKEY_INTERVAL_SECS`, or shorter from CONFIG.INI — see
//!     `rekey_interval_from_config` in `main.rs`); a rekey from the companion is
//!     followed on receive.
//!
//! There is no plaintext or MAC-only fallback and no runtime switch: a file on
//! the USB-exported FAT volume must not be an attacker-writable downgrade.

use azos_crypto::secure_channel as sc;
use azos_libsys as sys;

/// Largest message this client accepts from the companion.
/// Commands are a few dozen bytes; a larger frame is a violation here,
/// refused before any of it is read.
const RX_MSG_MAX: usize = 2048;
/// The receive side's body limit: a message and its tag.
const RX_BODY_MAX: usize = sc::max_body_for(RX_MSG_MAX);
/// Bytes the receive side carries between `recv` calls: one whole frame plus a
/// read's worth of the next.
const RX_CARRY_MAX: usize = sc::FRAME_HEAD + RX_BODY_MAX + 512;
/// Largest message this client seals: a camera frame (`camera::MSG_MAX`),
/// which is larger than any other.
const TX_WIRE_MAX: usize = sc::sealed_len_max(crate::camera::MSG_MAX);

/// Polls of 10 ms the handshake waits for each peer message: 5 s, the
/// kernel's own handshake deadline.
const HS_POLLS: u32 = 500;
const HS_POLL_MS: u64 = 10;

/// Session ids seen by this process; a repeated one is refused, as the
/// kernel's `COMPANION_SESSION_ID_CACHE` does.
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
    /// The queued message and how much of it the socket still owes.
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

/// Wipe `buf` in a way the optimiser may not drop.
pub(crate) fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid `&mut u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Receive exactly `buf.len()` bytes within `HS_POLLS` polls.
fn recv_exact(sock: u32, buf: &mut [u8]) -> bool {
    let mut got = 0usize;
    let mut polls = 0u32;
    while got < buf.len() {
        let n = sys::recv_typed(sock, &mut buf[got..]);
        if n < 0 {
            return false;
        }
        if n == 0 {
            polls += 1;
            if polls >= HS_POLLS {
                return false;
            }
            sys::sleep(HS_POLL_MS);
            continue;
        }
        got += n as usize;
    }
    true
}

/// Send all of `buf`, waiting out a full socket for at most `HS_POLLS` polls.
fn send_all(sock: u32, buf: &[u8]) -> bool {
    let mut off = 0usize;
    let mut polls = 0u32;
    while off < buf.len() {
        let n = sys::send_typed(sock, &buf[off..]);
        if n < 0 {
            return false;
        }
        if n == 0 {
            polls += 1;
            if polls >= HS_POLLS {
                return false;
            }
            sys::sleep(HS_POLL_MS);
            continue;
        }
        off += n as usize;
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

/// Run the initiator handshake on a freshly connected socket. On `true` the
/// session is established and [`seal_frame`]/[`feed`] may be used.
///
/// `entropy_cap` is the entropy endpoint's handle; `kernel_sk` and `companion_xx_pk` the
/// two statics the kernel derived from the link key (it never reaches this task);
/// `pinned` the companion's static key from the signed topology (`None`:
/// `Noise_XX`). Every failure returns `false` and the caller closes the
/// socket: there is no REJECT frame, the connection just ends.
pub fn handshake(sock: u32, entropy_cap: u32, kernel_sk: &[u8; 32], companion_xx_pk: &[u8; 32],
                 pinned: Option<&[u8; 32]>, rekey_interval_ns: u64) -> bool {
    let s = session();
    s.link = None; // Drop wipes the previous session's keys.
    s.carry_len = 0;

    let mut eph = [0u8; 32];
    if let Err(outcome) = sys::dev::entropy_read(entropy_cap, &mut eph) {
        say_num(b"[companion_client] link: entropy read refused outcome=", outcome as i64);
        return false;
    }
    let ini = sc::Initiator::with_statics(kernel_sk, pinned, Some(companion_xx_pk));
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
        // The companion's frame: the length prefix, then the body.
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
    let pattern = ini.pattern_byte();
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
    line.push(b"[companion_client] link: Noise_");
    line.push(&[pattern]);
    line.push(b" session established sid=");
    for b in &sid[..4] {
        let hex = b"0123456789abcdef";
        line.push(&[hex[(b >> 4) as usize], hex[(b & 0xF) as usize]]);
    }
    line.push(b"\n");
    sys::print(line.bytes());
    true
}

/// Seal `frame` as one message into the transmit buffer: its length. `None`
/// when the session cannot seal it, or the buffer still holds a message the
/// socket has not taken (sealing again would overwrite it, and a sealed
/// message cannot be dropped: the peer takes the next record counter only).
fn seal(frame: &[u8]) -> Option<usize> {
    let s = session();
    let Session { link, wire, rekey_at_ns, rekey_interval_ns, tx, .. } = s;
    if tx.pending() {
        return None;
    }
    let l = link.as_mut()?;

    // Wall-clock rekey: the module has no clock; this is the caller's half, as
    // `COMPANION_LINK_REKEY_SECS` is on the kernel's link.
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

/// Seal `frame` as one message and send it, waiting out a full socket for a
/// while. `false` ends the session.
pub fn seal_frame(sock: u32, frame: &[u8]) -> bool {
    match seal(frame) {
        Some(w) => send_all(sock, &session().wire[..w]),
        None => false,
    }
}

/// Seal `frame` and queue it for [`pump`]. A frame offered while another is
/// still owed is dropped and counted, never waited for: `Ok(false)`. `Err`
/// ends the session.
pub fn queue_frame(frame: &[u8], now_ms: u64) -> Result<bool, ()> {
    if session().tx.pending() {
        session().tx.dropped();
        return Ok(false);
    }
    let Some(w) = seal(frame) else { return Err(()) };
    session().tx.queue(w, now_ms);
    Ok(true)
}

/// Does a queued message still owe the socket bytes?
pub fn tx_pending() -> bool {
    session().tx.pending()
}

/// Frames dropped since the session began because the link was busy.
pub fn tx_dropped() -> u32 {
    session().tx.dropped
}

/// Where a queued message stands after [`pump`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pump {
    /// Nothing is queued, or it all went out.
    Idle,
    /// The socket took what it could.
    Pending,
    /// The message has been owed for `camera::STALL_MS`, or the socket refused.
    Failed,
}

/// Offer the queued message to the socket, as much as it takes now.
pub fn pump(sock: u32, now_ms: u64) -> Pump {
    let s = session();
    while s.tx.pending() {
        let n = sys::send_typed(sock, &s.wire[s.tx.off..s.tx.len]);
        if n < 0 {
            return Pump::Failed;
        }
        if n == 0 {
            break;
        }
        s.tx.advance(n as usize);
    }
    if !s.tx.pending() {
        return Pump::Idle;
    }
    if s.tx.stalled(now_ms) { Pump::Failed } else { Pump::Pending }
}

/// Feed received wire bytes: open every whole frame in place and hand each
/// message (one companion-protocol frame) to `on_frame`. `Err` is a terminal
/// transport event: the caller ends the session ([`end`]) and closes.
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

/// Forget the session: keys wiped by `Link`'s `Drop`, buffers reset.
pub fn end() {
    let s = session();
    s.link = None;
    s.carry_len = 0;
    s.tx = crate::camera::Tx::new();
}

/// Name a transport error for the console.
pub fn end_name(e: LinkEnd) -> &'static [u8] {
    match e {
        LinkEnd::Closed => b"closed",
        LinkEnd::Record(sc::RecordError::BadMac) => b"bad MAC",
        LinkEnd::Record(sc::RecordError::BadHeader) => b"bad frame length",
        LinkEnd::Record(sc::RecordError::RekeyOverdue) => b"rekey overdue",
        LinkEnd::Record(_) => b"frame refused",
    }
}
