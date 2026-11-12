// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The e-stop ingress (Kconfig `ESTOP_INGRESS`): AZES frames from the raw
//! Ethernet tap, the UDP port and the UART line, judged by
//! `azos_actuation::estop_ingress` in an enforcer of the robot extension, at
//! the enforcement task's real-time priority and with no TCP in the path.
//!
//! The transports only copy whole frames into one fixed ring ([`eth_rx`],
//! [`udp_rx`]) or, for the line, the bytes into the assembler; each pass
//! judges what is there, STOP frames first, and acts after its locks are
//! dropped: `latch_and_stop` takes locks of its own. A verified STOP latches;
//! a RELEASE candidate goes to the operator's signed release, at most one per
//! gap; silence after a heartbeat fires the dead-man (Kconfig
//! `ESTOP_DEADMAN_*`); STATUS goes out on every transport. A refusal is a
//! `Rule::EstopIngress` record, the 1st, 10th, 100th... of each code.

use core::sync::atomic::{AtomicBool, Ordering};

use azos_actuation::estop_ingress::{self as az, refusal, Action, Deadman, DropLog, Ingress, ReleaseGap, View};
use azos_sync::SpinLock;

/// The pass's period.
pub const PERIOD_MS: u32 = azos_limits::ESTOP_INGRESS_POLL_MS as u32;
const PASS: usize = azos_limits::ESTOP_INGRESS_PASS_FRAMES as usize;
const MAC_BUDGET: u32 = azos_limits::ESTOP_INGRESS_MAC_BUDGET as u32;
const STATUS_HZ: u64 = azos_limits::ESTOP_INGRESS_STATUS_HZ as u64;
const CHALLENGE_MS: u64 = azos_limits::ESTOP_DEADMAN_CHALLENGE_MS as u64;
const DEADMAN_TIMEOUT_MS: u64 = azos_limits::ESTOP_DEADMAN_TIMEOUT_MS as u64;
const RELEASE_GAP_MS: u64 = azos_limits::ESTOP_INGRESS_RELEASE_GAP_MS as u64;
const DEADMAN_ON: bool = azos_limits::ESTOP_DEADMAN_LATCH || azos_limits::ESTOP_DEADMAN_CONTAIN;

const _: () = assert!(PASS > 0 && MAC_BUDGET > 0 && STATUS_HZ > 0, "an ingress bound of 0");
const _: () = assert!(DEADMAN_TIMEOUT_MS >= 2 * CHALLENGE_MS,
    "ESTOP_DEADMAN_TIMEOUT_MS below two challenge rotations: a delayed heartbeat would still feed the dead-man");

pub static INGRESS_ENFORCER: azos_ext_api::Enforcer = azos_ext_api::Enforcer {
    name: "estop-ingress",
    period_ms: PERIOD_MS,
    tick,
};

/// Where a frame came from; STATUS goes back there once its tag verified.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Src {
    Eth { ifindex: u8, mac: [u8; 6] },
    Udp { ip: [u8; 4], port: u16 },
    Uart,
}

impl Src {
    /// The record's subject.
    const fn transport(self) -> u32 {
        match self {
            Src::Eth { .. } => 1,
            Src::Udp { .. } => 2,
            Src::Uart => 3,
        }
    }
}

static RX: SpinLock<az::Inbox<Src, PASS>> = SpinLock::new(az::Inbox::new(Src::Uart));

fn push(src: Src, payload: &[u8]) {
    RX.lock().push(src, payload);
}

/// An empty slot of a pass's batch.
const EMPTY: az::Received<Src> = az::Received::empty(Src::Uart);

/// The raw Ethernet tap's receiver (`azos_net::estop_tap`).
pub fn eth_rx(ifindex: u8, src: &[u8; 6], payload: &[u8]) {
    push(Src::Eth { ifindex, mac: *src }, payload);
}

/// The UDP port's receiver (`azos_net::estop_tap`).
pub fn udp_rx(src_ip: &[u8; 4], src_port: u16, payload: &[u8]) {
    push(Src::Udp { ip: *src_ip, port: src_port }, payload);
}

/// Send one STATUS frame on Ethernet: `None` is the primary interface's broadcast.
#[cfg(feature = "estop-ingress-eth")]
pub type EthTx = fn(to: Option<(u8, [u8; 6])>, frame: &[u8]) -> bool;
/// Send one STATUS frame by UDP: `None` is 255.255.255.255 at the ingress port.
#[cfg(feature = "estop-ingress-udp")]
pub type UdpTx = fn(to: Option<([u8; 4], u16)>, frame: &[u8]) -> bool;

#[cfg(feature = "estop-ingress-eth")]
azos_common::ro_hook! {
    static ETH_TX: EthTx;
}
#[cfg(feature = "estop-ingress-udp")]
azos_common::ro_hook! {
    static UDP_TX: UdpTx;
}

/// The kernel's way out for STATUS on Ethernet (boot, with the stack's hooks).
#[cfg(feature = "estop-ingress-eth")]
pub fn set_eth_tx(f: EthTx) {
    ETH_TX.set(f);
}

/// The kernel's way out for STATUS by UDP (boot, with the stack's hooks).
#[cfg(feature = "estop-ingress-udp")]
pub fn set_udp_tx(f: UdpTx) {
    UDP_TX.set(f);
}

struct State {
    ingress: Option<Ingress>,
    /// What [`provision`] derived; `None` until it ran.
    keyed: Option<Option<([u8; az::KEY_BYTES], [u8; az::DEVICE_ID_BYTES])>>,
    deadman: Deadman,
    fired: bool,
    gap: ReleaseGap,
    drops: DropLog,
    next_status: u64,
    next_challenge: u64,
    latched: bool,
    eth_peer: Option<(u8, [u8; 6])>,
    udp_peer: Option<([u8; 4], u16)>,
    #[cfg(feature = "estop-ingress-uart")]
    line: az::Assembler,
}

static STATE: SpinLock<State> = SpinLock::new(State {
    ingress: None,
    keyed: None,
    deadman: Deadman::new(u64::MAX),
    fired: false,
    gap: ReleaseGap::new(0),
    drops: DropLog::new(),
    next_status: 0,
    next_challenge: 0,
    latched: false,
    eth_peer: None,
    udp_peer: None,
    #[cfg(feature = "estop-ingress-uart")]
    line: az::Assembler::new(),
});

/// Armed dead-man: `frames::link_tick` stands down while it owns the silence.
static DEADMAN_ARMED: AtomicBool = AtomicBool::new(false);

/// Does the ingress's dead-man own "the operator went quiet" now?
pub fn deadman_owns_silence() -> bool {
    DEADMAN_ON && DEADMAN_ARMED.load(Ordering::Acquire)
}

fn ticks(ms: u64) -> u64 {
    (azos_drv_sys::timebase::freq() * ms / 1000).max(1)
}

/// Derive the stop key: at boot, after the keystore's roots and the device
/// record, never in the enforcer (the board seed may have to be read off the
/// medium, and the enforcer is real-time).
pub fn provision() {
    let keyed = derive_key();
    if keyed.is_none() {
        azos_drv_sys::kwarn!("[ESTOP-IN] no stop key (no keystore board root, or no device id outside a dev build): \
                              every AZES frame is refused");
    }
    let mut st = STATE.lock();
    st.keyed = Some(keyed);
    st.deadman = Deadman::new(ticks(DEADMAN_TIMEOUT_MS));
    st.gap = ReleaseGap::new(ticks(RELEASE_GAP_MS));
}

/// The stop key: the keystore's board root, HKDF under the ingress's own salt
/// with the robot's device id (all zero in a development build without a
/// device record), so the station that holds the board seed derives it too.
fn derive_key() -> Option<([u8; az::KEY_BYTES], [u8; az::DEVICE_ID_BYTES])> {
    let device = match azos_actuation::estop::release_device_id() {
        Some(id) => id,
        None if azos_limits::BUILD_TYPE_DEV => [0; az::DEVICE_ID_BYTES],
        None => return None,
    };
    let key = azos_syscall::keys::derive_kernel_key(azos_crypto::keystore::Backend::Boot, az::KEY_CONTEXT, &device)?;
    Some((key, device))
}

fn draw_u32() -> Option<u32> {
    let mut b = [0u8; 4];
    azos_crypto::entropy::fill(&mut b).then(|| u32::from_be_bytes(b))
}

const MAX_RECORDS: usize = 8;

/// What a pass decided, acted on after the locks are dropped.
struct Out {
    stop: Option<(Src, u8)>,
    release: Option<(Src, az::Release)>,
    deadman: bool,
    records: [(u32, u8, u32, u64); MAX_RECORDS],
    nrec: usize,
}

impl Out {
    const fn new() -> Self {
        Out { stop: None, release: None, deadman: false, records: [(0, 0, 0, 0); MAX_RECORDS], nrec: 0 }
    }
}

fn refuse(drops: &mut DropLog, out: &mut Out, transport: u32, code: u8, detail: u64) {
    let prior = drops.note(code);
    if azos_actuation::estop::refusal_is_worth_recording(prior) && out.nrec < MAX_RECORDS {
        out.records[out.nrec] = (transport, code, prior.saturating_add(1), detail);
        out.nrec += 1;
    }
}

fn seq_of(frame: &[u8]) -> u64 {
    frame.get(12..20).map_or(0, |b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

impl State {
    fn verified_from(&mut self, src: Src) {
        match src {
            Src::Eth { ifindex, mac } => self.eth_peer = Some((ifindex, mac)),
            Src::Udp { ip, port } => self.udp_peer = Some((ip, port)),
            Src::Uart => {}
        }
    }

    /// Judge one frame; `true` when its tag verified.
    fn judge(&mut self, src: Src, frame: &[u8], view: &View, latched: bool, now: u64, out: &mut Out) -> bool {
        let Some(ing) = self.ingress.as_mut() else { return false };
        let t = src.transport();
        match ing.step(frame, view) {
            Action::Stop { reason } => {
                self.verified_from(src);
                out.stop.get_or_insert((src, reason));
                true
            }
            Action::Heartbeat => {
                self.verified_from(src);
                self.deadman.feed(now);
                true
            }
            Action::ReleaseCandidate(r) => {
                self.verified_from(src);
                if !latched {
                    refuse(&mut self.drops, out, t, refusal::RELEASE_NOT_LATCHED, r.nonce);
                } else if out.release.is_some() || !self.gap.take(now) {
                    refuse(&mut self.drops, out, t, refusal::RELEASE_GAP, r.nonce);
                } else {
                    out.release = Some((src, r));
                }
                true
            }
            Action::Drop(why) => {
                refuse(&mut self.drops, out, t, az::why_code(why), seq_of(frame));
                false
            }
        }
    }
}

/// Bytes the line gives in one pass, at most.
#[cfg(feature = "estop-ingress-uart")]
const LINE_READ: usize = 64;

/// Read what the line has: into the AZES assembler and to the CRC8
/// `PKT_ESTOP` reader, which no longer reads the line itself.
#[cfg(feature = "estop-ingress-uart")]
fn read_line(st: &mut State) {
    use azos_drv_bus::uart_bridge as bridge;
    if !bridge::bridge_is_ready() {
        return;
    }
    let mut chunk = [0u8; LINE_READ];
    for _ in 0..az::LINE_BYTES / LINE_READ {
        let want = st.line.room().len().min(LINE_READ);
        if want == 0 {
            break;
        }
        let n = (bridge::bridge_recv(&mut chunk[..want]).max(0) as usize).min(want);
        st.line.push(&chunk[..n]);
        crate::enforce::legacy_estop_bytes(&chunk[..n]);
        if n < want {
            break;
        }
    }
}

/// Judge the frames the line holds: a frame whose tag verified is consumed
/// whole, another one byte, and a pass out of tag budget leaves the rest for
/// the next.
#[cfg(feature = "estop-ingress-uart")]
fn judge_line(st: &mut State, view: &View, latched: bool, now: u64, out: &mut Out) {
    for _ in 0..az::LINE_BYTES {
        let mut buf = [0u8; az::RELEASE_LEN];
        let len = match st.line.frame() {
            Some(f) => {
                buf[..f.len()].copy_from_slice(f);
                f.len()
            }
            None => break,
        };
        if st.ingress.as_ref().map_or(0, |i| i.macs_spent()) >= MAC_BUDGET {
            break;
        }
        let ok = st.judge(Src::Uart, &buf[..len], view, latched, now, out);
        st.line.settle(len, ok);
    }
}

/// One pass: provision once, take the received frames, judge them, then act.
fn tick(now: u64) {
    let mut batch = [EMPTY; PASS];
    let (n, full, oversize) = RX.lock().take(&mut batch);
    let word = azos_actuation::estop::estop_state();
    let latched = word & 1 == 1;
    let view = View { arming: word >> 1, nonce_floor: azos_actuation::estop::release_nonce_floor() };
    let mut out = Out::new();
    let mut status: Option<[u8; az::SHORT_LEN]> = None;
    let mut peers = (None, None);
    {
        let mut st = STATE.lock();
        if st.ingress.is_none() {
            if let (Some(Some((key, device))), Some(boot)) = (st.keyed, draw_u32()) {
                st.ingress = Ingress::new(key, device, boot, MAC_BUDGET);
                azos_drv_sys::kprintln!("[ESTOP-IN] armed: boot id {:08x}, {} ms pass, dead-man {}", boot, PERIOD_MS,
                    if azos_limits::ESTOP_DEADMAN_LATCH { "latch" } else if azos_limits::ESTOP_DEADMAN_CONTAIN { "contain" } else { "off" });
            }
        }
        let st = &mut *st;
        if st.ingress.is_none() {
            for r in &batch[..n] {
                refuse(&mut st.drops, &mut out, r.src.transport(), refusal::NO_KEY, 0);
            }
        } else {
            if let Some(ing) = st.ingress.as_mut() {
                ing.begin_pass();
            }
            for _ in 0..full {
                refuse(&mut st.drops, &mut out, 0, refusal::RING_FULL, 0);
            }
            for _ in 0..oversize {
                refuse(&mut st.drops, &mut out, 0, az::why_code(az::Why::Length), 0);
            }
            for r in &batch[..n] {
                st.judge(r.src, r.frame(), &view, latched, now, &mut out);
            }
            #[cfg(feature = "estop-ingress-uart")]
            {
                read_line(st);
                judge_line(st, &view, latched, now, &mut out);
            }
            if DEADMAN_ON && st.deadman.expired(now) {
                out.deadman = true;
                st.fired = true;
            }
            DEADMAN_ARMED.store(st.deadman.armed(), Ordering::Release);
            if now >= st.next_challenge {
                if let (Some(c), Some(ing)) = (draw_u32(), st.ingress.as_mut()) {
                    ing.rotate_challenge(c);
                }
                st.next_challenge = now + ticks(CHALLENGE_MS);
            }
            if now >= st.next_status || latched != st.latched {
                let mut flags = 0;
                if latched {
                    flags |= az::status::LATCHED;
                }
                if st.deadman.armed() {
                    flags |= az::status::DEADMAN_ARMED;
                }
                if st.fired {
                    flags |= az::status::DEADMAN_FIRED;
                }
                status = st.ingress.as_mut().map(|i| i.status(word >> 1, flags));
                st.latched = latched;
                st.next_status = now + ticks(1000 / STATUS_HZ);
                peers = (st.eth_peer, st.udp_peer);
            }
        }
    }
    act(&out, word, now);
    if let Some(frame) = status {
        send_status(&frame, peers);
    }
}

fn act(out: &Out, seen: u32, now: u64) {
    use azos_actuation::logger::{log_safety_violation_durable, SAFETY_ESTOP};
    use azos_actuation::estop as e;
    if let Some((src, reason)) = out.stop {
        if !e::estop_is_active() {
            crate::actuation::latch_and_stop();
            azos_drv_sys::kwarn!("[ESTOP-IN] STOP frame verified ({:?}) — motors stopped", src);
            let _ = log_safety_violation_durable(SAFETY_ESTOP, e::ESTOP_ACTION_REMOTE_FRAME,
                (src.transport() << 8) | reason as u32);
        }
    }
    if out.deadman {
        if azos_limits::ESTOP_DEADMAN_LATCH {
            if e::estop_is_active() {
                azos_drv_sys::kwarn!("[ESTOP-IN] dead-man: no heartbeat for {} ms; the latch already holds", DEADMAN_TIMEOUT_MS);
            } else {
                crate::actuation::latch_and_stop();
                azos_drv_sys::kwarn!("[ESTOP-IN] dead-man: no heartbeat for {} ms — motors stopped", DEADMAN_TIMEOUT_MS);
                let _ = log_safety_violation_durable(SAFETY_ESTOP, e::ESTOP_ACTION_DEADMAN, DEADMAN_TIMEOUT_MS as u32);
            }
        } else if azos_limits::ESTOP_DEADMAN_CONTAIN {
            azos_drv_sys::kwarn!("[ESTOP-IN] dead-man: no heartbeat for {} ms — containment armed", DEADMAN_TIMEOUT_MS);
            crate::frames::contain(now);
        }
    }
    let mut late = Out::new();
    if let Some((src, r)) = out.release {
        let code = match e::verify_operator_release(r.nonce, &r.sig) {
            Ok(proof) => {
                if e::estop_release_if(proof, seen) {
                    azos_drv_sys::kwarn!("[ESTOP-IN] ESTOP cleared by a verified release frame ({:?})", src);
                    let _ = log_safety_violation_durable(SAFETY_ESTOP, e::ESTOP_ACTION_RELEASED, r.arming);
                    None
                } else {
                    let _ = log_safety_violation_durable(SAFETY_ESTOP, e::ESTOP_ACTION_RELEASE_RACED, seen);
                    Some(refusal::RELEASE_RACED)
                }
            }
            Err(_) => Some(refusal::RELEASE_DENIED),
        };
        if let Some(code) = code {
            let mut st = STATE.lock();
            refuse(&mut st.drops, &mut late, src.transport(), code, r.nonce);
        }
    }
    for &(transport, why, ordinal, detail) in out.records[..out.nrec].iter().chain(late.records[..late.nrec].iter()) {
        azos_decision::record_receipt(azos_decision::Rule::EstopIngress, azos_decision::Verdict::Refuse, transport,
            [why as u64, ordinal as u64, detail]);
    }
}

#[allow(unused_variables)]
fn send_status(frame: &[u8; az::SHORT_LEN], peers: (Option<(u8, [u8; 6])>, Option<([u8; 4], u16)>)) {
    #[cfg(feature = "estop-ingress-eth")]
    if let Some(f) = ETH_TX.get() {
        let _ = f(peers.0, frame);
    }
    #[cfg(feature = "estop-ingress-udp")]
    if let Some(f) = UDP_TX.get() {
        let _ = f(peers.1, frame);
    }
    #[cfg(feature = "estop-ingress-uart")]
    if azos_drv_bus::uart_bridge::bridge_is_ready() {
        let _ = azos_drv_bus::uart_bridge::bridge_send(frame);
    }
}
