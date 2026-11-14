// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The e-stop ingress (Kconfig `ESTOP_INGRESS`): AZES frames from the raw
//! Ethernet tap, the UDP port and the UART line, judged by
//! `azos_actuation::estop_ingress` in an enforcer of the robot extension, at
//! the enforcement task's real-time priority and with no TCP in the path.
//!
//! The transports only copy whole frames into one fixed ring ([`eth_rx`],
//! [`udp_rx`]) or, for the line, the bytes into the assembler; each pass
//! judges what is there (`azos_actuation::estop_ingress::Judge`), STOP frames
//! first, and acts after its locks are dropped: `latch_and_stop` takes locks of
//! its own. A verified STOP latches; a verified RELEASE (Kconfig
//! `ESTOP_INGRESS_RELEASE`) goes to the release worker, a kernel task below the
//! real-time band, which checks its operator's warrant, writes the nonce floor
//! durably and hands it to the one release rule (`estop::release_by_warrant`);
//! silence after a
//! heartbeat fires the dead-man (Kconfig `ESTOP_DEADMAN_*`); STATUS goes out on
//! every transport. A refusal is a `Rule::EstopIngress` record: the 1st, 10th,
//! 100th... of each code, and every one of a RELEASE frame whose tag verified.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_actuation::estop_ingress::{self as az, refusal, Ingress, Judge, Verdicts, View};
use azos_sync::SpinLock;

/// The pass's period.
pub const PERIOD_MS: u32 = azos_limits::ESTOP_INGRESS_POLL_MS as u32;
const SLOTS: usize = azos_limits::ESTOP_INGRESS_PASS_FRAMES as usize;
/// Ethernet and UDP; the line has its assembler.
const LANES: usize = 2;
/// A transport's frames per pass, each with its tag checked.
const PER_TRANSPORT: u32 = az::Inbox::<Src, SLOTS>::FRAMES_PER_PASS as u32;
/// Every frame a lane hands a pass is checked, and the line has as many: a
/// flood is bounded by the slots, never by a budget a real frame could fall
/// behind.
const MAC_BUDGET: u32 = az::Lanes::<Src, SLOTS, LANES>::FRAMES_PER_PASS as u32
    + if cfg!(feature = "estop-ingress-uart") { PER_TRANSPORT } else { 0 };
const STATUS_HZ: u64 = azos_limits::ESTOP_INGRESS_STATUS_HZ as u64;
const CHALLENGE_MS: u64 = azos_limits::ESTOP_DEADMAN_CHALLENGE_MS as u64;
const DEADMAN_TIMEOUT_MS: u64 = azos_limits::ESTOP_DEADMAN_TIMEOUT_MS as u64;
const RELEASE_GAP_MS: u64 = azos_limits::ESTOP_INGRESS_RELEASE_GAP_MS as u64;
const DEADMAN_ON: bool = azos_limits::ESTOP_DEADMAN_LATCH || azos_limits::ESTOP_DEADMAN_CONTAIN;

const _: () = assert!(SLOTS > 0 && STATUS_HZ > 0, "an ingress bound of 0");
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

impl az::Source for Src {
    fn transport(&self) -> u32 {
        match self {
            Src::Eth { .. } => 1,
            Src::Udp { .. } => 2,
            Src::Uart => 3,
        }
    }
}

/// The transports' receive lanes; the pass publishes into them what a frame
/// must carry to take a slot ([`az::Filter`]) and who verified last.
static RX: SpinLock<az::Lanes<Src, SLOTS, LANES>> = SpinLock::new(az::Lanes::new());

fn push(src: Src, payload: &[u8]) {
    RX.lock().push(src, payload);
}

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
    judge: Judge,
    fired: bool,
    /// A boot id was due and the entropy pool had none.
    no_entropy: bool,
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
    judge: Judge::new(u64::MAX, 0),
    fired: false,
    no_entropy: false,
    next_status: 0,
    next_challenge: 0,
    latched: false,
    eth_peer: None,
    udp_peer: None,
    #[cfg(feature = "estop-ingress-uart")]
    line: az::Assembler::new(),
});

fn ticks(ms: u64) -> u64 {
    (azos_drv_sys::timebase::freq() * ms / 1000).max(1)
}

/// Derive the stop key: at boot, after the keystore's roots and the device
/// record, never in the enforcer (the board seed may have to be read off the
/// medium, and the enforcer is real-time).
pub fn provision() {
    if !cfg!(any(feature = "estop-ingress-eth", feature = "estop-ingress-udp", feature = "estop-ingress-uart")) {
        azos_drv_sys::kwarn!("[ESTOP-IN] no transport selected (ESTOP_INGRESS_ETH, _UDP, _UART): nothing reaches the ingress");
    }
    let keyed = derive_key();
    if keyed.is_none() {
        azos_drv_sys::kwarn!("[ESTOP-IN] no stop key (no keystore board root, or no device id outside a dev build): \
                              every AZES frame is refused");
    }
    let mut st = STATE.lock();
    st.keyed = Some(keyed);
    st.judge = Judge::new(ticks(DEADMAN_TIMEOUT_MS), ticks(RELEASE_GAP_MS));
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

impl State {
    fn verified_from(&mut self, src: Src) {
        match src {
            Src::Eth { ifindex, mac } => self.eth_peer = Some((ifindex, mac)),
            Src::Udp { ip, port } => self.udp_peer = Some((ip, port)),
            Src::Uart => {}
        }
    }

    /// Judge one frame; `true` when its tag verified.
    fn judge(&mut self, src: Src, frame: &[u8], view: &View, latched: bool, now: u64, out: &mut Verdicts<Src>) -> bool {
        let Some(ing) = self.ingress.as_mut() else { return false };
        let verified = self.judge.judge(ing, src, frame, view, latched, now, out);
        if verified {
            self.verified_from(src);
        }
        verified
    }
}

/// Bytes the line gives in one pass, at most.
#[cfg(feature = "estop-ingress-uart")]
const LINE_READ: usize = 64;

/// Read what the line has: into the AZES assembler, and with Kconfig
/// `ESTOP_LEGACY_UART` to the CRC8 `PKT_ESTOP` reader, which then no longer
/// reads the line itself.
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
        #[cfg(feature = "estop-legacy-uart")]
        crate::enforce::legacy_estop_bytes(&chunk[..n]);
        if n < want {
            break;
        }
    }
}

/// Judge the frames the line holds: a frame whose tag verified is consumed
/// whole, another one byte, and once the line spent its share of tag checks
/// the rest waits for the next pass.
#[cfg(feature = "estop-ingress-uart")]
fn judge_line(st: &mut State, view: &View, latched: bool, now: u64, out: &mut Verdicts<Src>) {
    let spent = |st: &State| st.ingress.as_ref().map_or(0, |i| i.macs_spent());
    let start = spent(st);
    for _ in 0..az::LINE_BYTES {
        let mut buf = [0u8; az::RELEASE_LEN];
        let len = match st.line.frame() {
            Some(f) => {
                buf[..f.len()].copy_from_slice(f);
                f.len()
            }
            None => break,
        };
        if spent(st) - start >= PER_TRANSPORT {
            break;
        }
        let ok = st.judge(Src::Uart, &buf[..len], view, latched, now, out);
        st.line.settle(len, ok);
    }
}

/// One pass: provision once, take each lane's frames, judge them, act, and
/// publish the filter and peers the lanes hold the next frames to.
fn tick(now: u64) {
    let taken = {
        let mut rx = RX.lock();
        [rx.lane(0).take(), rx.lane(1).take()]
    };
    let word = azos_actuation::estop::estop_state();
    let latched = word & 1 == 1;
    let view = View { arming: azos_actuation::estop::arming_of(word), nonce_floor: azos_actuation::estop::release_nonce_floor() };
    let mut out = Verdicts::new();
    let mut status: Option<[u8; az::STATUS_LEN]> = None;
    let mut peers = (None, None);
    let mut deadman = false;
    let filter;
    let lane_peers;
    {
        let mut st = STATE.lock();
        let unarmed = if st.no_entropy { refusal::NO_ENTROPY } else { refusal::NO_KEY };
        if st.ingress.is_none() {
            if let Some(Some((key, device))) = st.keyed {
                match draw_u32() {
                    Some(boot) => {
                        st.ingress = Ingress::new(key, device, boot, MAC_BUDGET);
                        azos_drv_sys::kprintln!("[ESTOP-IN] armed: boot id {:08x}, {} ms pass, dead-man {}", boot, PERIOD_MS,
                            if azos_limits::ESTOP_DEADMAN_LATCH { "latch" } else if azos_limits::ESTOP_DEADMAN_CONTAIN { "contain" } else { "off" });
                    }
                    None if !st.no_entropy => {
                        st.no_entropy = true;
                        azos_drv_sys::kwarn!("[ESTOP-IN] the entropy pool gives no boot id yet: every AZES frame is refused until it does");
                    }
                    None => {}
                }
            }
        }
        let st = &mut *st;
        for (lane, t) in taken.iter().enumerate() {
            st.judge.refuse_drops(lane as u32 + 1, &t.drops, unarmed);
        }
        if st.ingress.is_some() {
            if let Some(ing) = st.ingress.as_mut() {
                ing.begin_pass();
            }
            for r in taken.iter().flat_map(|t| t.frames()) {
                st.judge(r.src, r.frame(), &view, latched, now, &mut out);
            }
            #[cfg(feature = "estop-ingress-uart")]
            {
                read_line(st);
                judge_line(st, &view, latched, now, &mut out);
            }
            if DEADMAN_ON && st.judge.deadman.expired(now) {
                deadman = true;
                st.fired = true;
            }
            if now >= st.next_challenge {
                if let (Some(c), Some(ing)) = (draw_u32(), st.ingress.as_mut()) {
                    ing.rotate_challenge(c);
                    st.next_challenge = now + ticks(CHALLENGE_MS);
                    st.next_status = now;
                }
            }
            if now >= st.next_status || latched != st.latched {
                let mut flags = 0;
                if latched {
                    flags |= az::status::LATCHED;
                }
                if DEADMAN_ON && st.judge.deadman.armed() {
                    flags |= az::status::DEADMAN_ARMED;
                }
                if st.fired {
                    flags |= az::status::DEADMAN_FIRED;
                }
                let held = azos_actuation::estop::held_masks(now);
                status = st.ingress.as_mut().map(|i| i.status(view.arming, flags, held));
                st.latched = latched;
                st.next_status = now + ticks(1000 / STATUS_HZ);
                peers = (st.eth_peer, st.udp_peer);
            }
        }
        st.judge.flush(&mut out);
        filter = st.ingress.as_ref().map(Ingress::filter);
        lane_peers = (st.eth_peer.map(|(ifindex, mac)| Src::Eth { ifindex, mac }),
                      st.udp_peer.map(|(ip, port)| Src::Udp { ip, port }));
    }
    {
        let mut rx = RX.lock();
        rx.lane(0).publish(filter, lane_peers.0);
        rx.lane(1).publish(filter, lane_peers.1);
    }
    act(&out, deadman, now);
    if let Some(frame) = status {
        send_status(&frame, peers);
    }
}

/// Verified STOPs on a held latch since boot; the console says the 1st, 2nd,
/// 4th..., the `Rule::EstopRestop` records say each one.
static RESTOPS: AtomicU32 = AtomicU32::new(0);

fn act(out: &Verdicts<Src>, deadman: bool, now: u64) {
    use azos_actuation::logger::{log_safety_violation_durable, SAFETY_ESTOP};
    use azos_actuation::estop as e;
    if let Some((src, reason)) = out.stop {
        let detail = (az::Source::transport(&src) << 8) | reason as u32;
        if e::estop_stop(e::ESTOP_ACTION_REMOTE_FRAME, detail) {
            azos_drv_sys::kwarn!("[ESTOP-IN] STOP frame verified ({:?}) — motors stopped", src);
            let _ = log_safety_violation_durable(SAFETY_ESTOP, e::ESTOP_ACTION_REMOTE_FRAME, detail);
        } else {
            let n = RESTOPS.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            if n.is_power_of_two() {
                azos_drv_sys::kwarn!("[ESTOP-IN] STOP frame verified ({:?}) on the held latch: armed again ({} so far)",
                                     src, n);
            }
        }
    }
    if deadman {
        if azos_limits::ESTOP_DEADMAN_LATCH {
            if e::estop_stop(e::ESTOP_ACTION_DEADMAN, DEADMAN_TIMEOUT_MS as u32) {
                azos_drv_sys::kwarn!("[ESTOP-IN] dead-man: no heartbeat for {} ms — motors stopped", DEADMAN_TIMEOUT_MS);
                let _ = log_safety_violation_durable(SAFETY_ESTOP, e::ESTOP_ACTION_DEADMAN, DEADMAN_TIMEOUT_MS as u32);
            } else {
                azos_drv_sys::kwarn!("[ESTOP-IN] dead-man: no heartbeat for {} ms; the held latch is armed again", DEADMAN_TIMEOUT_MS);
            }
        } else if azos_limits::ESTOP_DEADMAN_CONTAIN {
            azos_drv_sys::kwarn!("[ESTOP-IN] dead-man: no heartbeat for {} ms — containment armed", DEADMAN_TIMEOUT_MS);
            crate::frames::contain(now);
        }
    }
    #[cfg(feature = "estop-ingress-release")]
    if let Some(candidate) = out.release {
        post_release(candidate);
    }
    for r in out.records() {
        e::record_ingress_refusal(r.transport, r.why, r.ordinal, r.detail);
    }
    for r in out.refused() {
        e::note_ingress_refusal(r.transport, r.why, r.ordinal, r.detail);
    }
    if out.more_refused != 0 {
        azos_drv_sys::kwarn!("[ESTOP-IN] {} more verified RELEASE frames refused in one pass than it records", out.more_refused);
    }
}

/// The release a pass handed over, until the worker takes it.
#[cfg(feature = "estop-ingress-release")]
static RELEASE_POST: SpinLock<Option<(Src, az::Release)>> = SpinLock::new(None);
/// The worker's task id, for the pass's wake; 0 until it runs.
#[cfg(feature = "estop-ingress-release")]
static RELEASE_TID: AtomicU32 = AtomicU32::new(0);

/// The release worker's priority: below the real-time band, where the durable
/// write of the nonce floor may wait for the medium (a real-time task never
/// does block I/O, and the recorder answers it `Deferred`).
#[cfg(feature = "estop-ingress-release")]
const RELEASE_WORKER_PRIORITY: u32 = azos_sched::DEFAULT_PRIORITY;

/// The task phase (`BootHook::Tasks`): create the release worker.
#[cfg(feature = "estop-ingress-release")]
pub fn create_release_worker(_: azos_ext_api::EnableLine) {
    azos_sched::task_create("estop-release", release_worker, 0, RELEASE_WORKER_PRIORITY);
    azos_drv_sys::kprintln!("[SCHED] Created estop-release task (prio {})", RELEASE_WORKER_PRIORITY);
}

/// Hand the pass's release to the worker and wake it. One at a time: the gap
/// keeps them a second apart, and one that finds the last still waiting is
/// refused as inside the gap.
#[cfg(feature = "estop-ingress-release")]
fn post_release(candidate: (Src, az::Release)) {
    let taken = {
        let mut post = RELEASE_POST.lock();
        let free = post.is_none();
        if free {
            *post = Some(candidate);
        }
        free
    };
    if !taken {
        let (src, r) = candidate;
        azos_actuation::estop::record_ingress_refusal(az::Source::transport(&src), refusal::RELEASE_GAP, 0, r.nonce);
        return;
    }
    match RELEASE_TID.load(Ordering::Acquire) {
        0 => {}
        tid => {
            azos_sched::scheduler::wake_task_by_tid(tid, &|w| matches!(w, azos_sched::WaitReason::Timer(_)));
        }
    }
}

#[cfg(feature = "estop-ingress-release")]
fn release_worker(_: usize) {
    RELEASE_TID.store(azos_sync::waitqueue::caller_tid(), Ordering::Release);
    let idle = azos_drv_sys::timebase::freq();
    loop {
        let candidate = RELEASE_POST.lock().take();
        if let Some((src, r)) = candidate {
            release(src, &r);
        }
        let deadline = azos_drv_sys::timebase::now().saturating_add(idle);
        azos_sched::task_block(azos_sched::WaitReason::Timer(deadline));
    }
}

/// A release the pass handed over: the operator's warrant verified and handed
/// to the one release rule, in the worker. One Ed25519 verification and the
/// durable write of the nonce floor, at most once per Kconfig
/// `ESTOP_INGRESS_RELEASE_GAP_MS`, and only for a frame whose tag verified
/// under the current arming; a stop since then makes it a race.
#[cfg(feature = "estop-ingress-release")]
fn release(src: Src, r: &az::Release) {
    use azos_actuation::logger::{log_safety_violation_durable, SAFETY_ESTOP};
    use azos_actuation::estop as e;
    let t = az::Source::transport(&src);
    let past = match (r.past, e::Held::of_action(r.past)) {
        (0, _) => None,
        (_, Some(h)) => Some(h),
        (code, None) => {
            azos_drv_sys::kwarn!("[ESTOP-IN] RELEASE refused ({:?}): it names held source {}, which this kernel has not", src, code);
            e::record_ingress_refusal(t, refusal::RELEASE_UNKNOWN_SOURCE, code as u32, r.arming);
            return;
        }
    };
    let outcome = e::release_by_warrant(r.arming, past, r.nonce, &r.sig);
    let (why, cause) = match outcome {
        Ok(released @ (e::Release::Cleared | e::Release::ClearedPastDead(_))) => {
            match released {
                e::Release::ClearedPastDead(h) => azos_drv_sys::kwarn!(
                    "[ESTOP-IN] RELEASE verified ({:?}): the latch at arming {} is clear past {:?}, no longer evaluated",
                    src, r.arming, h),
                _ => azos_drv_sys::kwarn!("[ESTOP-IN] RELEASE verified ({:?}): the latch at arming {} is clear", src, r.arming),
            }
            let _ = log_safety_violation_durable(SAFETY_ESTOP, e::ESTOP_ACTION_RELEASED, r.arming as u32);
            e::record_ingress_release(t, refusal::RELEASED, r.arming);
            return;
        }
        Ok(e::Release::NotAtArming) => {
            azos_drv_sys::kwarn!("[ESTOP-IN] RELEASE refused ({:?}): the latch is not armed at arming {}", src, r.arming);
            let _ = log_safety_violation_durable(SAFETY_ESTOP, e::ESTOP_ACTION_RELEASE_RACED, r.arming as u32);
            (refusal::RELEASE_RACED, 0)
        }
        Ok(e::Release::Relatched(held)) => {
            azos_drv_sys::kwarn!("[ESTOP-IN] RELEASE refused ({:?}): {:?} still holds, the latch is armed again at arming {}",
                                 src, held, e::arming_of(e::estop_state()));
            (refusal::RELEASE_RELATCHED, held.action() as u32)
        }
        Err(d) => {
            azos_drv_sys::kwarn!("[ESTOP-IN] RELEASE refused ({:?}): the warrant for arming {} did not verify ({:?})",
                                 src, r.arming, d);
            (refusal::RELEASE_DENIED, d.code() as u32)
        }
    };
    e::record_ingress_refusal(t, why, cause, r.arming);
}

#[allow(unused_variables)]
fn send_status(frame: &[u8; az::STATUS_LEN], peers: (Option<(u8, [u8; 6])>, Option<([u8; 4], u16)>)) {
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
