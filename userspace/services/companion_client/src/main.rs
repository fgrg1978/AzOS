// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Userspace bridge from the sensors to the companion server.
//! Every connection starts with the handshake. The ephemeral key is a fresh draw from the kernel pool. No handshake, no link.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_libsys as sys;
use sys::dev::{outcome, BehaviorCall, MotorCall, MotorClient, MotorRing, Regs, Sample, SensorRing, StopTaken};

// The kernel's Noise session. Every frame is one message, so there is no second MAC.
mod link;
mod wire;
use wire::{build_frame, crc8, put_u16_le, status_frame, Mode, FRAME_OVERHEAD, MAGIC, STATUS_FRAME_SIZE};
mod camera;
// What a lost session arms, per robot profile. The kernel compiles this same file.
#[expect(dead_code, reason = "The companion reuses the kernel containment policy without its full control interface")]
#[path = "../../../../crates/domains/robot/behavior/src/containment.rs"]
mod containment;
mod behave;
mod stopask;
// The policy, and the helper thread. The inference call has no timeout of its own.
mod ml;
mod mlcall;

const PKT_SENSOR: u8 = 0x01;
const PKT_ACTUATOR: u8 = 0x80;
const PKT_ESTOP: u8 = 0x88;
const PKT_PREDICT: u8 = 0x89;
const PKT_LINK_STATE: u8 = 0x8C;
/// How often the engine reads the kernel's layer switches (ms).
const LAYERS_POLL_MS: u64 = 1_000;

const SENSOR_PAYLOAD_SIZE: usize = 64;
const SENSOR_FRAME_SIZE: usize = SENSOR_PAYLOAD_SIZE + FRAME_OVERHEAD;

use sys::{
    SENSOR_TYPE_IMU, SENSOR_TYPE_ODOM, SENSOR_TYPE_ENCODER,
    SENSOR_TYPE_RANGE, SENSOR_TYPE_BATTERY, SENSOR_TYPE_GPIO_FLAGS,
};

const ACT_HDR_SIZE: usize = 3;          // type(1) + n_channels(1) + flags(1)
const FLAG_EMERGENCY: u8 = 0x01;

const SENSOR_PERIOD_MS: u64 = 50;       // 20 Hz sensor rate
const CONNECT_RETRY_MS: u64 = 2000;
/// Bytes one `recv` fills. `link::feed` reassembles sealed frames across reads, so this bounds a read, not a frame.
const RECV_RAW_SIZE: usize = 512;
const MOTOR_LEFT: u64 = 0;
const MOTOR_RIGHT: u64 = 1;

/// Both motor handles, looked up once. `cap_lookup` would be a syscall on the 20 Hz path. A handle does not go stale while its holder lives, and nothing revokes these.
static mut CAP_LEFT: azos_abi::cap::HandleWord = 0;
static mut CAP_RIGHT: azos_abi::cap::HandleWord = 0;

/// `false` if either motor capability is missing. No fallback: a client that cannot carry out a command, including the e-stop, must not look as if it can.
fn motor_caps_init() -> bool {
    let (Some(l), Some(r)) = (
        sys::dev::lookup(sys::dev::key::MOTOR, MOTOR_LEFT as u32),
        sys::dev::lookup(sys::dev::key::MOTOR, MOTOR_RIGHT as u32),
    ) else {
        return false;
    };
    // SAFETY: single-threaded ring-3 program; written once before `run()`
    // reaches its connect loop and never again.
    unsafe {
        CAP_LEFT = l;
        CAP_RIGHT = r;
    }
    true
}

/// `(0, 0)`, asked again when the kernel did not carry it out, then the e-stop latch.
fn motor_stop() -> stopask::Stop<StopTaken> {
    // SAFETY: written once by `motor_caps_init`, read by value so no
    // reference to a `static mut` is ever formed.
    let l = unsafe { CAP_LEFT };
    let did = stopask::stop_or_latch(
        || stopask::at_rest(sys::dev::value(MotorClient::new(Regs(l)).command(0, 0))),
        || Some(motor_estop()).filter(|did| *did != StopTaken::NotTaken),
    );
    if !did.taken() {
        sys::print(b"[companion_client] STOP UNCONFIRMED: the zero and the e-stop were both refused\n");
    }
    did
}

/// The kernel refused the companion's e-stop: the zero, which asks for the latch again when it is refused too. What that latch did is the companion's answer.
fn stop_after_refusal() -> Option<Mode> {
    match motor_stop() {
        stopask::Stop::Latched(did) => Mode::of_stop(did),
        _ => None,
    }
}

/// Publish `(left, right)` into the kernel's drivetrain effect loop.
fn motor_command(left: i32, right: i32) {
    // SAFETY: as in `motor_stop`.
    let l = unsafe { CAP_LEFT };
    let _ = MotorClient::new(Regs(l)).command(left, right);
}

/// Companion frames that need the kernel's authority: e-stop, degraded mode, the operator's release, payload, configuration. 0 means the topology granted none.
static mut CAP_AUTHORITY: azos_abi::cap::HandleWord = 0;

fn authority_init() {
    if let Some(c) = sys::dev::lookup(sys::dev::key::BEHAVIOR, 0) {
        // SAFETY: single-threaded; written once before the engine loop.
        unsafe { CAP_BEHAVIOR = c };
    }
    match sys::dev::lookup(sys::dev::key::AUTHORITY, 0) {
        // SAFETY: single-threaded; written once before the engine loop.
        Some(c) => unsafe { CAP_AUTHORITY = c },
        None => sys::println(b"[companion_client] FAILED: no authority endpoint - the companion's authority frames are refused"),
    }
}

/// Tell the kernel the companion-link state (`containment::LINK_*`).
fn report_link(state: u8) {
    let _ = authority_submit(PKT_LINK_STATE, &[state]);
}

static mut AUTHORITY_REFUSED_SAID: bool = false;

/// What the kernel did with frame `kind`. `None` when it did not reach the kernel.
fn authority_submit(kind: u8, payload: &[u8]) -> Option<StopTaken> {
    // SAFETY: as in `motor_stop`.
    let cap = unsafe { CAP_AUTHORITY };
    if cap == 0 {
        return None;
    }
    match sys::dev::authority::submit(&mut sys::dev::AuthorityClient::new(sys::dev::Ep(cap)), kind, payload) {
        Ok(did) => Some(did),
        Err(code) => {
            // SAFETY: single-threaded; the flag only rate-limits the line.
            if !unsafe { AUTHORITY_REFUSED_SAID } {
                unsafe { AUTHORITY_REFUSED_SAID = true };
                let mut line = Line::new();
                line.push(b"[companion_client] authority frame refused, outcome ");
                line.push_i64(code as i64);
                line.push(b"\n");
                sys::print(line.bytes());
            }
            None
        }
    }
}

/// `Motor::estop`. `NotTaken` when the kernel refused the call.
fn motor_estop() -> StopTaken {
    // SAFETY: written once by `motor_caps_init`; read by value.
    let cap = unsafe { CAP_LEFT };
    sys::dev::value(MotorClient::new(Regs(cap)).estop()).unwrap_or_default()
}

/// Handles for the `read_all` sensors, looked up once, like the motors. -1 was not granted, and is left unread instead of refused every tick.
static mut CAP_IMU: isize = -1;
static mut CAP_ODOM: isize = -1;
static mut CAP_ENC: isize = -1;
static mut CAP_RANGE: isize = -1;
static mut CAP_BATT: isize = -1;
static mut CAP_FLAGS: isize = -1;

fn sensor_caps_init() {
    let look = |t: u64| sys::dev::lookup(sys::dev::key::SENSOR, t as u32).map_or(-1, |c| c as isize);
    // SAFETY: single-threaded ring-3 program; written once before `run()`
    // reaches its connect loop and never again.
    unsafe {
        CAP_IMU = look(SENSOR_TYPE_IMU);
        CAP_ODOM = look(SENSOR_TYPE_ODOM);
        CAP_ENC = look(SENSOR_TYPE_ENCODER);
        CAP_RANGE = look(SENSOR_TYPE_RANGE);
        CAP_BATT = look(SENSOR_TYPE_BATTERY);
        CAP_FLAGS = look(SENSOR_TYPE_GPIO_FLAGS);
    }
}

/// `read_all`'s sensors, in `sensor_caps` order.
const SENSORS: usize = 6;

fn sensor_caps() -> [isize; SENSORS] {
    // SAFETY: written once by `sensor_caps_init` before `run()` reaches its
    // connect loop; read by value.
    unsafe { [CAP_IMU, CAP_ODOM, CAP_ENC, CAP_RANGE, CAP_BATT, CAP_FLAGS] }
}

/// One reading of every granted sensor. `None` if it was never granted or is not ready. One `OP_CALL` per sensor in a single submit, or one typed call each when there is no ring or the submit is refused.
struct Readings([Option<Sample>; SENSORS]);

impl Readings {
    fn take() -> Readings {
        let caps = sensor_caps();
        if let Some(r) = ring().and_then(|ring| Readings::through_ring(ring, &caps)) {
            return r;
        }
        let mut out = [None; SENSORS];
        for (o, &c) in out.iter_mut().zip(caps.iter()) {
            if c >= 0 {
                *o = sys::dev::sensor_read(c as azos_abi::cap::HandleWord, &mut []).ok();
            }
        }
        Readings(out)
    }

    fn through_ring(ring: &sys::ring::Ring, caps: &[isize; SENSORS]) -> Option<Readings> {
        let stub = |i: usize| {
            sys::CapRef::from_raw(caps[i].max(0) as azos_abi::cap::HandleWord).map(|ep| SensorRing::new(sys::ring::CallSlot::new(ring, ep, sensor_window(i))))
        };
        let mut asked = 0;
        for i in 0..SENSORS {
            if stub(i).is_some_and(|s| s.read(TAG_SENSOR + i as u64)) {
                asked += 1;
            }
        }
        let mut out = [None; SENSORS];
        let mut served = 0;
        let mut answered = [false; SENSORS];
        let ok = ring_drain(ring, |c| {
            let i = c.tag().wrapping_sub(TAG_SENSOR) as usize;
            if i < SENSORS && c.result() == Ok(0) && !c.refused() {
                out[i] = stub(i).and_then(|s| sys::dev::value(s.read_reply(&s.transport().reply_words())).ok());
                answered[i] = true;
                served += 1;
            }
        });
        // Once, on the first submit: how many were asked, and how many the ring answered.
        // SAFETY: single-threaded ring-3 program.
        if ok && unsafe { !SENSORS_REPORTED } {
            unsafe { SENSORS_REPORTED = true };
            let mut line = Line::new();
            line.push(b"[companion_client] ioring sensors asked=");
            line.push_i64(asked);
            line.push(b" served=");
            line.push_i64(served);
            line.push(b"\n");
            sys::print(line.bytes());
        }
        // A ring that served nothing is not a reading. The typed calls are.
        if !ok || served == 0 {
            return None;
        }
        // A sensor the submission queue could not hold, or one on a bus that sleeps, is read by its typed call.
        for (i, &c) in caps.iter().enumerate() {
            if c >= 0 && !answered[i] {
                out[i] = sys::dev::sensor_read(c as azos_abi::cap::HandleWord, &mut []).ok();
            }
        }
        Some(Readings(out))
    }

    /// Byte count copied from sensor `i`, or -1 when there is none.
    fn get(&self, i: usize, buf: &mut [u8]) -> isize {
        match self.0[i] {
            Some(s) => {
                s.copy_to(buf);
                s.len as isize
            }
            None => -1,
        }
    }
}

static mut SENSORS_REPORTED: bool = false;

/// Completion tag. A motor entry is `TAG_MOTOR + wheel`. A sensor read is `TAG_SENSOR` plus its index in `SENSORS`.
const TAG_MOTOR: u64 = 1;
const TAG_RECV: u64 = 3;
const TAG_REGISTER: u64 = 4;
const TAG_SENSOR: u64 = 8;

/// Message windows of the `OP_CALL` entries: one per entry in flight, the wheels first, then the sensors.
fn motor_window(wheel: usize) -> u32 {
    (wheel * sys::ring::CALL_WINDOW) as u32
}

fn sensor_window(i: usize) -> u32 {
    ((2 + i) * sys::ring::CALL_WINDOW) as u32
}

static mut RING: Option<sys::ring::Ring<'static>> = None;

fn ring() -> Option<&'static sys::ring::Ring<'static>> {
    // SAFETY: written once by `motor_ring_init` before `run()` reaches its
    // connect loop, and only read after.
    unsafe { (*core::ptr::addr_of!(RING)).as_ref() }
}

/// A completion's result as the wire word: the value, or `-errno`.
fn cqe_word(c: &sys::ring::Cqe) -> i64 {
    c.result().map_or_else(|e| -(e.code() as i64), |v| v as i64)
}

/// A completion's flags as the kernel's `CQE_F_*` bits.
fn cqe_flags(c: &sys::ring::Cqe) -> i64 {
    c.refused() as i64 | (c.queued() as i64) << 1 | (c.durable() as i64) << 2
}

/// On failure print a `FAILED:` line and carry on. The typed calls, including the e-stop, are the path that has to work.
fn motor_ring_init() {
    let mut line = Line::new();
    match sys::ring::setup() {
        Ok(r) => {
            // SAFETY: single-threaded ring-3 program; written once before
            // `run()` reaches its connect loop and never again.
            unsafe { *core::ptr::addr_of_mut!(RING) = Some(r) };
            return;
        }
        Err(e) => {
            line.push(b"[companion_client] FAILED: io_ring create -> rc=");
            line.push_i64(-(e.code() as i64));
        }
    }
    line.push(b"\n");
    sys::print(line.bytes());
}

/// `None` if the submit was refused or the tagged completion is absent.
/// Every completion is consumed, including ones an earlier refused submit left behind. The kernel runs an entry only while `cq_tail - cq_head < 32`.
fn ring_submit(ring: &sys::ring::Ring, tag: u64) -> Option<sys::ring::Cqe> {
    let mut mine = None;
    ring_drain(ring, |cqe| {
        if cqe.tag() == tag {
            mine = Some(cqe);
        }
    });
    mine
}

/// `false` when the kernel refused the submit.
fn ring_drain(ring: &sys::ring::Ring, each: impl FnMut(sys::ring::Cqe)) -> bool {
    if let Err(e) = sys::ring::enter_and_drain(ring, each) {
        let mut line = Line::new();
        line.push(b"[companion_client] ioring submit rc=");
        line.push_i64(-(e.code() as i64));
        line.push(b"\n");
        sys::print(line.bytes());
        return false;
    }
    true
}

/// One `Motor::command` `OP_CALL` on the left wheel. `false` when there is no ring, and the caller uses the typed call.
/// The row must list `motor`, the table must carry WRITE on both wheels, and both effects go through the gate. A latched e-stop answers `REFUSED` for motion.
fn command_ring_submit(left: i32, right: i32) -> bool {
    let Some(ring) = ring() else { return false };
    // SAFETY: written once by `motor_caps_init`; read by value.
    let Some(ep) = sys::CapRef::from_raw(unsafe { CAP_LEFT }) else { return false };
    if !MotorRing::new(sys::ring::CallSlot::new(ring, ep, motor_window(0))).command(TAG_MOTOR, left, right) {
        sys::print(b"[companion_client] FAILED: ioring command: push refused\n");
        return false;
    }
    ring_drain(ring, |c| {
        if c.tag() != TAG_MOTOR {
            return;
        }
        let (result, flags) = (cqe_word(&c), cqe_flags(&c));
        let outcome = if c.refused() { -1 } else { ring.reply(motor_window(0))[1] as i64 };
        // Print only when the result changes. The command goes out every period.
        use core::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
        static LAST_STATUS: AtomicI64 = AtomicI64::new(i64::MIN);
        static LAST_OUTCOME: AtomicI64 = AtomicI64::new(i64::MIN);
        static LAST_FLAGS: AtomicU64 = AtomicU64::new(u64::MAX);
        let same = LAST_STATUS.swap(result as i64, Relaxed) == result as i64;
        let same = LAST_OUTCOME.swap(outcome, Relaxed) == outcome && same;
        if LAST_FLAGS.swap(flags as u64, Relaxed) == flags as u64 && same {
            return;
        }
        let mut line = Line::new();
        line.push(b"[companion_client] ioring command status=");
        line.push_i64(result as i64);
        line.push(b" outcome=");
        line.push_i64(outcome);
        line.push(b" flags=");
        line.push_i64(flags as i64);
        line.push(b"\n");
        sys::print(line.bytes());
    });
    true
}

/// Receive slot, and its mapping in `RECV_VA`. A zero `RECV_VA` means `recv_buf_init` failed and the poll uses the typed call.
const RECV_SLOT: u16 = 0;
static mut RECV_VA: usize = 0;

/// Register one page, `RECV_RAW_SIZE` of it pinned as slot [`RECV_SLOT`]. The kernel fills it on `OP_NET_RECV` with no user range checked and nothing copied.
/// On failure print a `FAILED:` line and keep the typed poll. The link still has to receive commands.
fn recv_buf_init() {
    let Some(ring) = ring() else { return };
    let mut line = Line::new();
    let (region, va) = match sys::mem::create_mapped(1, sys::SHM_RW) {
        Ok((shm, va)) => (shm.leak(), va.as_ptr() as usize),
        Err(e) => {
            line.push(b"[companion_client] FAILED: receive buffer -> rc=");
            line.push_i64(e.word() as i64);
            line.push(b"\n");
            sys::print(line.bytes());
            return;
        }
    };
    if !ring.register(region, 0, RECV_RAW_SIZE as u32, RECV_SLOT, TAG_REGISTER) {
        return;
    }
    match ring_submit(ring, TAG_REGISTER) {
        Some(c) if cqe_word(&c) == 0 && cqe_flags(&c) == 0 => {
            // SAFETY: single-threaded ring-3 program; written once before the
            // connect loop.
            unsafe { RECV_VA = va as usize };
        }
        other => {
            line.push(b"[companion_client] FAILED: receive buffer register -> ");
            match other {
                Some(c) => {
                    line.push(b"result=");
                    line.push_i64(cqe_word(&c));
                    line.push(b" flags=");
                    line.push_i64(cqe_flags(&c));
                }
                None => line.push(b"no completion"),
            }
            line.push(b"\n");
            sys::print(line.bytes());
        }
    }
}

/// Non-blocking `OP_NET_RECV` into the registered buffer. `Some(n)` matches `sys::net::recv`, `n <= 0` included, and the bytes are in [`recv_bytes`]. `None` means there is no registered buffer.
fn recv_ring(sock: azos_abi::cap::HandleWord) -> Option<isize> {
    // SAFETY: written once by `recv_buf_init`; read by value.
    if unsafe { RECV_VA } == 0 {
        return None;
    }
    let ring = ring()?;
    let Some(socket) = sys::CapRef::<sys::targets::NetStream>::from_raw(sock) else { return Some(-1) };
    if !ring.recv(socket, sys::ring::Buf::Fixed { slot: RECV_SLOT, off: 0, len: RECV_RAW_SIZE as u32 }, TAG_RECV) {
        return Some(-1);
    }
    Some(match ring_submit(ring, TAG_RECV) {
        // A refusal carries `-Status`, negative, the same shape as the typed call.
        Some(c) => cqe_word(&c) as isize,
        None => -1,
    })
}

/// The `n` bytes the last [`recv_ring`] left in the registered buffer.
fn recv_bytes(n: isize) -> &'static [u8] {
    // SAFETY: `RECV_VA` is this task's mapping of the registered buffer, at
    // least `RECV_RAW_SIZE` bytes, and the kernel writes it only inside
    // `sys::ring::enter`, which has returned.
    unsafe { core::slice::from_raw_parts(RECV_VA as *const u8, (n.max(0) as usize).min(RECV_RAW_SIZE)) }
}

/// One console line in a buffer, so it goes out in a single `write()`.
struct Line {
    buf: [u8; 96],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 96], n: 0 }
    }

    fn push(&mut self, s: &[u8]) {
        for &b in s {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
    }

    fn push_i64(&mut self, v: i64) {
        if v < 0 {
            self.push(b"-");
        }
        let mut u = v.unsigned_abs();
        let mut d = [0u8; 20];
        let mut k = 0;
        loop {
            d[k] = b'0' + (u % 10) as u8;
            u /= 10;
            k += 1;
            if u == 0 {
                break;
            }
        }
        while k > 0 {
            k -= 1;
            self.push(&d[k..k + 1]);
        }
    }

    fn bytes(&self) -> &[u8] {
        &self.buf[..self.n]
    }
}

fn put_i32_le(buf: &mut [u8], off: usize, v: i32) {
    let b = v.to_le_bytes();
    buf[off..off + 4].copy_from_slice(&b);
}

fn put_u64_le(buf: &mut [u8], off: usize, v: u64) {
    let b = v.to_le_bytes();
    buf[off..off + 8].copy_from_slice(&b);
}

fn put_i64_le(buf: &mut [u8], off: usize, v: i64) {
    let b = v.to_le_bytes();
    buf[off..off + 8].copy_from_slice(&b);
}

fn get_i16_le(buf: &[u8], off: usize) -> i16 {
    i16::from_le_bytes([buf[off], buf[off + 1]])
}

struct SensorData {
    accel_mg: [i32; 3],
    gyro_mdps: [i32; 3],
    battery_mv: u16,
    odom_dist_mm: i32,
    odom_heading_cdeg: i32,
    enc_left: i64,
    enc_right: i64,
    range_front: u16,
    range_right: u16,
    /// This cycle's range read succeeded: a failed read leaves the last distance.
    range_fresh: bool,
    sensor_flags: u16,
}

impl SensorData {
    fn new() -> Self {
        Self {
            accel_mg: [0; 3],
            gyro_mdps: [0; 3],
            battery_mv: 0,
            odom_dist_mm: 0,
            odom_heading_cdeg: 0,
            enc_left: 0,
            enc_right: 0,
            range_front: 0,
            range_right: 0,
            range_fresh: false,
            sensor_flags: 0,
        }
    }

    fn read_all(&mut self) {
        let readings = Readings::take();
        let mut imu_buf = [0u8; 24];
        if readings.get(0, &mut imu_buf) >= 24 {
            for i in 0..3 {
                self.accel_mg[i] = i32::from_le_bytes([
                    imu_buf[i * 4], imu_buf[i * 4 + 1],
                    imu_buf[i * 4 + 2], imu_buf[i * 4 + 3],
                ]);
                self.gyro_mdps[i] = i32::from_le_bytes([
                    imu_buf[12 + i * 4], imu_buf[13 + i * 4],
                    imu_buf[14 + i * 4], imu_buf[15 + i * 4],
                ]);
            }
        }

        let mut odom_buf = [0u8; 16];
        if readings.get(1, &mut odom_buf) >= 16 {
            let dist = i64::from_le_bytes([
                odom_buf[0], odom_buf[1], odom_buf[2], odom_buf[3],
                odom_buf[4], odom_buf[5], odom_buf[6], odom_buf[7],
            ]);
            let hdg = i64::from_le_bytes([
                odom_buf[8], odom_buf[9], odom_buf[10], odom_buf[11],
                odom_buf[12], odom_buf[13], odom_buf[14], odom_buf[15],
            ]);
            self.odom_dist_mm = dist as i32;
            self.odom_heading_cdeg = hdg as i32;
        }

        let mut enc_buf = [0u8; 16];
        if readings.get(2, &mut enc_buf) >= 16 {
            self.enc_left = i64::from_le_bytes([
                enc_buf[0], enc_buf[1], enc_buf[2], enc_buf[3],
                enc_buf[4], enc_buf[5], enc_buf[6], enc_buf[7],
            ]);
            self.enc_right = i64::from_le_bytes([
                enc_buf[8], enc_buf[9], enc_buf[10], enc_buf[11],
                enc_buf[12], enc_buf[13], enc_buf[14], enc_buf[15],
            ]);
        }

        let mut range_buf = [0u8; 4];
        self.range_fresh = readings.get(3, &mut range_buf) >= 4;
        if self.range_fresh {
            self.range_front = u16::from_le_bytes([range_buf[0], range_buf[1]]);
            self.range_right = u16::from_le_bytes([range_buf[2], range_buf[3]]);
        }

        let mut batt_buf = [0u8; 2];
        if readings.get(4, &mut batt_buf) >= 2 {
            self.battery_mv = u16::from_le_bytes([batt_buf[0], batt_buf[1]]);
        }

        let mut flags_buf = [0u8; 2];
        if readings.get(5, &mut flags_buf) >= 2 {
            self.sensor_flags = u16::from_le_bytes([flags_buf[0], flags_buf[1]]);
        } else {
            self.sensor_flags = 0;
        }
    }
}

fn build_sensor_payload(buf: &mut [u8; SENSOR_PAYLOAD_SIZE], sensors: &SensorData) {
    let ts_ms = sys::vdso_now_ns() / 1_000_000;

    put_u64_le(buf, 0, ts_ms);
    put_i32_le(buf, 8, sensors.accel_mg[0]);
    put_i32_le(buf, 12, sensors.accel_mg[1]);
    put_i32_le(buf, 16, sensors.accel_mg[2]);
    put_i32_le(buf, 20, sensors.gyro_mdps[0]);
    put_i32_le(buf, 24, sensors.gyro_mdps[1]);
    put_i32_le(buf, 28, sensors.gyro_mdps[2]);
    put_u16_le(buf, 32, sensors.battery_mv);

    put_i32_le(buf, 34, sensors.odom_dist_mm);
    put_i32_le(buf, 38, sensors.odom_heading_cdeg);
    put_i64_le(buf, 42, sensors.enc_left);
    put_i64_le(buf, 50, sensors.enc_right);
    put_u16_le(buf, 58, sensors.range_front);
    put_u16_le(buf, 60, sensors.range_right);
    put_u16_le(buf, 62, sensors.sensor_flags);
}

/// `(packet type, payload start, payload length)`, or nothing if the magic, length, or CRC does not hold.
fn parse_frame(buf: &[u8], len: usize) -> Option<(u8, usize, usize)> {
    if len < FRAME_OVERHEAD {
        return None;
    }
    if buf[0] != MAGIC[0] || buf[1] != MAGIC[1] {
        return None;
    }
    let pkt_type = buf[2];
    let payload_len = u16::from_le_bytes([buf[3], buf[4]]) as usize;
    let expected_total = FRAME_OVERHEAD + payload_len;
    if len < expected_total {
        return None;
    }
    let crc_idx = 5 + payload_len;
    let computed = crc8(&buf[..crc_idx]);
    if computed != buf[crc_idx] {
        return None;
    }
    Some((pkt_type, 5, payload_len))
}

/// `stopped` takes what an emergency did.
fn apply_actuator_cmd(payload: &[u8], now_ms: u64, stopped: &mut Option<Mode>) -> Option<behave::Remote> {
    if payload.len() < ACT_HDR_SIZE {
        return None;
    }
    let n_channels = payload[1] as usize;
    let flags = payload[2];
    // The command's confidence is the kernel's to enforce (its envelope).
    let _ = authority_submit(PKT_ACTUATOR, payload);

    if flags & FLAG_EMERGENCY != 0 {
        // `estop` latches, stops the drivetrain, disarms, and records, or lands a drone in the air. An ordinary zero does none of that.
        *stopped = Mode::of_stop(motor_estop()).or_else(stop_after_refusal);
        return Some(behave::Remote::stop(now_ms));
    }
    let ch_data = &payload[ACT_HDR_SIZE..];
    if n_channels >= 2 && ch_data.len() >= 4 {
        let (left, right) = (get_i16_le(ch_data, 0) as i32, get_i16_le(ch_data, 2) as i32);
        return Some(behave::Remote { left, right, at_ms: now_ms });
    }
    None
}

/// The stream's handle, or negative.
/// A handle, not a socket index. Closing it twice is refused as stale instead of closing whatever socket took the number next.
fn connect_to_companion(ip: [u8; 4], port: u16) -> isize {
    sys::call_error::word_of(sys::net::connect(&sys::SockAddr::v4(ip, port), sys::NO_DEADLINE))
}

/// Queue `frame` and send what the socket takes. `Ok(false)`: another message is still owed, and this one was dropped. `Err` ends the session.
fn send_out(sock: azos_abi::cap::HandleWord, frame: &[u8], now_ms: u64) -> Result<bool, ()> {
    let queued = link::queue_frame(frame, now_ms)?;
    if link::pump(sock, now_ms) == link::Pump::Failed { Err(()) } else { Ok(queued) }
}

/// The answer to the companion's last stop, kept in `stopped` until the link takes it, then this cycle's sensor frame.
fn report_out(sock: azos_abi::cap::HandleWord, sensors: &SensorData, stopped: &mut Option<Mode>, now_ms: u64) -> Result<(), ()> {
    if let Some(mode) = *stopped {
        let mut frame = [0u8; STATUS_FRAME_SIZE];
        let n = status_frame(&mut frame, mode, now_ms);
        if send_out(sock, &frame[..n], now_ms)? {
            *stopped = None;
        }
    }
    let mut payload = [0u8; SENSOR_PAYLOAD_SIZE];
    let mut frame = [0u8; SENSOR_FRAME_SIZE];
    build_sensor_payload(&mut payload, sensors);
    let n = build_frame(&mut frame, PKT_SENSOR, &payload);
    // A camera frame still owed goes first. This cycle's sensor frame is dropped and counted, not queued behind it.
    send_out(sock, &frame[..n], now_ms).map(|_| ())
}

/// Frames out, then the frames that came in. `false` when the session ended. The receive is not held for the send.
fn exchange(sock: azos_abi::cap::HandleWord, sensors: &SensorData, remote: &mut Option<behave::Remote>,
            predict: &mut Option<behave::Predict>, stopped: &mut Option<Mode>, now_ms: u64, last_rx: &mut u64,
            recv_raw: &mut [u8; RECV_RAW_SIZE]) -> bool {
    if report_out(sock, sensors, stopped, now_ms).is_err() {
        sys::print(b"[companion_client] Send failed or stalled, disconnecting\n");
        return false;
    }
    // `link::feed` opens frames before this client's own framing sees a byte. A frame that fails the AEAD ends the session.
    let (n, wire): (isize, &[u8]) = match recv_ring(sock) {
        Some(n) => (n, recv_bytes(n)),
        None => {
            let n = sys::call_error::word_of(sys::net::recv(sock, recv_raw));
            (n, &recv_raw[..n.max(0) as usize])
        }
    };
    if n < 0 {
        sys::print(b"[companion_client] Recv error, disconnecting\n");
        return false;
    }
    if n == 0 {
        return true;
    }
    *last_rx = sys::vdso_now_ns() / 1_000_000;
    let fed = link::feed(wire, |inner| {
        let Some((pkt_type, pay_start, pay_len)) = parse_frame(inner, inner.len()) else { return };
        let body = &inner[pay_start..pay_start + pay_len];
        match pkt_type {
            PKT_ACTUATOR => {
                if let Some(r) = apply_actuator_cmd(body, now_ms, stopped) {
                    *remote = Some(r);
                }
            }
            PKT_PREDICT => *predict = behave::Predict::decode(body, now_ms),
            PKT_ESTOP => {
                // The companion's standing command and prediction do not survive its e-stop.
                *remote = Some(behave::Remote::stop(now_ms));
                *predict = None;
                // A stop the kernel did not take from the frame is asked for here.
                let did = match authority_submit(PKT_ESTOP, body) {
                    None | Some(StopTaken::NotTaken) => motor_estop(),
                    Some(did) => did,
                };
                *stopped = Mode::of_stop(did).or_else(stop_after_refusal);
            }
            // The engine's own report. A companion cannot send this.
            PKT_LINK_STATE => {}
            other => {
                let _ = authority_submit(other, body);
            }
        }
    });
    if let Err(e) = fed {
        let mut line = Line::new();
        line.push(b"[companion_client] link: transport ");
        line.push(link::end_name(e));
        line.push(b" - closing\n");
        sys::print(line.bytes());
        return false;
    }
    true
}

fn dial(ip: [u8; 4], port: u16, rekey_secs: u64, now_ms: u64) -> Option<azos_abi::cap::HandleWord> {
    sys::print(b"[companion_client] Connecting to companion server...\n");
    let sock = connect_to_companion(ip, port);
    if sock < 0 {
        sys::print(b"[companion_client] Connection failed, retrying...\n");
        return None;
    }
    sys::println(b"[companion_client] Connected!");
    // SAFETY: written once before the engine loop; read by value.
    let (ep, pinned) = unsafe { (LINK_EP, COMPANION_PK) };
    let Some(ep) = ep else { sys::exit(1) };
    let Some(dh) = link::LinkDh::acquire(ep) else { sys::exit(1) };
    let Some(pinned) = pinned else { sys::exit(1) };
    if !link::handshake(sock as azos_abi::cap::HandleWord, unsafe { ENTROPY_CAP }, dh, &pinned,
                        rekey_secs.saturating_mul(1_000_000_000)) {
        link::end();
        let _ = sys::caps::close(sock as azos_abi::cap::HandleWord);
        return None;
    }
    let mut frame = [0u8; STATUS_FRAME_SIZE];
    let n = status_frame(&mut frame, Mode::Running, now_ms);
    let _ = link::seal_frame(sock as azos_abi::cap::HandleWord, &frame[..n]);
    Some(sock as azos_abi::cap::HandleWord)
}

/// Bit `n` is the kernel's switch for layer `n`. A refused read has no new state.
fn layers_now() -> Option<behave::Layers> {
    // SAFETY: single-threaded; written once before the engine loop.
    let cap = unsafe { CAP_BEHAVIOR };
    if cap == 0 {
        return None;
    }
    match sys::dev::BehaviorClient::new(Regs(cap)).status() {
        Ok(o) if o.is_ok() => {
            let m = o.value;
            Some(behave::Layers { avoid: m & 1 << 1 != 0, remote: m & 1 << 2 != 0, explore: m & 1 << 3 != 0 })
        }
        _ => None,
    }
}

/// The `behavior` endpoint, 0 for none.
static mut CAP_BEHAVIOR: azos_abi::cap::HandleWord = 0;

/// The camera message being sealed into the link's transmit buffer. In `.bss`, not on the 16 KiB user stack.
static mut CAMERA_MSG: [u8; camera::MSG_MAX] = [0; camera::MSG_MAX];

struct Camera {
    ep: azos_abi::cap::HandleWord,
    buf: sys::dev::FrameBuffer,
    pacer: camera::Pacer,
    first_said: bool,
    skipped_said: bool,
    refused_said: bool,
    waited: u32,
}

impl Camera {
    /// `None` when the topology grants no camera or the buffer cannot be made.
    fn open() -> Option<Camera> {
        let ep = sys::dev::lookup(sys::dev::key::FRAME, 0)?;
        let bytes = sys::dev::frame_buffer_bytes(ep).ok()? as usize;
        let Ok(buf) = sys::dev::frame_buffer(bytes) else {
            sys::println(b"[companion_client] camera: no buffer for a frame");
            return None;
        };
        sys::println(b"[companion_client] camera: reading frames while a session is up");
        Some(Camera {
            ep,
            buf,
            pacer: camera::Pacer::new(azos_limits::COMPANION_CAMERA_PERIOD_MS as u64),
            first_said: false,
            skipped_said: false,
            refused_said: false,
            waited: 0,
        })
    }

    /// Send what the socket already owes. If a frame is due and nothing is owed, queue the newest. `false` ends the session.
    fn step(&mut self, sock: azos_abi::cap::HandleWord, now_ms: u64) -> bool {
        if link::pump(sock, now_ms) == link::Pump::Failed {
            sys::println(b"[companion_client] camera: the socket took nothing, ending the session");
            return false;
        }
        if link::tx_pending() || !self.pacer.due(now_ms) {
            return true;
        }
        let meta = match sys::dev::frame_next(self.ep, &mut self.buf) {
            Ok(m) => m,
            Err(sys::dev::outcome::NOT_READY) => {
                self.waited += 1;
                if self.waited == 40 {
                    sys::println(b"[companion_client] camera: no frame after 40 cycles");
                }
                return true;
            }
            Err(code) => {
                if !self.refused_said {
                    self.refused_said = true;
                    let mut line = Line::new();
                    line.push(b"[companion_client] camera: frame refused, outcome ");
                    line.push_i64(code as i64);
                    line.push(b"\n");
                    sys::print(line.bytes());
                }
                return true;
            }
        };
        let jpeg = self.buf.bytes(meta.len as usize);
        // SAFETY: single-threaded; the buffer is used only here and sealed
        // before this returns.
        let msg = unsafe { &mut *core::ptr::addr_of_mut!(CAMERA_MSG) };
        let n = if meta.format == sys::dev::frame::format::JPEG { camera::frame_message(msg, jpeg) } else { None };
        let Some(n) = n else {
            if !self.skipped_said {
                self.skipped_said = true;
                sys::println(b"[companion_client] camera: a frame is not a JPEG that fits one message, skipped");
            }
            return true;
        };
        if link::queue_frame(&msg[..n], now_ms).is_err() {
            return false;
        }
        self.pacer.sent(now_ms);
        if !self.first_said {
            self.first_said = true;
            sys::println(b"[companion_client] camera: first frame sent on the companion link");
        }
        link::pump(sock, now_ms) != link::Pump::Failed
    }

    /// Stop reading so the kernel stops capturing, and start the next session with a frame due.
    fn end_session(&mut self) {
        let _ = sys::dev::frame_close(self.ep);
        self.pacer.reset();
    }
}

fn report_ml(o: Option<ml::MlOutcome>) {
    let Some(o) = o else { return };
    let mut line = Line::new();
    match o {
        ml::MlOutcome::Verdict(c) => {
            line.push(b"[companion_client] ML: verdict, class ");
            line.push_i64(c as i64);
        }
        ml::MlOutcome::Late => line.push(b"[companion_client] ML: no verdict in time (late or refused): L1 holds stop"),
        ml::MlOutcome::Unavailable => line.push(b"[companion_client] ML: no verdict (service or model unavailable): L1 holds stop"),
        ml::MlOutcome::Malformed => line.push(b"[companion_client] ML: no verdict (reply is not a class): L1 holds stop"),
    }
    line.push(b"\n");
    sys::print(line.bytes());
}

fn layer_name(w: behave::Winner) -> &'static [u8] {
    match w {
        behave::Winner::Avoid => b"avoid",
        behave::Winner::Remote => b"remote",
        behave::Winner::Explore => b"explore",
    }
}

/// Lost link or verdict: the profile's immediate action, then the report that arms the kernel. A drone leaves the drive to the flight failsafe.
fn lose_link(profile: containment::Profile, state: u8) {
    if profile.effects().stop_drive {
        motor_stop();
    }
    report_link(state);
}

fn engine(companion: Option<([u8; 4], u16)>, rekey_secs: u64) -> ! {
    let mut sensors = SensorData::new();
    let mut recv_raw = [0u8; RECV_RAW_SIZE];
    let mut sock: Option<azos_abi::cap::HandleWord> = None;
    let mut remote: Option<behave::Remote> = None;
    let mut predict: Option<behave::Predict> = None;
    let mut stopped: Option<Mode> = None;
    let ml_link = mlcall::start();
    match ml_link {
        mlcall::Link::Off => sys::println(b"[companion_client] ML: no inference endpoint granted, L1 runs on the rangefinders"),
        mlcall::Link::Down => sys::println(b"[companion_client] ML: FAILED to set up the inference client, L1 holds stop"),
        mlcall::Link::Up => {}
    }
    let mut camera = Camera::open();
    let mut last_ml: Option<Option<ml::MlOutcome>> = None;
    let mut next_dial = 0u64;
    let mut next_beat = 0u64;
    let mut last_rx = 0u64;
    let mut verdict = behave::VerdictWatch::new();
    let profile = containment::Profile::from_id(azos_limits::ROBOT_TYPE_ID as u8).unwrap_or(containment::Profile::Wheeled);
    let mut last: Option<behave::Winner> = None;
    let mut last_limit = None;
    let mut layers = behave::Layers::AVOID_ONLY;
    let mut reported_layers = None;
    let mut next_layers = 0u64;
    loop {
        let now = sys::vdso_now_ns() / 1_000_000;
        if now >= next_layers {
            if let Some(current) = layers_now() {
                layers = current;
                if reported_layers != Some(current) {
                    if current.avoid {
                        sys::println(b"[behave] L1 switch read: enabled");
                    } else {
                        sys::println(b"[behave] L1 switch read: disabled");
                    }
                    reported_layers = Some(current);
                }
            }
            next_layers = now + LAYERS_POLL_MS;
        }
        sensors.read_all();
        if let (None, Some((ip, port)), true) = (sock, companion, now >= next_dial) {
            sock = dial(ip, port, rekey_secs, now);
            next_dial = now + CONNECT_RETRY_MS;
            last_rx = sys::vdso_now_ns() / 1_000_000;
        }
        if let Some(s) = sock {
            let mut up = exchange(s, &sensors, &mut remote, &mut predict, &mut stopped, now, &mut last_rx, &mut recv_raw)
                && !behave::rx_silent(sys::vdso_now_ns() / 1_000_000, last_rx);
            if let (true, Some(c)) = (up, camera.as_mut()) {
                up = c.step(s, now);
            }
            if !up {
                if link::tx_dropped() > 0 {
                    let mut line = Line::new();
                    line.push(b"[companion_client] link busy: frames dropped ");
                    line.push_i64(link::tx_dropped() as i64);
                    line.push(b"\n");
                    sys::print(line.bytes());
                }
                link::end();
                let _ = sys::caps::close(s);
                if let Some(c) = camera.as_mut() {
                    c.end_session();
                }
                sock = None;
                remote = None;
                predict = None;
                stopped = None;
                next_beat = 0;
                lose_link(profile, containment::LINK_LOST);
                next_dial = now + CONNECT_RETRY_MS;
                sys::print(b"[companion_client] Disconnected, reconnecting...\n");
            }
        }
        if sock.is_some() && now >= next_beat {
            report_link(containment::LINK_UP);
            next_beat = now + containment::LINK_BEAT_MS;
        }
        let (front_mm, right_mm) = (
            behave::range_reading(sensors.range_front, sensors.range_fresh),
            behave::range_reading(sensors.range_right, sensors.range_fresh),
        );
        let (ml, ml_outcome) = ml::verdict_for(layers.avoid, front_mm, right_mm, |f, r| mlcall::ask(ml_link, f, r));
        if verdict.step(ml, now) {
            lose_link(profile, containment::LINK_VERDICT_LOST);
        }
        let inputs = behave::Inputs {
            now_ms: now,
            front_mm,
            right_mm,
            remote,
            session_up: sock.is_some(),
            ml,
            predict,
        };
        let decision = behave::decide(layers, &inputs);
        let chosen = decision.command;
        if let Some(((l, r), w)) = chosen {
            if !(w == behave::Winner::Remote && command_ring_submit(l, r)) {
                motor_command(l, r);
            }
        }
        if ml_outcome.is_some() && last_ml != Some(ml_outcome) {
            report_ml(ml_outcome);
            last_ml = Some(ml_outcome);
        }
        // A stop may already have been chosen on an inference timeout before
        // the next range enters the stop zone. Record that new basis too.
        let stop_zone = front_mm.map(|mm| mm < behave::OBSTACLE_STOP_MM);
        let limit_state = (decision.limit, stop_zone);
        if Some(limit_state) != last_limit {
            if let Some((l, r)) = decision.limit {
                let mut line = Line::new();
                line.push(b"[behave] L1 chose limit (");
                line.push_i64(l as i64);
                line.push(b",");
                line.push_i64(r as i64);
                line.push(b") at front mm=");
                line.push_i64(front_mm.unwrap_or(0) as i64);
                line.push(b" ml=");
                line.push(match ml {
                    behave::Ml::Off => b"off",
                    behave::Ml::Go => b"go",
                    behave::Ml::Turn => b"turn",
                    behave::Ml::Stop => b"stop",
                    behave::Ml::Missing => b"missing",
                });
                line.push(b"\n");
                sys::print(line.bytes());
            }
            last_limit = Some(limit_state);
        }
        let winner = chosen.map(|(_, w)| w);
        if winner != last {
            let mut line = Line::new();
            match chosen {
                Some(((l, r), w)) => {
                    line.push(b"[behave] ");
                    line.push(layer_name(w));
                    line.push(b" drives (");
                    line.push_i64(l as i64);
                    line.push(b",");
                    line.push_i64(r as i64);
                    line.push(b")\n");
                }
                None => line.push(b"[behave] no layer drives\n"),
            }
            sys::print(line.bytes());
            last = winner;
        }
        sys::sleep(SENSOR_PERIOD_MS);
    }
}

/// The address line in `out`. One buffer, so one `write()` cannot be sliced mid-line.
fn fmt_addr_line(out: &mut [u8; 96], ip: [u8; 4], port: u16, from_cfg: bool) -> usize {
    let mut n = 0usize;
    let push = |b: u8, n: &mut usize, out: &mut [u8; 96]| {
        if *n < out.len() { out[*n] = b; *n += 1; }
    };
    for &b in b"[companion_client] Companion server " { push(b, &mut n, out); }
    for (i, o) in ip.iter().enumerate() {
        if i > 0 { push(b'.', &mut n, out); }
        let mut v = *o as u32;
        let mut d = [0u8; 3];
        let mut k = 0;
        if v == 0 { d[0] = b'0'; k = 1; }
        while v > 0 { d[k] = b'0' + (v % 10) as u8; v /= 10; k += 1; }
        while k > 0 { k -= 1; push(d[k], &mut n, out); }
    }
    push(b':', &mut n, out);
    let mut v = port as u32;
    let mut d = [0u8; 5];
    let mut k = 0;
    if v == 0 { d[0] = b'0'; k = 1; }
    while v > 0 { d[k] = b'0' + (v % 10) as u8; v /= 10; k += 1; }
    while k > 0 { k -= 1; push(d[k], &mut n, out); }
    let tag: &[u8] = if from_cfg { b" (from CONFIG.INI)\n" } else { b" (compiled-in default)\n" };
    for &b in tag { push(b, &mut n, out); }
    n
}

/// Looked up once by [`entropy_init`], before the first dial.
static mut ENTROPY_CAP: azos_abi::cap::HandleWord = 0;

/// Prove the entropy pool answers before the first dial.
/// A missing capability is `NO_RESOURCE`, an unseeded pool is `NOT_READY`, otherwise the interface's own code. Every handshake draws its ephemeral key from this pool.
fn entropy_init() -> Result<(), u32> {
    let Some(ep) = sys::dev::lookup(sys::dev::key::ENTROPY, 0) else {
        return Err(sys::dev::outcome::NO_RESOURCE);
    };
    let mut probe = [0u8; 32];
    let r = sys::dev::entropy_read(ep, &mut probe);
    for b in probe.iter_mut() {
        // SAFETY: valid `&mut u8`; volatile so the wipe is not elided.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    r?;
    // SAFETY: single-threaded process; written once, before the first dial.
    unsafe { ENTROPY_CAP = ep; }
    Ok(())
}

/// The `linkkey` endpoint that holds the robot's static key. The board key and the static private key never reach this task. `None` until [`link_key_init`], or if there is no endpoint or no key.
static mut LINK_EP: Option<azos_abi::cap::HandleWord> = None;

/// The companion's static Noise key, pinned by the signed topology. `None` until [`link_key_init`] finds one; without it the link does not start.
static mut COMPANION_PK: Option<[u8; 32]> = None;

/// Check the link's static key answers, and load the companion's pinned key through the `linkkey` endpoint.
/// `false` if the task holds no endpoint, the kernel answers short, the key is all zeros, or the topology pins no companion key. An all-zero key must not be easier to pass than a real one.
fn link_key_init() -> bool {
    let Some(ep) = sys::dev::lookup(sys::dev::key::LINK_KEY, 0) else { return false };
    if link::LinkDh::acquire(ep).is_none() {
        return false;
    }
    let Ok(pinned) = sys::dev::companion_pk_read(ep) else { return false };
    let Some(pinned) = pinned else {
        sys::println(b"[companion_client] link: no companion pin in the topology");
        return false;
    };
    // SAFETY: single-threaded process; written once here, before
    // `companion_client_loop` (the only reader) can run.
    unsafe {
        LINK_EP = Some(ep);
        COMPANION_PK = Some(pinned);
    }
    true
}

fn read_companion_addr() -> Option<([u8; 4], u16)> {
    // The trailing NUL is load-bearing. The kernel scans for a terminator (`copy_cstr_from_user`) instead of using the slice length, and walks past the literal without one.
    let mut buf = [0u8; 1024];
    let n = read_config(&mut buf);
    if n == 0 { return None; }
    let data = &buf[..n];

    let ip = find_value(data, b"behavior_server_ip").and_then(parse_ipv4)?;
    // A missing port defaults to 9000. The address is the part that has to be right.
    let port = find_value(data, b"behavior_server_port")
        .and_then(parse_u16)
        .unwrap_or(9000);
    Some((ip, port))
}

/// `companion_client_rekey_secs` from `/fat/CONFIG.INI`. Absent or unreadable means the one-hour default. Never longer, never under the 5 s floor.
fn rekey_interval_from_config() -> u64 {
    use azos_crypto::secure_channel::rekey_interval_secs;
    let mut buf = [0u8; 1024];
    let n = read_config(&mut buf);
    if n == 0 { return rekey_interval_secs(None); }
    let requested = find_value(&buf[..n], b"companion_client_rekey_secs")
        .and_then(parse_u16)
        .map(|v| v as u64);
    rekey_interval_secs(requested)
}

/// Bytes read from `/fat/CONFIG.INI`, or 0 when it does not open.
fn read_config(buf: &mut [u8]) -> usize {
    let Ok(file) = sys::fs::open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ) else { return 0 };
    sys::fs::read_at(file.as_ref(), 0, buf).unwrap_or(0)
}

/// Text after `key=` on its own line, whitespace-trimmed.
fn find_value<'a>(data: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut i = 0usize;
    while i < data.len() {
        let line_start = i;
        while i < data.len() && data[i] != b'\n' { i += 1; }
        let mut line_end = i;
        if i < data.len() { i += 1; }
        while line_end > line_start
            && (data[line_end - 1] == b'\r' || data[line_end - 1] == b' ')
        {
            line_end -= 1;
        }
        let line = &data[line_start..line_end];
        if line.len() > key.len()
            && &line[..key.len()] == key
            && line[key.len()] == b'='
        {
            return Some(&line[key.len() + 1..]);
        }
    }
    None
}

fn parse_ipv4(v: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut octet = 0usize;
    let mut acc: u32 = 0;
    let mut digits = 0;
    for &b in v {
        if b == b'.' {
            if digits == 0 || octet >= 3 { return None; }
            out[octet] = acc as u8;
            octet += 1; acc = 0; digits = 0;
        } else if b.is_ascii_digit() {
            acc = acc * 10 + (b - b'0') as u32;
            if acc > 255 { return None; }
            digits += 1;
        } else {
            break;
        }
    }
    if octet != 3 || digits == 0 { return None; }
    out[3] = acc as u8;
    Some(out)
}

fn parse_u16(v: &[u8]) -> Option<u16> {
    let mut acc: u32 = 0;
    let mut digits = 0;
    for &b in v {
        if b.is_ascii_digit() {
            acc = acc * 10 + (b - b'0') as u32;
            if acc > 65535 { return None; }
            digits += 1;
        } else { break; }
    }
    if digits == 0 { None } else { Some(acc as u16) }
}



fn run() {
    sys::println(b"[companion_client] Starting the behaviour engine and companion protocol client");

    // Every motor write, the panic handler included, needs a handle. Without one this process would accept commands it cannot carry out.
    sensor_caps_init();
    if !motor_caps_init() {
        sys::println(b"[companion_client] FATAL no motor capabilities - refusing to run");
        sys::exit(1);
    }
    // After the motor capabilities. Every ring entry is checked against them.
    motor_ring_init();
    recv_buf_init();

    // No key: no companion link, and never in plaintext. The engine still chooses for the layers that need no companion.
    let mut companion = link_key_init();
    if !companion {
        sys::println(b"[companion_client] link key (or the companion key) unavailable - the companion link stays down");
    }

    // Every handshake draws an ephemeral key from the kernel pool. An unseeded pool returns `NOT_READY` and is not seeded later in this boot, so the link stays down.
    if let Err(rc) = entropy_init() {
        let mut line = Line::new();
        line.push(b"[companion_client] entropy refused outcome=");
        line.push_i64(rc as i64);
        line.push(b" - no fresh keys, the companion link stays down\n");
        sys::print(line.bytes());
        companion = false;
    }
    let rekey_secs = rekey_interval_from_config();

    let from_cfg = read_companion_addr();
    let (companion_ip, companion_port) = from_cfg.unwrap_or(([192, 168, 1, 2], 9000));
    // One `write` for the whole line. The kernel's UART guard covers a single write, and another hart can slice a line built from several prints.
    {
        let mut line = [0u8; 96];
        let n = fmt_addr_line(&mut line, companion_ip, companion_port, from_cfg.is_some());
        sys::print(&line[..n]);
    }

    authority_init();
    engine(companion.then_some((companion_ip, companion_port)), rekey_secs);
}


#[no_mangle]
pub extern "C" fn _start() -> ! {
    run();
    sys::exit(0);
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::print(b"[companion_client] PANIC!\n");
    motor_stop();
    sys::exit(1);
}
