// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A sensor read passes on a whole record. Only the streams that have none before a first wheel tick, or without a converter, may say so instead.
//! An ungranted resource has no handle. A forged handle is stale.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

// The tables and the trap below branch per ISA. An unknown ISA fails
// the build instead of quietly dropping one.
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("captest: no syscall instruction or board table for this ISA (riscv64, aarch64, x86_64)");

use core::sync::atomic::{AtomicU32, Ordering};

#[cfg(not(target_arch = "x86_64"))]
use azos_abi::cap::CapPerms;
#[cfg(not(target_arch = "x86_64"))]
use azos_inspect_lib::{str_in, Inspector, Source};
use azos_libsys as sys;
use sys::dev::{Bytes, BlockCall, BlockClient, Ep, EnergyPolicyCall, EnergyPolicyClient, GpioCall, GpioClient, I2cCall, I2cClient, MotorCall, MotorClient, PwmCall, PwmClient, Regs};

mod abi_cases;
mod filemap;
mod no_network;
mod verdict;
mod riscv64;
mod aarch64;
mod x86_64;

/// What a check asks of the ISA it runs on: each of the three files above answers with the same names.
pub(crate) enum Isa {}

/// Handlers' permission denial (`NotOwner`), not dispatch's `-1`.

static FAILURES: AtomicU32 = AtomicU32::new(0);

/// Issues the trap directly, skipping libsys and the vDSO page.
///
/// The kernel's answer to the number is what this checks. A deleted
/// wrapper or a renumbered helper must not hide that answer. A retired
/// number has no vDSO entry to call.
unsafe fn raw_syscall3(nr: u64, a0: u64, a1: u64, a2: u64) -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        azos_abi::syscall_asm!(riscv;
            "ecall",
            in("a7") nr,
            inlateout("a0") a0 as isize => ret,
            inlateout("a1") a1 => _,
            inlateout("a2") a2 => _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
        );
        #[cfg(target_arch = "aarch64")]
        azos_abi::syscall_asm!(aarch64;
            "svc #0",
            in("x8") nr,
            inlateout("x0") a0 as isize => ret,
            inlateout("x1") a1 => _,
            inlateout("x2") a2 => _,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
        );
        #[cfg(target_arch = "x86_64")]
        azos_abi::syscall_asm!(x86_64;
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a0,
            inlateout("rsi") a1 => _,
            inlateout("rdx") a2 => _,
            lateout("rcx") _, lateout("r11") _,
        );
    }
    ret
}

/// Libsys side of the cases shared with the micro kernel (`abi_cases.rs`).
struct RingThree;

impl abi_cases::Env for RingThree {
    /// The caller serves no such exchange, so the reply is refused before its generation is looked at.
    const NO_EXCHANGE: isize = -(sys::call_error::IpcError::Refused.code() as isize);

    fn close_typed(&mut self, handle: usize) -> isize {
        sys::call_error::word_of(sys::caps::close(handle as azos_abi::cap::HandleWord))
    }
    fn cap_lookup(&mut self, kind: usize, resource: usize) -> isize {
        sys::call_error::word_of(sys::caps::lookup_kind(kind as u8, resource as u32))
    }
    fn fast_call(&mut self, endpoint: usize, words: [usize; 4]) -> isize {
        let w = words.map(|v| v as u64);
        // A typed handle is never null, so ring 3 refuses 0 here and returns the kernel's code.
        let Some(endpoint) = core::num::NonZeroUsize::new(endpoint) else {
            return -(sys::call_error::IpcError::Refused.code() as isize);
        };
        // The case sends a forged word to see the kernel refuse it.
        let ep = sys::CapRef::<sys::targets::Endpoint>::from_nonzero(endpoint);
        match sys::ipc::call(ep, w) {
            Ok(_) => 0,
            Err(e) => -(e.code() as isize),
        }
    }
    fn fast_reply(&mut self, handle: usize, words: [usize; 4]) -> isize {
        match sys::ipc::reply(handle as u64, words.map(|v| v as u64)) {
            Ok(()) => 0,
            Err(e) => -(e.code() as isize),
        }
    }
    fn uptime(&mut self) -> usize {
        sys::uptime() as usize
    }
    fn report(&mut self, name: &[u8], ok: bool, rc: isize) {
        report(name, ok, rc);
    }
}

fn report(name: &[u8], ok: bool, rc: isize) {
    Line::new()
        .s(if ok { b"[CAPTEST]   ok   " } else { b"[CAPTEST]  FAIL  " })
        .s(name).s(b" rc=").i(rc)
        .flush();
    if !ok {
        FAILURES.fetch_add(1, Ordering::Relaxed);
    }
}

/// One console line, one `sys::print`.
///
/// A single print is atomic. Several are not. The boot-bench sweep has
/// landed between a prefix and its label, and a check that passed was
/// missed. Same shape as ipctest's `Line`.
struct Line {
    buf: [u8; 256],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Line { buf: [0u8; 256], n: 0 }
    }

    fn s(&mut self, b: &[u8]) -> &mut Self {
        let room = self.buf.len() - self.n;
        let take = if b.len() < room { b.len() } else { room };
        self.buf[self.n..self.n + take].copy_from_slice(&b[..take]);
        self.n += take;
        self
    }

    /// Hand-rolled decimal. There is no `core::fmt` in this binary.
    /// Widening to `i64` lets `isize::MIN` be negated.
    fn i(&mut self, v: isize) -> &mut Self {
        if v < 0 {
            self.s(b"-");
        }
        let mut n = if v < 0 { (v as i64).unsigned_abs() } else { v as u64 };
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        if n == 0 {
            i -= 1;
            tmp[i] = b'0';
        }
        while n > 0 {
            i -= 1;
            tmp[i] = b'0' + (n % 10) as u8;
            n /= 10;
        }
        self.s(&tmp[i..])
    }

    fn flush(&mut self) {
        self.s(b"\n");
        sys::print(&self.buf[..self.n]);
        self.n = 0;
    }
}

/// The op was served: 0, never another refusal than the one looked for.
fn expect_served(name: &[u8], rc: isize) {
    report(name, rc == 0, rc);
}

/// One exact errno, not "some refusal".
///
/// The typed path answers `NotFound` or `CapStale`, never `NotOwner`.
/// Any negative would let a bad argument or an unimplemented call
/// pass as a capability refusal.
fn expect_errno(name: &[u8], rc: isize, want: isize) {
    report(name, rc == want, rc);
}

/// Typed-path `NotFound`, not a device outcome code.
const E_NOENT: isize = -(sys::Status::NotFound as isize);
/// The capability lacks the permission, or none is held.
const E_CAPPERMS: isize = -(sys::Status::CapPerms as isize);
/// The handle names an empty or recycled slot.
const E_CAPSTALE: isize = -(sys::Status::CapStale as isize);

/// 0 when the op was served, `-(outcome)` when the interface refused it,
/// [`O_NO_SERVER`] when the call never reached an interface.
fn oc<T>(r: sys::dev::IdlResult<sys::dev::Out<T>>) -> isize {
    match r {
        Ok(o) if o.is_ok() => 0,
        Ok(o) => -(o.code as isize),
        Err(_) => O_NO_SERVER,
    }
}

/// The returned value, or the same negative outcome [`oc`] uses.
fn val<T: Into<i64>>(r: sys::dev::IdlResult<sys::dev::Out<T>>) -> isize {
    match r {
        Ok(o) if o.is_ok() => o.value.into() as isize,
        Ok(o) => -(o.code as isize),
        Err(_) => O_NO_SERVER,
    }
}

fn flag(r: sys::dev::IdlResult<sys::dev::Out<bool>>) -> isize {
    match r {
        Ok(o) if o.is_ok() => o.value as isize,
        Ok(o) => -(o.code as isize),
        Err(_) => O_NO_SERVER,
    }
}

/// The capability lacks the op class, or the containment check failed.
const O_DENIED: isize = -(sys::dev::outcome::DENIED as isize);
/// The op is not available on this resource (a motor pin or channel).
const O_REFUSED: isize = -(sys::dev::outcome::REFUSED as isize);
/// The call never reached an interface (stale or forged handle).
const O_NO_SERVER: isize = -1000;

/// The driver gave a whole record ([`verdict::sampled`]).
fn expect_sample(name: &[u8], rc: isize, len: usize, may_wait: bool) {
    report(name, verdict::sampled(rc, len, may_wait), rc);
}

/// Record length, `-1` when the driver has nothing, `-2` when the topology
/// granted no endpoint (the report can name the miss), otherwise `-outcome`.
fn read_sensor(sensor_type: u64, buf: &mut [u8]) -> isize {
    let Some(ep) = sys::dev::lookup(sys::dev::key::SENSOR, sensor_type as u32) else {
        return -2;
    };
    match sys::dev::sensor_read(ep, buf) {
        Ok(smp) => smp.len as isize,
        Err(sys::dev::outcome::NOT_READY) => verdict::NO_SAMPLE,
        Err(c) => -(c as isize),
    }
}

/// Floor under the kernel's max age (five periods of `SENSOR_*_HZ`,
/// via `max_age_ns`). A stream keeps the newest sample its task published,
/// so a read sees one taken before the call. A stalled producer leaves an old one.
const SAMPLE_FLOOR_NS: u64 = 500_000_000;

/// Length matches the type. The stamp shares the vDSO clock: inside the
/// age bound before the call, never after it, and not backwards across two
/// reads. Until the first wheel tick ODOM and ENCODER answer `NOT_READY`.
/// A battery reading exists only where a converter is fitted (QEMU
/// has none): a measured 2-byte sample, or `NOT_READY`. A simulated sample
/// sets the synthetic flag.
///
/// The summary line is printed only when every check held; the gate row
/// greps it on both ISAs. Canary: the `sensor-ts-freeze` kernel feature (the
/// IMU driver reports its first stamp forever) fails `IMU acquired within its
/// bound before the call`.
fn stamped_reads() {
    use azos_abi::sensor_sample::max_age_ns;
    // (type, payload bytes, the stream's rate in Hz)
    const TYPES: [(u64, usize, u32, &[u8]); 4] = [
        (sys::SENSOR_INSTANCE_IMU, 24, azos_limits::SENSOR_IMU_HZ as u32, b"IMU"),
        (sys::SENSOR_INSTANCE_ODOM, 16, azos_limits::SENSOR_ODOM_HZ as u32, b"ODOM"),
        (sys::SENSOR_INSTANCE_ENCODER, 16, azos_limits::SENSOR_ODOM_HZ as u32, b"ENCODER"),
        (sys::SENSOR_INSTANCE_RANGE, 4, azos_limits::SENSOR_SLOW_HZ as u32, b"RANGE"),
    ];
    let before = FAILURES.load(Ordering::Relaxed);
    for &(ty, plen, rate, name) in TYPES.iter() {
        let max_age = max_age_ns(rate, SAMPLE_FLOOR_NS);
        let Some(cap) = sys::dev::lookup(sys::dev::key::SENSOR, ty as u32) else {
            report(b"sensor_read_ts: sensor endpoint lookup", false, -2);
            continue;
        };
        let mut prev = 0u64;
        for round in 0..2 {
            let mut buf = [0u8; 64];
            let t0 = sys::vdso_now_ns();
            let r = sys::dev::sensor_read(cap, &mut buf);
            let t1 = sys::vdso_now_ns();
            if prev == 0 && matches!(ty, sys::SENSOR_INSTANCE_ODOM | sys::SENSOR_INSTANCE_ENCODER)
                && matches!(r, Err(sys::dev::outcome::NOT_READY))
            {
                if round == 0 {
                    Line::new().s(b"[CAPTEST] sensorts: ").s(name).s(b" not ready").flush();
                }
                continue;
            }
            let n = match r { Ok(smp) => smp.len as isize, Err(c) => -(c as isize) };
            let ok_len = n == plen as isize;
            let ok_hdr = r.is_ok();
            let acq = r.map(|smp| smp.acq_ns).unwrap_or(0);
            let ok_time = acq != 0 && acq <= t1 && t0.saturating_sub(acq) < max_age;
            let ok_mono = acq >= prev;
            prev = acq;
            if round == 0 {
                Line::new()
                    .s(b"[CAPTEST] sensorts: ").s(name)
                    .s(b" acq_ns=").i(acq as isize)
                    .s(b" read in [").i(t0 as isize)
                    .s(b", ").i(t1 as isize).s(b"]")
                    .flush();
            }
            if !(ok_len && ok_hdr) {
                stamped_fail(name, b"length/header", n);
            }
            if !ok_time {
                stamped_fail(name, b"acquired within its bound before the call", acq as isize);
            }
            if !ok_mono {
                stamped_fail(name, b"stamp went backwards", acq as isize);
            }
        }
    }
    // No converter, no battery. A measured sample or NOT_READY passes.
    // An invented voltage with the synthetic flag fails.
    let mut batt = [0u8; 64];
    let battery = sys::dev::lookup(sys::dev::key::SENSOR, sys::SENSOR_INSTANCE_BATTERY as u32).map(|e| sys::dev::sensor_read(e, &mut batt));
    let synthetic = azos_abi::sensor_sample::SENSOR_SAMPLE_FLAG_SYNTHETIC;
    report(b"sensor read(BATTERY) is a measured 2-byte sample or NOT_READY",
           matches!(battery, Some(Ok(smp)) if smp.len == 2 && smp.flags & synthetic == 0)
               || matches!(battery, Some(Err(sys::dev::outcome::NOT_READY))), 0);
    // Short buffer: the reply still carries the full record and its length.
    // The client copies what fits, so the truncation is visible.
    let imu = sys::dev::lookup(sys::dev::key::SENSOR, sys::SENSOR_INSTANCE_IMU as u32);
    let mut short = [0u8; 23];
    report(b"sensor read(IMU, 23-byte buffer) reports the 24-byte record",
           matches!(imu.map(|e| sys::dev::sensor_read(e, &mut short)), Some(Ok(smp)) if smp.len == 24), 0);
    if let Some(imu) = imu {
        let (mut index, mut bytes) = (0, 0);
        let end = loop {
            match sys::dev::sensor_describe(imu, index) {
                Ok(value) => (index, bytes) = (index + 1, bytes + value.width as isize),
                Err(code) => break code,
            }
        };
        // covers: Sensor.describe good
        report(b"sensor describe(IMU) tells every byte of its record", bytes == 24, bytes);
        // covers: Sensor.describe refused
        report(b"sensor describe(IMU) past its last value is refused", end == sys::dev::outcome::UNSUPPORTED, end as isize);
    }
    if FAILURES.load(Ordering::Relaxed) == before {
        sys::println(b"[CAPTEST] sensorts: IMU and RANGE stamped, ODOM and ENCODER stamped or not ready, samples within bound and monotonic");
    }
}

/// The kernel's energy policy through an endpoint that may only read: the right refuses every setter, whatever it asks for.
/// Canary: the runtime canary `host-right-unread`.
fn energy_setters() {
    let ep = sys::dev::lookup(sys::dev::key::ENERGY_POLICY, 0);
    report(b"lookup(energypolicy) [granted, read only]", ep.is_some(), 0);
    let Some(ep) = ep else { return };
    let mut p = EnergyPolicyClient::new(Ep(ep));
    expect_errno(b"energy set_headroom(25) [read-only endpoint]", oc(p.set_headroom(25)), O_DENIED);
    expect_errno(b"energy set_rate_limit(4000) [read-only endpoint]", oc(p.set_rate_limit(4000)), O_DENIED);
    expect_errno(b"energy set_idle_depth(255) [read-only endpoint]", oc(p.set_idle_depth(255)), O_DENIED);
    expect_errno(b"energy set_power_cap(0, 0) [read-only endpoint]", oc(p.set_power_cap(0, 0)), O_DENIED);
    expect_errno(b"energy set_parked(0, 0) [read-only endpoint]", oc(p.set_parked(0, 0)), O_DENIED);
    expect_errno(b"energy set_qos_domains(0, 0, 1) [read-only endpoint]", oc(p.set_qos_domains(0, 0, 1)), O_DENIED);
    expect_errno(b"energy report_battery(100, 0) [read-only endpoint]", oc(p.report_battery(100, 0)), O_DENIED);
    // A value nobody keeps: refused as an argument, or for all of them in a kernel without ENERGY.
    let refused = |rc: isize| [sys::dev::outcome::BAD_ARGUMENT, sys::dev::outcome::UNSUPPORTED].iter().any(|&o| rc == -(o as isize));
    let (state, stats) = (oc(p.state(u32::MAX)), oc(p.stats(u32::MAX)));
    // covers: EnergyPolicy.state refused
    report(b"energy state(MAX) is refused", refused(state), state);
    // covers: EnergyPolicy.stats refused
    report(b"energy stats(MAX) is refused", refused(stats), stats);
}

/// A camera frame arrives on the `frame` endpoint, into a buffer this task
/// made. The first call registers a reader and capture starts, so a frame
/// shows up within a few periods (`COMPANION_CAMERA_PERIOD_MS`, polled for
/// 5 s). JPEG from SOI to EOI, stamped before the call on the vDSO clock,
/// and the next frame is a later one. A buffer smaller than the pool's is
/// refused and takes no frame. No camera built means no endpoint and no
/// output.
///
/// The summary line is printed only when every check held; the gate row greps
/// it. Canary: the runtime canary `frame-blank` (the capture task commits zeros).
fn frame_reads() {
    let Some(ep) = sys::dev::lookup(sys::dev::key::FRAME, 0) else { return };
    let before = FAILURES.load(Ordering::Relaxed);
    let bytes = sys::dev::frame_buffer_bytes(ep).unwrap_or(0) as usize;
    let (Some(mut buf), Some(mut small)) = (sys::dev::frame_buffer(bytes).ok(), sys::dev::frame_buffer(1).ok()) else {
        report(b"frame: buffers", false, -1);
        return;
    };
    report(b"frame_next(a buffer below the pool's) is refused",
           bytes > sys::page_size() && sys::dev::frame_next(ep, &mut small) == Err(sys::dev::outcome::BAD_ARGUMENT), 0);
    let mut first = None;
    for _ in 0..50 {
        match sys::dev::frame_next(ep, &mut buf) {
            Ok(m) => {
                first = Some(m);
                break;
            }
            Err(sys::dev::outcome::NOT_READY) => sys::sleep(100),
            Err(c) => {
                report(b"frame_next", false, -(c as isize));
                return;
            }
        }
    }
    let Some(m) = first else {
        report(b"frame_next: a frame within 5 s", false, -1);
        return;
    };
    let t1 = sys::vdso_now_ns();
    let jpeg = buf.bytes(m.len as usize);
    report(b"frame is a JPEG (SOI ... EOI) of the format the reply says",
           m.format == sys::dev::frame::format::JPEG && jpeg.len() > 4 && jpeg[..2] == [0xFF, 0xD8] && jpeg[jpeg.len() - 2..] == [0xFF, 0xD9], m.len as isize);
    report(b"frame acquired before the call on the vDSO clock", m.acq_ns != 0 && m.acq_ns <= t1 && t1 - m.acq_ns < 5_000_000_000, m.acq_ns as isize);
    let mut next = None;
    for _ in 0..50 {
        match sys::dev::frame_next(ep, &mut buf) {
            Ok(n) => {
                next = Some(n);
                break;
            }
            Err(sys::dev::outcome::NOT_READY) => sys::sleep(100),
            Err(_) => break,
        }
    }
    report(b"the next frame is a later one", matches!(next, Some(n) if n.seq > m.seq && n.acq_ns >= m.acq_ns), next.map_or(-1, |n| n.seq as isize));
    report(b"frame_close", sys::dev::frame_close(ep) == Ok(()), 0);
    if FAILURES.load(Ordering::Relaxed) == before {
        sys::println(b"[CAPTEST] frame: a camera frame reached ring 3 in a buffer of its own, a JPEG acquired before the call, the next one later");
    }
}

fn stamped_fail(name: &[u8], what: &[u8], rc: isize) {
    Line::new()
        .s(b"[CAPTEST]  FAIL  sensor_read_ts(").s(name)
        .s(b"): ").s(what).s(b" rc=").i(rc)
        .flush();
    FAILURES.fetch_add(1, Ordering::Relaxed);
}

struct BlockRing {
    ring: sys::ring::Ring<'static>,
    /// `user_data` of the last entry pushed.
    tag: u64,
    /// The last entry has not completed: the data window is still its own.
    owed: bool,
}

const BLOCK_WAIT_MS: u64 = 2_000;
/// Nothing completed within [`BLOCK_WAIT_MS`].
const NOT_COMPLETED: isize = -3;

impl BlockRing {
    fn open() -> Option<BlockRing> {
        sys::ring::setup().ok().map(|ring| BlockRing { ring, tag: 0, owed: false })
    }

    /// One entry: `len` bytes (whole sectors) of the partition `badge` names,
    /// at the partition-relative `sector`. `0` when every byte moved.
    /// Otherwise the completion's errno, a negative submit, `-3` when nothing
    /// completed within [`BLOCK_WAIT_MS`] (and for every later entry of this ring), or `-4` for another entry's completion.
    ///
    /// Match the completion by tag. Under `IORING_ASYNC` an admitted block
    /// entry parks: submit returns 0 and the worker posts later, while a
    /// refusal completes inside submit. Treating the submit count as the
    /// result marked an entry passed before it ran, and the next pop read
    /// the previous completion.
    fn io(&mut self, write: bool, badge: u32, sector: u32, buf: &mut [u8]) -> isize {
        let len = buf.len();
        if self.owed {
            return NOT_COMPLETED;
        }
        if len > self.ring.data_len() || (write && !self.ring.fill(0, buf)) {
            return -1;
        }
        self.tag += 1;
        let tag = self.tag;
        if !self.ring.block(write, badge, 0, len as u32, u64::from(sector), tag) {
            return -1;
        }
        self.owed = true;
        if let Err(e) = sys::ring::enter(&self.ring) {
            return -(e.code() as isize);
        }
        let mut waited = 0;
        let result = loop {
            match self.ring.pop() {
                Some(c) if c.tag() == tag => {
                    self.owed = false;
                    break match c.result() {
                        Ok(n) => n as isize,
                        Err(e) => -(e.code() as isize),
                    }
                }
                // One entry is in flight. Anything else is a stray.
                Some(_) => return -4,
                None if waited >= BLOCK_WAIT_MS => return NOT_COMPLETED,
                None => {
                    sys::sleep(1);
                    waited += 1;
                }
            }
        };
        if result != len as isize {
            return result;
        }
        if !write && !self.ring.copy_out(0, buf) {
            return -1;
        }
        0
    }

    fn close(self) {
        drop(self);
    }
}

/// A missing endpoint is [`O_NO_SERVER`].
fn speed_zero(ep: Option<azos_abi::cap::HandleWord>) -> isize {
    match ep {
        Some(ep) => oc(MotorClient::new(Regs(ep)).speed(0)),
        None => O_NO_SERVER,
    }
}

/// What an installer does: have the used disk erased, ask for it blank, wait for the person at the machine each time (the gate types the code), write it,
/// and have its partitions named. Nothing of it is reached before the answer or after the end.
fn install_on_a_blank_disk(ep: azos_abi::cap::HandleWord) {
    use azos_devif::block::{ASKED_ERASED, ASKED_OPEN, ASKED_WAITING, BLANK_ID_SERIAL, INSTALL_TARGET};
    let Some(mut br) = BlockRing::open() else {
        report(b"block: create the io_ring", false, -1);
        sys::exit(1);
    };
    let ask = || BlockClient::new(Ep(ep));
    // covers: Block.sectors refused
    report(b"sectors refuses an unopened install disk",
           sys::dev::value(BlockClient::new(Ep(ep)).sectors()) == Err(sys::dev::outcome::NOT_READY), 0);
    // Until somebody answered, or the kernel took the question off the screen.
    let answer = || {
        let mut state = ASKED_WAITING;
        while state == ASKED_WAITING {
            sys::sleep(200);
            state = sys::dev::value(ask().asked()).unwrap_or(0);
        }
        state
    };
    let disk = sys::dev::value(ask().used(0)).unwrap_or_default();
    report(b"used(0) is the disk with the row's serial number",
           disk.id_kind == BLANK_ID_SERIAL && &disk.id[..disk.id_len as usize] == b"AZINST0001", disk.id_len as isize);
    let nothing = Err(sys::dev::outcome::NO_RESOURCE);
    report(b"the boot disk is not listed", sys::dev::value(ask().used(1)).map(|_| ()) == nothing && sys::dev::value(ask().blank(0)).map(|_| ()) == nothing, 0);
    report(b"ask(a used disk) is refused", sys::dev::value(ask().ask(disk.name)) == Err(sys::dev::outcome::REFUSED), 0);
    report(b"erase(the disk)", sys::dev::value(ask().erase(disk.name)).is_ok(), 0);
    let state = answer();
    report(b"the person said it may be erased", state == ASKED_ERASED, state as isize);
    let mut table = [0u8; 3 * 512];
    expect_errno(b"block write(blank disk) before anybody is asked", br.io(true, INSTALL_TARGET, 0, &mut table[..512]), E_CAPPERMS);
    report(b"ask(the disk)", sys::dev::value(ask().ask(disk.name)).is_ok(), 0);
    report(b"asked() waits for the person", sys::dev::value(ask().asked()) == Ok(ASKED_WAITING), 0);
    expect_errno(b"block write(blank disk) before the answer", br.io(true, INSTALL_TARGET, 0, &mut table[..512]), E_CAPPERMS);
    let state = answer();
    report(b"the person said yes", state == ASKED_OPEN, state as isize);
    let n = sys::dev::value(ask().sectors()).unwrap_or(0);
    report(b"sectors(blank disk) is all of it", n == disk.sectors, n as isize);
    report(b"installed() with no table keeps the disk open", sys::dev::value(ask().installed()) == Err(sys::dev::outcome::NO_RESOURCE), 0);
    one_partition(&mut table, n);
    let whole = br.io(true, INSTALL_TARGET, 0, &mut table);
    report(b"block write(blank disk, its partition table)", whole == 0, whole);
    report(b"installed() names its partition", sys::dev::value(ask().installed()) == Ok(1), 0);
    expect_errno(b"block write(blank disk) after the end", br.io(true, INSTALL_TARGET, 0, &mut table[..512]), E_CAPPERMS);
    br.close();
    sys::println(b"[CAPTEST] installer checks done");
}

/// The first three sectors of a GPT disk of `sectors` with one partition, from sector 2048 to 4095.
fn one_partition(t: &mut [u8; 3 * 512], sectors: u64) {
    fn crc32(data: &[u8]) -> u32 {
        !data.iter().fold(!0u32, |crc, &b| (0..8).fold(crc ^ b as u32, |c, _| c >> 1 ^ (0xEDB8_8320 & (c & 1).wrapping_neg())))
    }
    t.fill(0);
    let mut put = |at: usize, bytes: &[u8]| t[at..at + bytes.len()].copy_from_slice(bytes);
    put(446 + 4, &[0xEE]);
    put(510, &[0x55, 0xAA]);
    put(1024, &[0x11; 16]);
    put(1024 + 16, &[0xE5; 16]);
    put(1024 + 32, &2048u64.to_le_bytes());
    put(1024 + 40, &4095u64.to_le_bytes());
    put(512, b"EFI PART");
    put(512 + 12, &92u32.to_le_bytes());
    for (at, v) in [(24, 1), (32, sectors - 1), (40, 34), (48, sectors - 34), (72, 2)] {
        put(512 + at, &v.to_le_bytes());
    }
    put(512 + 80, &1u32.to_le_bytes());
    put(512 + 84, &128u32.to_le_bytes());
    let entries = crc32(&t[1024..1024 + 128]);
    t[512 + 88..512 + 92].copy_from_slice(&entries.to_le_bytes());
    let head = crc32(&t[512..512 + 92]);
    t[512 + 16..512 + 20].copy_from_slice(&head.to_le_bytes());
}

/// The badge of `block.gpt.<guid>`.
const fn block_badge(guid: &[u8]) -> u32 {
    match azos_devif::block::guid_from_text(guid) {
        Some(guid) => azos_devif::block::badge_of_guid(&guid),
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    sys::println(b"[CAPTEST] Starting...");

    // Runs only under `disk-part-row`, on the gate's partitioned image: this
    // row is granted read/write on its raw partition, 64 sectors after the
    // FAT32 one, by the GUIDs `make_parted_disk.py --id disk-part` gives them.
    // Anywhere else the lookup misses and no block entry is issued. A miss is
    // not a recorded denial. This block is first because the refusal is the
    // denial record `disk-part-row` reads back, and those records are bounded
    // per task.
    //
    // Sectors are relative to the partition: 0 is the first, 63 the last.
    // After boot the gate finds the two patterns at the partition's absolute
    // start and at start + 63. That shows the kernel added the start,
    // rather than writing LBA 0 and LBA 63.
    //
    // The FAT32 volume is read-only. One endpoint per partition, and the
    // badge, a digest of the GUID, is what an entry names it by.
    const RAW: u32 = block_badge(b"ffb505c5-ca1f-5662-a0fa-fbcc58c6ba3b");
    const FAT: u32 = block_badge(b"6abc99bf-8a62-5a9b-a710-e54f0d0aa79f");
    if let Some(raw) = sys::dev::lookup(sys::dev::key::BLOCK, RAW) {
        const RAW_SECTORS: u64 = 64;
        let Some(mut br) = BlockRing::open() else {
            report(b"block: create the io_ring", false, -1);
            sys::exit(1);
        };
        let mut first = [0xA5u8; 512];
        first[..14].copy_from_slice(b"AZOS-P3-REL000");
        let mut last = [0x5Au8; 512];
        last[..14].copy_from_slice(b"AZOS-P3-REL063");
        expect_errno(b"block write(rel 0) [inside the raw partition]", br.io(true, RAW, 0, &mut first), 0);
        expect_errno(b"block write(rel 63) [its last sector]",
                     br.io(true, RAW, RAW_SECTORS as u32 - 1, &mut last), 0);
        let mut back = [0u8; 512];
        let rc = br.io(false, RAW, 0, &mut back);
        report(b"block read(rel 0) returns what was written", rc == 0 && back == first, rc);
        let mut two = [0u8; 1024];
        expect_errno(b"block read(rel 63, 2 sectors) [crosses the end]",
                     br.io(false, RAW, RAW_SECTORS as u32 - 1, &mut two), E_CAPPERMS);
        // The gate matches the kernel log for a refused write of sector 64+1.
        expect_errno(b"block write(rel 64) [one past the end]",
                     br.io(true, RAW, RAW_SECTORS as u32, &mut first), E_CAPPERMS);
        sys::println(b"[CAPTEST] partition checks done");

        let fat = sys::dev::lookup(sys::dev::key::BLOCK, FAT);
        report(b"lookup(the FAT32 partition) [granted READ]", fat.is_some(), 0);
        if let Some(fat) = fat {
            let rc = br.io(false, FAT, 0, &mut back);
            report(b"block read(FAT32, rel 0) is its boot sector",
                   rc == 0 && back[510] == 0x55 && back[511] == 0xAA && &back[82..87] == b"FAT32",
                   rc);
            expect_errno(b"block write(FAT32) [READ-only endpoint] -> refused",
                         br.io(true, FAT, 0, &mut first), E_CAPPERMS);
            expect_errno(b"block read(a partition by its number) [no such endpoint held] -> refused",
                         br.io(false, 3, 0, &mut back), E_CAPPERMS);
            let sectors = |ep: azos_abi::cap::HandleWord| sys::dev::value(BlockClient::new(Ep(ep)).sectors());
            report(b"sectors(raw partition) is its 64 sectors", sectors(raw) == Ok(RAW_SECTORS), 0);
            let n0 = sectors(fat).unwrap_or(0) as isize;
            report(b"sectors(FAT32) is the partition, not the medium",
                   n0 > 0 && n0 != RAW_SECTORS as isize && n0 < 1 << 20, n0);
        }
        br.close();
        sys::println(b"[CAPTEST] block endpoint checks done");
    }

    // Runs only under `disk-data-row`: a second disk, whose partition this row is granted by its GUID. The badge comes from
    // the GUID, so no number of a disk or a partition is in this program. The last sector is written: free space of its FAT32 volume.
    const DATA_BADGE: u32 = block_badge(b"40976651-e7d1-5ab9-9827-7e3553ae6679");
    if let Some(data) = sys::dev::lookup(sys::dev::key::BLOCK, DATA_BADGE) {
        let Some(mut br) = BlockRing::open() else {
            report(b"block: create the io_ring", false, -1);
            sys::exit(1);
        };
        let n = sys::dev::value(BlockClient::new(Ep(data)).sectors()).unwrap_or(0) as u32;
        report(b"sectors(data disk's partition)", n > 1 << 14, n as isize);
        // What an installer asks is asked of its own endpoint, never of a partition's.
        let ask = || BlockClient::new(Ep(data));
        let none = Err(sys::dev::outcome::UNSUPPORTED);
        report(b"used() of a partition is refused", sys::dev::value(ask().used(0)).map(|_| ()) == none, 0);
        report(b"blank() of a partition is refused", sys::dev::value(ask().blank(0)).map(|_| ()) == none, 0);
        report(b"asked() of a partition is refused", sys::dev::value(ask().asked()).map(|_| ()) == none, 0);
        report(b"installed() of a partition is refused", sys::dev::value(ask().installed()).map(|_| ()) == none, 0);
        report(b"ask() of a partition is refused", sys::dev::value(ask().ask(0)).map(|_| ()) == none, 0);
        report(b"erase() of a partition is refused", sys::dev::value(ask().erase(0)).map(|_| ()) == none, 0);
        let mut sector = [0u8; 512];
        let rc = br.io(false, DATA_BADGE, 0, &mut sector);
        report(b"block read(data disk, rel 0) is its FAT32 boot sector", rc == 0 && &sector[82..87] == b"FAT32", rc);
        let mut mark = [0xC7u8; 512];
        mark[..14].copy_from_slice(b"AZOS-DATA-DISK");
        expect_errno(b"block write(data disk, its last sector)", br.io(true, DATA_BADGE, n - 1, &mut mark), 0);
        let rc = br.io(false, DATA_BADGE, n - 1, &mut sector);
        report(b"block read(data disk) returns what was written", rc == 0 && sector == mark, rc);
        expect_errno(b"block write(data disk) [one past the end]", br.io(true, DATA_BADGE, n, &mut mark), E_CAPPERMS);
        br.close();
        sys::println(b"[CAPTEST] data disk checks done");
    }

    // Runs only under `disk-install-row`: this row may ask a person for a blank disk.
    if let Some(ep) = sys::dev::lookup(sys::dev::key::BLOCK, azos_devif::block::INSTALL_TARGET) {
        install_on_a_blank_disk(ep);
    }

    let mut imu = [0u8; 24];
    expect_sample(b"sensor read(IMU)", read_sensor(sys::SENSOR_INSTANCE_IMU, &mut imu), 24, false);
    let mut odom = [0u8; 16];
    expect_sample(b"sensor read(ODOM)", read_sensor(sys::SENSOR_INSTANCE_ODOM, &mut odom), 16, true);
    let mut enc = [0u8; 16];
    expect_sample(b"sensor read(ENCODER)", read_sensor(sys::SENSOR_INSTANCE_ENCODER, &mut enc), 16, true);
    let mut range = [0u8; 4];
    expect_sample(b"sensor read(RANGE)", read_sensor(sys::SENSOR_INSTANCE_RANGE, &mut range), 4, false);
    let mut batt = [0u8; 2];
    expect_sample(b"sensor read(BATTERY)", read_sensor(sys::SENSOR_INSTANCE_BATTERY, &mut batt), 2, true);

    energy_setters();

    stamped_reads();

    frame_reads();

    // Speed 0. The check is the capability. A non-zero speed would move a
    // robot if this image were booted on hardware.
    let motor0 = sys::dev::lookup(sys::dev::key::MOTOR, 0);
    let motor1 = sys::dev::lookup(sys::dev::key::MOTOR, 1);
    expect_served(b"motor speed(L,0)", speed_zero(motor0));
    expect_served(b"motor speed(R,0)", speed_zero(motor1));

    // An ungranted wheel has no handle (checked below). What ring 3 can
    // still send is a handle it made up.
    expect_errno(b"motor speed(0) through handle 0 [forged cap]",
                 oc(MotorClient::new(Regs(0)).speed(0)), O_NO_SERVER);

    // Two properties. The second has no other coverage on a booted machine.
    //
    // A lookup for a capability this task does not hold must come back empty.
    // A hit would mint authority the boot never granted.
    //
    // `gpio.0` is granted so the drivetrain guard below can be observed.
    // The pin checked here is in range and belongs to nobody. If that pin
    // is later granted, the check passes for the wrong reason.
    report(b"lookup(gpio.63) [ungranted pin]",
           sys::dev::lookup(sys::dev::key::GPIO, 63).is_none(), 0);
    report(b"lookup(pwm.7) [ungranted channel]",
           sys::dev::lookup(sys::dev::key::PWM, 7).is_none(), 0);
    report(b"lookup(motor.9) [no such wheel]",
           sys::dev::lookup(sys::dev::key::MOTOR, 9).is_none(), 0);

    // A WRITE on an endpoint that holds only `READ` is refused, and that
    // refusal reaches the flight
    // recorder as `SAFETY_CAP_DENIED_TYPED` (under the endpoint kind: the
    // kernel's `cap-deny-smoke` reads it back off the disk). The IMU i2c
    // endpoint is READ-only on purpose: a write could sleep the sensor that
    // feeds the L0 reflexes. A real capability, the wrong op class.
    if let Some(imu) = sys::dev::lookup(sys::dev::key::I2C, sys::dev::i2c::badge(0, 0x68)) {
        let mut i2c = I2cClient::new(Ep(imu));
        expect_errno(b"i2c write(IMU PWR_MGMT_1) [read-only endpoint]",
                     oc(i2c.write(Bytes::from_slice(&[0x6B, 0x40]))), O_DENIED);
    } else {
        report(b"lookup(i2c.0.0x68) [granted READ]", false, 0);
    }
    // A handle that names nothing never reaches an interface. Handle 0 is
    // `Cap::NULL`, which is what an uninitialised variable sends.
    {
        let forged = GpioClient::new(Regs(0));
        expect_errno(b"gpio read through handle 0 [forged cap]", val(forged.read()), O_NO_SERVER);
    }

    // Positive control, on a capability the topology does grant. Without it
    // a lookup that always fails would satisfy every check above.
    report(b"lookup(motor.0) [granted]", motor0.is_some(), 0);

    // `HELLO.TXT` is on every image the gate builds. The bytes read back
    // are content only the real filesystem has.
    {
        const HELLO: &[u8] = b"Hello from AzOS FAT32!\n";
        const E_CAPPERMS: isize = -(sys::Status::CapPerms as isize);
        const E_INVAL: isize = -(sys::Status::Invalid as isize);

        let f = open_root(sys::cstr!(b"/fat/HELLO.TXT"), sys::OpenFlags::READ);
        report(b"file_open_typed(HELLO.TXT, O_RDONLY)", f >= 0, f);
        if f >= 0 {
            let c = f as azos_abi::cap::HandleWord;
            let mut buf = [0u8; 64];
            let n = read_at_word(c, 0, &mut buf);
            report(b"file_read_typed returns the file's own bytes",
                   n == HELLO.len() as isize && &buf[..HELLO.len()] == HELLO, n);
            expect_errno(b"file_write_typed on a READ-only cap",
                         write_at_word(c, 0, b"x"), E_CAPPERMS);

            expect_errno(b"close_typed(file cap)", sys::call_error::word_of(sys::caps::close(c)), 0);
            expect_errno(b"file_read_typed after close_typed [stale]",
                         read_at_word(c, 0, &mut buf), E_CAPSTALE);
            expect_errno(b"close_typed twice [stale]", sys::call_error::word_of(sys::caps::close(c)), E_CAPSTALE);
        }
        expect_errno(b"file_open_typed with neither READ nor WRITE",
                     open_root(sys::cstr!(b"/fat/HELLO.TXT"), sys::OpenFlags::CREATE), E_INVAL);
        let mut scratch = [0u8; 4];
        // Handle 0 names no kind. `SYS_INVOKE` refuses it as a malformed call
        // (`Invalid`, same as `send_typed(0)` in abitest), not as a stale slot.
        expect_errno(b"file_read_typed(0) [forged cap]",
                     sys::invoke_writes::<{ sys::invoke_abi::NODE_READ }>(0, &mut scratch, 0, 0).0, E_INVAL);
    }

    // `/fat` is shared with other gate rows, so the checks here do not
    // mutate it. Mutating FAT32 paths live in `tests/host/fs-tests` on an
    // in-memory volume. mkdir and rmdir that must succeed use tmpfs `/tmp`.
    'names: {
        const E_NOTEMPTY: isize = -(sys::Status::NotEmpty as isize);
        const E_INVAL: isize = -(sys::Status::Invalid as isize);
        // Names sit under the task's root `Cap<Dir>`, which is read-only.
        // Write authority is the row's tree on `/fat` and its scratch.
        let Ok(root) = sys::fs::root() else {
            report(b"fs::root() [granted]", false, 0);
            break 'names;
        };
        let rc = |r: Result<(), sys::call_error::FsError>| match r { Ok(()) => 0, Err(e) => e.word() };
        let mut st = [0u8; 48];
        let r = rc(sys::fs::statfs_at(root, sys::cstr!(b"fat"), &mut st));
        report(b"statfs(/fat) -> 0", r == 0, r);
        let u32_at = |o: usize| u32::from_le_bytes([st[o], st[o + 1], st[o + 2], st[o + 3]]);
        let u64_at = |o: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&st[o..o + 8]);
            u64::from_le_bytes(b)
        };
        report(b"statfs(/fat) is FAT32 (type 1)", u32_at(0) == 1, u32_at(0) as isize);
        report(b"statfs(/fat) has blocks, free <= total",
               u64_at(8) > 0 && u64_at(16) <= u64_at(8), u64_at(16) as isize);
        let mut short = [0u8; 47];
        expect_errno(b"statfs(short buffer) -> -EINVAL", rc(sys::fs::statfs_at(root, sys::cstr!(b"fat"), &mut short)), E_INVAL);

        let f = open_root(sys::cstr!(b"/fat/HELLO.TXT"), sys::OpenFlags::READ);
        if f >= 0 {
            expect_errno(b"fsync_typed(READ-only file cap) -> 0", fsync_word(f as azos_abi::cap::HandleWord), 0);
            let _ = sys::caps::close(f as azos_abi::cap::HandleWord);
        } else {
            report(b"file_open_typed(HELLO.TXT) for fsync", false, f);
        }
        expect_errno(b"fsync_typed(0) [forged cap]", sys::invoke_values::<{ sys::invoke_abi::NODE_FSYNC }>(0, [0; 4]).0, -(sys::Status::Invalid as isize));

        // The calls below need a WRITE tree over the path. QEMU grants
        // autorun `/fat` and its scratch on tmpfs. Anything else is
        // `Denied` before the filesystem is asked, so the refusal is not
        // about whether the name exists.
        const E_ACCES: isize = -(sys::Status::Denied as isize);
        expect_errno(b"truncate(/fat/NOSUCH.TXT) -> -ENOENT [tree /fat]",
                     rc(sys::fs::truncate_at(root, sys::cstr!(b"fat/NOSUCH.TXT"), 0)), E_NOENT);
        // FAT32 answers this itself: the target is not an 8.3 name.
        // A missing source is `NotFound`, checked below.
        expect_errno(b"rename(/fat/NOSUCH.TXT -> /fat/not-an-8.3-name) -> -EINVAL [tree /fat]",
                     rc(sys::fs::rename_at(root, sys::cstr!(b"fat/NOSUCH.TXT"), sys::cstr!(b"fat/not-an-8.3-name"))), E_INVAL);
        expect_errno(b"rename(/fat/HELLO.TXT -> /nomount/X) -> -EACCES [no tree on /nomount]",
                     rc(sys::fs::rename_at(root, sys::cstr!(b"fat/HELLO.TXT"), sys::cstr!(b"nomount/X"))), E_ACCES);
        expect_errno(b"rmdir(/tmp/captest.d/nosuchdir) -> -ENOENT",
                     rc(sys::fs::rmdir_at(root, sys::cstr!(b"tmp/captest.d/nosuchdir"))), E_NOENT);
        expect_errno(b"rmdir(/nosuch) -> -EACCES [no tree on /]", rc(sys::fs::rmdir_at(root, sys::cstr!(b"nosuch"))), E_ACCES);
        expect_errno(b"unlink(/nosuch/x) -> -EACCES [no tree on /nosuch]",
                     rc(sys::fs::unlink_at(root, sys::cstr!(b"nosuch/x"))), E_ACCES);
        expect_errno(b"mkdir(/captest.d) -> -EACCES [no tree on /]",
                     rc(sys::fs::mkdir_at(root, sys::cstr!(b"captest.d"))), E_ACCES);
        // `RESOLVE_BENEATH`: `..` stays under the directory. `tmp/../nosuch`
        // is `/nosuch`, and there is no tree there, so it is refused. A `..`
        // above the root, and an absolute name, are refused before any
        // filesystem is asked.
        expect_errno(b"rmdir_at(root, tmp/../nosuch) -> -EACCES [no tree on /nosuch]",
                     rc(sys::fs::rmdir_at(root, sys::cstr!(b"tmp/../nosuch"))), E_ACCES);
        expect_errno(b"mkdir_at(root, ../tmp/x) -> -EINVAL [.. above the directory]",
                     rc(sys::fs::mkdir_at(root, sys::cstr!(b"../tmp/x"))), E_INVAL);
        expect_errno(b"mkdir_at(root, tmp/../../tmp/x) -> -EINVAL [.. above the directory]",
                     rc(sys::fs::mkdir_at(root, sys::cstr!(b"tmp/../../tmp/x"))), E_INVAL);
        expect_errno(b"mkdir_at(root, /tmp/x) -> -EINVAL [an absolute name]",
                     rc(sys::fs::mkdir_at(root, sys::cstr!(b"/tmp/x"))), E_INVAL);
        // The sequence runs beneath `/tmp/captest.d`. A private scratch is that
        // directory, made before this image ran, and only names beneath it are
        // writable. A shared one is `/tmp`, where the directory is made here.
        let shared = azos_limits::SHARED_TMP;
        if shared {
            expect_errno(b"mkdir(/tmp/captest.d) [shared /tmp]", rc(sys::fs::mkdir_at(root, sys::cstr!(b"tmp/captest.d"))), 0);
        } else {
            expect_errno(b"mkdir(/tmp/captest.d) [no write on parent]", rc(sys::fs::mkdir_at(root, sys::cstr!(b"tmp/captest.d"))), E_ACCES);
        }
        expect_errno(b"mkdir(/tmp/captest.d/w)", rc(sys::fs::mkdir_at(root, sys::cstr!(b"tmp/captest.d/w"))), 0);
        expect_errno(b"mkdir(/tmp/captest.d/w/x)", rc(sys::fs::mkdir_at(root, sys::cstr!(b"tmp/captest.d/w/x"))), 0);
        expect_errno(b"rmdir(/tmp/captest.d/w) [not empty] -> -ENOTEMPTY",
                     rc(sys::fs::rmdir_at(root, sys::cstr!(b"tmp/captest.d/w"))), E_NOTEMPTY);
        expect_errno(b"rmdir(/tmp/captest.d/w/x) -> 0", rc(sys::fs::rmdir_at(root, sys::cstr!(b"tmp/captest.d/w/x"))), 0);
        expect_errno(b"rmdir(/tmp/captest.d/w) -> 0", rc(sys::fs::rmdir_at(root, sys::cstr!(b"tmp/captest.d/w"))), 0);
        expect_errno(b"rmdir(/tmp/captest.d/w) again -> -ENOENT",
                     rc(sys::fs::rmdir_at(root, sys::cstr!(b"tmp/captest.d/w"))), E_NOENT);
        if shared {
            expect_errno(b"rmdir(/tmp/captest.d) -> 0 [shared /tmp]", rc(sys::fs::rmdir_at(root, sys::cstr!(b"tmp/captest.d"))), 0);
        }

        // `mkdir` and `unlink` hit FAT32 under `/fat`, not only the ramfs,
        // and `rename` returns the real errno. Remove everything created
        // here. This image belongs to the row.
        const E_EXIST: isize = -(sys::Status::Exists as isize);
        const E_ISDIR: isize = -(sys::Status::IsDir as isize);
        expect_errno(b"mkdir(/fat/HERMD) -> 0 [FAT32]",
                     rc(sys::fs::mkdir_at(root, sys::cstr!(b"fat/HERMD"))), 0);
        expect_errno(b"mkdir(/fat/HERMD) again -> -EEXIST",
                     rc(sys::fs::mkdir_at(root, sys::cstr!(b"fat/HERMD"))), E_EXIST);
        expect_errno(b"unlink(/fat/HERMD) [a directory] -> -EISDIR",
                     rc(sys::fs::unlink_at(root, sys::cstr!(b"fat/HERMD"))), E_ISDIR);
        expect_errno(b"unlink(/fat/NOSUCH.TXT) -> -ENOENT [FAT32]",
                     rc(sys::fs::unlink_at(root, sys::cstr!(b"fat/NOSUCH.TXT"))), E_NOENT);
        expect_errno(b"rename(/fat/NOSUCH.TXT -> /fat/NEWNAME.TXT) -> -ENOENT [real errno]",
                     rc(sys::fs::rename_at(root, sys::cstr!(b"fat/NOSUCH.TXT"), sys::cstr!(b"fat/NEWNAME.TXT"))), E_NOENT);
        let hf = open_root(sys::cstr!(b"/fat/HERMF.TXT"), sys::OpenFlags::WRITE | sys::OpenFlags::CREATE);
        report(b"file_open_typed(/fat/HERMF.TXT, CREATE) [tree /fat]", hf >= 0, hf);
        if hf >= 0 {
            expect_errno(b"file_write_typed(HERMF.TXT, 1 byte)", write_at_word(hf as azos_abi::cap::HandleWord, 0, b"x"), 1);
            expect_errno(b"close_typed(HERMF.TXT)", sys::call_error::word_of(sys::caps::close(hf as azos_abi::cap::HandleWord)), 0);
            let taken = open_root(sys::cstr!(b"/fat/HERMF.TXT"), sys::OpenFlags::WRITE | sys::OpenFlags::CREATE | sys::OpenFlags::NEW);
            expect_errno(b"file_open_typed(HERMF.TXT, CREATE | NEW) of a taken name -> Exists", taken, E_EXIST);
        }
        expect_errno(b"unlink(/fat/HERMF.TXT) -> 0 [FAT32]",
                     rc(sys::fs::unlink_at(root, sys::cstr!(b"fat/HERMF.TXT"))), 0);
        expect_errno(b"unlink(/fat/HERMF.TXT) again -> -ENOENT",
                     rc(sys::fs::unlink_at(root, sys::cstr!(b"fat/HERMF.TXT"))), E_NOENT);
        // A handle taken read-only is judged by its own rights. The write tree of the row covers the same names and
        // does not widen it; asked for, the write comes from that tree.
        if azos_limits::FS_SUBDIR_CAPS {
            use azos_abi::cap::DirRights;
            let dir = |rights| sys::fs::subdir(root, sys::cstr!(b"fat/HERMD"), rights);
            match (dir(DirRights::VIEW), dir(DirRights::WORK)) {
                (Ok(ro), Ok(rw)) => {
                    expect_errno(b"mkdir(HERMD/A) through a read-only directory: refused",
                                 rc(sys::fs::mkdir_at(ro.as_ref(), sys::cstr!(b"A"))), E_ACCES);
                    expect_errno(b"create(HERMD/B.TXT) through a read-only directory: refused",
                                 rc(sys::fs::open_at(ro.as_ref(), sys::cstr!(b"B.TXT"), sys::OpenFlags::WRITE | sys::OpenFlags::CREATE).map(drop)), E_CAPPERMS);
                    expect_errno(b"mkdir(HERMD/A) through a read-write directory", rc(sys::fs::mkdir_at(rw.as_ref(), sys::cstr!(b"A"))), 0);
                    expect_errno(b"rmdir(HERMD/A) through a read-only directory: refused",
                                 rc(sys::fs::rmdir_at(ro.as_ref(), sys::cstr!(b"A"))), E_ACCES);
                    expect_errno(b"rmdir(HERMD/A) through a read-write directory", rc(sys::fs::rmdir_at(rw.as_ref(), sys::cstr!(b"A"))), 0);
                }
                (ro, rw) => report(b"subdir(/fat/HERMD) read-only and read-write", false, isize::from(ro.is_ok()) + 2 * isize::from(rw.is_ok())),
            }
        }
        expect_errno(b"rmdir(/fat/HERMD) -> 0 [FAT32]",
                     rc(sys::fs::rmdir_at(root, sys::cstr!(b"fat/HERMD"))), 0);
    }

    filemap::run();
    no_network::run();

    // Gpio, I2c and Pwm are hosted by the kernel. The task reaches one
    // through the endpoint its row grants; the badge is the resource. The
    // topology names one free resource per family, and two that a motor
    // owns, so the refusal can be seen.
    {
        const GPIO: u16 = sys::dev::key::GPIO;
        const PWM: u16 = sys::dev::key::PWM;
        const I2C: u16 = sys::dev::key::I2C;
        // `i2c.0.0x68` — the simulated MPU-6050.
        let imu_badge = sys::dev::i2c::badge(0, 0x68);

        let pwm_free   = sys::dev::lookup(PWM, 6);
        let pwm_motor  = sys::dev::lookup(PWM, 0);
        let gpio_free  = sys::dev::lookup(GPIO, 22);
        let gpio_motor = sys::dev::lookup(GPIO, 0);
        let i2c_imu    = sys::dev::lookup(I2C, imu_badge);
        report(b"lookup(pwm.6) [granted]",       pwm_free.is_some(),   0);
        report(b"lookup(pwm.0) [granted]",       pwm_motor.is_some(),  0);
        report(b"lookup(gpio.22) [granted]",     gpio_free.is_some(),  0);
        report(b"lookup(gpio.0) [granted]",      gpio_motor.is_some(), 0);
        report(b"lookup(i2c.0.0x68) [granted]",  i2c_imu.is_some(),    0);

        // Write, then read, through two ops. A handler that always returns 0
        // fails the read-back. Pin 22 belongs to nothing else on this machine.
        if let Some(ep) = gpio_free {
            let mut g = GpioClient::new(Regs(ep));
            expect_served(b"gpio set_dir(22, output)", oc(g.set_dir(sys::dev::gpio::DIR_OUTPUT)));
            expect_served(b"gpio write(22, 1)", oc(g.write(1)));
            expect_errno(b"gpio read(22) -> 1", val(g.read()), 1);
            expect_served(b"gpio write(22, 0)", oc(g.write(0)));
            expect_errno(b"gpio read(22) -> 0", val(g.read()), 0);
        }

        // WHO_AM_I on an MPU-6050 is register 0x75 and reads 0x68, its own
        // address. A stubbed handler cannot produce that. Unlike an rc of 0,
        // 0x68 is not a value that shows up by accident.
        if let Some(ep) = i2c_imu {
            let mut i2c = I2cClient::new(Ep(ep));
            expect_errno(b"i2c detect(0.0x68) [simulated IMU acks]", val(i2c.detect()), 1);
            let mut who = [0u8; 1];
            let got = match sys::dev::value(i2c.read(0x75, 1)) {
                Ok(b) => b.copy_to(&mut who) as isize,
                Err(c) => -(c as isize),
            };
            expect_errno(b"i2c read WHO_AM_I -> 1 byte", got, 1);
            report(b"WHO_AM_I reads 0x68 (only the real device says this)",
                   who[0] == 0x68, who[0] as isize);
            let row = sys::dev::value(i2c.row()).unwrap_or_default();
            report(b"i2c row(0.0x68) names the IMU and no shunt",
                   row.words() == [sys::dev::i2c::chip::MPU6050, 0, 0], row.chip as isize);
            // Longer than any inline read: registers 0 to 0x75 in one transaction, the last one the same WHO_AM_I. Sending a
            // byte is a write to this endpoint, even one that only sets the register.
            let mut regs = [0u8; 0x76];
            let rc = sys::dev::i2c_transfer(ep, &[], &mut regs).map_or_else(|e| -(e.0 as isize), |()| 0);
            expect_errno(b"i2c transfer of 118 bytes", rc, 0);
            report(b"its last byte is WHO_AM_I", regs[0x75] == 0x68, regs[0x75] as isize);
            let rc = sys::dev::i2c_transfer(ep, &[0x75], &mut regs[..1]).map_or_else(|e| -(e.0 as isize), |()| 0);
            // covers: I2c.transfer refused
            expect_errno(b"i2c transfer that sends [read-only endpoint]", rc, O_DENIED);
        }

        // Free PWM channel. The interface has no read-back, so the outcome
        // is all that can be checked. The refusal below is the other observable.
        if let Some(ep) = pwm_free {
            let mut p = PwmClient::new(Regs(ep));
            expect_served(b"pwm set_period(ch6)", oc(p.set_period(20_000_000)));
            expect_served(b"pwm enable(ch6)", oc(p.enable()));
            expect_served(b"pwm set_duty_pct(ch6, 40)", oc(p.set_duty_pct(40)));
            expect_served(b"pwm disable(ch6)", oc(p.disable()));
        }

        // These four hold a granted capability for a resource the drivetrain
        // owns. The kernel must refuse each one. PWM channel 0 is motor 0's
        // duty. GPIO 0 is an H-bridge direction pin. Reaching either below
        // `motor_set` skips the e-stop latch and the motor envelope. Duty
        // sets how fast the wheel turns. Direction sets which way.
        //
        // `REFUSED` means the task holds the capability and still may not.
        // `DENIED` is a capability that lacks the op class. Without the
        // grants above, deleting both guards would leave this file passing.
        if let Some(ep) = pwm_motor {
            let mut p = PwmClient::new(Regs(ep));
            expect_errno(b"pwm set_duty_pct(MOTOR ch0) refused", oc(p.set_duty_pct(50)), O_REFUSED);
            expect_errno(b"pwm enable(MOTOR ch0) refused", oc(p.enable()), O_REFUSED);
        }
        if let Some(ep) = gpio_motor {
            let mut g = GpioClient::new(Regs(ep));
            expect_errno(b"gpio write(MOTOR dir pin 0) refused", oc(g.write(1)), O_REFUSED);
            expect_errno(b"gpio set_dir(MOTOR dir pin 0) refused",
                         oc(g.set_dir(sys::dev::gpio::DIR_INPUT)), O_REFUSED);
        }
    }

    // Host tests hit the server, not this boundary. Autorun holds `motor.0`
    // and `motor.1` read-write, so the ops are reachable from a booted machine.
    //
    // Each op needs WRITE on both wheels: one call commands the drivetrain.
    // Autorun holds both, so ring 3 cannot reach a one-wheel-only state.
    // The host tests cover that.
    if let Some(ep) = motor0 {
        let mut m = MotorClient::new(Regs(ep));

        // A handle that names nothing never reaches the interface.
        // A handler that always returns 0 fails all six.
        let mut forged = MotorClient::new(Regs(0));
        expect_errno(b"motor pid_target through handle 0 [forged cap]",
                     oc(forged.pid_target(0, 0)), O_NO_SERVER);
        expect_errno(b"motor pid_tick through handle 0 [forged cap]",
                     oc(forged.pid_tick(0, 0, 0)), O_NO_SERVER);
        expect_errno(b"motor pid_enable through handle 0 [forged cap]",
                     oc(forged.pid_enable(true)), O_NO_SERVER);
        expect_errno(b"motor pid_enabled through handle 0 [forged cap]",
                     flag(forged.pid_enabled()), O_NO_SERVER);
        expect_errno(b"motor pid_gains through handle 0 [forged cap]",
                     oc(forged.pid_gains(1, 0, 0)), O_NO_SERVER);
        expect_errno(b"motor pid_reset through handle 0 [forged cap]",
                     oc(forged.pid_reset()), O_NO_SERVER);

        // Enable through one op, read back through another. A handler that
        // always returns success fails the read-back. This program is the
        // only writer of `PID_ENABLED`. `rt_motor_task` only reads it, so
        // the round trip is not a race.
        //
        // Target stays 0. PID is on from boot, so `rt_motor_task` is already
        // driving the wheels from its output. A non-zero target would spin
        // a machine that is only running a capability test.
        //
        // Boot state is not pinned. `motor_pid_init()` turns closed-loop on
        // today, but that is boot policy. Failing here over it would not be
        // a capability failure. Record the bool, round-trip from whatever
        // it is, and restore it at the end.
        let pid_boot = flag(m.pid_enabled());
        report(b"motor pid_enabled [boot state is a clean bool]",
               pid_boot == 0 || pid_boot == 1, pid_boot);
        Line::new().s(b"[CAPTEST] PID enabled at boot = ").i(pid_boot).flush();

        expect_served(b"motor pid_enable(false)", oc(m.pid_enable(false)));
        expect_errno(b"motor pid_enabled -> 0 after disable", flag(m.pid_enabled()), 0);
        expect_served(b"motor pid_enable(true)", oc(m.pid_enable(true)));
        expect_errno(b"motor pid_enabled -> 1 after enable", flag(m.pid_enabled()), 1);
        expect_served(b"motor pid_enable [restore boot state]", oc(m.pid_enable(pid_boot == 1)));

        // The gains call is a log probe. It looks like an assertion.
        // `motor_pid_set_gains` prints "Kp=4242 Ki=137 Kd=9" from inside the
        // call, values only this caller would pass, so a log shows the
        // arguments reached the driver. The enable/enabled round trip above
        // is what checks this family.
        expect_served(b"motor pid_gains(4242,137,9)", oc(m.pid_gains(4242, 137, 9)));
        // Gains are global to the PID. Put the boot defaults back so the
        // next thing in this boot does not inherit a test configuration.
        expect_served(b"motor pid_gains [restore 1,0,0]", oc(m.pid_gains(1, 0, 0)));

        // Target 0, not a live setpoint. PID runs from boot, so a non-zero
        // target would drive the wheels. The resulting PWM is not visible
        // from ring 3, so it would not strengthen the check.
        expect_served(b"motor pid_target(0,0)", oc(m.pid_target(0, 0)));
        // A target past the loop's `i16` is refused, not truncated.
        expect_errno(b"motor pid_target(70000,0) [past i16]",
                     oc(m.pid_target(70_000, 0)), -(sys::dev::outcome::BAD_ARGUMENT as isize));

        // The tick check is only that the call reaches the interface and
        // answers. While PID is disabled the result is (0, 0), a constant.
        // Once PID is enabled, `rt_motor_task` ticks the same controller and
        // the same `TICK_STATE` on its own cadence, so a PWM read from ring 3
        // races in both directions.
        //
        // Same reason the overflow guard stays out of this test.
        // `motor_pid_tick` saturates `elapsed * 1000` and the encoder deltas
        // on purpose. The driver treats that saturation as a security bound:
        // `now` and `ticks` come from ring 3, and this kernel is
        // `panic = "abort"`. Trying it here would write hostile values into
        // controller state that `rt_motor_task` shares. The host test covers
        // it (`tests/host/drivers-tests`, `mod motor_pid_tick_bounds`).
        expect_served(b"motor pid_tick answers",
                       oc(m.pid_tick(0, 0, sys::vdso_uptime_ticks())));
        // Clear the state and leave the target at 0, as the controller was found.
        expect_served(b"motor pid_reset", oc(m.pid_reset()));
    }

    // Printed, not checked. QEMU has no rangefinder, no IMU and no ADC,
    // so there is no correct value to assert. `reflex` can sit silent
    // because the road is clear or because the read was empty.
    //
    // Under QEMU the RANGE driver is up and serves the simulated distances
    // (1500/800 mm at boot), not zeros. `reflex-smoke` drives those numbers
    // to force a decision.
    //
    // `sensor_read_dispatch` uses `us_read_mm(0).unwrap_or(0)`. An absent
    // sensor reaches userspace as 0 mm, which is also a bumper contact.
    // `reflex` treats `range_front > 0` as the obstacle test, so the absent
    // case looks like a clear road and the daemon fails open. That does not
    // happen under QEMU, and userspace does not patch it. The ABI still
    // has to say what "nothing to report" means.
    Line::new()
        .s(b"[CAPTEST] RANGE front_mm=").i(u16::from_le_bytes([range[0], range[1]]) as isize)
        .s(b" right_mm=").i(u16::from_le_bytes([range[2], range[3]]) as isize)
        .s(b"  (0 = no sensor OR touching; the ABI cannot say which)")
        .flush();
    Line::new()
        .s(b"[CAPTEST] BATTERY mv=").i(u16::from_le_bytes([batt[0], batt[1]]) as isize)
        .flush();

    // 116 is a cap grant with no vDSO entry and no table slot. The vDSO-only
    // gate answers Denied; dispatch answers Unsupported. The arguments are
    // plausible, so a handler that is still wired up cannot pass by rejecting junk.
    // SAFETY: the syscall takes plain integers; the vDSO data page is mapped read-only in every native task.
    let (rc, flags) = unsafe {
        (raw_syscall3(116, 1, 0x0001_0001, 0x3),
         core::ptr::read_volatile((sys::vdso_user_base() + azos_abi::vdso::VDSO_FLAGS_OFFSET) as *const u32))
    };
    let want = if flags & azos_abi::vdso::VDSO_FLAG_SYSCALL_VDSO_ONLY != 0 { sys::Status::Denied } else { sys::Status::Unsupported };
    report(b"SYS_CAP_GRANT is refused", rc == -(want as isize), rc);

    // Every user page table carries the kernel mappings, merged at exec
    // and fork. The merge copies the kernel PTE, a pointer to the kernel's
    // own next-level table. A walk from a user table into the shared region
    // lands on the kernel's table, not a copy. `munmap` walks and clears.
    //
    // `SYS_MO_UNMAP` has no capability check. Profiles that list it let it
    // through (`crates/core/caps/src/seccomp.rs`, CAPTEST.ELF and
    // VSBENCH.ELF), so here it is one unprivileged call. Before seccomp ran
    // at exec it was any ring-3 task, and a task with no filter still
    // reaches it. Clearing the UART PTE kills `kprintln!`. The next store
    // takes a fatal S-mode fault. With `panic = "abort"` the board resets.
    // On a robot that is a stop mid-motion from one syscall.
    //
    // All three addresses sit below the old `USER_VA_TOP`, so the guard
    // that was supposed to stop this accepted them. A return of 0 may
    // reset the board before the failure is printed.
    //
    // Ring 3 must not unmap the console or the interrupt controller. The
    // addresses differ by ISA (`Isa::KERNEL_CRITICAL`).
    // The literals match what `kernel/src/main.rs` maps with
    // `map_mmio_region` (`hw::UART_BASE`, `GICD_BASE` / `GICR_BASE`, and
    // the riscv64 CLINT/PLIC literals). Copied rather than imported: this
    // `no_std` / `no_main` crate does not link the kernel drivers or arch
    // crates, and each ISA is its own ELF.
    for (name, addr) in Isa::KERNEL_CRITICAL {
        let rc = unmap_word(addr, 4096);
        report(name, rc < 0, rc);
    }

    // The other half: a task must still unmap its own memory. Refusing
    // every address ("return -1 always") would pass the three checks above
    // and break the syscall. Nothing else in the gate would notice.
    let p = map_word(4096, sys::Prot::READ_WRITE);
    if p > 0 {
        let rc = unmap_word(p as u64, 4096);
        report(b"a task can still unmap its OWN page", rc >= 0, rc);
    } else {
        report(b"mmap for the own-page check", false, p);
    }

    // Ring-3 interrupt, mask until ACK. It runs before the MMIO section.
    // Those refusals stay last: denial records are bounded.
    irq_section();

    // `DEVICE_MMIO_MAP` is an op of the device's capability, never of an
    // address or a bus number. It says whether the window may be written.
    // `mmio.<selector>` names a device by what it is (`cap_seed.rs`). This
    // program gets READ on a device nothing drives (riscv64 the
    // `sifive,test1` finisher, aarch64 QEMU's fw_cfg) and READ|WRITE on the
    // board RTC, which the IRQ section needs writable. The handle is the
    // directory name under `devices/`. `identity` says what the device is.
    //
    // Last on purpose. The refusals are capability denials, and denial
    // records are bounded per task.
    //
    // x86_64 grants no device of the hardware bus. Those topology rows are
    // not built yet, and the `mmio.dt:` placeholders name riscv64 devices.
    #[cfg(target_arch = "x86_64")]
    sys::println(b"[CAPTEST] skip: mmio by device handle (x86_64: no device of the hardware bus granted)");
    #[cfg(not(target_arch = "x86_64"))]
    {
        const E_CAP_PERMS: isize = -(sys::Status::CapPerms as isize);

        let ro = device_handle(rtc::RO_DEVICE);
        let rw = device_handle(rtc::DEVICE);
        report(b"devices/ lists the granted read-only device", ro.is_some(), ro.unwrap_or(0) as isize);
        report(b"devices/ lists the RTC", rw.is_some(), rw.unwrap_or(0) as isize);
        if let (Some(ro), Some(rw)) = (ro, rw) {
            let ro_dev = sys::device::open(ro as u32);
            let rw_dev = sys::device::open(rw as u32);
            let va = mmio_word(&ro_dev, CapPerms::READ);
            report(b"mmio_map(device, READ) [granted, read-only]", va > 0, va);
            // Row `aarch64: a bus error ends its task` moves this window to an address nothing decodes: the task must end here.
            #[cfg(target_arch = "aarch64")]
            if va > 0 {
                sys::println(b"[CAPTEST] reading the read-only device");
                // The DMA address register reads as its signature, whatever was selected before (QEMU, fw_cfg specification).
                // SAFETY: `va` is a page of the device, just mapped readable, and its 64-bit register at 16 is inside it.
                let sign = unsafe { azos_arch_api::mmio::read64(va as usize + 16) };
                report(b"the read-only device answers with fw_cfg's signature", sign.to_ne_bytes() == *b"QEMU CFG", sign as isize);
            }
            expect_errno(b"mmio_map(device, READ|WRITE) [capability carries READ only]",
                         mmio_word(&ro_dev, CapPerms::RW), E_CAP_PERMS);
            expect_errno(b"mmio_map_part(RTC, reg 1) [it has one window]",
                         mmio_part(&rw_dev, 1, 0, 0), -(sys::Status::NoDevice as isize));
            expect_errno(b"mmio_map_part(RTC, from byte 4) [inside a page]",
                         mmio_part(&rw_dev, 0, 4, 0), -(sys::Status::Invalid as isize));
            let n = mmio_part(&rw_dev, 0, 0, 8);
            report(b"mmio_map_part(RTC, 8 bytes)", n == 8, n);
            let va = mmio_word(&rw_dev, CapPerms::READ);
            report(b"mmio_map(RTC, READ) [granted READ|WRITE]", va > 0, va);
            if va > 0 {
                // Offset 0x00 is goldfish TIME_LOW on riscv64 (the read latches
                // TIME_HIGH at 0x04) and PL031 RTCDR on aarch64, live seconds
                // since the epoch. Both are non-zero once QEMU boots with a
                // host clock, so the same two-word read shows a live register
                // on either ISA. A zero page, or the wrong frame, returns 0|0.
                let reg = va as usize;
                let low = unsafe { azos_arch_api::mmio::read32(reg) };
                let high = unsafe { azos_arch_api::mmio::read32(reg + 4) };
                report(b"RTC time reads non-zero through the mapping",
                       (low | high) != 0, high as isize);
            }
            if let Some(other) = device_handle_not(&[rtc::DEVICE, rtc::RO_DEVICE]) {
                expect_errno(b"device::open(ungranted device)",
                             mmio_word(&sys::device::open(other as u32), CapPerms::READ), -(sys::Status::NotFound as isize));
            }
        }
    }

    abi_cases::run(&mut RingThree);

    let failed = FAILURES.load(Ordering::Relaxed);
    if failed == 0 {
        sys::println(b"[CAPTEST] ALL PASSED");
        sys::exit(0);
    } else {
        Line::new().s(b"[CAPTEST] FAILED: ").i(failed as isize).s(b" check(s)").flush();
        sys::exit(1);
    }
}

// QEMU grants the board RTC's line and the RTC writable as `mmio.2`.
// aarch64 is the PL031, `irq.34`, SPI 2. riscv64 is the goldfish RTC,
// `irq.11`, source 11. Ring 3 can fire either on demand: an alarm set to
// now fires at once, and the line stays high until the interrupt is
// cleared. After the first delivery the device is still asserting, so the
// kernel has to keep the line masked until ACK. The second delivery
// happens only if that ACK unmasked it.
#[cfg(target_arch = "aarch64")]
mod rtc {
    const DR: usize = 0x00;
    const MR: usize = 0x04;
    const IMSC: usize = 0x10;
    const RIS: usize = 0x14;
    const MIS: usize = 0x18;
    const ICR: usize = 0x1C;
    /// `hw::RTC_IRQ`: `pl031@9010000`'s `interrupts = <0 2 4>`, SPI 2.
    pub const LINE: u32 = 34;
    pub const NAME: &[u8] = b"PL031";
    /// What `devices/<handle>/identity` says it is. `RO_DEVICE` is the
    /// read-only neighbour, QEMU's fw_cfg, which nothing drives.
    pub const DEVICE: &[u8] = b"dt:arm,pl031";
    pub const RO_DEVICE: &[u8] = b"dt:qemu,fw-cfg-mmio";

    fn rd(va: usize, off: usize) -> u32 {
        unsafe { azos_arch_api::mmio::read32(va + off) }
    }
    fn wr(va: usize, off: usize, v: u32) {
        unsafe { azos_arch_api::mmio::write32(va + off, v) }
    }
    /// No alarm latched, none enabled.
    pub fn quiet(va: usize) {
        wr(va, IMSC, 0);
        wr(va, ICR, 1);
    }
    /// Raise the alarm now: RTCMR = RTCDR. A second boundary between the
    /// read and the write puts the match ~136 years ahead (the count wraps).
    /// Retry until RTCRIS shows the alarm.
    pub fn fire(va: usize) -> bool {
        wr(va, IMSC, 1);
        for _ in 0..8 {
            let now = rd(va, DR);
            wr(va, MR, now);
            if rd(va, RIS) & 1 != 0 {
                return true;
            }
        }
        false
    }
    /// Clear the alarm interrupt (the line drops).
    pub fn clear(va: usize) {
        wr(va, ICR, 1);
    }
    /// Drive the still-asserted line again. A GIC level SPI stays high without this.
    pub fn reassert(va: usize) {
        wr(va, IMSC, 1);
    }
    /// Whether the device still asserts its line (RTCMIS).
    pub fn asserted(va: usize) -> bool {
        rd(va, MIS) & 1 != 0
    }
}

#[cfg(target_arch = "riscv64")]
mod rtc {
    // QEMU `hw/rtc/goldfish_rtc.c`. Time is in nanoseconds. Reading TIME_LOW
    // latches TIME_HIGH. Writing ALARM_LOW arms the alarm and fires it at
    // once when that time is not in the future. The line is
    // `irq_pending & irq_enabled`. Any register write that calls
    // `goldfish_rtc_update` drives the line again.
    const TIME_LOW: usize = 0x00;
    const TIME_HIGH: usize = 0x04;
    const ALARM_LOW: usize = 0x08;
    const ALARM_HIGH: usize = 0x0c;
    const IRQ_ENABLED: usize = 0x10;
    const CLEAR_ALARM: usize = 0x14;
    const CLEAR_INTERRUPT: usize = 0x1c;
    /// `rtc@101000`'s `interrupts = <0x0b>` (PLIC) / `<0x0b 0x04>` (APLIC).
    pub const LINE: u32 = 11;
    pub const NAME: &[u8] = b"goldfish RTC";
    /// What `devices/<handle>/identity` says it is. `RO_DEVICE` is the
    /// read-only neighbour, the `sifive,test1` finisher, which nothing drives.
    pub const DEVICE: &[u8] = b"dt:google,goldfish-rtc";
    pub const RO_DEVICE: &[u8] = b"dt:sifive,test1";

    fn rd(va: usize, off: usize) -> u32 {
        unsafe { azos_arch_api::mmio::read32(va + off) }
    }
    fn wr(va: usize, off: usize, v: u32) {
        unsafe { azos_arch_api::mmio::write32(va + off, v) }
    }
    pub fn quiet(va: usize) {
        wr(va, IRQ_ENABLED, 0);
        wr(va, CLEAR_ALARM, 1);
        wr(va, CLEAR_INTERRUPT, 1);
    }
    /// Arm the alarm at the current time. It fires on the ALARM_LOW write.
    /// There is no readable pending bit, so this cannot confirm the arm.
    /// Delivery is the proof.
    pub fn fire(va: usize) -> bool {
        wr(va, IRQ_ENABLED, 1);
        let lo = rd(va, TIME_LOW);
        let hi = rd(va, TIME_HIGH);
        wr(va, ALARM_HIGH, hi);
        wr(va, ALARM_LOW, lo);
        true
    }
    pub fn clear(va: usize) {
        wr(va, CLEAR_INTERRUPT, 1);
    }
    /// Drive the still-asserted line again. QEMU's PLIC clears the source
    /// pending bit on claim, and a level that stays high does not set it
    /// again. The device has to re-drive it. Without that, the masked-line
    /// check cannot tell a mask from no mask.
    pub fn reassert(va: usize) {
        wr(va, IRQ_ENABLED, 1);
    }
    /// Asserting by construction: nothing cleared the interrupt.
    pub fn asserted(_va: usize) -> bool {
        true
    }
}

const IRQ_KEY: u64 = 0x1_2034;

fn port_rc(r: &Result<sys::Cap<sys::targets::Port>, sys::call_error::PortError>) -> isize {
    match r {
        Ok(p) => p.raw() as isize,
        Err(e) => -(e.code() as isize),
    }
}

/// Up to `ms`, in 10 ms steps. Returns `(source type, source id, key)`,
/// or `None` if nothing arrived. `port::wait` is not the timeout: it
/// gives up after eight empty blocks, not a clock this test controls.
#[cfg(not(target_arch = "x86_64"))]
fn poll_event(port: &sys::Cap<sys::targets::Port>, ms: u64) -> Option<(u8, u64, u64)> {
    let mut waited = 0;
    loop {
        if let Ok(Some(ev)) = sys::port::poll(port.as_ref()) {
            return Some((ev.source_type, ev.source_id, ev.key));
        }
        if waited >= ms {
            return None;
        }
        sys::sleep(10);
        waited += 10;
    }
}

/// First `devices/` entry in the public region this row grants whose
/// identity and state match `want`. The handle is the directory name.
#[cfg(not(target_arch = "x86_64"))]
fn find_device(want: &dyn Fn(&[u8], &[u8]) -> bool) -> Option<u64> {
    struct Cell(core::cell::UnsafeCell<Option<Inspector<'static>>>);
    // SAFETY: the test's main thread alone reads the tree.
    unsafe impl Sync for Cell {}
    // Mapped once per task. Later lookups reuse it.
    static TREE: Cell = Cell(core::cell::UnsafeCell::new(None));
    // SAFETY: as above.
    let cell = unsafe { &mut *TREE.0.get() };
    if cell.is_none() {
        let m = sys::inspect_map(azos_abi::cap::SHM_INSPECT_PUBLIC).ok()?;
        *cell = Some(Inspector::from_words(m, None).ok()?);
    }
    let tree = cell.as_mut()?;
    tree.with(Source::Public, |r| {
        let mut found = None;
        let Some(dir) = r.lookup("devices")? else { return Ok(None) };
        r.children(dir, &mut |info, _| {
            if found.is_some() {
                return;
            }
            let (Ok(Some(id)), Ok(Some(st))) = (str_in(r, info.id, "identity"), str_in(r, info.id, "state")) else { return };
            if want(id.as_bytes(), st.as_bytes()) {
                found = info.name.as_str().parse().ok();
            }
        })?;
        Ok(found)
    })
    .ok()
    .flatten()
}

#[cfg(not(target_arch = "x86_64"))]
fn device_handle(identity: &[u8]) -> Option<u64> {
    find_device(&|id, _| id == identity)
}

/// Unmatched, so nothing owns it, and not one of `except`.
#[cfg(not(target_arch = "x86_64"))]
fn device_handle_not(except: &[&[u8]]) -> Option<u64> {
    find_device(&|id, st| st == b"unmatched" && !except.contains(&id))
}

/// Bytes mapped read-only, or the negative status of the open or the map.
#[cfg(not(target_arch = "x86_64"))]
fn mmio_part(dev: &Result<sys::device::Device, sys::call_error::DeviceError>, window: u32, offset: u64, len: u64) -> isize {
    match dev.as_ref().map_err(|e| *e).and_then(|d| sys::device::mmio_map_part(d, CapPerms::READ, window, offset, len)) {
        Ok((_, n)) => n as isize,
        Err(e) => -(e.code() as isize),
    }
}

/// Mapped address, or the negative status of the open or the map.
#[cfg(not(target_arch = "x86_64"))]
fn mmio_word(dev: &Result<sys::device::Device, sys::call_error::DeviceError>, access: CapPerms) -> isize {
    match dev.as_ref().map_err(|e| *e).and_then(|d| sys::device::mmio_map(d, access)) {
        Ok(va) => va.as_ptr() as isize,
        Err(e) => -(e.code() as isize),
    }
}

/// 0 when the line is live, 1 when it is held, or the negative status.
#[cfg(not(target_arch = "x86_64"))]
fn ack_word(line: sys::CapRef<'_, sys::targets::Irq>) -> isize {
    match sys::device::irq_ack(line) {
        Ok(sys::device::Ack::Live) => 0,
        Ok(sys::device::Ack::Held) => 1,
        Err(e) => -(e.code() as isize),
    }
}

fn cap_word(c: &Result<sys::CapRef<'static, sys::targets::Irq>, sys::call_error::DeviceError>) -> isize {
    match c {
        Ok(c) => c.raw() as isize,
        Err(e) => -(e.code() as isize),
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn print_line_msg(msg: &[u8]) {
    Line::new().s(b"[CAPTEST] irq: line ").i(rtc::LINE as isize).s(msg).flush();
}

/// x86_64 grants no device ring 3 can interrupt with. The CMOS RTC is
/// port I/O, not a hardware-bus device, and those topology rows are not
/// built yet. Only the absent line is checked.
#[cfg(target_arch = "x86_64")]
fn irq_section() {
    sys::println(b"[CAPTEST] skip: irq delivery (x86_64: no interrupting device granted)");
    let port = sys::port::create();
    report(b"irq: port_create_typed", port.is_ok(), port_rc(&port));
    if let Ok(port) = &port {
        absent_line(port);
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn irq_section() {
    const SRC_IRQ: u8 = sys::PORT_EVENT_IRQ;
    let line = rtc::LINE;
    let want = Some((SRC_IRQ, u64::from(line), IRQ_KEY));

    let irq_cap = sys::device::irq(line);
    report(b"irq: cap_lookup(Irq, RTC line) [granted]", irq_cap.is_ok(), cap_word(&irq_cap));
    let dev = device_handle(rtc::DEVICE).map(|h| sys::device::open(h as u32));
    let va = dev.as_ref().map_or(-1, |d| mmio_word(d, CapPerms::RW));
    report(b"irq: mmio_map(RTC, READ|WRITE) [writable]", va > 0, va);
    let port = sys::port::create();
    report(b"irq: port_create_typed", port.is_ok(), port_rc(&port));
    let Ok(port) = port else { return };
    let Ok(irq_line) = irq_cap else { return };
    if va <= 0 {
        return;
    }
    let va = va as usize;
    Line::new().s(b"[CAPTEST] irq: device ").s(rtc::NAME).s(b", line ").i(line as isize).flush();
    rtc::quiet(va);

    let bound = sys::device::irq_bind(irq_line, port.as_ref(), IRQ_KEY, None);
    let rc = bound.as_ref().map_or_else(|e| -(e.code() as isize), |b| b.as_ref().map_or(0, |c| c.raw() as isize));
    report(b"irq: irq_bind(RTC line, port) -> binding cap", rc > 0, rc);
    let Ok(binding) = bound else { return };
    let irq_line = binding.as_ref().map_or(irq_line, |b| b.as_ref());

    report(b"irq: RTC alarm raised", rtc::fire(va), 0);
    let first = poll_event(&port, 2000);
    report(b"irq: first interrupt delivered to the port (RTC line, our key)",
           first == want, first.map(|e| e.1 as isize).unwrap_or(-1));

    // Not ACKed, and the device is still asserting (driven again): the line
    // must stay masked. A level line that was only completed or EOId would
    // be taken again at once and queue more events.
    let asserted = rtc::asserted(va);
    rtc::reassert(va);
    let extra = poll_event(&port, 100);
    report(b"irq: line held masked until ACK (still asserted, no event in 100 ms)",
           asserted && extra.is_none(), asserted as isize);

    // Quieten the device, then ACK. The kernel unmasks on the ACK.
    rtc::clear(va);
    let rc = ack_word(irq_line);
    report(b"irq: irq_ack(RTC line) -> 0", rc == 0, rc);

    // Second interrupt. It arrives only if the ACK unmasked the line.
    report(b"irq: RTC alarm raised again", rtc::fire(va), 0);
    let second = poll_event(&port, 2000);
    if second == want {
        print_line_msg(b" delivered twice, masked in between, re-armed by ACK");
    }
    report(b"irq: second interrupt delivered after ACK",
           second == want, second.map(|e| e.1 as isize).unwrap_or(-1));
    rtc::clear(va);
    let _ = sys::device::irq_ack(irq_line);
    // A raise that happened while the line was masked is delivered on the
    // unmask (riscv64: the re-assert above). Drain it and ACK it.
    let _ = poll_event(&port, 50);
    let _ = sys::device::irq_ack(irq_line);
    rtc::quiet(va);

    // An interrupt that arrives before anyone polls is queued on the port,
    // not lost. The event waits there for the handler. A binding aimed at
    // a task, and its pending bit, went away with the wake-task target.
    report(b"irq: RTC alarm raised before the poll", rtc::fire(va), 0);
    sys::sleep(50);
    let kept = poll_event(&port, 0);
    if kept == want {
        print_line_msg(b" delivered before the poll was kept on the port");
    }
    report(b"irq: interrupt before the poll kept on the port", kept == want, kept.map(|e| e.1 as isize).unwrap_or(-1));
    rtc::quiet(va);
    let _ = sys::device::irq_ack(irq_line);

    absent_line(&port);
}

/// A line the capability range admits and the controller does not
/// implement (`ABSENT_IRQ`, granted by the QEMU topology). Bind must
/// answer `NoDevice` and leave no binding: a line past the descriptor
/// table is refused before one is stored, without a kernel line, and one
/// refused at routing is undone. The remove finds what is left.
fn absent_line(port: &sys::Cap<sys::targets::Port>) {
    const E_NODEV: isize = -(sys::Status::NoDevice as isize);
    let absent_cap = sys::device::irq(Isa::ABSENT_IRQ);
    report(b"irq: cap_lookup(Irq, absent line) [granted]", absent_cap.is_ok(), cap_word(&absent_cap));
    let Ok(absent_cap) = absent_cap else { return };
    expect_errno(b"irq: irq_bind(absent line) -> -ENODEV",
                 sys::device::irq_bind(absent_cap, port.as_ref(), IRQ_KEY, None)
                     .map_or_else(|e| -(e.code() as isize), |_| 0),
                 E_NODEV);
    expect_errno(b"irq: the refused bind left no binding",
                 sys::device::irq_unbind(absent_cap, port.as_ref()).map_or_else(|e| -(e.code() as isize), |()| 0),
                 E_NOENT);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    sys::println(b"[CAPTEST] PANIC");
    sys::exit(2);
}

/// The handle, or the negative status, as a word the checks compare.
fn open_root(path: &[u8], flags: sys::OpenFlags) -> isize {
    sys::fs::open_root(path, flags).map_or_else(|e| e.word(), |f| f.into_raw() as isize)
}

/// A file handle word as the borrowed handle its kind tag names: a closed one too, which the kernel refuses.
fn file_of(c: azos_abi::cap::HandleWord) -> Result<sys::CapRef<'static, sys::targets::File>, isize> {
    sys::CapRef::from_raw(c).ok_or(-(sys::Status::CapKind as isize))
}

fn read_at_word(c: azos_abi::cap::HandleWord, at: u64, buf: &mut [u8]) -> isize {
    file_of(c).and_then(|f| sys::fs::read_at(f, at, buf).map(|n| n as isize).map_err(|e| e.word())).unwrap_or_else(|e| e)
}

fn write_at_word(c: azos_abi::cap::HandleWord, at: u64, buf: &[u8]) -> isize {
    file_of(c).and_then(|f| sys::fs::write_at(f, at, buf).map(|n| n as isize).map_err(|e| e.word())).unwrap_or_else(|e| e)
}

fn fsync_word(c: azos_abi::cap::HandleWord) -> isize {
    file_of(c).and_then(|f| sys::fs::fsync(f).map(|()| 0).map_err(|e| e.word())).unwrap_or_else(|e| e)
}

fn map_word(len: u64, prot: sys::Prot) -> isize {
    sys::mem::map_anon(len as usize, prot).map_or_else(|e| e.word(), |p| p.as_ptr() as isize)
}

/// 0, or the negative status. Address 0 is `Invalid` and does not call.
fn unmap_word(addr: u64, len: u64) -> isize {
    match core::ptr::NonNull::new(addr as usize as *mut u8) {
        // SAFETY: the test returns its mappings or probes ranges the kernel protects.
        Some(at) => unsafe { sys::mem::unmap_anon(at, len as usize) }.map_or_else(|e| e.word(), |()| 0),
        None => sys::E_INVAL,
    }
}
