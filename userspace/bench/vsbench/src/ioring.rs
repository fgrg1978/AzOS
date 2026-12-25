// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! io_ring lanes: batched ops, IDL calls, receive and SQPOLL.
#[cfg(feature = "azos")]
use crate::bench_core::{batch, ns_per_op, ticks_to_ns, Abi, Net};
#[cfg(feature = "azos")]
use crate::{put_i, put_u, report};

/// Ops per ioring point, divisible by every batch below so each point runs the same count. Shared with `crate::abi_linux::ioring_lanes`, as are the batches and the label builder: the comparison joins on the label bytes.
pub(crate) const N_IORING_OPS: u64 = 1920;
/// Batch sizes from 1 up to `RING_SQ_SIZE` (32).
pub(crate) const IORING_BATCHES: [u32; 6] = [1, 2, 4, 8, 16, 32];

/// `<prefix><n>` into a fixed buffer, for a lane label.
pub(crate) fn label_n(prefix: &[u8], n: u32) -> ([u8; 32], usize) {
    let mut b = [0u8; 32];
    b[..prefix.len()].copy_from_slice(prefix);
    let mut len = prefix.len();
    let mut digits = [0u8; 10];
    let (mut i, mut v) = (digits.len(), n);
    if v == 0 { i -= 1; digits[i] = b'0'; }
    while v > 0 { i -= 1; digits[i] = b'0' + (v % 10) as u8; v /= 10; }
    for &d in &digits[i..] { b[len] = d; len += 1; }
    while len < 16 { b[len] = b' '; len += 1; }
    (b, len)
}

/// The word a completion carried, for a `FAIL rc=` line: off the timed path.
#[cfg(feature = "azos")]
#[cold]
#[inline(never)]
fn cqe_word(c: &azos_libsys::ring::Cqe) -> i64 {
    c.result().map_or_else(|e| -(e.code() as i64), |v| v as i64)
}

/// The word a refused enter answered, for a `FAIL rc=` line: off the timed path.
#[cfg(feature = "azos")]
#[cold]
#[inline(never)]
fn ring_err_word(e: azos_libsys::call_error::RingError) -> i64 {
    -(e.code() as i64)
}

/// `ioring-batch`: N operations through one `SYS_RING_ENTER` against the same N as N syscalls. Linux drives real `io_uring` for the same three operations (`crate::abi_linux::ioring_lanes`): the two here, plus a pipe write and read this kernel's ring has no entry for.
/// `nop` is the mechanism alone, a NOP entry against the null syscall. `tmr` is a timer whose deadline has passed (completes 1, parks nothing) against `SYS_SLEEP_UNTIL(0)`. Each is quoted per operation, ring and syscall. Completions are checked after the batch (result and refusal flag). A wrong one prints `FAIL rc=`, which `tools/bench/vsbench_aarch64.sh` refuses. A number from refused entries (a seccomp row without the typed call) would be the cost of a refusal. The per-batch CQ drain is inside the measurement.
#[cfg(feature = "azos")]
pub(crate) fn ioring_lanes(abi: &impl Abi, floor_ns: u64) {
    use azos_libsys as sys;

    let ring = match sys::ring::setup() {
        Ok(r) => r,
        Err(e) => {
            abi.write(b"[VSBENCH] ioring-batch: FAIL rc=");
            put_i(abi, -(e.code() as i64));
            abi.write(b" (create)\n");
            return;
        }
    };
    // Drain and check: `want(i)` is the result entry `i` of a batch must carry.
    let drain = |n: u32, want: &dyn Fn(u32) -> u32, bad: &mut u32, last: &mut i64| {
        let mut i = 0;
        while let Some(c) = ring.pop() {
            if c.refused() || c.result() != Ok(want(i)) {
                *bad += 1;
                *last = cqe_word(&c);
            }
            i += 1;
        }
        if i != n { *bad += 1; }
    };
    let fail = |what: &[u8], bad: u32, last: i64| {
        abi.write(b"[VSBENCH] ioring-batch ");
        abi.write(what);
        abi.write(b": FAIL rc=");
        put_i(abi, last);
        abi.write(b" in ");
        put_u(abi, bad as u64);
        abi.write(b" batches\n");
    };

    let mut twin_bad = 0u32;
    let t_tmr = batch(N_IORING_OPS, || {
        if sys::time::sleep_until(0) != Ok(sys::time::Sleep::Overrun) { twin_bad += 1; }
    });
    if twin_bad != 0 {
        fail(b"twins", twin_bad, -1);
        return;
    }
    report(abi, b"sleep-until0    ", t_tmr, N_IORING_OPS, floor_ns);
    let tmr_call_ns = ns_per_op(t_tmr, N_IORING_OPS);

    // Smallest batch whose per-op cost is at or below the syscall's, 0 if none.
    let mut be = [0u32; 2];
    for &n in IORING_BATCHES.iter() {
        let iters = N_IORING_OPS / n as u64;
        for (k, prefix) in [&b"ioring-nop  x"[..], b"ioring-tmr  x"].iter().enumerate() {
            let (mut bad, mut last) = (0u32, 0i64);
            let t = batch(iters, || {
                for i in 0..n {
                    let ok = match k {
                        0 => ring.nop(i as u64),
                        _ => ring.timer(0, i as u64),
                    };
                    if !ok { bad += 1; }
                }
                match sys::ring::enter(&ring) {
                    Ok(c) if c == n => {}
                    Ok(c) => { bad += 1; last = c as i64; }
                    Err(e) => { bad += 1; last = ring_err_word(e); }
                }
                match k {
                    0 => drain(n, &|_| 0, &mut bad, &mut last),
                    _ => drain(n, &|_| 1, &mut bad, &mut last),
                }
            });
            if bad != 0 {
                fail(prefix, bad, last);
                continue;
            }
            let (label, len) = label_n(prefix, n);
            report(abi, &label[..len], t, iters * n as u64, floor_ns);
            let per_op = ns_per_op(t, iters * n as u64);
            let twin = [floor_ns, tmr_call_ns][k];
            if be[k] == 0 && per_op <= twin { be[k] = n; }
        }
    }
    // Not a lane line (no `ns/op`), so the comparison scripts do not read it.
    abi.write(b"[VSBENCH] ioring-batch break-even N (0 = never): nop=");
    put_u(abi, be[0] as u64);
    abi.write(b" tmr=");
    put_u(abi, be[1] as u64);
    abi.write(b"\n");
}

/// `ring-setup xN`: a ring of N entries made, mapped and given back. Shared with the Linux twin.
pub(crate) const N_RING_SETUPS: u64 = 256;
pub(crate) const RING_SETUP_SIZES: [u32; 2] = [32, 1024];

/// What the pages of a ring cost to take and give back: one page, and a contiguous run. With Kconfig `PMM_TYPE_ZONES` they come from a list of the rings' own.
#[cfg(feature = "azos")]
pub(crate) fn ring_setup_lanes(abi: &impl Abi, floor_ns: u64) {
    use azos_libsys as sys;

    for &n in RING_SETUP_SIZES.iter() {
        let mut bad = 0i64;
        let t = batch(N_RING_SETUPS, || match sys::ring::setup_sized(n) {
            Ok(ring) => drop(ring),
            Err(e) => bad = ring_err_word(e),
        });
        if bad != 0 {
            abi.write(b"[VSBENCH] ring-setup: FAIL rc=");
            put_i(abi, bad);
            abi.write(b" (create)\n");
            continue;
        }
        let (label, len) = label_n(b"ring-setup x", n);
        report(abi, &label[..len], t, N_RING_SETUPS, floor_ns);
    }
}

/// Ops per `ioring-deep` point and its batches, shared with the Linux twin: each batch divides the count.
pub(crate) const N_DEEP_OPS: u64 = 8192;
pub(crate) const DEEP_BATCHES: [u32; 6] = [32, 64, 128, 256, 512, 1024];

/// `ioring-deep xN`: the NOP batch of [`ioring_lanes`] on one ring of 1024 entries, N entries per enter. What the queue costs once it is larger than one page, and what a larger batch still saves.
/// A kernel that serves less (Kconfig `IORING_SQ_MAX`) gets the largest ring it serves, and the batches past it are not run.
#[cfg(feature = "azos")]
pub(crate) fn ioring_deep_lanes(abi: &impl Abi, floor_ns: u64) {
    use azos_libsys as sys;

    let largest = DEEP_BATCHES.iter().rev().find_map(|&n| sys::ring::setup_sized(n).ok().map(|r| (r, n)));
    let Some((ring, most)) = largest else {
        abi.write(b"[VSBENCH] ioring-deep: FAIL rc=-1 (create)\n");
        return;
    };
    for &n in DEEP_BATCHES.iter().filter(|&&n| n <= most) {
        let (mut bad, mut last) = (0u32, 0i64);
        let iters = N_DEEP_OPS / n as u64;
        let t = batch(iters, || {
            for i in 0..n {
                if !ring.nop(i as u64) { bad += 1; }
            }
            match sys::ring::enter(&ring) {
                Ok(c) if c == n => {}
                Ok(c) => { bad += 1; last = c as i64; }
                Err(e) => { bad += 1; last = ring_err_word(e); }
            }
            let mut got = 0;
            while let Some(c) = ring.pop() {
                if c.refused() || c.result() != Ok(0) { bad += 1; last = cqe_word(&c); }
                got += 1;
            }
            if got != n { bad += 1; }
        });
        if bad != 0 {
            abi.write(b"[VSBENCH] ioring-deep: FAIL rc=");
            put_i(abi, last);
            abi.write(b" in ");
            put_u(abi, bad as u64);
            abi.write(b" batches\n");
            continue;
        }
        let (label, len) = label_n(b"ioring-deep x", n);
        report(abi, &label[..len], t, N_DEEP_OPS, floor_ns);
    }
}

/// `ioring-idl xN`: N `Sensor::read` calls on the encoder's kernel-hosted endpoint as N `OP_CALL` entries through one `SYS_RING_ENTER`, against N register-form `SYS_IPC_CALL`s (`sensor-read-call`, timed again here for the break-even).
/// Each entry has its own message window. Completions are checked after the batch (served, not refused, the call's outcome) and a wrong one prints `FAIL rc=`.
#[cfg(feature = "azos")]
pub(crate) fn ioring_idl_lanes(abi: &impl Abi, floor_ns: u64) {
    use azos_libsys as sys;
    use sys::dev::SensorIdl;

    let fail = |what: &[u8], rc: i64| {
        abi.write(b"[VSBENCH] ioring-idl ");
        abi.write(what);
        abi.write(b": FAIL rc=");
        put_i(abi, rc);
        abi.write(b"\n");
    };
    let Some(ep) = sys::dev::lookup(sys::dev::key::SENSOR, crate::vdso::SENSOR_ENCODER) else {
        return fail(b"(sensor endpoint lookup)", -2);
    };
    let Some(ep_ref) = sys::CapRef::<sys::targets::Endpoint>::from_raw(ep) else {
        return fail(b"(sensor endpoint lookup)", -2);
    };
    let ring = match sys::ring::setup() {
        Ok(r) => r,
        Err(e) => return fail(b"(ring)", -(e.code() as i64)),
    };

    let mut buf = [0u8; 32];
    let outcome = match sys::dev::sensor_read(ep, &mut buf) {
        Ok(_) => sys::dev::outcome::OK as u64,
        Err(_) => sys::dev::outcome::NOT_READY as u64,
    };
    let t_call = batch(N_IORING_OPS, || { let _ = core::hint::black_box(sys::dev::sensor_read(ep, &mut buf)); });
    let call_ns = ns_per_op(t_call, N_IORING_OPS);

    let hdr = sys::dev::header(SensorIdl::ID, SensorIdl::LEVEL, SensorIdl::OP_READ);
    let win = |i: u32| i * sys::ring::CALL_WINDOW as u32;
    let mut be = 0u32;
    for &n in IORING_BATCHES.iter() {
        let iters = N_IORING_OPS / n as u64;
        let (mut bad, mut last) = (0u32, 0i64);
        let t = batch(iters, || {
            for i in 0..n {
                if !ring.call(ep_ref, win(i), &[hdr], i as u64) { bad += 1; }
            }
            match sys::ring::enter(&ring) {
                Ok(c) if c == n => {}
                Ok(c) => { bad += 1; last = c as i64; }
                Err(e) => { bad += 1; last = ring_err_word(e); }
            }
            let mut got = 0;
            while let Some(c) = ring.pop() {
                if c.result() != Ok(0) || c.refused() || ring.reply(win(c.tag() as u32))[1] != outcome {
                    bad += 1;
                    last = cqe_word(&c);
                }
                got += 1;
            }
            if got != n { bad += 1; }
        });
        let (label, len) = label_n(b"ioring-idl  x", n);
        if bad != 0 {
            fail(&label[..len], last);
            continue;
        }
        report(abi, &label[..len], t, iters * n as u64, floor_ns);
        if be == 0 && ns_per_op(t, iters * n as u64) <= call_ns { be = n; }
    }
    // Not a lane line (no `ns/op`), so the comparison scripts do not read it.
    abi.write(b"[VSBENCH] ioring-idl break-even N against sensor-read-call (0 = never): ");
    put_u(abi, be as u64);
    abi.write(b"\n");
}

/// Bytes one `ioring-recv` asks for: `companion_client`'s wire buffer (`RECV_RAW_SIZE`), the receive it polls the companion link with.
pub(crate) const RECV_LANE_BYTES: usize = 512;
/// Local port of the lane's quiet socket. Nothing ever sends to it.
pub(crate) const RECV_LANE_PORT: u16 = 7110;

/// `ioring-recv`: the poll `companion_client` makes of its link every tick, on a quiet bound datagram socket (nothing queued, so each receive answers `Again`).
/// `recv-call` is `NODE_RECV` as a syscall into a stack buffer. `ioring-recv xN` is N `OP_NET_RECV` entries through one `SYS_RING_ENTER` into the ring's data buffer. `ioring-rfix xN` is the same N into a registered buffer (`SQE_F_FIXED`): no user range validated and no bounce, which is what registering it once paid for. Linux has no registered-buffer receive on a socket, so that lane is AzOS only (`LANES_NOT_COMPARABLE` in `tools/bench/vsbench_compare.sh`). `companion_client`'s change is `recv-call` against `ioring-rfix x1`, one receive per submit. With the ring pass (`-icount shift=0`) the figures are instructions per receive. Completions are checked (result and refusal flag) and a wrong one prints `FAIL rc=`, which `tools/bench/vsbench_aarch64.sh` refuses. The Linux twin of the first two is `crate::abi_linux::ioring_recv_lanes`.
#[cfg(feature = "azos")]
pub(crate) fn ioring_recv_lanes(abi: &(impl Abi + Net), floor_ns: u64) {
    use azos_libsys as sys;

    if !abi.net_ready() {
        abi.write(b"[VSBENCH] ioring-recv: no usable network, no number\n");
        return;
    }
    let fail = |what: &[u8], rc: i64| {
        abi.write(b"[VSBENCH] ioring-recv ");
        abi.write(what);
        abi.write(b": FAIL rc=");
        put_i(abi, rc);
        abi.write(b"\n");
    };
    let ip = (sys::net::address().unwrap_or(0)).to_be_bytes();
    let sock = sys::call_error::word_of(sys::net::datagram(&sys::SockAddr::v4(ip, RECV_LANE_PORT)));
    if sock < 0 {
        return fail(b"(socket)", sock as i64);
    }
    let sock = sock as sys::HandleWord;
    let Some(sock_ref) = sys::CapRef::<sys::targets::NetDatagram>::from_raw(sock) else {
        let _ = sys::caps::close(sock);
        return fail(b"(socket)", -1);
    };
    let ring = match sys::ring::setup() {
        Ok(r) => r,
        Err(e) => {
            let _ = sys::caps::close(sock);
            return fail(b"(ring)", -(e.code() as i64));
        }
    };
    // Registered buffer: one page of a MemObj this task maps, the first `RECV_LANE_BYTES` pinned as slot 0.
    let shm = sys::call_error::word_of(sys::mem::create(1, sys::SHM_RW));
    let va = if shm > 0 { sys::call_error::word_of(sys::mem::map(shm as azos_libsys::HandleWord)) } else { shm };
    let registered = va > 0
        && sys::CapRef::<sys::targets::Shm>::from_raw(shm as azos_libsys::HandleWord)
            .is_some_and(|s| ring.register(s, 0, RECV_LANE_BYTES as u32, 0, 0xB0F))
        && sys::ring::enter(&ring) == Ok(1)
        && ring.pop().is_some_and(|c| c.tag() == 0xB0F && c.result() == Ok(0) && !c.refused());
    // The ring goes first: it holds a pin on the registered buffer.
    let cleanup = |ring: sys::ring::Ring| {
        drop(ring);
        let _ = sys::caps::close(sock);
        if let Some(shm) = sys::Cap::from_raw(shm.max(0) as azos_libsys::HandleWord) { let _ = sys::mem::release(shm); }
    };
    if va <= 0 {
        cleanup(ring);
        return fail(b"(register)", va as i64);
    }
    if !registered {
        abi.write(b"[VSBENCH] ioring-rfix: off, the kernel takes no registered buffer (Kconfig IORING_REGBUFS)\n");
    }

    let mut buf = [0u8; RECV_LANE_BYTES];
    let mut twin_bad = 0u32;
    let t_call = batch(N_IORING_OPS, || {
        if sys::call_error::word_of(sys::net::recv_from(sock, &mut buf, None)) != -(sys::Status::Again as isize) { twin_bad += 1; }
    });
    if twin_bad != 0 {
        cleanup(ring);
        return fail(b"twin", -1);
    }
    report(abi, b"recv-call       ", t_call, N_IORING_OPS, floor_ns);

    for &n in IORING_BATCHES.iter() {
        let iters = N_IORING_OPS / n as u64;
        for (k, prefix) in [&b"ioring-recv x"[..], b"ioring-rfix x"].iter().enumerate() {
            if k == 1 && !registered { continue; }
            let (mut bad, mut last) = (0u32, 0i64);
            let t = batch(iters, || {
                for i in 0..n {
                    let ok = match k {
                        0 => ring.recv(sock_ref, sys::ring::Buf::Data { off: 0, len: RECV_LANE_BYTES as u32 }, i as u64),
                        _ => ring.recv(sock_ref, sys::ring::Buf::Fixed { slot: 0, off: 0, len: RECV_LANE_BYTES as u32 }, i as u64),
                    };
                    if !ok { bad += 1; }
                }
                match sys::ring::enter(&ring) {
                    Ok(c) if c == n => {}
                    Ok(c) => { bad += 1; last = c as i64; }
                    Err(e) => { bad += 1; last = ring_err_word(e); }
                }
                let mut got = 0;
                while let Some(c) = ring.pop() {
                    if c.refused() || c.result() != Err(sys::call_error::IoError::Again) {
                        bad += 1;
                        last = cqe_word(&c);
                    }
                    got += 1;
                }
                if got != n { bad += 1; }
            });
            if bad != 0 {
                abi.write(b"[VSBENCH] ");
                abi.write(prefix);
                abi.write(b": FAIL rc=");
                put_i(abi, last);
                abi.write(b" in ");
                put_u(abi, bad as u64);
                abi.write(b" batches\n");
                continue;
            }
            let (label, len) = label_n(prefix, n);
            report(abi, &label[..len], t, iters * n as u64, floor_ns);
        }
    }
    cleanup(ring);
}

/// `sqpoll`: the same NOP entries with an SQ poller. No submit per batch, a wake-up submit only when the poller has parked.
/// Runs only when the topology lets this task start a poller (`sqpoll_idle_ms` on the autorun row, the kernel's `sqpoll-bench` feature). Otherwise START is refused `Refused` and this says so. Read at `-smp 4`, not `-smp 1`: on one hart the poller shares the CPU, so a completion waits for this task to yield and the number is the scheduler's round trip. The waits yield after a short spin so the lane still completes on one hart. `syscalls/op` says how many kernel entries the lane made per operation. Before measuring, a forged `Cap<File>` read through the poller must complete `CapStale` with the refusal flag, the syscall's answer.
#[cfg(feature = "azos")]
pub(crate) fn sqpoll_lanes(abi: &impl Abi, floor_ns: u64) {
    use azos_libsys as sys;

    let ring = match sys::ring::setup() {
        Ok(r) => r,
        Err(e) => {
            abi.write(b"[VSBENCH] sqpoll: FAIL rc=");
            put_i(abi, -(e.code() as i64));
            abi.write(b" (create)\n");
            return;
        }
    };
    // One wake-up submit when the poller has parked (see `sys::ring::Ring::needs_wakeup`).
    let kick = || -> bool {
        if ring.needs_wakeup() {
            let _ = sys::ring::enter(&ring);
            return true;
        }
        false
    };
    let mut syscalls = 0u64;
    // Spin, then yield: on one hart a completion waits until this task yields.
    let wait_one = |syscalls: &mut u64| -> Option<sys::ring::Cqe> {
        let mut spins = 0u32;
        loop {
            if let Some(c) = ring.pop() { return Some(c); }
            spins += 1;
            if spins % 64 == 0 {
                let _ = sys::yield_now();
                *syscalls += 1;
            }
            if spins > 64 * 100_000 { return None; }
        }
    };

    let _ = ring.sqpoll_start(0);
    let rc = sys::ring::enter(&ring);
    match ring.pop() {
        Some(c) if c.result() == Ok(0) && !c.refused() && rc == Ok(1) && ring.polled() => {}
        Some(c) => {
            abi.write(b"[VSBENCH] sqpoll: off, START answered ");
            put_i(abi, cqe_word(&c));
            abi.write(b" (Kconfig IORING_SQPOLL off, no sqpoll_idle_ms in the topology row, or a one-hart machine)\n");
            return;
        }
        None => {
            abi.write(b"[VSBENCH] sqpoll: FAIL rc=");
            put_i(abi, rc.map_or_else(ring_err_word, |c| c as i64));
            abi.write(b" (START did not complete)\n");
            return;
        }
    }

    // The refusal, through the poller: a read of the word 0, which names no file.
    let _ = ring.push_raw(sys::ring::OP_FILE_READ, 0, [0, 0, 16], 0, 0x0F);
    if kick() { syscalls += 1; }
    let mut sink = [0u8; 16];
    let direct = sys::invoke_writes::<{ sys::invoke_abi::NODE_READ }>(0, &mut sink, 0, 0).0;
    match wait_one(&mut syscalls) {
        Some(c) if c.tag() == 0x0F && c.refused() && cqe_word(&c) as isize == direct => {
            abi.write(b"[VSBENCH] sqpoll: forged Cap<File> read refused by the poller, rc=");
            put_i(abi, cqe_word(&c));
            abi.write(b" (the syscall's answer)\n");
        }
        other => {
            abi.write(b"[VSBENCH] sqpoll: FAIL rc=");
            put_i(abi, other.as_ref().map_or(-1, cqe_word));
            abi.write(b" (the poller did not refuse a forged file read as the syscall does)\n");
            return;
        }
    }

    for &n in [1u32, 32].iter() {
        let iters = N_IORING_OPS / n as u64;
        let (mut bad, mut last) = (0u32, 0i64);
        let before = syscalls;
        let t = batch(iters, || {
            for i in 0..n {
                if !ring.nop(i as u64) { bad += 1; }
            }
            if kick() { syscalls += 1; }
            for _ in 0..n {
                match wait_one(&mut syscalls) {
                    Some(c) if c.result() == Ok(0) && !c.refused() => {}
                    Some(c) => { bad += 1; last = cqe_word(&c); }
                    None => { bad += 1; last = -110; }
                }
            }
        });
        if bad != 0 {
            abi.write(b"[VSBENCH] sqpoll-nop: FAIL rc=");
            put_i(abi, last);
            abi.write(b"\n");
            continue;
        }
        let (label, len) = label_n(b"sqpoll-nop  x", n);
        report(abi, &label[..len], t, iters * n as u64, floor_ns);
        abi.write(b"[VSBENCH] sqpoll x");
        put_u(abi, n as u64);
        abi.write(b": kernel entries per 1000 ops = ");
        put_u(abi, (syscalls - before) * 1000 / (iters * n as u64));
        abi.write(b"\n");
    }

    // Past the 20 ms idle time the poller parks and says so on the page. One kicked entry then costs one wake-up submit.
    let _ = sys::time::sleep_until(sys::vdso_now_ns().saturating_add(60_000_000));
    abi.write(b"[VSBENCH] sqpoll: parked after idle = ");
    abi.write(if ring.needs_wakeup() { b"yes" } else { b"no" });
    let _ = ring.nop(0x77);
    let t0 = crate::bench_core::rdtime();
    let kicked = kick();
    let woke = wait_one(&mut syscalls);
    let dt = crate::bench_core::rdtime().wrapping_sub(t0);
    abi.write(b", wake-up submit = ");
    abi.write(if kicked { b"yes" } else { b"no" });
    abi.write(b", parked-to-completion = ");
    put_u(abi, ticks_to_ns(dt));
    abi.write(if woke.is_some_and(|c| c.tag() == 0x77 && c.result() == Ok(0) && !c.refused()) { b" ns\n" } else { b" ns FAIL rc=-1\n" });

    // The poller may hold the ring mid-pass: a destroy then answers `Closed` and hands the ring back.
    let mut ring = ring;
    for _ in 0..1000 {
        match sys::ring::destroy(ring) {
            Ok(()) => return,
            Err((_, back)) => ring = back,
        }
        let _ = sys::yield_now();
    }
    match sys::ring::destroy(ring) {
        Ok(()) => {}
        Err((e, _)) => {
            abi.write(b"[VSBENCH] sqpoll: FAIL rc=");
            put_i(abi, -(e.code() as i64));
            abi.write(b" (destroy)\n");
        }
    }
}
