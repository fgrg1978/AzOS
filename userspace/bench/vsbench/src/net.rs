// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Network lanes: NIC egress, UDP and TCP bulk.
use crate::bench_core::{batch, ticks_to_ns, Abi, Net, Proc, N_EGRESS, N_NET, N_PPS, NICQ_BATCH, NICQ_BUF, NICQ_DATA, NICQ_ETHERTYPE, NICQ_FRAME, NICQ_MAC, NICQ_SLOTS, NICQ_START, NICQ_STOP, PPS_FULL, PPS_SMALL, TCP_BULK_BYTES, TCP_CHUNK, TCP_CMD_RX, TCP_CMD_TX, TCP_DONE, TCP_STALL_NS};
use crate::{put_i, put_u, report, fail_line};

/// Datagrams that leave through the NIC. `udp-roundtrip` is loopback and never reaches a driver. Destination is the limited broadcast, so no ARP and no received frame.
/// Each send is timed alone and only accepted sends are summed: ns/op is per frame on the ring. A refused send (TX ring full) is counted and excluded. Whether QEMU has drained the ring is host timing, not guest work. The two clock reads are in every sample on both kernels.
pub(crate) fn nic_egress_lane(abi: &(impl Abi + Net), floor_ns: u64) {
    if !abi.net_ready() {
        abi.write(b"[VSBENCH] nic-egress: no usable network, no number\n");
        return;
    }
    if let Err(code) = abi.egress_setup() {
        abi.write(b"[VSBENCH] nic-egress: setup failed rc=");
        put_i(abi, code);
        abi.write(b"\n");
        return;
    }
    // Warm-up, and the NIC check: with no NIC every send is refused.
    let mut warm = 0u64;
    for _ in 0..16 {
        if abi.egress_send() { warm += 1; }
    }
    if warm == 0 {
        abi.write(b"[VSBENCH] nic-egress: every send refused (no NIC?), no number\n");
        return;
    }
    let mut sent = 0u64;
    let mut ticks = 0u64;
    let mut attempts = 0u64;
    while sent < N_EGRESS && attempts < N_EGRESS * 20 {
        attempts += 1;
        let t0 = crate::bench_core::rdtime();
        let ok = abi.egress_send();
        let t1 = crate::bench_core::rdtime();
        if ok {
            ticks += t1 - t0;
            sent += 1;
        }
    }
    if sent == 0 {
        abi.write(b"[VSBENCH] nic-egress: every timed send refused, no number\n");
        return;
    }
    report(abi, b"nic-egress", ticks, sent, floor_ns);
    abi.write(b"[VSBENCH] nic-egress: sent=");
    put_u(abi, sent);
    abi.write(b" refused=");
    put_u(abi, attempts - sent);
    abi.write(b"\n");
    // Only here: the socket is set up and the NIC took frames.
    pps_lane(abi, b"net-pps-64", PPS_SMALL, floor_ns);
    pps_lane(abi, b"net-pps-1500", PPS_FULL, floor_ns);
}

/// Sustained transmit rate for one frame size: [`N_PPS`] datagrams as fast as the kernel takes them, refused sends and the yield after each included. ns/op is the inverse of the frames per second.
fn pps_lane(abi: &(impl Abi + Net), label: &[u8], payload: usize, floor_ns: u64) {
    let (mut sent, mut refused) = (0u64, 0u64);
    let t0 = crate::bench_core::rdtime();
    while sent < N_PPS && refused < N_PPS * 100 {
        if abi.egress_send_len(payload) {
            sent += 1;
        } else {
            refused += 1;
            abi.yield_now();
        }
    }
    let ticks = crate::bench_core::rdtime() - t0;
    if sent < N_PPS {
        fail_line(abi, label, -110);
        return;
    }
    report_rate(abi, label, ticks, sent, floor_ns, b"refused=", refused);
    abi.write(b"\n");
}

/// The lane's number and its line of detail, left open.
fn report_rate(abi: &impl Abi, label: &[u8], ticks: u64, frames: u64, floor_ns: u64, what: &[u8], n: u64) {
    report(abi, label, ticks, frames, floor_ns);
    abi.write(b"[VSBENCH] ");
    abi.write(label);
    abi.write(b": ");
    put_u(abi, (frames as u128 * 1_000_000_000 / ticks_to_ns(ticks).max(1) as u128) as u64);
    abi.write(b" frames/s guest clock, ");
    abi.write(what);
    put_u(abi, n);
}

/// A frame of the `nicq` lanes from `mac`. The destination is the source program's, which takes any.
fn nicq_frame(mac: [u8; 6], what: u8) -> [u8; NICQ_FRAME] {
    let mut f = [0u8; NICQ_FRAME];
    f[..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
    f[6..12].copy_from_slice(&mac);
    f[12..14].copy_from_slice(&NICQ_ETHERTYPE);
    f[14] = what;
    f
}

/// `nicq-tx-pps` and `nicq-rx-pps`: 64-byte frames through a NIC queue this program holds, one packet ring each way and no frame
/// through the stack: `Cap<NicQueue>` on AzOS, `AF_XDP` in copy mode on Linux. Both copy each frame once in the program and once in the
/// kernel, and both call the kernel only when it asks. A system without the queue prints why and no number.
pub(crate) fn nicq_lanes(abi: &(impl Abi + Net), floor_ns: u64) {
    let mac = match abi.nicq_open() {
        Ok(mac) => mac,
        Err(code) => {
            abi.write(b"[VSBENCH] nicq: no NIC queue for this program rc=");
            put_i(abi, code);
            abi.write(b" (-1 no second NIC or no grant), no number\n");
            return;
        }
    };
    if mac != NICQ_MAC {
        abi.write(b"[VSBENCH] nicq: eth1 is not the NIC the frame source is on, no number\n");
        return;
    }
    nicq_tx_lane(abi, mac, floor_ns);
    nicq_rx_lane(abi, mac, floor_ns);
}

/// [`N_PPS`] frames, from the first push until the kernel has handed the last one to the NIC. Rings found full and the yield after
/// each are in the time, as in [`pps_lane`].
fn nicq_tx_lane(abi: &(impl Abi + Net), mac: [u8; 6], floor_ns: u64) {
    let frame = nicq_frame(mac, NICQ_DATA);
    let (mut sent, mut full) = (0u64, 0u64);
    let wait = |full: &mut u64| {
        *full += 1;
        abi.nicq_flush();
        abi.yield_now();
        *full < N_PPS * 100
    };
    let t0 = crate::bench_core::rdtime();
    let done = loop {
        if sent == N_PPS {
            abi.nicq_flush();
            while !abi.nicq_all_sent() {
                if !wait(&mut full) { break; }
            }
            break abi.nicq_all_sent();
        }
        if abi.nicq_push(&frame) {
            sent += 1;
            if sent % NICQ_BATCH == 0 { abi.nicq_flush(); }
        } else if !wait(&mut full) {
            break false;
        }
    };
    let ticks = crate::bench_core::rdtime() - t0;
    if !done {
        fail_line(abi, b"nicq-tx-pps", -110);
        return;
    }
    report_rate(abi, b"nicq-tx-pps", ticks, sent, floor_ns, b"full=", full);
    abi.write(b"\n");
}

/// [`N_PPS`] frames off the receive ring while the source on the host sends faster than the guest takes. The first ring of them is
/// not timed. `lost` counts what the guest did not keep up with. With none lost the source was the slower one: no number, `FAIL` -75.
fn nicq_rx_lane(abi: &(impl Abi + Net), mac: [u8; 6], floor_ns: u64) {
    let mut buf = [0u8; NICQ_BUF];
    // Frames taken, the last one's sequence number, empty looks.
    let mut take = |n: u64, empty: &mut u64| -> Option<u32> {
        let (mut got, mut last) = (0u64, 0u32);
        let mut moved_at = crate::bench_core::rdtime();
        while got < n {
            let Some((at, len)) = abi.nicq_pop(&mut buf) else {
                *empty += 1;
                if ticks_to_ns(crate::bench_core::rdtime() - moved_at) > TCP_STALL_NS { return None; }
                abi.yield_now();
                continue;
            };
            let f = &buf[at..at + len];
            if len >= 19 && f[12..14] == NICQ_ETHERTYPE && f[14] == NICQ_DATA {
                got += 1;
                last = u32::from_be_bytes([f[15], f[16], f[17], f[18]]);
                moved_at = crate::bench_core::rdtime();
            }
        }
        Some(last)
    };
    let say = |what: u8| {
        let sent = abi.nicq_push(&nicq_frame(mac, what));
        abi.nicq_flush();
        sent
    };
    let mut empty = 0u64;
    let first = if say(NICQ_START) { take(NICQ_SLOTS as u64, &mut empty) } else { None };
    empty = 0;
    let t0 = crate::bench_core::rdtime();
    let last = if first.is_some() { take(N_PPS, &mut empty) } else { None };
    let ticks = crate::bench_core::rdtime() - t0;
    say(NICQ_STOP);
    let Some((first, last)) = first.zip(last) else {
        fail_line(abi, b"nicq-rx-pps", -110);
        return;
    };
    let lost = (last.wrapping_sub(first) as u64).saturating_sub(N_PPS);
    if lost == 0 {
        fail_line(abi, b"nicq-rx-pps", -75);
        return;
    }
    report_rate(abi, b"nicq-rx-pps", ticks, N_PPS, floor_ns, b"lost=", lost);
    abi.write(b" empty=");
    put_u(abi, empty);
    abi.write(b"\n");
}

/// UDP round trip against a local peer. Both sides poll and yield: AzOS `recv` returns empty, so a blocking Linux `recv` would be a different algorithm under one label.
pub(crate) fn net_lane(abi: &(impl Abi + Net + Proc), floor_ns: u64) {
    if !abi.net_ready() {
        abi.write(b"[VSBENCH] udp-rt: no usable network, no number\n");
        return;
    }
    const P_CLIENTE: u16 = 7100;
    const P_ECO: u16 = 7101;

    match abi.spawn_peer_raw() {
        Some(true) => {
            // Echo side. Ports mirrored relative to the client.
            if abi.net_setup(P_ECO, P_CLIENTE).is_ok() {
                // Margin above the measured count: if the echo dies first, the client exhausts its poll budget and reports nothing.
                abi.net_echo(N_NET * 4);
            }
            abi.exit_child();
        }
        Some(false) => {}
        None => {
            abi.write(b"[VSBENCH] udp-rt: could not fork the peer, no number\n");
            return;
        }
    }

    if let Err(code) = abi.net_setup(P_CLIENTE, P_ECO) {
        abi.write(b"[VSBENCH] udp-rt: setup failed rc=");
        put_i(abi, code);
        abi.write(b" (-1 no IP, -2xxx socket, -3xxx bind, -4xxx connect)\n");
        return;
    }

    // The child may not have bound yet. Establishing the trip is discarded, as in the IPC lane.
    let mut listo = false;
    for _ in 0..8 {
        if abi.net_round_trip().is_some() { listo = true; break; }
    }
    if !listo {
        abi.net_stop_echo();
        abi.write(b"[VSBENCH] udp-rt: the peer never answered, no number\n");
        return;
    }

    let mut fallo = false;
    let t = batch(N_NET, || {
        if abi.net_round_trip().is_none() { fallo = true; }
    });
    // The echo exits on this; it would otherwise poll for the rest of the run.
    if !cfg!(feature = "echo-stop-canary") { abi.net_stop_echo(); }
    if fallo {
        abi.write(b"[VSBENCH] udp-rt: a round trip never came back, no number\n");
    } else {
        report(abi, b"udp-roundtrip", t, N_NET, floor_ns);
    }
}

/// `tcp-bulk-tx` sends [`TCP_BULK_BYTES`] and `tcp-bulk-rx` receives them, over QEMU user networking. One op is one KiB: ns/op is guest nanoseconds per KiB, and under `-icount shift=0` (the TCP pass of `tools/bench/vsbench_compare.sh`) instructions per KiB of the whole guest at one hart.
/// Non-blocking, and a yield when nothing moved, on both kernels. AzOS cannot block in `send` or `recv`, and in a `bench-minimal` boot a `recv` is what processes frames, ACKs included, so a `send` that took nothing is followed by a `recv` before the yield. The clock covers the whole transfer, request to last byte (rx) or to the peer's [`TCP_DONE`] (tx). Slirp and the peer run on host threads: polling while they work is counted and depends on the host. Read the spread before a difference.
pub(crate) fn tcp_bulk_lanes(abi: &(impl Abi + Net), floor_ns: u64) {
    let Some(port) = abi.tcp_peer_port() else {
        abi.write(b"[VSBENCH] tcp-bulk: no host peer on this boot (the TCP pass \
of tools/bench/vsbench_compare.sh brings one), no number\n");
        return;
    };
    tcp_bulk_one(abi, port, true, floor_ns);
    tcp_bulk_one(abi, port, false, floor_ns);
}

/// TCP bulk data buffer, one chunk reused. Static: [`TCP_CHUNK`] is more than a ring-3 stack should carry.
struct TcpBuf(core::cell::UnsafeCell<[u8; TCP_CHUNK]>);
unsafe impl Sync for TcpBuf {}
static TCP_BUF: TcpBuf = TcpBuf(core::cell::UnsafeCell::new([0xA5; TCP_CHUNK]));

fn tcp_bulk_one(abi: &(impl Abi + Net), port: u16, tx: bool, floor_ns: u64) {
    let label: &[u8] = if tx { b"tcp-bulk-tx" } else { b"tcp-bulk-rx" };
    if let Err(code) = abi.tcp_open(port) {
        fail_line(abi, label, code);
        return;
    }
    // Single-threaded: the only reference to the buffer while this runs.
    let buf = unsafe { &mut *TCP_BUF.0.get() };
    let total = TCP_BULK_BYTES as usize;
    let n = (total as u32).to_be_bytes();
    let req = [if tx { TCP_CMD_TX } else { TCP_CMD_RX }, n[0], n[1], n[2], n[3]];
    let mut calls = 0u64;
    let mut empty = 0u64;
    let mut one = [0u8; 1];
    // Last byte moved. A poll that moved nothing counts and yields. `TCP_STALL_NS` without progress fails the lane (-110).
    let mut stalled_at = crate::bench_core::rdtime();
    let idle = |empty: &mut u64, at: &mut u64, moved: bool| -> Result<(), i64> {
        let now = crate::bench_core::rdtime();
        if moved { *at = now; return Ok(()); }
        *empty += 1;
        if ticks_to_ns(now - *at) > TCP_STALL_NS { return Err(-110); }
        abi.yield_now();
        Ok(())
    };

    let t0 = crate::bench_core::rdtime();
    let res: Result<(), i64> = (|| {
        let mut off = 0usize;
        while off < req.len() {
            let r = abi.tcp_send(&req[off..]);
            if r < 0 { return Err(-1000 + r as i64); }
            off += r as usize;
            idle(&mut empty, &mut stalled_at, r > 0)?;
        }
        let mut done = 0usize;
        if tx {
            while done < total {
                let len = (total - done).min(TCP_CHUNK);
                let r = abi.tcp_send(&buf[..len]);
                if r < 0 { return Err(-2000 + r as i64); }
                if r > 0 {
                    done += r as usize;
                    calls += 1;
                } else {
                    // Nothing taken: let the stack read its ACKs. The peer sends nothing before the last byte, so a byte here is a protocol error.
                    let g = abi.tcp_recv(&mut one);
                    if g != 0 { return Err(-3000 + g as i64); }
                }
                idle(&mut empty, &mut stalled_at, r > 0)?;
            }
            // The peer's answer: every byte reached its `read`.
            loop {
                let g = abi.tcp_recv(&mut one);
                if g < 0 { return Err(-4000 + g as i64); }
                if g > 0 {
                    if one[0] != TCP_DONE { return Err(-4999); }
                    break;
                }
                idle(&mut empty, &mut stalled_at, false)?;
            }
        } else {
            while done < total {
                let len = (total - done).min(TCP_CHUNK);
                let r = abi.tcp_recv(&mut buf[..len]);
                if r < 0 { return Err(-5000 + r as i64); }
                if r > 0 {
                    done += r as usize;
                    calls += 1;
                }
                idle(&mut empty, &mut stalled_at, r > 0)?;
            }
        }
        Ok(())
    })();
    let t1 = crate::bench_core::rdtime();
    abi.tcp_close();
    if let Err(code) = res {
        // -110: no progress for TCP_STALL_NS.
        fail_line(abi, label, code);
        return;
    }
    report(abi, label, t1 - t0, TCP_BULK_BYTES / 1024, floor_ns);
    let ns = ticks_to_ns(t1 - t0).max(1);
    abi.write(b"[VSBENCH] ");
    abi.write(label);
    abi.write(b": ");
    put_u(abi, TCP_BULK_BYTES);
    abi.write(b" bytes, ");
    put_u(abi, (TCP_BULK_BYTES as u128 * 1_000_000_000 / ns as u128) as u64);
    abi.write(b" bytes/s guest clock, ");
    put_u(abi, calls);
    abi.write(if tx { b" sends" } else { b" recvs" });
    abi.write(b" that moved data, ");
    put_u(abi, empty);
    abi.write(b" empty polls, ");
    put_u(abi, abi.tcp_send_refused());
    abi.write(b" sends refused\n");
}
