// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Network lanes: NIC egress, UDP and TCP bulk.
use crate::bench_core::{batch, ticks_to_ns, Abi, Net, Proc, N_EGRESS, N_NET, TCP_BULK_BYTES, TCP_CHUNK, TCP_CMD_RX, TCP_CMD_TX, TCP_DONE, TCP_STALL_NS};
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
