// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `ipc-roundtrip` server loop, one source for both binaries.
//! The peer is an exec'd image. A forked child inherits no capability table, and an endpoint's owner is fixed at seed time by image name.

use azos_libsys as sys;

use crate::ipc_proto::{frame, port, ring, v2, IPC_SENTINEL};

/// Serve until the sentinel or `bound` exchanges.
/// `SYS_IPC_REPLY_ACCEPT` answers one request and takes the next in one crossing, so a round trip is two traps. Reply and accept as two calls would add a trap the published numbers do not include.
pub fn serve_loop(bound: u64) -> ! {
    let mut served = 0u64;
    // A request already taken by the previous `reply_accept`.
    let mut next: Option<sys::ipc::Request> = None;
    while served < bound {
        let req = match next.take() {
            Some(r) => r,
            None => match sys::ipc::accept() {
                // `delivered == false`: the kernel did not copy the payload, so `words` is undefined. Drop it. The client's own failure path reports it.
                Some(r) if r.delivered => r,
                // Nobody is waiting. A spin here would be charged to the client as latency.
                _ => { sys::yield_now(); continue; }
            },
        };
        let w = req.words[0];
        // Ring lanes. The page capability arrived moved, in `a5`. Map it, answer, serve until the client stops, then take fast calls again.
        if w == ring::RING_SETUP {
            let va = sys::call_error::word_of(sys::mem::map(req.moved_cap));
            let first = if va > 0 { w.wrapping_add(1) } else { va as u64 };
            let _ = sys::ipc::reply(req.handle, [first, 0, 0, 0]);
            if va > 0 { ring_serve(va as usize); }
            continue;
        }
        if w == frame::FRAME_SETUP {
            let va = sys::call_error::word_of(sys::mem::map(req.moved_cap));
            let mut p = None;
            if va > 0 {
                let r = sys::SpscBytes { base: va as usize, cap: frame::FRAME_RING_SLOTS, slot_bytes: frame::FRAME_SLOT_BYTES };
                p = Some(sys::BytesProducer::new(r));
            }
            let first = if va > 0 { w.wrapping_add(1) } else { va as u64 };
            let _ = sys::ipc::reply(req.handle, [first, 0, 0, 0]);
            if let Some(p) = p { frame_produce(p, req.words[1]); }
            continue;
        }
        if w == port::PORT_SETUP {
            let _ = sys::ipc::reply(req.handle, [w.wrapping_add(1), 0, 0, 0]);
            port_serve();
            continue;
        }
        if w == v2::V2_SETUP {
            let _ = sys::ipc::reply(req.handle, [w.wrapping_add(1), 0, 0, 0]);
            v2_serve();
            continue;
        }
        let answer = [w.wrapping_add(1), 0, 0, 0];
        // Answer the sentinel before leaving, or the client's last call fails on a vanished peer. Plain reply: nothing follows it.
        if w == IPC_SENTINEL {
            let _ = sys::ipc::reply(req.handle, answer);
            break;
        }
        served += 1;
        // `Ok(Some)` is the next request. `Ok(None)` replied and the bounded wait was empty. `Err` reached nobody. Either miss falls through to `accept`.
        if let Ok(Some(r)) = sys::ipc::reply_accept(req.handle, answer) {
            if r.delivered { next = Some(r); }
        }
    }
    sys::exit(0);
    #[expect(unreachable_code, reason = "The server entry keeps a fallback after the exit syscall")]
    loop {}
}

/// Descriptor-form lanes until `V2_END`. Reply and the next accept are two calls. That is what these lanes price. An empty poll yields.
fn v2_serve() {
    use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
    loop {
        let mut m = MsgDesc::default();
        let Ok(Some(h)) = sys::ipc::accept_msg_poll(&mut m) else {
            sys::yield_now();
            continue;
        };
        let w = m.words[0];
        let mut r = MsgDesc { version: MSG_VERSION, n_words: 1, ..MsgDesc::default() };
        r.words[0] = w.wrapping_add(1);
        let _ = sys::ipc::reply_msg(h, &mut r);
        if w == v2::V2_END {
            return;
        }
    }
}

/// `ipc-roundtrip-port`: answer `w + 1` until `PORT_END`. A port that cannot be made or bound serves nothing, and the client's calls fall back to the ordinary loop.
fn port_serve() {
    use azos_srv::sys::Port;
    struct Echo {
        done: bool,
    }
    impl azos_srv::Handler<Port> for Echo {
        fn call(&mut self, _k: &mut Port, _h: u64, req: &sys::MsgDesc, rep: &mut sys::MsgDesc) {
            let w = req.words[0];
            rep.n_words = 1;
            rep.words[0] = w.wrapping_add(1);
            self.done = w == port::PORT_END;
        }
    }
    let Ok(p) = Port::create() else {
        sys::println(b"[vssrv] ipc-roundtrip-port: no port");
        return;
    };
    if let Err(e) = p.bind_served(1) {
        sys::println(match e {
            azos_srv::sys::ServedError::NoEndpoint => b"[vssrv] ipc-roundtrip-port: no endpoint to serve".as_slice(),
            azos_srv::sys::ServedError::Refused { .. } => b"[vssrv] ipc-roundtrip-port: endpoint.bench would not bind".as_slice(),
        });
    } else {
        let mut srv = azos_srv::Server::new(p);
        let mut h = Echo { done: false };
        while !h.done {
            srv.turn(&mut h);
        }
    }
}

/// Ring lanes: pop a request and answer as its tag says.
fn ring_serve(base: usize) {
    let req = sys::SpscRing { base, cap: ring::RING_CAP };
    let resp = sys::SpscRing { base: base + ring::RING_RESP_OFFSET, cap: ring::RING_CAP };
    let mut st = sys::RingStats::default();
    let (mut items, mut ops0) = (0u64, 0u64);
    loop {
        let v = sys::ring_pop(&req, &mut st);
        match v >> 56 {
            ring::TAG_PING => sys::ring_push(&resp, v.wrapping_add(1), &mut st),
            ring::TAG_STREAM => {
                if items == 0 { ops0 = st.waits + st.wakes; }
                items += 1;
            }
            ring::TAG_STREAM_END => {
                let ops = (st.waits + st.wakes).saturating_sub(ops0);
                sys::ring_push(&resp, (items << 32) | (ops & 0xFFFF_FFFF), &mut st);
                sys::ring_push(&resp, hart(), &mut st);
                items = 0;
            }
            ring::TAG_STOP => {
                sys::ring_push(&resp, ring::RING_STOP_ACK, &mut st);
                return;
            }
            _ => {}
        }
    }
}

/// Frame-stream producer: `n` frames, sleeping on a full ring (ring 3 may wait, the kernel producer never does), then a stats frame of this side's `(waits, wakes)`.
fn frame_produce(mut p: sys::BytesProducer, n: u64) {
    let mut st = sys::RingStats::default();
    let mut i = 0u64;
    while i <= n {
        if p.is_full() {
            if let sys::RingSleep::Wait { addr, expected } = p.producer_sleep() {
                st.waits += 1;
                let _ = sys::futex::wait(addr, expected, sys::RING_WAIT_NS);
                p.producer_woke();
            }
            continue;
        }
        let r = if i < n {
            p.push_with(0, |dst, room| frame::frame_fill(dst, room, i))
        } else {
            let mut s = [0u8; frame::FRAME_STATS_BYTES];
            s[..8].copy_from_slice(&st.waits.to_le_bytes());
            s[8..].copy_from_slice(&st.wakes.to_le_bytes());
            p.push(0, &s)
        };
        if r == sys::Publish::Wake {
            st.wakes += 1;
            let _ = sys::futex::wake(p.ring().base, 1);
        }
        i += 1;
    }
}

/// This task's hart: slot 4 of `DOMAIN_TASKINFO`.
fn hart() -> u64 {
    let mut buf = [0u8; sys::TASKINFO_BYTES];
    if sys::taskinfo(&mut buf) != Ok(sys::TASKINFO_BYTES) { return u64::MAX; }
    u64::from_le_bytes([buf[32], buf[33], buf[34], buf[35], buf[36], buf[37], buf[38], buf[39]])
}
