// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! TCP streams of this node to its own address: two senders on one stream, a stream nobody reads, a port nobody listens on.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicUsize, Ordering};

use azos_abi::call_error::NetError;
use azos_libsys as sys;
use ntest::{now_ns, Deadline, Tap};
use sys::targets::{NetListener, NetStream};
use sys::{Cap, SockAddr};

/// The ports of the row's grant.
const PORT_PAIR: u16 = 7340;
const PORT_SHORT: u16 = 7341;
const PORT_NOBODY: u16 = 7342;

const CONNECT_MS: u64 = 5_000;

pub fn run(t: &mut Tap) {
    two_senders(t);
    short_send(t);
    refused(t);
}

fn dial(port: u16) -> Result<Cap<NetStream>, NetError> {
    let at = SockAddr::v4(sys::net::address()?.to_be_bytes(), port);
    sys::net::connect(&at, now_ns().saturating_add(CONNECT_MS * 1_000_000))
}

/// A listener on `port` of the node's own address, a dial to it, and the accepted end.
fn pair(port: u16) -> Result<(Cap<NetListener>, Cap<NetStream>, Cap<NetStream>), NetError> {
    let l = sys::net::listen(&SockAddr::v4(sys::net::address()?.to_be_bytes(), port), 0)?;
    let c = dial(port)?;
    let d = Deadline::in_ms(CONNECT_MS);
    loop {
        match sys::net::accept(&l) {
            Err(NetError::WouldBlock) if !d.expired() => sys::yield_now(),
            r => return r.map(|s| (l, c, s)),
        }
    }
}

const PAIR_BYTES: u32 = 16 * 1024;
static STREAM: AtomicUsize = AtomicUsize::new(0);
static ENDED: AtomicU32 = AtomicU32::new(0);
/// Senders whose every byte was taken.
static WHOLE: AtomicU32 = AtomicU32::new(0);
/// The word each sender stopped on (0: none, it ran to its end or its deadline), and the passing refusals it waited out.
static STOPPED: [AtomicI64; 2] = [AtomicI64::new(0), AtomicI64::new(0)];
static WAITED: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

/// Byte `j` of sender `id`: the top bit names the sender, the rest counts.
fn pair_byte(id: u32, j: u32) -> u8 {
    ((id as u8) << 7) | (j & 0x7F) as u8
}

/// A refusal that says "not now" on an open stream: no room in the window or the stack (`Again`), or no kernel memory
/// for the call's buffer while the caller's other calls hold theirs (`NoMemory`). Any other word ends the stream for
/// this test, and the check fails with it.
fn passing(e: NetError) -> bool {
    matches!(e, NetError::WouldBlock | NetError::NoMemory)
}

extern "C" fn sender(_: u64, _: u64, id: u64) -> ! {
    let id = id as u32 & 1;
    let stream = STREAM.load(Ordering::Acquire);
    let d = Deadline::in_ms(30_000);
    let mut part = [0u8; 700];
    let mut j = 0u32;
    while j < PAIR_BYTES && !d.expired() {
        let want = ((j % 7 + 1) * 97).min(PAIR_BYTES - j) as usize;
        for (k, b) in part[..want].iter_mut().enumerate() {
            *b = pair_byte(id, j + k as u32);
        }
        match sys::net::send(stream, &part[..want]) {
            Ok(n) if n <= want => j += n as u32,
            Ok(n) => {
                STOPPED[id as usize].store(n as i64, Ordering::Release);
                break;
            }
            Err(e) if passing(e) => {
                WAITED[id as usize].fetch_add(1, Ordering::AcqRel);
            }
            Err(e) => {
                STOPPED[id as usize].store(e.word() as i64, Ordering::Release);
                break;
            }
        }
        sys::yield_now();
    }
    WHOLE.fetch_add(u32::from(j == PAIR_BYTES), Ordering::AcqRel);
    ENDED.fetch_add(1, Ordering::AcqRel);
    sys::thread_exit(0)
}

fn start(id: u64) -> bool {
    let len = 4 * sys::page_size();
    sys::mem::map_anon(len, sys::Prot::READ_WRITE).is_ok_and(|stack| {
        // SAFETY: fresh pages this thread alone uses, never unmapped; no word to clear and no thread pointer.
        unsafe { sys::thread::create_with_tls(sender, stack.as_ptr() as usize + len, id, core::ptr::null_mut(), 0) }.is_ok()
    })
}

/// Two threads send on one connected stream at once, in parts of many sizes. The peer gets each sender's bytes whole and
/// in its order, and nothing else. Kernel fault: two sends that share a stream without its lock (a byte lost, doubled or
/// moved). Mutant: the TCP send path queues outside the socket's lock.
fn two_senders(t: &mut Tap) {
    let (_l, c, s) = match pair(PORT_PAIR) {
        Ok(p) => p,
        Err(e) => {
            t.check(b"tcp: a stream for two senders", false, e.word());
            return;
        }
    };
    let (reader, closed, send) = match sys::caps::narrow(s.as_ref(), sys::CapPerms::READ, 0, 0) {
        Ok(copy) => {
            let closed = sys::caps::close(s).is_ok();
            let send = sys::net::send(&copy, b"x").map_or_else(|e| e.word(), |n| n as isize);
            (copy, closed, send)
        }
        Err(e) => (s, false, e.word()),
    };
    STREAM.store(c.raw(), Ordering::Release);
    let started = u32::from(start(0)) + u32::from(start(1));
    t.check(b"tcp: two sender threads start", started == 2, started as isize);
    let (mut got, mut wrong, mut recv_stop, mut recv_waited) = ([0u32; 2], 0isize, 0i64, 0u32);
    let mut buf = [0u8; 2048];
    let d = Deadline::in_ms(40_000);
    // One look more after both senders ended: a byte too many is there then.
    loop {
        let last = ENDED.load(Ordering::Acquire) == started;
        match sys::net::recv(&reader, &mut buf) {
            Ok(0) if last || d.expired() => break,
            Ok(0) => sys::yield_now(),
            Ok(n) => {
                for &b in &buf[..n] {
                    let id = usize::from(b >> 7);
                    wrong += isize::from(got[id] >= PAIR_BYTES || b != pair_byte(id as u32, got[id]));
                    got[id] += 1;
                }
            }
            Err(e) if passing(e) && !d.expired() => {
                recv_waited += 1;
                sys::yield_now();
            }
            Err(e) => {
                recv_stop = e.word() as i64;
                break;
            }
        }
    }
    let whole = WHOLE.load(Ordering::Acquire);
    let [stop_a, stop_b] = [0, 1].map(|i| STOPPED[i].load(Ordering::Acquire));
    let [waited_a, waited_b] = [0, 1].map(|i| i64::from(WAITED[i].load(Ordering::Acquire)));
    crate::record::say(b"tcp: two senders: whole, got a, got b, wrong ", &[i64::from(whole), i64::from(got[0]), i64::from(got[1]), wrong as i64]);
    crate::record::say(
        b"tcp: two senders: stop a, stop b, stop recv, waited a, b, recv ",
        &[stop_a, stop_b, recv_stop, waited_a, waited_b, i64::from(recv_waited)],
    );
    t.check(b"tcp: read-only stream copy",
        closed && send == ntest::st(sys::Status::CapPerms) && got.iter().any(|&n| n > 0), send);
    t.check(b"tcp: both senders' bytes were taken", whole == 2, whole as isize);
    t.check(b"tcp: the peer gets both payloads whole and in order", got == [PAIR_BYTES; 2] && wrong == 0, wrong);
}

fn short_byte(at: usize) -> u8 {
    (at.wrapping_mul(7) ^ (at >> 9)) as u8
}

/// A stream whose peer reads nothing takes part of a megabyte and then no more; once the peer reads, the rest goes, and every
/// byte arrives once in order. Kernel faults: a send that answers more than it queued (bytes lost), a window that never closes (a
/// stream that buffers without bound). Mutant: TCP send answers the length asked.
fn short_send(t: &mut Tap) {
    const LEN: usize = 1 << 20;
    let (_l, c, s) = match pair(PORT_SHORT) {
        Ok(p) => p,
        Err(e) => {
            t.check(b"tcp: a stream for a short send", false, e.word());
            return;
        }
    };
    let Ok(mem) = sys::mem::map_anon(LEN, sys::Prot::READ_WRITE) else {
        t.check(b"tcp: a megabyte to send", false, -1);
        return;
    };
    // SAFETY: a fresh mapping of LEN bytes that only this function names, until the unmap below.
    let big = unsafe { core::slice::from_raw_parts_mut(mem.as_ptr(), LEN) };
    for (at, b) in big.iter_mut().enumerate() {
        *b = short_byte(at);
    }
    let (mut sent, stop) = crate::fill::until_full(LEN, |at| sys::net::send(&c, &big[at..]));
    t.check(b"tcp: a stream nobody reads takes part of a megabyte and then nothing", stop == Ok(0) && sent > 0, sent as isize);
    let (mut got, mut wrong) = (0usize, 0usize);
    let mut buf = [0u8; 2048];
    let d = Deadline::in_ms(60_000);
    while got < LEN && !d.expired() {
        if sent < LEN {
            match sys::net::send(&c, &big[sent..]) {
                Ok(n) => sent += n,
                Err(_) => break,
            }
        }
        match sys::net::recv(&s, &mut buf) {
            Ok(0) => sys::yield_now(),
            Ok(n) => {
                wrong += buf[..n].iter().enumerate().filter(|&(k, &b)| b != short_byte(got + k)).count();
                got += n;
            }
            Err(_) => break,
        }
    }
    // SAFETY: this test mapped it, and no use of it is left.
    let _ = unsafe { sys::mem::unmap_anon(mem, LEN) };
    crate::record::say(b"tcp: short send: first stop, sent, got, wrong ", &[stop.map_or_else(|e| e.word() as i64, |n| n as i64), sent as i64, got as i64, wrong as i64]);
    t.check(b"tcp: once the peer reads, every byte arrives once and in order", got == LEN && sent == LEN && wrong == 0, got as isize);
}

/// A dial to a port of the own address where nobody listens is refused, and before its deadline. Kernel fault: a reset in the
/// handshake that is not seen, so the dial waits its deadline out. Mutant: `await_handshake` ignores a reset.
fn refused(t: &mut Tap) {
    let answer = dial(PORT_NOBODY).map(Cap::into_raw);
    let ok = matches!(answer, Err(NetError::Refused | NetError::Reset));
    t.check(b"tcp: a connect nobody listens for is refused, not timed out", ok, answer.map_or_else(NetError::word, |_| 0));
}
