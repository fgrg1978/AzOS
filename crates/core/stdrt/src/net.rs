// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A socket is a network object the program's row lets it make (`ty::NET`). Blocking read, write, and accept poll with
//! absolute sleeps in userspace. A dial waits in the kernel.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::netpure::{self, Addr, Backoff, Kind, Op, RecvStep};
use crate::sys::{invoke_args, invoke_reads, invoke_values, invoke_writes, syscall6};
use crate::time;
use azos_abi::cap::{ty, HandleWord, CAP_NULL};
use azos_abi::invoke as inv;
use azos_abi::syscall_nr::{SYS_CAP_CLOSE, SYS_CAP_INFO, CAP_INFO_LOOKUP};

pub use crate::netpure::{Addr as SockAddr, Kind as ErrKind};

const CLOSING: u32 = 1 << 31;
const BIND_TRIES: usize = 16;

pub struct Socket {
    h: HandleWord,
    /// Low bits count active holds. [`CLOSING`] blocks new ones.
    busy: AtomicU32,
    stream: bool,
    nonblocking: AtomicBool,
    /// Zero disables the timeout.
    read_timeout_ns: AtomicU64,
    write_timeout_ns: AtomicU64,
    read_shut: AtomicBool,
}

fn authority() -> Option<HandleWord> {
    let r = unsafe { syscall6(SYS_CAP_INFO, 0, CAP_INFO_LOOKUP, ty::NET.raw() as u64, 0, 0, 0) };
    (r > 0).then_some(r as HandleWord)
}

/// The constructor `OP` of the network authority: the object's handle. A program with no grant is `PermissionDenied`.
fn make<const OP: u16>(addr: &Addr, w2: u64, why: Op) -> Result<HandleWord, Kind> {
    let authority = authority().ok_or(Kind::PermissionDenied)?;
    let mut raw = [0u8; netpure::SOCKADDR_LEN];
    let len = addr.encode(&mut raw);
    let (h, _) = invoke_reads::<OP>(authority, &raw[..len], w2, 0);
    HandleWord::try_from(h).map_err(|_| netpure::kind_of(h, why))
}

/// [`make`] at `addr`, and the port taken. Nothing reports a port the stack chose, so port 0 draws from the ephemeral range here;
/// a port already taken tries another.
fn make_at<const OP: u16>(addr: &Addr, why: Op) -> Result<(HandleWord, u16), Kind> {
    if addr.port() != 0 {
        return make::<OP>(addr, 0, why).map(|h| (h, addr.port()));
    }
    for _ in 0..BIND_TRIES {
        let port = random_ephemeral_port();
        match make::<OP>(&addr.with_port(port), 0, why) {
            Ok(h) => return Ok((h, port)),
            Err(Kind::AddrInUse) => {}
            Err(e) => return Err(e),
        }
    }
    Err(Kind::AddrInUse)
}

impl Socket {
    /// A connection to `addr`. The handshake waits in the kernel until `deadline_ns` (absolute), or for the stack's own time.
    pub fn dial(addr: &Addr, deadline_ns: Option<u64>) -> Result<Socket, Kind> {
        make::<{ inv::NET_CONNECT }>(addr, deadline_ns.unwrap_or(u64::MAX), Op::Connect).map(|h| Socket::from_handle(h, true))
    }

    /// A listener at `addr` and its port.
    pub fn listener(addr: &Addr) -> Result<(Socket, u16), Kind> {
        make_at::<{ inv::NET_LISTEN }>(addr, Op::Listen).map(|(h, port)| (Socket::from_handle(h, true), port))
    }

    /// A UDP port at `addr` and its number.
    pub fn port(addr: &Addr) -> Result<(Socket, u16), Kind> {
        make_at::<{ inv::NET_DGRAM }>(addr, Op::Bind).map(|(h, port)| (Socket::from_handle(h, false), port))
    }

    fn from_handle(h: HandleWord, stream: bool) -> Socket {
        Socket {
            h,
            busy: AtomicU32::new(0),
            stream,
            nonblocking: AtomicBool::new(false),
            read_timeout_ns: AtomicU64::new(0),
            write_timeout_ns: AtomicU64::new(0),
            read_shut: AtomicBool::new(false),
        }
    }

    /// Take a hold. Drop it before sleeping so another thread can close the socket.
    fn hold(&self) -> Option<Held<'_>> {
        let mut s = self.busy.load(Ordering::Acquire);
        loop {
            if s & CLOSING != 0 {
                return None;
            }
            match self.busy.compare_exchange_weak(s, s + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Held { sock: self }),
                Err(now) => s = now,
            }
        }
    }

    pub fn is_stream(&self) -> bool {
        self.stream
    }

    /// No timeout. A nonblocking listener with an empty queue returns `WouldBlock`.
    /// The kernel returns only the new handle, not the peer address.
    pub fn accept(&self) -> Result<Socket, Kind> {
        let mut backoff = Backoff::new();
        loop {
            let r = {
                let held = self.hold().ok_or(Kind::InvalidInput)?;
                invoke_values::<{ inv::NET_ACCEPT }>(held.h(), [0; 4]).0
            };
            if r >= 0 {
                return Ok(Socket::from_handle(r as HandleWord, true));
            }
            if netpure::kind_of(r, Op::Accept) != Kind::WouldBlock {
                return Err(netpure::kind_of(r, Op::Accept));
            }
            self.wait(&mut backoff, None)?;
        }
    }

    pub fn multicast_v4(&self, group: [u8; 4], join: bool) -> Result<(), Kind> {
        if self.stream {
            return Err(Kind::InvalidInput);
        }
        let held = self.hold().ok_or(Kind::InvalidInput)?;
        let w = [u32::from_be_bytes(group) as u64, 0, 0, 0];
        let (r, _) = if join {
            invoke_values::<{ inv::NET_MCAST_JOIN }>(held.h(), w)
        } else {
            invoke_values::<{ inv::NET_MCAST_LEAVE }>(held.h(), w)
        };
        if r < 0 {
            return Err(netpure::kind_of(r, Op::Bind));
        }
        Ok(())
    }

    pub fn set_nonblocking(&self, on: bool) {
        self.nonblocking.store(on, Ordering::Release);
    }

    pub fn nonblocking(&self) -> bool {
        self.nonblocking.load(Ordering::Acquire)
    }

    /// `None` turns the timeout off. The caller rejects `Some(0)`.
    pub fn set_read_timeout_ns(&self, ns: Option<u64>) {
        self.read_timeout_ns.store(ns.unwrap_or(0), Ordering::Release);
    }

    pub fn set_write_timeout_ns(&self, ns: Option<u64>) {
        self.write_timeout_ns.store(ns.unwrap_or(0), Ordering::Release);
    }

    pub fn read_timeout_ns(&self) -> Option<u64> {
        Some(self.read_timeout_ns.load(Ordering::Acquire)).filter(|&n| n != 0)
    }

    pub fn write_timeout_ns(&self) -> Option<u64> {
        Some(self.write_timeout_ns.load(Ordering::Acquire)).filter(|&n| n != 0)
    }

    /// Stream EOF is `Ok(0)`. A nonblocking read, or one past its timeout, is `WouldBlock`.
    pub fn recv(&self, buf: &mut [u8]) -> Result<usize, Kind> {
        self.recv_inner(buf, None).map(|(n, _)| n)
    }

    pub fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Addr), Kind> {
        let (n, from) = self.recv_inner(buf, None)?;
        Ok((n, from.ok_or(Kind::Other)?))
    }

    /// The next datagram `peer` sent. One of another sender is dropped, inside the one timeout.
    pub fn recv_of(&self, buf: &mut [u8], peer: &Addr) -> Result<usize, Kind> {
        self.recv_inner(buf, Some(peer)).map(|(n, _)| n)
    }

    fn recv_inner(&self, buf: &mut [u8], only: Option<&Addr>) -> Result<(usize, Option<Addr>), Kind> {
        if buf.is_empty() {
            return Ok((0, None));
        }
        let deadline = netpure::deadline(time::now_ns(), self.read_timeout_ns.load(Ordering::Acquire));
        let mut backoff = Backoff::new();
        loop {
            if self.read_shut.load(Ordering::Acquire) {
                return Ok((0, None));
            }
            let len = buf.len().min(netpure::RECV_MAX);
            let mut raw = [0u8; netpure::SOCKADDR_LEN];
            let r = {
                let held = self.hold().ok_or(Kind::InvalidInput)?;
                if self.stream {
                    invoke_writes::<{ inv::NET_RECV }>(held.h(), &mut buf[..len], 0, 0).0
                } else {
                    invoke_args::<{ inv::NET_RECVFROM }, _>(held.h(), (&mut buf[..len], &mut raw)).0
                }
            };
            match netpure::recv_step(self.stream, r) {
                RecvStep::Data(n) => {
                    let from = Addr::decode(&raw);
                    if netpure::is_from(only, from.as_ref()) {
                        return Ok((n, from));
                    }
                    if deadline.is_some_and(|d| time::now_ns() >= d) {
                        return Err(Kind::WouldBlock);
                    }
                }
                RecvStep::Wait => self.wait(&mut backoff, deadline)?,
                RecvStep::Eof => return Ok((0, None)),
                RecvStep::Refused(kind) => return Err(kind),
            }
        }
    }

    /// Send on a stream; it may take less than `buf`.
    pub fn send(&self, buf: &[u8]) -> Result<usize, Kind> {
        self.send_inner(buf, None)
    }

    /// Send one datagram, whole.
    pub fn send_to(&self, buf: &[u8], to: &Addr) -> Result<usize, Kind> {
        if !matches!(to, Addr::V4 { .. }) {
            return Err(Kind::Unsupported);
        }
        self.send_inner(buf, Some(to))
    }

    fn send_inner(&self, buf: &[u8], to: Option<&Addr>) -> Result<usize, Kind> {
        if buf.is_empty() {
            return Ok(0);
        }
        let deadline = netpure::deadline(time::now_ns(), self.write_timeout_ns.load(Ordering::Acquire));
        let mut backoff = Backoff::new();
        let op = if self.stream { Op::SendStream } else { Op::SendDgram };
        loop {
            // A datagram goes whole or is refused; a stream takes what its window admits and answers the count.
            let mut raw = [0u8; netpure::SOCKADDR_LEN];
            let r = {
                let held = self.hold().ok_or(Kind::BrokenPipe)?;
                match to {
                    Some(a) => {
                        a.encode(&mut raw);
                        invoke_args::<{ inv::NET_SENDTO }, _>(held.h(), (buf, &raw)).0
                    }
                    None => invoke_reads::<{ inv::NET_SEND }>(held.h(), buf, 0, 0).0,
                }
            };
            if r > 0 {
                return Ok(r as usize);
            }
            // A full send window returns 0. Degraded mode can refuse a write with Again for a while.
            if r == 0 || (r < 0 && netpure::kind_of(r, op) == Kind::WouldBlock) {
                self.wait(&mut backoff, deadline)?;
                continue;
            }
            return Err(netpure::kind_of(r, op));
        }
    }

    fn wait(&self, backoff: &mut Backoff, deadline: Option<u64>) -> Result<(), Kind> {
        if self.nonblocking.load(Ordering::Acquire) {
            return Err(Kind::WouldBlock);
        }
        match backoff.next_wake(time::now_ns(), deadline) {
            Some(wake) => {
                time::sleep_until(wake);
                Ok(())
            }
            None => Err(Kind::WouldBlock),
        }
    }

    /// Later reads see EOF. The native ABI has no write-side half-close.
    pub fn shutdown_read(&self) {
        self.read_shut.store(true, Ordering::Release);
    }

    /// Idempotent. Waits out active holds so a reused handle cannot be touched by an
    /// earlier call. A pending TCP handshake can stall the close.
    pub fn close(&self) {
        self.read_shut.store(true, Ordering::Release);
        if self.busy.fetch_or(CLOSING, Ordering::AcqRel) & CLOSING != 0 {
            return;
        }
        while self.busy.load(Ordering::Acquire) != CLOSING {
            time::sleep_until(time::now_ns().saturating_add(Backoff::FIRST_NS));
        }
        // SAFETY: a plain call on a handle this socket owns and nothing
        // holds; a stale one answers an error, which changes nothing the
        // caller can do.
        unsafe { syscall6(SYS_CAP_CLOSE, self.h as u64, 0, 0, 0, 0, 0) };
    }
}

struct Held<'a> {
    sock: &'a Socket,
}

impl Held<'_> {
    fn h(&self) -> HandleWord {
        self.sock.h
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.sock.busy.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.close();
    }
}

/// `0.0.0.0` until the interface has a lease, and for a program with no network.
pub fn local_ip_v4() -> [u8; 4] {
    let authority = authority().unwrap_or(CAP_NULL.to_word());
    let (r, _) = invoke_values::<{ inv::NET_GETIP }>(authority, [0; 4]);
    (r.max(0) as u32).to_be_bytes()
}

fn random_ephemeral_port() -> u16 {
    let mut b = [0u8; 2];
    if crate::entropy::fill_bytes(&mut b).is_ok() {
        netpure::ephemeral_port(u16::from_le_bytes(b))
    } else {
        // A refused draw falls back to the clock for the next port try.
        netpure::ephemeral_port(time::now_ns() as u16)
    }
}
