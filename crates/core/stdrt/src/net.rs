// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sockets are native capability handles. Blocking read, write, and accept poll with
//! absolute sleeps in userspace. TCP connect waits in the kernel.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::netpure::{self, Addr, Backoff, Kind, Op, RecvStep};
use crate::sys::{invoke, syscall6};
use crate::time;
use azos_abi::invoke as inv;
use azos_abi::syscall_nr::SYS_CAP_CLOSE;

pub use crate::netpure::{Addr as SockAddr, Kind as ErrKind};

const CLOSING: u32 = 1 << 31;
const BIND_TRIES: usize = 16;

pub struct Socket {
    h: u32,
    /// Low bits count active holds. [`CLOSING`] blocks new ones.
    busy: AtomicU32,
    stream: bool,
    connected: AtomicBool,
    nonblocking: AtomicBool,
    /// Zero disables the timeout.
    read_timeout_ns: AtomicU64,
    write_timeout_ns: AtomicU64,
    read_shut: AtomicBool,
}

impl Socket {
    /// An IPv6 datagram socket is `Unsupported`.
    pub fn new(v6: bool, stream: bool) -> Result<Socket, Kind> {
        let kind = netpure::socket_kind(v6, stream).ok_or(Kind::Unsupported)?;
        let (h, _) = invoke(inv::DOMAIN_SELF.as_raw(), inv::DOMAIN_SOCKET, [kind.word(), 0, 0, 0]);
        if h < 0 {
            return Err(netpure::kind_of(h, Op::Socket));
        }
        Ok(Socket::from_handle(h as u32, stream, false))
    }

    fn from_handle(h: u32, stream: bool, connected: bool) -> Socket {
        Socket {
            h,
            busy: AtomicU32::new(0),
            stream,
            connected: AtomicBool::new(connected),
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

    /// TCP waits out the handshake inside the stack's time budget. UDP sets the peer and takes a local port.
    pub fn connect(&self, addr: &Addr) -> Result<(), Kind> {
        let held = self.hold().ok_or(Kind::InvalidInput)?;
        let mut raw = [0u8; netpure::SOCKADDR_LEN];
        let len = addr.encode(&mut raw);
        let (r, _) = invoke(held.h(), inv::NODE_CONNECT, [raw.as_ptr() as u64, len as u64, u64::MAX, 0]);
        if r < 0 {
            return Err(netpure::kind_of(r, Op::Connect));
        }
        self.connected.store(true, Ordering::Release);
        Ok(())
    }

    /// Bound UDP port. The stack binds the given port as-is, so port 0 gets an ephemeral
    /// port here. TCP uses [`listen`](Self::listen).
    pub fn bind(&self, addr: &Addr) -> Result<u16, Kind> {
        if self.stream {
            return Err(Kind::InvalidInput);
        }
        let held = self.hold().ok_or(Kind::InvalidInput)?;
        let mut raw = [0u8; netpure::SOCKADDR_LEN];
        let fixed = addr.port() != 0;
        for _ in 0..if fixed { 1 } else { BIND_TRIES } {
            let port = if fixed { addr.port() } else { random_ephemeral_port() };
            let len = addr.with_port(port).encode(&mut raw);
            let (r, _) = invoke(held.h(), inv::NODE_BIND, [raw.as_ptr() as u64, len as u64, 0, 0]);
            if r >= 0 {
                return Ok(port);
            }
            if fixed {
                return Err(netpure::kind_of(r, Op::Bind));
            }
        }
        Err(Kind::AddrNotAvailable)
    }

    /// Listening port. TCP notices a conflict at listen, so port 0 tries another ephemeral
    /// port. A fixed port already taken is `AddrInUse`.
    pub fn listen(&self, addr: &Addr) -> Result<u16, Kind> {
        if !self.stream {
            return Err(Kind::InvalidInput);
        }
        let held = self.hold().ok_or(Kind::InvalidInput)?;
        let mut raw = [0u8; netpure::SOCKADDR_LEN];
        let fixed = addr.port() != 0;
        for _ in 0..if fixed { 1 } else { BIND_TRIES } {
            let port = if fixed { addr.port() } else { random_ephemeral_port() };
            let len = addr.with_port(port).encode(&mut raw);
            let (r, _) = invoke(held.h(), inv::NODE_BIND, [raw.as_ptr() as u64, len as u64, 0, 0]);
            if r < 0 {
                return Err(netpure::kind_of(r, Op::Bind));
            }
            let (r, _) = invoke(held.h(), inv::NODE_LISTEN, [0; 4]);
            if r >= 0 {
                return Ok(port);
            }
            if fixed || netpure::kind_of(r, Op::Listen) != Kind::AddrInUse {
                return Err(netpure::kind_of(r, Op::Listen));
            }
        }
        Err(Kind::AddrInUse)
    }

    /// No timeout. A nonblocking listener with an empty queue returns `WouldBlock`.
    /// The kernel returns only the new handle, not the peer address.
    pub fn accept(&self) -> Result<Socket, Kind> {
        let mut backoff = Backoff::new();
        loop {
            let r = {
                let held = self.hold().ok_or(Kind::InvalidInput)?;
                invoke(held.h(), inv::NODE_ACCEPT, [0; 4]).0
            };
            if r >= 0 {
                return Ok(Socket::from_handle(r as u32, true, true));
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
        let op = if join { inv::NODE_MCAST_JOIN } else { inv::NODE_MCAST_LEAVE };
        let (r, _) = invoke(held.h(), op, [u32::from_be_bytes(group) as u64, 0, 0, 0]);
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
        self.recv_inner(buf, None)
    }

    pub fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Addr), Kind> {
        let mut from = None;
        let n = self.recv_inner(buf, Some(&mut from))?;
        Ok((n, from.ok_or(Kind::Other)?))
    }

    fn recv_inner(&self, buf: &mut [u8], mut from: Option<&mut Option<Addr>>) -> Result<usize, Kind> {
        if buf.is_empty() {
            return Ok(0);
        }
        let deadline = netpure::deadline(time::now_ns(), self.read_timeout_ns.load(Ordering::Acquire));
        let mut backoff = Backoff::new();
        loop {
            if self.read_shut.load(Ordering::Acquire) {
                return Ok(0);
            }
            let len = buf.len().min(netpure::RECV_MAX) as u64;
            let mut raw = [0u8; netpure::SOCKADDR_LEN];
            let r = {
                let held = self.hold().ok_or(Kind::InvalidInput)?;
                if from.is_some() {
                    invoke(held.h(), inv::NODE_RECVFROM, [buf.as_mut_ptr() as u64, len, raw.as_mut_ptr() as u64, 0]).0
                } else {
                    invoke(held.h(), inv::NODE_RECV, [buf.as_mut_ptr() as u64, len, 0, 0]).0
                }
            };
            match netpure::recv_step(self.stream, r) {
                RecvStep::Data(n) => {
                    if let Some(f) = from.as_mut() {
                        **f = Addr::decode(&raw);
                    }
                    return Ok(n);
                }
                RecvStep::Wait => self.wait(&mut backoff, deadline)?,
                RecvStep::Eof => return Ok(0),
                RecvStep::Refused(kind) => return Err(kind),
            }
        }
    }

    /// A stream write may be short. A datagram has to fit in one send.
    pub fn send(&self, buf: &[u8]) -> Result<usize, Kind> {
        if !self.stream && !self.connected.load(Ordering::Acquire) {
            return Err(Kind::NotConnected);
        }
        self.send_inner(buf, None)
    }

    pub fn send_to(&self, buf: &[u8], to: &Addr) -> Result<usize, Kind> {
        if self.stream {
            return Err(Kind::InvalidInput);
        }
        if !matches!(to, Addr::V4 { .. }) {
            return Err(Kind::Unsupported);
        }
        self.send_inner(buf, Some(to))
    }

    fn send_inner(&self, buf: &[u8], to: Option<&Addr>) -> Result<usize, Kind> {
        if buf.is_empty() {
            return Ok(0);
        }
        // The kernel clamps the length. An oversized datagram is rejected so it is not truncated.
        if !self.stream && buf.len() > netpure::SEND_MAX {
            return Err(Kind::InvalidInput);
        }
        let deadline = netpure::deadline(time::now_ns(), self.write_timeout_ns.load(Ordering::Acquire));
        let mut backoff = Backoff::new();
        let op = if self.stream { Op::SendStream } else { Op::SendDgram };
        loop {
            let len = buf.len().min(netpure::SEND_MAX) as u64;
            let mut raw = [0u8; netpure::SOCKADDR_LEN];
            let r = {
                let held = self.hold().ok_or(Kind::BrokenPipe)?;
                match to {
                    Some(a) => {
                        a.encode(&mut raw);
                        invoke(held.h(), inv::NODE_SENDTO, [buf.as_ptr() as u64, len, raw.as_ptr() as u64, 0]).0
                    }
                    None => invoke(held.h(), inv::NODE_SEND, [buf.as_ptr() as u64, len, 0, 0]).0,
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
    fn h(&self) -> u32 {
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

/// `0.0.0.0` until the interface has a lease.
pub fn local_ip_v4() -> [u8; 4] {
    let (r, _) = invoke(inv::DOMAIN_SELF.as_raw(), inv::DOMAIN_NET_GETIP, [0; 4]);
    (r as u32).to_be_bytes()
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
