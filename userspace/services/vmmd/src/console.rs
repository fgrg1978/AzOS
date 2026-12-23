// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Virtio console (device id 3): `receiveq` 0 host to guest, `transmitq` 1 guest to host, `VERSION_1` only.
//! Guest output goes through [`Guarded`]: printable ASCII, a `[vm0]` tag, and a token bucket. No input.

use crate::guest::GuestMem;
use crate::mmio::{Device, MAX_QUEUES};
use crate::virtq::{Chain, Virtq, VqError};
use azos_virtio_proto::{feature, VIRTIO_DEV_CONSOLE};

/// Bytes one pass takes from the guest. A chain can alias all of RAM. An unfinished chain stays parked ([`Device::busy`]).
pub const TX_PASS_BYTES: u64 = 32 * 1024;

/// Bytes of one guest write handed to the term at a time.
const CHUNK: usize = 256;

/// The console the guest's port is attached to.
pub trait Term {
    fn write(&mut self, bytes: &[u8]);
    /// Input for the guest, without waiting. 0 means none.
    fn read(&mut self, buf: &mut [u8]) -> usize;
    /// Once a pass. A term that limits volume refills from this.
    fn tick(&mut self, _now_ns: u64) {}
}

/// Output bytes a guest may print per second.
pub const RATE_BPS: u64 = 4096;
/// Bytes it may print at once after being quiet.
pub const BURST: u64 = 2048;
/// Marker at the start of each line the guest prints.
pub const TAG: &[u8] = b"[vm0] ";
/// Bytes handed to the inner term in one write.
const OUT: usize = 512;

/// Guest output for a shared console: printable ASCII, a line tag, and a token bucket.
/// SECURITY: filtering escapes prevents a guest from moving the cursor or forging kernel lines.
pub struct Guarded<T: Term> {
    pub inner: T,
    /// Bytes the guest may still print.
    budget: u64,
    last_ns: u64,
    /// The next byte starts a line.
    bol: bool,
    /// Bytes dropped since the last report.
    lost: u64,
    /// Bytes replaced with `?`.
    pub replaced: u64,
    /// Bytes dropped for want of budget, ever.
    pub dropped: u64,
}

impl<T: Term> Guarded<T> {
    pub fn new(inner: T) -> Self {
        Guarded { inner, budget: BURST, last_ns: 0, bol: true, lost: 0, replaced: 0, dropped: 0 }
    }

    /// Spend `cost` output bytes. `false` when the budget cannot cover them.
    fn take(&mut self, cost: u64) -> bool {
        #[cfg(feature = "canary-term-unlimited")]
        {
            let _ = cost;
            return true;
        }
        #[cfg(not(feature = "canary-term-unlimited"))]
        if self.budget >= cost {
            self.budget -= cost;
            true
        } else {
            false
        }
    }
}

impl<T: Term> Term for Guarded<T> {
    fn write(&mut self, bytes: &[u8]) {
        let mut out = [0u8; OUT];
        let mut n = 0;
        for &b in bytes {
            let ch = match b {
                b'\n' => b'\n',
                b'\t' => b' ',
                0x20..=0x7E => b,
                #[cfg(feature = "canary-term-unfiltered")]
                _ => b,
                #[cfg(not(feature = "canary-term-unfiltered"))]
                _ => b'?',
            };
            // The marker is paid with the first byte of a line. A blank line costs its newline alone.
            let tag = self.bol && ch != b'\n';
            let cost = 1 + if tag { TAG.len() as u64 } else { 0 };
            if !self.take(cost) {
                self.lost += 1;
                self.dropped += 1;
                continue;
            }
            if ch != b && ch != b'\n' {
                self.replaced += 1;
            }
            if out.len() - n < TAG.len() + 1 {
                self.inner.write(&out[..n]);
                n = 0;
            }
            if tag {
                out[n..n + TAG.len()].copy_from_slice(TAG);
                n += TAG.len();
            }
            out[n] = ch;
            n += 1;
            self.bol = ch == b'\n';
        }
        if n > 0 {
            self.inner.write(&out[..n]);
        }
    }

    /// The guest has no input.
    fn read(&mut self, _buf: &mut [u8]) -> usize {
        0
    }

    /// Refill for the time that passed, and report once what was lost while the bucket was empty.
    fn tick(&mut self, now_ns: u64) {
        let elapsed = now_ns.saturating_sub(self.last_ns);
        if self.last_ns == 0 || elapsed >= 1_000_000_000 {
            // First pass, or a long quiet: a full bucket.
            self.budget = BURST;
            self.last_ns = now_ns;
        } else {
            let earned = elapsed * RATE_BPS / 1_000_000_000;
            if earned > 0 {
                self.budget = (self.budget + earned).min(BURST);
                // The fraction of a byte stays for next time.
                self.last_ns += earned * 1_000_000_000 / RATE_BPS;
            }
        }
        // The notice is vmmd's, so it is not charged. It waits for a line boundary and room to be read whole.
        if self.lost > 0 && self.budget >= BURST / 2 {
            let mut msg = [0u8; 48];
            let mut n = 0;
            if !self.bol {
                msg[0] = b'\n';
                n = 1;
            }
            msg[n..n + TAG.len()].copy_from_slice(TAG);
            n += TAG.len();
            let mut digits = [0u8; 20];
            let (mut d, mut v) = (digits.len(), self.lost);
            while v > 0 {
                d -= 1;
                digits[d] = b'0' + (v % 10) as u8;
                v /= 10;
            }
            let num = &digits[d..];
            msg[n..n + num.len()].copy_from_slice(num);
            n += num.len();
            let tail = b" bytes dropped\n";
            msg[n..n + tail.len()].copy_from_slice(tail);
            n += tail.len();
            self.inner.write(&msg[..n]);
            self.lost = 0;
            self.bol = true;
        }
    }
}

pub struct Console<T: Term> {
    pub term: T,
    pend: [u8; CHUNK],
    pend_len: usize,
    pend_off: usize,
    /// Chain carried across passes, and how far along it the last pass got.
    tx: Option<(Chain, u64)>,
    /// The pass hit its budget with work possibly left.
    more: bool,
    pub out_bytes: u64,
    pub in_bytes: u64,
}

impl<T: Term> Console<T> {
    pub fn new(term: T) -> Self {
        Console { term, pend: [0; CHUNK], pend_len: 0, pend_off: 0, tx: None, more: false, out_bytes: 0, in_bytes: 0 }
    }

    fn transmit(&mut self, vqs: &mut [Virtq; MAX_QUEUES], mem: &mut dyn GuestMem) -> Result<bool, VqError> {
        let mut any = false;
        let mut buf = [0u8; CHUNK];
        self.more = false;
        let mut chains = if cfg!(feature = "canary-vmmd-pass-unbounded") { u32::MAX } else { vqs[1].num as u32 };
        let mut bytes = if cfg!(feature = "canary-vmmd-pass-unbounded") { u64::MAX } else { TX_PASS_BYTES };
        loop {
            let (chain, mut off) = match self.tx.take() {
                Some(parked) => parked,
                None => {
                    // Past this pass's chain budget, the rest waits for the next pass.
                    if chains == 0 {
                        self.more = true;
                        break;
                    }
                    chains -= 1;
                    match vqs[1].pop(mem)? {
                        Some(c) => (c, 0),
                        None => break,
                    }
                }
            };
            let total = chain.readable();
            while off < total {
                if bytes == 0 {
                    self.tx = Some((chain, off));
                    self.more = true;
                    return Ok(any);
                }
                let n = (total - off).min(CHUNK as u64).min(bytes) as usize;
                chain.read_at(mem, off, &mut buf[..n])?;
                self.term.write(&buf[..n]);
                self.out_bytes += n as u64;
                off += n as u64;
                bytes -= n as u64;
            }
            vqs[1].push_used(mem, &chain, 0)?;
            any = true;
        }
        Ok(any)
    }

    fn receive(&mut self, vqs: &mut [Virtq; MAX_QUEUES], mem: &mut dyn GuestMem) -> Result<bool, VqError> {
        let mut any = false;
        loop {
            if self.pend_len == 0 {
                self.pend_len = self.term.read(&mut self.pend).min(CHUNK);
                if self.pend_len == 0 {
                    break;
                }
            }
            let Some(chain) = vqs[0].pop(mem)? else { break };
            // A short buffer takes what fits. The rest waits for the next one.
            let n = (chain.writable() as usize).min(self.pend_len - self.pend_off);
            chain.write_at(mem, 0, &self.pend[self.pend_off..self.pend_off + n])?;
            self.pend_off += n;
            self.in_bytes += n as u64;
            if self.pend_off == self.pend_len {
                self.pend_off = 0;
                self.pend_len = 0;
            }
            vqs[0].push_used(mem, &chain, n as u32)?;
            any = true;
        }
        Ok(any)
    }
}

impl<T: Term> Device for Console<T> {
    fn id(&self) -> u32 {
        VIRTIO_DEV_CONSOLE
    }

    fn features(&self) -> u64 {
        feature::VERSION_1
    }

    fn queues(&self) -> usize {
        2
    }

    fn read_config(&self, _off: usize, out: &mut [u8]) {
        out.fill(0);
    }

    fn notify(&mut self, q: usize, vqs: &mut [Virtq; MAX_QUEUES], mem: &mut dyn GuestMem) -> Result<bool, VqError> {
        if q == 1 { self.transmit(vqs, mem) } else { self.receive(vqs, mem) }
    }

    fn poll(&mut self, vqs: &mut [Virtq; MAX_QUEUES], mem: &mut dyn GuestMem) -> Result<bool, VqError> {
        let sent = if self.more { self.transmit(vqs, mem)? } else { false };
        Ok(self.receive(vqs, mem)? | sent)
    }

    fn busy(&self) -> bool {
        self.more
    }

    /// Only output parks a chain. Input waits as bytes of the host's.
    fn disable_queue(&mut self, queue: usize) {
        if queue == 1 {
            self.reset();
        }
    }

    fn reset(&mut self) {
        self.tx = None;
        self.more = false;
    }
}
