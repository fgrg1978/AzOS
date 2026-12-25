// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! virtio-iommu (virtio 1.2 section 5.13, device 23): a hypervisor's unit. It walks no table of the kernel's: each mapping is a request on a queue, so a
//! domain's own table is only the kernel's record and [`IommuUnit::page`] tells the unit what changed in it. One request a page: the device unmaps
//! whole mappings only, and pages come and go one by one. Requests go in batches; [`IommuUnit::flush`] ends one.

use crate::pgtable::{Perm, PtFormat, PtKind};
use crate::{DmaFault, DomainMode, FaultKind, Flavour, IommuError, IommuUnit, PAGE, TAGS};

pub const F_INPUT_RANGE: u64 = 1 << 0;
pub const F_DOMAIN_RANGE: u64 = 1 << 1;
pub const F_MAP_UNMAP: u64 = 1 << 2;
/// The device passes an endpoint in no domain, whatever the driver wants. Never accepted: without it such an access is refused.
pub const F_BYPASS: u64 = 1 << 3;
pub const F_BYPASS_CONFIG: u64 = 1 << 6;
/// What the driver takes.
pub const WANTED: u64 = F_INPUT_RANGE | F_DOMAIN_RANGE | F_MAP_UNMAP | F_BYPASS_CONFIG;

/// Offsets in the configuration.
pub mod config {
    pub const PAGE_SIZE_MASK: u32 = 0;
    pub const INPUT_END: u32 = 16;
    pub const DOMAIN_FIRST: u32 = 24;
    pub const DOMAIN_LAST: u32 = 28;
    /// A byte, in the low bits of its word.
    pub const BYPASS: u32 = 36;
}

/// Bytes the device reads of the longest request.
pub const REQUEST_MAX: usize = 36;
/// Bytes it writes after a request: the status, then three of nothing.
pub const TAIL: usize = 4;
pub const FAULT_BYTES: usize = 24;

const T_ATTACH: u8 = 1;
const T_MAP: u8 = 3;
const T_UNMAP: u8 = 4;
const S_OK: u8 = 0;
const S_NOENT: u8 = 6;
const ATTACH_BYPASS: u32 = 1;
const MAP_READ: u32 = 1;
const MAP_WRITE: u32 = 2;

/// What the device reads of a request: its fields in order, from the type on. The status follows in a buffer of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    bytes: [u8; REQUEST_MAX],
    len: usize,
}

impl Request {
    fn new(kind: u8, domain: u32) -> Self {
        Request { bytes: [0; REQUEST_MAX], len: 0 }.u32(kind.into()).u32(domain)
    }
    fn put(mut self, v: &[u8]) -> Self {
        self.bytes[self.len..self.len + v.len()].copy_from_slice(v);
        self.len += v.len();
        self
    }
    fn u32(self, v: u32) -> Self {
        self.put(&v.to_le_bytes())
    }
    fn u64(self, v: u64) -> Self {
        self.put(&v.to_le_bytes())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Put `endpoint` in `domain`, out of the one it was in. The domain comes to be with its first endpoint.
    pub fn attach(domain: u32, endpoint: u32, bypass: bool) -> Self {
        Self::new(T_ATTACH, domain).u32(endpoint).u32(if bypass { ATTACH_BYPASS } else { 0 }).u32(0)
    }

    /// `first..=last`: the last byte is part of the range.
    pub fn map(domain: u32, (first, last): (u64, u64), pa: u64, perm: Perm) -> Self {
        let flags = if perm.read { MAP_READ } else { 0 } | if perm.write { MAP_WRITE } else { 0 };
        Self::new(T_MAP, domain).u64(first).u64(last).u64(pa).u32(flags)
    }

    pub fn unmap(domain: u32, (first, last): (u64, u64)) -> Self {
        Self::new(T_UNMAP, domain).u64(first).u64(last).u32(0)
    }
}

/// The device's two queues.
pub trait Queues: Send {
    /// Hand the device a request, without waiting. `false`: no room until [`Queues::finish`].
    fn post(&mut self, request: &Request) -> bool;
    /// Wait for the answer to every request handed over and give each status to `status`. `false`: the device stopped answering.
    fn finish(&mut self, status: &mut dyn FnMut(u8)) -> bool;
    /// The next fault the device reported.
    fn fault(&mut self) -> Option<[u8; FAULT_BYTES]>;
}

/// What the device said of itself.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub features: u64,
    pub page_size_mask: u64,
    /// The last address it translates.
    pub input_end: u64,
    pub domains: (u32, u32),
}

impl Limits {
    /// The limits a device with `features` has, `config` being its configuration by offset. `None`: it cannot map 4 KiB pages, or
    /// has fewer domains than the driver keeps for itself and one more.
    pub fn read(features: u64, config: impl Fn(u32) -> u32) -> Option<Self> {
        let wide = |at: u32| u64::from(config(at)) | u64::from(config(at + 4)) << 32;
        let l = Limits {
            features,
            page_size_mask: wide(config::PAGE_SIZE_MASK),
            input_end: if features & F_INPUT_RANGE != 0 { wide(config::INPUT_END) } else { u64::MAX },
            domains: if features & F_DOMAIN_RANGE != 0 { (config(config::DOMAIN_FIRST), config(config::DOMAIN_LAST)) } else { (0, u32::MAX) },
        };
        let enough = l.domains.1.checked_sub(l.domains.0).is_some_and(|n| n >= OWN);
        (features & F_MAP_UNMAP != 0 && l.page_size_mask & (PAGE - 1) == 0 && l.page_size_mask & PAGE != 0 && enough).then_some(l)
    }
}

/// Domains of the driver's: the one nothing is mapped in, and the one that passes.
const OWN: u32 = 2;

#[derive(Clone, Copy)]
struct Member {
    dev: u32,
    root: u64,
    domain: u32,
}

pub struct VirtioIommu<Q> {
    q: Q,
    limits: Limits,
    /// The endpoints in a translating domain. Those with one root share it.
    members: [Option<Member>; TAGS],
    /// An answer was not OK since the last [`IommuUnit::flush`] that said so.
    failed: bool,
    /// An unmap waits for its answer: a map of its page must not overtake it.
    unmapping: bool,
    dead: bool,
}

const SILENT: IommuError = IommuError::Timeout("virtio-iommu: a request got no answer");
const REFUSED: IommuError = IommuError::Hardware("virtio-iommu: a request was refused");

impl<Q: Queues> VirtioIommu<Q> {
    pub fn new(q: Q, limits: Limits) -> Self {
        VirtioIommu { q, limits, members: [None; TAGS], failed: false, unmapping: false, dead: false }
    }

    fn blocking(&self) -> u32 {
        self.limits.domains.0
    }

    fn passing(&self) -> u32 {
        self.limits.domains.0 + 1
    }

    fn domain_of(&self, dev: u32) -> Option<u32> {
        self.members.iter().flatten().find(|m| m.dev == dev).map(|m| m.domain)
    }

    fn finish(&mut self) -> Result<(), IommuError> {
        let mut failed = false;
        if self.dead || !self.q.finish(&mut |s| failed |= s != S_OK) {
            self.dead = true;
            return Err(SILENT);
        }
        self.unmapping = false;
        self.failed |= failed;
        Ok(())
    }

    fn post(&mut self, r: Request) -> Result<(), IommuError> {
        if self.q.post(&r) {
            return Ok(());
        }
        self.finish()?;
        if self.q.post(&r) { Ok(()) } else { Err(SILENT) }
    }

    /// `r` alone: its status.
    fn ask(&mut self, r: Request) -> Result<u8, IommuError> {
        self.finish()?;
        let mut said = S_OK;
        if !self.q.post(&r) || !self.q.finish(&mut |s| said = s) {
            self.dead = true;
            return Err(SILENT);
        }
        Ok(said)
    }

    fn must(&mut self, r: Request) -> Result<(), IommuError> {
        if self.ask(r)? == S_OK { Ok(()) } else { Err(REFUSED) }
    }

    /// `dev` joins the domain of `root`: an empty one when it is the first there.
    fn join(&mut self, dev: u32, root: u64) -> Result<(), IommuError> {
        let known = self.members.iter().flatten().find(|m| m.root == root && m.dev != dev).map(|m| m.domain);
        let own = self.members.iter().position(|m| m.is_some_and(|m| m.dev == dev));
        let slot = own.or_else(|| self.members.iter().position(Option::is_none)).ok_or(IommuError::Unsupported("virtio-iommu: out of domains"))?;
        let taken = |d: u32| self.members.iter().flatten().any(|m| m.domain == d && m.dev != dev);
        let last = self.limits.domains.1;
        let domain = match known {
            Some(d) => d,
            None => (self.limits.domains.0 + OWN..=last).take(TAGS + 1).find(|&d| !taken(d)).ok_or(IommuError::Unsupported("virtio-iommu: out of domains"))?,
        };
        self.must(Request::attach(domain, dev, false))?;
        if known.is_none() {
            // Whatever an earlier use of the number left in it.
            let left = self.ask(Request::unmap(domain, (0, self.limits.input_end)))?;
            if !matches!(left, S_OK | S_NOENT) {
                return Err(REFUSED);
            }
        }
        self.members[slot] = Some(Member { dev, root, domain });
        Ok(())
    }
}

impl<Q: Queues> IommuUnit for VirtioIommu<Q> {
    fn flavour(&self) -> Flavour {
        Flavour::Virtio
    }

    /// The kernel's record; no hardware reads it. This format keeps each right by itself, so a page that gains one is a change to tell.
    fn pt_format(&self) -> PtFormat {
        PtFormat::new(PtKind::Vtd, 4)
    }

    fn attach(&mut self, dev: u32, mode: DomainMode) -> Result<(), IommuError> {
        match mode {
            DomainMode::Translate { root_pa } => return self.join(dev, root_pa),
            DomainMode::Block => self.must(Request::attach(self.blocking(), dev, false))?,
            DomainMode::Bypass if self.limits.features & F_BYPASS_CONFIG != 0 => self.must(Request::attach(self.passing(), dev, true))?,
            DomainMode::Bypass => return Err(IommuError::Unsupported("virtio-iommu: the device passes no endpoint")),
        }
        self.members.iter_mut().filter(|m| m.is_some_and(|m| m.dev == dev)).for_each(|m| *m = None);
        Ok(())
    }

    fn flush(&mut self, _dev: u32) -> Result<(), IommuError> {
        self.finish()?;
        if core::mem::take(&mut self.failed) { Err(REFUSED) } else { Ok(()) }
    }

    fn holds_mappings(&self) -> bool {
        true
    }

    fn page(&mut self, dev: u32, iova: u64, was: bool, to: Option<(u64, Perm)>) -> Result<(), IommuError> {
        // Not attached: the domain is told all it holds when it is.
        let Some(domain) = self.domain_of(dev) else { return Ok(()) };
        let range = (iova, iova + (PAGE - 1));
        if was {
            self.post(Request::unmap(domain, range))?;
            self.unmapping = true;
        }
        let Some((pa, perm)) = to else { return Ok(()) };
        if self.unmapping {
            self.finish()?;
        }
        self.post(Request::map(domain, range, pa, perm))
    }

    fn poll_faults(&mut self, sink: &mut dyn FnMut(DmaFault)) -> usize {
        let mut n = 0;
        while let Some(f) = self.q.fault() {
            sink(fault(&f));
            n += 1;
        }
        n
    }
}

/// `struct virtio_iommu_fault`: the reason, the flags at 4, the endpoint at 8, the address at 16.
pub fn fault(f: &[u8; FAULT_BYTES]) -> DmaFault {
    const R_DOMAIN: u8 = 1;
    const R_MAPPING: u8 = 2;
    const F_ADDRESS: u32 = 1 << 8;
    let word = |at: usize| u32::from_le_bytes([f[at], f[at + 1], f[at + 2], f[at + 3]]);
    let known = word(4) & F_ADDRESS != 0;
    DmaFault {
        device_id: word(8),
        fault_addr: if known { u64::from(word(16)) | u64::from(word(20)) << 32 } else { 0 },
        kind: match f[0] {
            R_MAPPING => FaultKind::UnmappedIova,
            R_DOMAIN => FaultKind::BadDeviceEntry,
            other => FaultKind::Other(other.into()),
        },
    }
}
