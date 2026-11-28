// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Cap<Endpoint>`: `WRITE` is the right to send to whoever serves it. A name is how two tasks share one.

use azos_sync::once_obj::{ArrPtr, OnceObj};
use azos_sync::SpinLock;

use crate::cap::objref;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::cap::{ty, CapError, CapPerms, CapTable};

/// Packing of `(index, generation)`: 8 index bits, 24 generation bits (`objref::ENDPOINT`).
const LAYOUT: objref::Layout = objref::ENDPOINT;

/// Live endpoints at once (`IPC_ENDPOINTS`). The call queues are the same size.
pub const MAX_ENDPOINTS: usize = azos_limits::IPC_ENDPOINTS;

/// Endpoints one task may own (`IPC_ENDPOINTS_PER_TASK`). Counted under the allocating lock, or two harts both pass and both take a slot.
pub const MAX_ENDPOINTS_PER_TASK: usize = azos_limits::IPC_ENDPOINTS_PER_TASK;

const _: () = assert!(MAX_ENDPOINTS as u64 <= 1u64 << LAYOUT.idx_bits());
const _: () = assert!(MAX_ENDPOINTS_PER_TASK >= 1);
const _: () = assert!(MAX_ENDPOINTS_PER_TASK < MAX_ENDPOINTS);

/// Longest name. Compared whole, so a longer one is refused rather than truncated onto a neighbour.
pub const ENDPOINT_NAME_MAX: usize = 24;

/// Name prefix of a proxy (`endpoint.rpc-<service>`). The topology names them. The kernel only remembers the fact.
pub const PROXY_NAME_PREFIX: &[u8] = b"rpc-";

#[derive(Clone, Copy)]
pub struct Endpoint {
    /// Serving task, `UNCLAIMED` if named and unclaimed, `0` while the slot is free.
    pub owner_tid: u32,
    /// Topology name. Empty (`name_len` 0) when anonymous.
    pub name: [u8; ENDPOINT_NAME_MAX],
    /// Bytes of `name` in use.
    pub name_len: u8,
    /// From this slot's `next_gen`. `0` while free. Per-slot, so a wrap sweep is `objref::sweep_index` and no epoch is needed.
    pub generation: u32,
    /// The slot holds a live endpoint.
    pub active: bool,
    /// Port the serving task bound notices to (`PORT_BIND`, source 3). [`PortLink::NONE`] for none.
    pub link: crate::port_link::PortLink,
    /// `0` none, [`SWAP_OPEN`] until the successor appears, else its TID. `owner_tid` stays the old server until [`endpoint_rebind_all`].
    pub successor: u32,
    /// Handover has begun. New calls wait for `successor`.
    pub handover: bool,
    /// Domain charged for [`EP_KMEM_BYTES`]. `0` is nobody's (kernel-served or not yet claimed). Given back by [`unpublish`].
    pub kmem_key: u32,
}

/// Kernel memory one endpoint costs its Domain: the slot plus the call queue.
const EP_KMEM_BYTES: u64 = (core::mem::size_of::<Endpoint>() + glue::QUEUE_BYTES) as u64;

/// Charged before `ENDPOINTS` is taken. A refusal writes a decision record, and a durable refusal flushes to the medium, so the charge cannot happen under that lock.
struct KmemPrecharge {
    key: u32,
    units: usize,
}

impl KmemPrecharge {
    /// Charge `units` to Domain `key` (`0` charges nothing). `None` when the ledger refuses.
    fn new(key: u32, units: usize) -> Option<Self> {
        if key != 0
            && units != 0
            && !crate::cap_store::kmem_charge(key, crate::cap_store::KMEM_EP_QUEUE, EP_KMEM_BYTES * units as u64)
        {
            return None;
        }
        Some(Self { key, units })
    }

    /// Key to book one endpoint to, or `0` when the precharge is spent.
    fn take(&mut self) -> u32 {
        if self.units == 0 {
            return 0;
        }
        self.units -= 1;
        self.key
    }
}

impl Drop for KmemPrecharge {
    fn drop(&mut self) {
        if self.key != 0 && self.units != 0 {
            crate::cap_store::kmem_discharge(self.key, crate::cap_store::KMEM_EP_QUEUE, EP_KMEM_BYTES * self.units as u64);
        }
    }
}

/// [`Endpoint::successor`]: a swap is open, no successor named yet.
pub const SWAP_OPEN: u32 = u32::MAX - 1;

impl Endpoint {
    const fn empty() -> Self {
        Self {
            owner_tid: 0,
            name: [0u8; ENDPOINT_NAME_MAX],
            name_len: 0,
            generation: 0,
            active: false,
            link: crate::port_link::PortLink::NONE,
            successor: 0,
            handover: false,
            kmem_key: 0,
        }
    }

    /// Give the charge back. The ledger is lock-free, so this is fine under `ENDPOINTS`.
    fn release_kmem(&mut self) {
        if self.kmem_key != 0 {
            crate::cap_store::kmem_discharge(self.kmem_key, crate::cap_store::KMEM_EP_QUEUE, EP_KMEM_BYTES);
            self.kmem_key = 0;
        }
    }

    fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
}

const EMPTY_ENDPOINT: Endpoint = Endpoint::empty();

/// Endpoints and their per-slot generation sources, one lock. Derefs to the array. Only `create_core` reads `next_gen`.
struct EndpointTable {
    eps: ArrPtr<EndpointArray>,
    /// Next generation `create` stamps. Starts at 1. `0` marks a slot mid-sweep and is cleared only by that slot's wrap sweep.
    next_gen: [u32; MAX_ENDPOINTS],
}

impl core::ops::Deref for EndpointTable {
    type Target = EndpointArray;
    fn deref(&self) -> &Self::Target {
        &self.eps
    }
}

impl core::ops::DerefMut for EndpointTable {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.eps
    }
}

type EndpointArray = [Endpoint; MAX_ENDPOINTS];

/// Built once outside the lock. Pages are never returned, so a stale pointer still names an endpoint. [`provision`] makes it at boot.
static EP_ARRAY: OnceObj<EndpointArray> = OnceObj::new();

#[cfg(target_os = "none")]
static EP_CACHE: azos_mm::cache::Cache<EndpointArray> = azos_mm::cache::Cache::retained();

#[cfg(target_os = "none")]
fn ep_source() -> *mut EndpointArray { EP_CACHE.alloc() }

#[cfg(not(target_os = "none"))]
fn ep_source() -> *mut EndpointArray {
    struct Host(core::cell::UnsafeCell<core::mem::MaybeUninit<EndpointArray>>);
    // SAFETY: handed out once, by `OnceObj`.
    unsafe impl Sync for Host {}
    static HOST: Host = Host(core::cell::UnsafeCell::new(core::mem::MaybeUninit::uninit()));
    HOST.0.get().cast()
}

fn ep_init(a: *mut EndpointArray) {
    for i in 0..MAX_ENDPOINTS {
        // SAFETY: `a` is a whole, unused array; one element at a time keeps the stack small.
        unsafe { core::ptr::addr_of_mut!((*a)[i]).write(EMPTY_ENDPOINT) };
    }
}

struct EndpointCell(SpinLock<EndpointTable>);

impl EndpointCell {
    #[inline]
    #[track_caller]
    fn attach<G: core::ops::DerefMut<Target = EndpointTable>>(&self, mut g: G, p: *mut EndpointArray) -> G {
        if g.eps.is_null() {
            assert!(!p.is_null(), "endpoint table: not provisioned");
            g.eps.set(p);
        }
        g
    }

    #[inline]
    #[track_caller]
    fn lock_irqsave(&self) -> azos_sync::IrqSaveGuard<'_, EndpointTable> {
        let p = EP_ARRAY.get_with(ep_source, ep_init);
        self.attach(self.0.lock_irqsave(), p)
    }
}

static ENDPOINTS: EndpointCell = EndpointCell(SpinLock::new(EndpointTable {
    eps: ArrPtr::null(),
    next_gen: [1u32; MAX_ENDPOINTS],
}));

/// Make the array now. `false` when the memory is not there. With `MM_PRELOAD_CACHES` the cache is then sealed.
pub fn provision() -> bool {
    if EP_ARRAY.get_with(ep_source, ep_init).is_null() { return false; }
    #[cfg(target_os = "none")]
    if azos_mm::cache::PRELOAD { return EP_CACHE.preload(1); }
    true
}

#[cfg(target_os = "none")]
pub fn array_sealed() -> bool { EP_CACHE.is_sealed() }

/// `generation << 32 | owner_tid` while active, else 0. One store, so a reused slot answers `Stale` rather than the new owner.
static LOOKUP: [AtomicU64; MAX_ENDPOINTS] = [const { AtomicU64::new(0) }; MAX_ENDPOINTS];

/// The endpoint in this slot is a proxy. Written under `ENDPOINTS`, read lock-free on the v2 path.
static PROXY: [AtomicBool; MAX_ENDPOINTS] = [const { AtomicBool::new(false) }; MAX_ENDPOINTS];

/// No lock. A slot reused since `d` was looked up answers for the new endpoint. The call checks the generation again.
#[inline]
pub fn is_proxy(d: &Dest) -> bool {
    PROXY.get(d.index()).is_some_and(|p| p.load(Ordering::Relaxed))
}

/// Destroyed and not yet reusable. [`glue::retire`] returns the slot only after a grace period, so a reader still in its section cannot meet the next endpoint.
static HELD: [AtomicBool; MAX_ENDPOINTS] = [const { AtomicBool::new(false) }; MAX_ENDPOINTS];

/// `generation << 32 | count` of send capabilities (`IPC_PORT_NOTICES`). A stale generation counts for nothing.
static SENDERS: [AtomicU64; MAX_ENDPOINTS] = [const { AtomicU64::new(0) }; MAX_ENDPOINTS];

/// Slots whose sender count fell to zero since the last [`flush_notices`].
const NOTICE_WORDS: usize = MAX_ENDPOINTS.div_ceil(64);
static NOTICE: [AtomicU64; NOTICE_WORDS] = [const { AtomicU64::new(0) }; NOTICE_WORDS];

/// Positive `Revoked` / `PeerDied` codes a gone-port event carries.
const CODE_REVOKED: u16 = azos_abi::error::Status::Revoked as u16;
const CODE_PEER_DIED: u16 = azos_abi::error::Status::PeerDied as u16;

/// `d = 1` a sender arrived, `d = -1` one left. Under the cap-table lock, takes none. `true` when the count hit zero.
pub fn sender_delta(r: u32, d: i32) -> bool {
    let i = LAYOUT.idx(r) as usize;
    let g = u64::from(LAYOUT.gen(r));
    let Some(cell) = SENDERS.get(i) else { return false };
    let mut w = cell.load(Ordering::Acquire);
    loop {
        if g == 0 || w >> 32 != g {
            return false;
        }
        let n = w & 0xFFFF_FFFF;
        let m = if d > 0 { n + 1 } else if n == 0 { return false } else { n - 1 };
        match cell.compare_exchange_weak(w, (g << 32) | m, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(cur) => w = cur,
        }
    }
    if d < 0 && w & 0xFFFF_FFFF == 1 {
        NOTICE[i / 64].fetch_or(1u64 << (i % 64), Ordering::AcqRel);
        return true;
    }
    false
}

/// Send capabilities to `r`, or `None` when `r` is stale.
pub fn senders_of(r: u32) -> Option<u32> {
    let i = LAYOUT.idx(r) as usize;
    let w = SENDERS.get(i)?.load(Ordering::Acquire);
    (LAYOUT.gen(r) != 0 && w >> 32 == u64::from(LAYOUT.gen(r))).then_some(w as u32)
}

/// For each endpoint [`sender_delta`] marked, post `PORT_EVENT_NO_SENDERS` if it is still live, senderless and bound. Two drops between flushes are one notice. No cap-table lock held.
pub fn flush_notices() {
    for (wi, word) in NOTICE.iter().enumerate() {
        let mut bits = word.swap(0, Ordering::AcqRel);
        while bits != 0 {
            let i = wi * 64 + bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let target = {
                let eps = ENDPOINTS.lock_irqsave();
                let e = &eps[i];
                let none_left = SENDERS[i].load(Ordering::Acquire) == u64::from(e.generation) << 32;
                (e.active && none_left && !e.link.is_none())
                    .then(|| (e.link, LAYOUT.pack(i as u32, e.generation)))
            };
            if let Some((link, r)) = target {
                let _ = crate::port::port_signal(link, crate::port::PortSourceKind::Endpoint(r));
            }
        }
    }
}

/// Call `handle` ended (`Canceled` or `TimedOut`): one `PORT_EVENT_CALL_NOTICE`, `source_id` the handle's low 32 bits. Nothing if unbound or `IPC_PORT_NOTICES` is off. Takes `ENDPOINTS`, then the port lock.
pub fn post_call_notice(i: usize, handle: u64, code: u16) {
    if !azos_limits::IPC_PORT_NOTICES {
        return;
    }
    let target = {
        let eps = ENDPOINTS.lock_irqsave();
        let Some(e) = eps.get(i) else { return };
        (e.active && !e.link.is_none()).then(|| (e.link, LAYOUT.pack(i as u32, e.generation)))
    };
    if let Some((link, r)) = target {
        let _ = crate::port::port_post_notice(
            link,
            crate::port::PortSourceKind::Endpoint(r),
            azos_abi::syscall_nr::PORT_EVENT_CALL_NOTICE,
            code,
            handle as u32,
        );
    }
}

/// Bind notices for endpoint `r` to `link`. Only server `tid` (`NotOwner` otherwise). Stored when unbound, same port, or `replace`. `ready` means no sender is left, so a late bind still reports once.
pub fn endpoint_set_link(
    r: u32,
    tid: u32,
    link: crate::port_link::PortLink,
    replace: crate::port_link::PortLink,
) -> Result<crate::port_link::LinkSet, EndpointCapError> {
    let mut eps = ENDPOINTS.lock_irqsave();
    let i = live_index(&eps, r)?;
    if eps[i].owner_tid != tid {
        return Err(EndpointCapError::NotOwner);
    }
    let cur = eps[i].link;
    if cur.is_none() || cur.port == link.port || cur == replace {
        eps[i].link = link;
        let none_left = SENDERS[i].load(Ordering::Acquire) == u64::from(eps[i].generation) << 32;
        return Ok(crate::port_link::LinkSet::Stored { ready: none_left });
    }
    Ok(crate::port_link::LinkSet::Busy(cur))
}

/// Bind queued-call notices (`PORT_BIND` source 5). Server `tid`, or the successor during handover. `ready` means a call is already queued. Asked under `ENDPOINTS`.
pub fn calls_set_link(
    r: u32,
    tid: u32,
    link: crate::port_link::PortLink,
    replace: crate::port_link::PortLink,
) -> Result<crate::port_link::LinkSet, EndpointCapError> {
    let eps = ENDPOINTS.lock_irqsave();
    let i = live_index(&eps, r)?;
    // Canary `calls-any-binder-canary`: any holder of `READ` binds.
    if eps[i].owner_tid != tid && !(eps[i].handover && eps[i].successor == tid) && !cfg!(feature = "calls-any-binder-canary") {
        return Err(EndpointCapError::NotOwner);
    }
    glue::set_call_link(i, LAYOUT.gen(r), tid, link, replace)
}

pub fn calls_clear_link(r: u32, link: crate::port_link::PortLink) {
    glue::clear_call_link(LAYOUT.idx(r) as usize, LAYOUT.gen(r), link);
}

/// Clear `r`'s link when it is still `link`. A stale `r` is left alone.
pub fn endpoint_clear_link(r: u32, link: crate::port_link::PortLink) {
    let mut eps = ENDPOINTS.lock_irqsave();
    if let Ok(i) = live_index(&eps, r) {
        if eps[i].link == link {
            eps[i].link = crate::port_link::PortLink::NONE;
        }
    }
}

/// `PORT_EVENT_SOURCE_GONE` with `code` if `link` is set. No lock held.
fn post_gone(link: crate::port_link::PortLink, r: u32, code: u16) {
    if !link.is_none() {
        let _ = crate::port::port_source_gone(link, crate::port::PortSourceKind::Endpoint(r), code);
    }
}

/// Write slot `i`'s identity word and tell [`VIEW_HOOK`]. Caller holds `ENDPOINTS`.
fn publish(eps: &[Endpoint; MAX_ENDPOINTS], i: usize) {
    let e = &eps[i];
    let w = if e.active { (u64::from(e.generation) << 32) | u64::from(e.owner_tid) } else { 0 };
    LOOKUP[i].store(w, Ordering::Release);
    if e.name_len != 0 {
        view_note(e.name_bytes(), e.active.then_some(i as u32), e.owner_tid);
    }
}

azos_common::ro_hook! {
    /// Under `ENDPOINTS`, interrupts off: name, pool index (`None` once gone), serving TID ([`UNCLAIMED`] for none). Takes no lock.
    static VIEW_HOOK: fn(&[u8], Option<u32>, u32);
}

azos_common::ro_hook! {
    /// Pool index of a named endpoint just claimed. No lock held. Lazy start wakes its waiters.
    static CLAIM_HOOK: fn(usize);
}

/// Register [`CLAIM_HOOK`]. Once, at boot.
pub fn set_claim_hook(f: fn(usize)) {
    CLAIM_HOOK.set(f);
}

/// Register [`VIEW_HOOK`]. Once, at boot.
pub fn set_view_hook(f: fn(&[u8], Option<u32>, u32)) {
    VIEW_HOOK.set(f);
}

fn view_note(name: &[u8], index: Option<u32>, owner: u32) {
    if let Some(f) = VIEW_HOOK.get() {
        f(name, index, owner);
    }
}

/// Drop slot `i` out of service. It stays out of the pool until [`glue::retire`]'s grace period. Caller holds `ENDPOINTS`.
fn unpublish(eps: &mut [Endpoint; MAX_ENDPOINTS], i: usize) {
    if eps[i].name_len != 0 {
        view_note(eps[i].name_bytes(), None, UNCLAIMED);
    }
    eps[i].release_kmem();
    eps[i] = Endpoint::empty();
    LOOKUP[i].store(0, Ordering::Release);
    SENDERS[i].store(0, Ordering::Release);
    PROXY[i].store(false, Ordering::Relaxed);
    HELD[i].store(true, Ordering::Relaxed);
    glue::close(i);
}

/// Call queues, the QSBR read of the lookup, and the grace period before a slot is reused. Host builds stand in below and release at once.
#[cfg(target_os = "none")]
mod glue {
    use core::cell::UnsafeCell;
    use core::sync::atomic::Ordering;

    use azos_sync::qsbr::{self, RcuHead};

    /// Identity word inside a QSBR section held by masking interrupts: no preemption, so this CPU passes no quiescent state. Two CSR writes, not two atomic RMW loops.
    #[inline(always)]
    pub fn load_word(i: usize) -> u64 {
        let irq = azos_sync::scope::IrqOff::new();
        let _rd = qsbr::read_in(&irq);
        match super::LOOKUP.get(i) {
            Some(w) => w.load(Ordering::Acquire),
            None => 0,
        }
    }
    pub const QUEUE_BYTES: usize = crate::ep_queue::QUEUE_BYTES;
    pub fn open(i: usize, gen: u32, owner: u32) {
        crate::ep_queue::open(i, gen, owner)
    }
    pub fn set_owner(i: usize, gen: u32, owner: u32) {
        crate::ep_queue::set_owner(i, gen, owner)
    }
    pub fn close(i: usize) {
        crate::ep_queue::close(i)
    }
    /// Complete slot `i`'s calls with `code`. `ENDPOINTS` is not held.
    pub fn drain(i: usize, code: i32, server: u32) {
        crate::fastcall::drain_endpoint(i, code, server)
    }
    use super::HandoverError;
    fn map(e: crate::ep_queue::HandoverError) -> HandoverError {
        use crate::ep_queue::HandoverError as Q;
        match e {
            Q::Stale => HandoverError::Stale,
            Q::NotOwner => HandoverError::NotOwner,
            Q::NotInHandover => HandoverError::NotInHandover,
            Q::Busy => HandoverError::Busy,
            Q::InService(n) => HandoverError::InService(n),
        }
    }
    pub fn begin_handover(i: usize, gen: u32, old: u32, new: u32) -> Result<(), HandoverError> {
        crate::ep_queue::begin_handover(i, gen, old, new).map_err(map)
    }
    pub fn abort_handover(i: usize, gen: u32, old_idx: usize) -> Result<(), HandoverError> {
        crate::ep_queue::abort_handover(i, gen, old_idx).map_err(map)
    }
    pub fn rebind_check(i: usize, gen: u32, new: u32) -> Result<(), HandoverError> {
        crate::ep_queue::rebind_check(i, gen, new).map_err(map)
    }
    pub fn rebind(
        i: usize, gen: u32, new: u32, old_idx: usize, new_idx: usize,
    ) -> Result<crate::port_link::PortLink, HandoverError> {
        crate::ep_queue::rebind(i, gen, new, old_idx, new_idx, |caller_idx, _old| {
            crate::fastcall::retarget_donation(caller_idx, new, new_idx)
        })
        .map_err(map)
    }
    /// Answer calls a rebind found no donation for. `ENDPOINTS` is not held.
    pub fn complete_refused(i: usize, server: u32) {
        crate::fastcall::complete_refused_endpoint(i, server)
    }
    pub fn represent(i: usize, gen: u32, old: u32) -> Result<(usize, usize), HandoverError> {
        crate::ep_queue::represent(i, gen, old).map_err(map)
    }
    pub fn in_service(i: usize, old: u32) -> usize {
        crate::ep_queue::in_service(i, old)
    }
    use crate::port_link::{LinkSet, PortLink};
    pub fn set_call_link(
        i: usize, gen: u32, tid: u32, link: PortLink, replace: PortLink,
    ) -> Result<LinkSet, super::EndpointCapError> {
        use crate::ep_queue::CallLinkError;
        crate::ep_queue::set_call_link(i, gen, tid, link, replace).map_err(|e| match e {
            CallLinkError::NotOwner => super::EndpointCapError::NotOwner,
            CallLinkError::Stale => super::EndpointCapError::Cap(super::CapError::Stale),
        })
    }
    pub fn clear_call_link(i: usize, gen: u32, link: PortLink) {
        crate::ep_queue::clear_call_link(i, gen, link)
    }

    #[repr(C)]
    struct Head(UnsafeCell<RcuHead>);
    // SAFETY: a head is touched only by `call_rcu` and its callback, one at a time. A slot is retired once and stays out (`HELD`) until the callback ran.
    unsafe impl Sync for Head {}
    static HEADS: [Head; super::MAX_ENDPOINTS] =
        [const { Head(UnsafeCell::new(RcuHead::new())) }; super::MAX_ENDPOINTS];

    /// Slot `i` may be reused.
    unsafe fn release(head: *mut RcuHead) {
        let base = HEADS.as_ptr() as usize;
        let i = (head as usize - base) / core::mem::size_of::<Head>();
        if let Some(h) = super::HELD.get(i) {
            h.store(false, Ordering::Release);
        }
    }

    /// Return slot `i` after a grace period. With `RCU_QSBR` off, at once.
    pub fn retire(i: usize) {
        if let Some(h) = HEADS.get(i) {
            // SAFETY: see `Head`; `HEADS` is static.
            unsafe { qsbr::call_rcu(h.0.get(), release) };
        }
    }
}

#[cfg(not(target_os = "none"))]
mod glue {
    pub fn load_word(i: usize) -> u64 {
        match super::LOOKUP.get(i) {
            Some(w) => w.load(core::sync::atomic::Ordering::Acquire),
            None => 0,
        }
    }
    pub const QUEUE_BYTES: usize = 0;
    pub fn open(_i: usize, _gen: u32, _owner: u32) {}
    pub fn set_owner(_i: usize, _gen: u32, _owner: u32) {}
    pub fn close(_i: usize) {}
    /// Completions the host would have made: `(slot, code, server)`.
    #[cfg(test)]
    static DRAINS: std::sync::Mutex<Vec<(usize, i32, u32)>> = std::sync::Mutex::new(Vec::new());
    #[cfg(test)]
    pub fn drain(i: usize, code: i32, server: u32) {
        DRAINS.lock().unwrap_or_else(|e| e.into_inner()).push((i, code, server));
    }
    #[cfg(not(test))]
    pub fn drain(_i: usize, _code: i32, _server: u32) {}
    #[cfg(test)]
    pub fn drained() -> Vec<(usize, i32, u32)> {
        core::mem::take(&mut *DRAINS.lock().unwrap_or_else(|e| e.into_inner()))
    }
    use super::HandoverError;
    pub fn begin_handover(_i: usize, _gen: u32, _old: u32, _new: u32) -> Result<(), HandoverError> { Ok(()) }
    pub fn abort_handover(_i: usize, _gen: u32, _old_idx: usize) -> Result<(), HandoverError> { Ok(()) }
    /// One slot whose rebind both the check and the flip refuse.
    #[cfg(test)]
    static REFUSED: std::sync::Mutex<Option<(usize, HandoverError)>> = std::sync::Mutex::new(None);
    #[cfg(test)]
    pub fn refuse_rebind(r: Option<(usize, HandoverError)>) {
        *REFUSED.lock().unwrap_or_else(|e| e.into_inner()) = r;
    }
    #[cfg(test)]
    fn refusal(i: usize) -> Result<(), HandoverError> {
        match *REFUSED.lock().unwrap_or_else(|e| e.into_inner()) {
            Some((slot, e)) if slot == i => Err(e),
            _ => Ok(()),
        }
    }
    #[cfg(not(test))]
    fn refusal(_i: usize) -> Result<(), HandoverError> { Ok(()) }
    pub fn rebind_check(i: usize, _gen: u32, _new: u32) -> Result<(), HandoverError> { refusal(i) }
    pub fn rebind(
        i: usize, _gen: u32, _new: u32, _old_idx: usize, _new_idx: usize,
    ) -> Result<crate::port_link::PortLink, HandoverError> {
        refusal(i).map(|()| crate::port_link::PortLink::NONE)
    }
    pub fn complete_refused(_i: usize, _server: u32) {}
    pub fn represent(_i: usize, _gen: u32, _old: u32) -> Result<(usize, usize), HandoverError> { Ok((0, 0)) }
    pub fn in_service(_i: usize, _old: u32) -> usize { 0 }
    use crate::port_link::{LinkSet, PortLink};
    pub fn set_call_link(
        _i: usize, _gen: u32, _tid: u32, _link: PortLink, _replace: PortLink,
    ) -> Result<LinkSet, super::EndpointCapError> {
        Ok(LinkSet::Stored { ready: false })
    }
    pub fn clear_call_link(_i: usize, _gen: u32, _link: PortLink) {}
    pub fn retire(i: usize) {
        if let Some(h) = super::HELD.get(i) {
            h.store(false, core::sync::atomic::Ordering::Release);
        }
    }
}

/// Negative status a call in flight gets when its server dies or its endpoint goes.
const PEER_DIED: i32 = -(azos_abi::error::Status::PeerDied as i32);
const REVOKED: i32 = -(azos_abi::error::Status::Revoked as i32);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EndpointCapError {
    /// A destroyed or reused endpoint is `Cap(Stale)`.
    Cap(CapError),
    /// The pool is full, or this task already owns `MAX_ENDPOINTS_PER_TASK`.
    Full,
    /// The caller is not the endpoint's owner.
    NotOwner,
    /// Live, and the caller may send, but nobody serves it yet. Not a denial: the caller holds a real capability, so this must not be recorded as reaching past authority.
    Unserved,
}

/// Slot of `r` while `ENDPOINTS` is held. Generation 0, a free slot and a reused slot are all `Stale`.
fn live_index(eps: &[Endpoint; MAX_ENDPOINTS], r: u32) -> Result<usize, EndpointCapError> {
    let i = LAYOUT.idx(r) as usize;
    let g = LAYOUT.gen(r);
    if g == 0 || i >= MAX_ENDPOINTS || !eps[i].active || eps[i].generation != g {
        return Err(EndpointCapError::Cap(CapError::Stale));
    }
    Ok(i)
}

/// Packed reference of a new endpoint. A slot at `gen_max` is marked `next_gen = 0`, swept with `ENDPOINTS` dropped (`sweep_index` revokes only stale caps at that index), then reset to 1. Do not call with a cap-table lock held.
fn create_core(owner_tid: u32, name: Option<&[u8]>, quota: bool) -> Option<u32> {
    create_or_find(owner_tid, name, quota, false).map(|(r, _)| r)
}

/// [`create_core`], or with `reuse_owner` the endpoint `owner_tid` already owns, found under the same `ENDPOINTS` hold. `(reference, created)`.
fn create_or_find(owner_tid: u32, name: Option<&[u8]>, quota: bool, reuse_owner: bool) -> Option<(u32, bool)> {
    // Charged before the table lock. A kernel-served or unclaimed endpoint is nobody's until the claim. Any refusal below gives it back.
    let mut kmem = KmemPrecharge::new(crate::cap_store::domain_key_of(owner_tid), 1)?;
    // Second pass runs only after this call's own per-slot wrap sweep.
    for _ in 0..2 {
        let mut eps = ENDPOINTS.lock_irqsave();
        if reuse_owner {
            if let Some(i) = eps.iter().position(|e| e.active && e.owner_tid == owner_tid) {
                return Some((LAYOUT.pack(i as u32, eps[i].generation), false));
            }
        }
        // A name is one object. A second create of the same name is refused.
        if let Some(n) = name {
            if eps.iter().any(|e| e.active && e.name_bytes() == n) {
                return None;
            }
        }
        if quota {
            let held = eps.iter().filter(|e| e.active && e.owner_tid == owner_tid).count();
            if held >= MAX_ENDPOINTS_PER_TASK {
                return None;
            }
        }
        // `next_gen[i] == 0` is a slot this call marked mid-sweep.
        let slot = (0..MAX_ENDPOINTS)
            .find(|&i| !eps[i].active && eps.next_gen[i] != 0 && !HELD[i].load(Ordering::Acquire))?;
        // Taken only once a free slot is known, so a full pool or a quota refusal burns no generation.
        let gen = match objref::take_slot_gen(eps.next_gen[slot], LAYOUT) {
            objref::SlotGen::Gen(g) => g,
            objref::SlotGen::Wrap => {
                eps.next_gen[slot] = 0;
                drop(eps);
                objref::sweep_index(ty::ENDPOINT, slot as u32);
                eps = ENDPOINTS.lock_irqsave();
                eps.next_gen[slot] = 1;
                continue;
            }
        };
        eps.next_gen[slot] = gen + 1;
        let mut e = Endpoint::empty();
        e.kmem_key = kmem.take();
        e.owner_tid = owner_tid;
        e.generation = gen;
        e.active = true;
        if let Some(n) = name {
            e.name[..n.len()].copy_from_slice(n);
            e.name_len = n.len() as u8;
        }
        eps[slot] = e;
        PROXY[slot].store(name.is_some_and(|n| n.starts_with(PROXY_NAME_PREFIX)), Ordering::Relaxed);
        SENDERS[slot].store(u64::from(gen) << 32, Ordering::Release);
        publish(&eps, slot);
        glue::open(slot, gen, owner_tid);
        return Some((LAYOUT.pack(slot as u32, gen), true));
    }
    None
}

/// Packed reference, no capability minted. Ring 3 never sees this. A handle names a table slot. This is what that slot holds.
pub fn endpoint_create(owner_tid: u32) -> Option<u32> {
    create_core(owner_tid, None, true)
}

/// Create an endpoint and mint it into `tid`'s table. `perms` is what the topology asked, not forced `RW`. A refused grant destroys the endpoint, or the slot leaks with nobody able to name it. Do not call with a cap-table lock held.
pub fn endpoint_create_cap(
    tid: u32,
    perms: CapPerms,
) -> Option<crate::cap::Cap<crate::cap::targets::Endpoint>> {
    let r = create_core(tid, None, true)?;
    // `DELEGATE`: the creator of an anonymous endpoint may copy and gift it. Fork inheritance never grants `TRANSFER`, and a named grant is the topology's.
    match objref::grant_packed::<crate::cap::targets::Endpoint>(tid, perms.union(CapPerms::DELEGATE), r) {
        Some(cap) => Some(cap),
        None => {
            let _ = destroy_ref(r);
            None
        }
    }
}

/// Named, and no server has claimed. Not a TID. `endpoint_release_all` refuses it so a stray call cannot sweep every unclaimed endpoint.
pub const UNCLAIMED: u32 = u32::MAX;

/// Owners at and above this are kernel-hosted interfaces (`azos_devif`). The low 16 bits are the host key. No TID reaches this range. [`UNCLAIMED`] and the swap sentinels sit above the key range.
pub const KERNEL_HOST_BASE: u32 = 0xFFFF_0000;
/// Host keys are `1..KERNEL_HOST_KEYS`.
pub const KERNEL_HOST_KEYS: u16 = 0xFFF0;

/// Owner word of the endpoint the kernel serves under `key`.
pub const fn kernel_host(key: u16) -> u32 {
    KERNEL_HOST_BASE | key as u32
}

/// Host key when `owner` is the kernel. `None` for a task or a sentinel.
#[inline(always)]
pub const fn host_key(owner: u32) -> Option<u16> {
    let k = owner.wrapping_sub(KERNEL_HOST_BASE);
    if owner >= KERNEL_HOST_BASE && k >= 1 && k < KERNEL_HOST_KEYS as u32 { Some(k as u16) } else { None }
}

/// Host key of `r` when the kernel serves it and `r` is live.
pub fn host_key_of_ref(r: u32) -> Option<u16> {
    let i = LAYOUT.idx(r) as usize;
    if i >= MAX_ENDPOINTS {
        return None;
    }
    host_key(lookup_ref(r).ok()?)
}

/// `table` holds every right in `need` on the kernel endpoint `key`. A syscall `cap_check` answers true for a kernel task, so the console gates ask this instead.
/// While containment is armed, a `need` with `WRITE` is false even if the capability is held. `bool` cannot tell "no grant" from "contained".
pub fn table_holds_host_right(table: &CapTable, key: u16, need: CapPerms) -> bool {
    if need.contains(CapPerms::WRITE) && crate::cap::degraded_active() {
        return false;
    }
    table
        .lookup_where(ty::ENDPOINT, |r, _, perms| perms.contains(need) && host_key_of_ref(r) == Some(key))
        .is_some()
}

/// As [`table_holds_host_right`], and the capability's badge is `badge`. The badge is the resource, so the endpoint and pin 17 are different questions.
pub fn table_holds_host_badge_right(table: &CapTable, key: u16, badge: u32, need: CapPerms) -> bool {
    if need.contains(CapPerms::WRITE) && crate::cap::degraded_active() {
        return false;
    }
    table_holds_host_badge_right_uncontained(table, key, badge, need)
}

/// [`table_holds_host_badge_right`] without the containment step. The caller refuses one level down.
pub fn table_holds_host_badge_right_uncontained(table: &CapTable, key: u16, badge: u32, need: CapPerms) -> bool {
    table
        .lookup_where(ty::ENDPOINT, |r, b, perms| {
            b == badge && perms.contains(need) && host_key_of_ref(r) == Some(key)
        })
        .is_some()
}

/// Grant `tid` the kernel endpoint `key`. The first grant creates it. `READ` observes, `WRITE` acts, `EXEC` controls. `badge` is the resource (0 is resource 0). Seeding only.
/// `None` for a bad key, a full pool or table, or a non-zero badge without `CAP_SLOT_EXT`. A refused grant leaves the endpoint. Do not call with a cap-table lock held.
pub fn kernel_endpoint_cap(
    tid: u32,
    perms: CapPerms,
    key: u16,
    badge: u32,
) -> Option<crate::cap::Cap<crate::cap::targets::Endpoint>> {
    kernel_endpoint_cap_ops(tid, perms, key, badge, 0)
}

/// [`kernel_endpoint_cap`] with an `OP_MASK`. Bit n is IDL op n. `0` grants every op.
pub fn kernel_endpoint_cap_ops(
    tid: u32,
    perms: CapPerms,
    key: u16,
    badge: u32,
    ops: u64,
) -> Option<crate::cap::Cap<crate::cap::targets::Endpoint>> {
    let owner = kernel_host(key);
    host_key(owner)?;
    let (r, _) = if cfg!(feature = "endpoint-find-then-create-canary") {
        let found = {
            let eps = ENDPOINTS.lock_irqsave();
            eps.iter().position(|e| e.active && e.owner_tid == owner).map(|i| LAYOUT.pack(i as u32, eps[i].generation))
        };
        match found {
            Some(r) => (r, false),
            None => {
                // The window between the scan and the create.
                (0..2000).for_each(|_| core::hint::spin_loop());
                create_or_find(owner, None, false, false)?
            }
        }
    } else {
        create_or_find(owner, None, false, true)?
    };
    let granted = if ops != 0 {
        crate::cap_store::grant_op_masked::<crate::cap::targets::Endpoint>(tid, perms, r, badge, ops)
    } else if badge == 0 {
        objref::grant_packed::<crate::cap::targets::Endpoint>(tid, perms, r)
    } else {
        crate::cap_store::grant_badged::<crate::cap::targets::Endpoint>(tid, perms, r, badge)
    };
    // The device as it is now. `devgen::bump` makes this capability and every copy stale.
    if let Some(cap) = granted {
        let gen = azos_common::devgen::current(key, badge);
        if gen != 0 {
            crate::cap_store::with_table(tid, |t| t.stamp_device_gen(cap.raw(), gen));
        }
    }
    granted
}

/// Mint a badged copy of unbadged `handle`, only when a task serves the endpoint. On a kernel-hosted endpoint the badge is the resource, so only [`kernel_endpoint_cap`] stamps one. `MissingPerms` otherwise.
pub fn mint_badged(
    tid: u32,
    handle: azos_abi::cap::CapHandle,
    badge: u32,
    rights: CapPerms,
) -> Result<azos_abi::cap::CapHandle, CapError> {
    mint_badged_until(tid, handle, badge, rights, 0)
}

/// [`mint_badged`] with an absolute MONO deadline in ns. `0` is none.
pub fn mint_badged_until(
    tid: u32,
    handle: azos_abi::cap::CapHandle,
    badge: u32,
    rights: CapPerms,
    expiry_ns: u64,
) -> Result<azos_abi::cap::CapHandle, CapError> {
    mint_badged_caveated(tid, handle, badge, rights, expiry_ns, &crate::cap::Caveats::NONE)
}

/// [`mint_badged_until`] plus caveats applied after the source's. A kernel-hosted endpoint still refuses.
pub fn mint_badged_caveated(
    tid: u32,
    handle: azos_abi::cap::CapHandle,
    badge: u32,
    rights: CapPerms,
    expiry_ns: u64,
    caveats: &crate::cap::Caveats,
) -> Result<azos_abi::cap::CapHandle, CapError> {
    mint_badged_issued(tid, handle, badge, rights, expiry_ns, caveats, 0)
}

/// [`mint_badged_caveated`] plus a one-shot declassify warrant for bits `declassify` (`0` none). Only a user principal may ask. `MissingPerms` otherwise, and with labels off. The copy moves. Presenting it spends it.
pub fn mint_badged_issued(
    tid: u32,
    handle: azos_abi::cap::CapHandle,
    badge: u32,
    rights: CapPerms,
    expiry_ns: u64,
    caveats: &crate::cap::Caveats,
    declassify: u32,
) -> Result<azos_abi::cap::CapHandle, CapError> {
    if declassify != 0 && (!label::ENABLED || label::principal_of(tid) & azos_abi::ipc_msg::LABEL_USER == 0) {
        return Err(CapError::MissingPerms);
    }
    let hosted = crate::cap_store::read_table(tid, |t| {
        t.peek_raw(handle).is_some_and(|(kind, _, r)| kind == ty::ENDPOINT && host_key_of_ref(r).is_some())
    })
    .unwrap_or(false);
    if hosted {
        return Err(CapError::MissingPerms);
    }
    crate::cap_store::mint_badged_issued(tid, handle, badge, rights, expiry_ns, caveats, declassify)
}

/// Create `name` unclaimed unless it exists. `true` when created. Boot only, in row order, so the index does not depend on spawn order. A later `READ` grant claims it.
pub fn endpoint_declare(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > ENDPOINT_NAME_MAX {
        return false;
    }
    create_core(UNCLAIMED, Some(name), false).is_some()
}

/// Grant `tid` the endpoint `name`, creating it on the first grant. `READ` claims it (one server). `WRITE` sends and claims nothing. `RW` is a server that may call itself.
/// `None` for an empty or over-long name, a second server, or a full pool or table. Do not call with a cap-table lock held.
pub fn endpoint_named_cap(
    tid: u32,
    perms: CapPerms,
    name: &[u8],
) -> Option<crate::cap::Cap<crate::cap::targets::Endpoint>> {
    named_cap_core(tid, perms, name, 0, false)
}

/// [`endpoint_named_cap`] stamped with `badge`. The topology chooses it. `None` for badge 0, a `READ` grant, or without `CAP_SLOT_EXT`.
pub fn endpoint_named_cap_badged(
    tid: u32,
    perms: CapPerms,
    name: &[u8],
    badge: u32,
) -> Option<crate::cap::Cap<crate::cap::targets::Endpoint>> {
    if badge == 0 || perms.contains(CapPerms::READ) {
        return None;
    }
    named_cap_core(tid, perms, name, badge, false)
}

/// [`endpoint_named_cap_badged`] with `CapExt::STICKY`: every derived copy keeps `badge`.
pub fn endpoint_named_cap_sticky(
    tid: u32,
    perms: CapPerms,
    name: &[u8],
    badge: u32,
) -> Option<crate::cap::Cap<crate::cap::targets::Endpoint>> {
    if badge == 0 || perms.contains(CapPerms::READ) {
        return None;
    }
    named_cap_core(tid, perms, name, badge, true)
}

fn named_cap_core(
    tid: u32,
    perms: CapPerms,
    name: &[u8],
    badge: u32,
    sticky: bool,
) -> Option<crate::cap::Cap<crate::cap::targets::Endpoint>> {
    if name.is_empty() || name.len() > ENDPOINT_NAME_MAX {
        return None;
    }
    let serves = perms.contains(CapPerms::READ);

    // `created` so a failed mint rolls back only what this call made. An endpoint another task uses must survive.
    let (r, created) = {
        let found = {
            let eps = ENDPOINTS.lock_irqsave();
            eps.iter()
                .position(|e| e.active && e.name_bytes() == name)
                .map(|i| LAYOUT.pack(i as u32, eps[i].generation))
        };
        match found {
            Some(r) => (r, false),
            None => {
                // No per-task quota. The name comes from the topology, and the quota would bill whoever was seeded first.
                let owner = if serves { tid } else { UNCLAIMED };
                let r = create_core(owner, Some(name), false)?;
                (r, true)
            }
        }
    };

    // A server grant on an endpoint this call did not create claims it.
    let mut claimed = None;
    if serves && !created {
        // The first server pays. Charged before the table lock, given back unless used.
        let mut kmem = KmemPrecharge::new(crate::cap_store::domain_key_of(tid), 1)?;
        let mut eps = ENDPOINTS.lock_irqsave();
        let i = live_index(&eps, r).ok()?;
        if eps[i].owner_tid != UNCLAIMED && eps[i].owner_tid != tid {
            // Someone else serves it, unless a swap is open and this is the successor. The successor holds the cap and claims nothing. The rebind makes it the server.
            if eps[i].successor != SWAP_OPEN && eps[i].successor != tid {
                return None;
            }
            eps[i].successor = tid;
        } else {
            if eps[i].kmem_key == 0 {
                eps[i].kmem_key = kmem.take();
            }
            eps[i].owner_tid = tid;
            publish(&eps, i);
            glue::set_owner(i, eps[i].generation, tid);
            claimed = Some(i);
        }
    }
    if let (Some(i), Some(wake)) = (claimed, CLAIM_HOOK.get()) {
        wake(i);
    }

    let granted = if badge == 0 {
        objref::grant_packed::<crate::cap::targets::Endpoint>(tid, perms, r)
    } else if sticky {
        crate::cap_store::grant_badged_sticky::<crate::cap::targets::Endpoint>(tid, perms, r, badge)
    } else {
        crate::cap_store::grant_badged::<crate::cap::targets::Endpoint>(tid, perms, r, badge)
    };
    match granted {
        Some(cap) => Some(cap),
        None => {
            if created {
                let _ = destroy_ref(r);
            } else if serves {
                // The grant failed, so this task serves nothing. Leaving its TID would lock the name.
                let mut eps = ENDPOINTS.lock_irqsave();
                if let Ok(i) = live_index(&eps, r) {
                    if eps[i].owner_tid == tid {
                        eps[i].owner_tid = UNCLAIMED;
                        eps[i].release_kmem();
                        publish(&eps, i);
                        glue::set_owner(i, eps[i].generation, UNCLAIMED);
                    }
                }
            }
            None
        }
    }
}

/// Serving TID of `cap_raw` in `caller_tid`'s table. Needs a live `Cap<Endpoint>` with `WRITE` and a server. Containment refuses `WRITE`. [`UNCLAIMED`] is `Unserved`. The three failures collapse, so a refusal does not report a capability the caller does not hold.
pub fn endpoint_dest_for(caller_tid: u32, cap_raw: u32) -> Result<u32, EndpointCapError> {
    endpoint_resolve(caller_tid, cap_raw).map(|d| d.owner)
}

/// Where a call is going: the endpoint and who served it at lookup.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Dest {
    /// Packed `(index, generation)`.
    pub r: u32,
    /// Serving task.
    pub owner: u32,
    /// Handle whose `QUOTA` the call still owes. `0` means none. Charged by [`charge_dest`] once the call can no longer be refused, refunded by [`refund_dest`] when no slot is free. The resolve cache never sets it.
    pub charge: u32,
}

/// Take the `QUOTA` use `d` owes. A call refused after it was queued keeps the charge. It reached the queue.
#[inline]
pub fn charge_dest(caller_tid: u32, d: &Dest) -> Result<(), crate::cap::CapError> {
    if d.charge == 0 {
        return Ok(());
    }
    crate::cap_store::charge_call(caller_tid, azos_abi::cap::CapHandle::from_raw(d.charge))
}

/// Give back a use [`charge_dest`] took for a call that was not made.
#[inline]
pub fn refund_dest(caller_tid: u32, d: &Dest) {
    if d.charge != 0 {
        crate::cap_store::refund_call(caller_tid, azos_abi::cap::CapHandle::from_raw(d.charge));
    }
}

impl Dest {
    #[inline(always)]
    pub fn index(&self) -> usize {
        LAYOUT.idx(self.r) as usize
    }
    #[inline(always)]
    pub fn generation(&self) -> u32 {
        LAYOUT.gen(self.r)
    }
}

/// [`endpoint_dest_for`] plus the endpoint reference the fast call queues on. No lock: the cap read is lock-free and the identity word is a QSBR load.
#[inline]
pub fn endpoint_resolve(caller_tid: u32, cap_raw: u32) -> Result<Dest, EndpointCapError> {
    let cap: crate::cap::Cap<crate::cap::targets::Endpoint> =
        crate::cap::Cap::from_raw(azos_abi::cap::CapHandle::from_raw(cap_raw));
    let (r, pending) = match crate::cap_store::get_call(caller_tid, cap, CapPerms::WRITE) {
        Ok(r) => r,
        // A kernel-hosted endpoint is called with any right. Op class and containment are checked inside the call. Only a missing `WRITE` or containment lands here.
        Err(e @ (CapError::MissingPerms | CapError::Contained)) => {
            return kernel_hosted(caller_tid, cap).ok_or(EndpointCapError::Cap(e));
        }
        Err(e) => return Err(EndpointCapError::Cap(e)),
    };
    let owner = lookup_ref(r)?;
    if owner == UNCLAIMED {
        return Err(EndpointCapError::Unserved);
    }
    // A task serves it, so the caller owes the quota and takes it in [`charge_dest`] once nothing else can refuse the call. A kernel interface spends it in `khost::admit`.
    let charge = if pending && host_key(owner).is_none() { cap.raw().as_raw() } else { 0 };
    let d = Dest { r, owner, charge };
    // Canary `quota-charge-at-resolve-canary`: the use is taken here, so a later refusal has already paid.
    if cfg!(feature = "quota-charge-at-resolve-canary") {
        charge_dest(caller_tid, &d).map_err(EndpointCapError::Cap)?;
    }
    Ok(d)
}

/// `cap` names a kernel-hosted endpoint and holds some right. The op mask is `khost::admit`'s, once the request's op is known.
#[cold]
fn kernel_hosted(caller_tid: u32, cap: crate::cap::Cap<crate::cap::targets::Endpoint>) -> Option<Dest> {
    let (r, perms) = crate::cap_store::read_table(caller_tid, |t| {
        let p = t.peek_raw(cap.raw()).map(|(_, p, _)| p)?;
        t.get_hosted_uncontained(cap, CapPerms::NONE).ok().map(|r| (r, p))
    })??;
    if perms == CapPerms::NONE {
        return None;
    }
    let owner = lookup_ref(r).ok()?;
    host_key(owner)?;
    Some(Dest { r, owner, charge: 0 })
}

/// Serving task of `r`, one QSBR load, no `ENDPOINTS`. `Stale` unless the generation matches.
#[inline]
fn lookup_ref(r: u32) -> Result<u32, EndpointCapError> {
    let i = LAYOUT.idx(r) as usize;
    let g = LAYOUT.gen(r);
    let w = glue::load_word(i);
    if g == 0 || (w >> 32) as u32 != g {
        return Err(EndpointCapError::Cap(CapError::Stale));
    }
    Ok(w as u32)
}

/// Last destination a task resolved, plus the cap-slot word and `LOOKUP[i]` (`IPC_RESOLVE_CACHE`). A hit requires both words unchanged and containment off.
/// Keyed by TID, cleared at exit and exec. Only that task writes it, key cleared first and stored last, so the words are `Relaxed`.
pub mod resolve_cache {
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

    use azos_abi::cap::CapHandle;

    use super::{Dest, LAYOUT, LOOKUP, UNCLAIMED};
    use crate::cap::{ty, CapPerms, CapTable};

    /// `IPC_RESOLVE_CACHE`.
    pub const ENABLED: bool = azos_limits::IPC_RESOLVE_CACHE;

    const SLOTS: usize = azos_sched::task::MAX_TASKS;

    /// One task slot, one 32-byte line.
    #[repr(C, align(32))]
    struct Entry {
        /// `(tid << 32) | cap_raw`. 0 is empty. A null handle never fills.
        key: AtomicU64,
        /// Table slot the word was read from.
        table: AtomicU32,
        /// Serving task's slot at fill (`u32::MAX` if none). A hint for [`hit_at`]. Lives in the line's padding.
        server: AtomicU32,
        /// Cap slot word the resolution accepted.
        cap: AtomicU64,
        /// `LOOKUP[i]` as the resolution accepted it.
        lookup: AtomicU64,
    }

    const EMPTY: Entry =
        Entry {
            key: AtomicU64::new(0),
            table: AtomicU32::new(0),
            server: AtomicU32::new(u32::MAX),
            cap: AtomicU64::new(0),
            lookup: AtomicU64::new(0),
        };
    static ENTRIES: [Entry; if ENABLED { SLOTS } else { 0 }] = [EMPTY; if ENABLED { SLOTS } else { 0 }];

    #[inline(always)]
    fn key(tid: u32, cap_raw: u32) -> u64 {
        (u64::from(tid) << 32) | u64::from(cap_raw)
    }

    /// Last destination `tid` in slot `idx` resolved for `cap_raw`, if both words still match and containment is off.
    #[inline(always)]
    pub fn hit(idx: usize, tid: u32, cap_raw: u32) -> Option<Dest> {
        hit_at(idx, tid, cap_raw).map(|(d, _)| d)
    }

    /// [`hit`] plus the server slot recorded at fill (`u32::MAX` if none). A hint. An exec can move a TID to another slot, which this entry does not see.
    #[inline(always)]
    pub fn hit_at(idx: usize, tid: u32, cap_raw: u32) -> Option<(Dest, u32)> {
        if !ENABLED {
            return None;
        }
        let e = ENTRIES.get(idx)?;
        if e.key.load(Relaxed) != key(tid, cap_raw) {
            return None;
        }
        // A revoked ancestor is in the warrant, not the slot word. While a revocation is in flight the full resolution decides. Asked before the load.
        if crate::cap::revocation_in_flight() {
            return None;
        }
        #[cfg(test)]
        crate::cap::between_loads::run();
        let w = crate::cap_store::slot_word(e.table.load(Relaxed) as usize, CapHandle(cap_raw));
        if w != e.cap.load(Relaxed) {
            return None;
        }
        let r = CapTable::word_resource(w);
        // A plain load. The word is one atomic and nothing it names is dereferenced here. The call re-checks generation and owner under the queue lock.
        let lw = LOOKUP.get(LAYOUT.idx(r) as usize)?.load(core::sync::atomic::Ordering::Acquire);
        if lw != e.lookup.load(Relaxed) || crate::cap::degraded_active() {
            return None;
        }
        Some((Dest { r, owner: lw as u32, charge: 0 }, e.server.load(Relaxed)))
    }

    /// Keep `d` with the two words it was read from, if they still say that.
    #[inline(never)]
    pub fn fill(idx: usize, tid: u32, cap_raw: u32, d: Dest) {
        if !ENABLED {
            return;
        }
        let Some(e) = ENTRIES.get(idx) else { return };
        let Some(table) = crate::cap_store::table_of(tid) else { return };
        let raw = CapHandle(cap_raw);
        let w = crate::cap_store::slot_word(table, raw);
        if CapTable::word_grants(w, raw, ty::ENDPOINT, CapPerms::WRITE) != Some(d.r) {
            return;
        }
        let Some(l) = LOOKUP.get(d.index()) else { return };
        let lw = l.load(core::sync::atomic::Ordering::Acquire);
        if d.generation() == 0 || lw != (u64::from(d.generation()) << 32) | u64::from(d.owner) || d.owner == UNCLAIMED {
            return;
        }
        e.key.store(0, Relaxed);
        e.table.store(table as u32, Relaxed);
        e.server.store(azos_sched::idx_for_tid(d.owner).map_or(u32::MAX, |s| s as u32), Relaxed);
        e.cap.store(w, Relaxed);
        e.lookup.store(lw, Relaxed);
        e.key.store(key(tid, cap_raw), Relaxed);
    }

    /// Drop slot `idx`. Exit and exec.
    #[inline]
    pub fn clear(idx: usize) {
        if let Some(e) = ENTRIES.get(idx) {
            e.key.store(0, Relaxed);
        }
    }

    /// [`clear`] for live task `tid`, after an exec commits.
    pub fn clear_task(tid: u32) {
        if let Some(idx) = azos_sched::idx_for_tid(tid) {
            clear(idx);
        }
    }

    /// `(tid, cap_raw)` slot `idx` holds, if any.
    pub fn cached(idx: usize) -> Option<(u32, u32)> {
        let k = ENTRIES.get(idx)?.key.load(Relaxed);
        (k != 0).then_some(((k >> 32) as u32, k as u32))
    }
}

/// Name, length and server of the live named endpoint at `i`. `UNCLAIMED` when nobody has taken it. Boot reads this once. [`VIEW_HOOK`] keeps it after.
pub fn endpoint_name_owner(i: usize) -> Option<([u8; ENDPOINT_NAME_MAX], usize, u32)> {
    let eps = ENDPOINTS.lock_irqsave();
    let e = eps.get(i)?;
    (e.active && e.name_len != 0).then(|| (e.name, e.name_len as usize, e.owner_tid))
}

/// Index and name when `cap_raw` is a live named `WRITE` endpoint with no server. `None` for every other case, including the capability's own refusals.
pub fn unserved_name(caller_tid: u32, cap_raw: u32) -> Option<(usize, [u8; ENDPOINT_NAME_MAX], usize)> {
    let cap: crate::cap::Cap<crate::cap::targets::Endpoint> =
        crate::cap::Cap::from_raw(azos_abi::cap::CapHandle::from_raw(cap_raw));
    let (r, _) = crate::cap_store::get_call(caller_tid, cap, CapPerms::WRITE).ok()?;
    if lookup_ref(r) != Ok(UNCLAIMED) {
        return None;
    }
    let eps = ENDPOINTS.lock_irqsave();
    let i = LAYOUT.idx(r) as usize;
    let e = eps.get(i)?;
    (e.active && e.generation == LAYOUT.gen(r) && e.name_len != 0).then(|| (i, e.name, e.name_len as usize))
}

/// `r` is live and called `name`. `SYS_SPAWN_EX` checks a call capability against the child's row.
pub fn ref_is_named(r: u32, name: &[u8]) -> bool {
    let i = LAYOUT.idx(r) as usize;
    if lookup_ref(r).is_err() {
        return false;
    }
    let eps = ENDPOINTS.lock_irqsave();
    eps.get(i).is_some_and(|e| e.active && e.generation == LAYOUT.gen(r) && e.name_bytes() == name)
}

/// Reference of the endpoint called `name`, for a kernel caller that holds no capability.
pub fn endpoint_ref_by_name(name: &[u8]) -> Option<u32> {
    let eps = ENDPOINTS.lock_irqsave();
    eps.iter()
        .position(|e| e.active && e.name_bytes() == name)
        .map(|i| LAYOUT.pack(i as u32, eps[i].generation))
}

/// Serving TID of `r`, or `Cap(Stale)`. The caller names a capability, not a TID.
pub fn endpoint_owner_ref(r: u32) -> Result<u32, EndpointCapError> {
    lookup_ref(r)
}

/// Free `r`. A second call is `Cap(Stale)`. The generation dies, not the index.
pub fn destroy_ref(r: u32) -> Result<(), EndpointCapError> {
    let (i, owner, link) = {
        let mut eps = ENDPOINTS.lock_irqsave();
        let i = live_index(&eps, r)?;
        let (owner, link) = (eps[i].owner_tid, eps[i].link);
        unpublish(&mut eps, i);
        (i, owner, link)
    };
    retire_after_drain(i, REVOKED, owner);
    post_gone(link, r, CODE_REVOKED);
    Ok(())
}

/// With `ENDPOINTS` released: complete slot `i`'s calls with `code`, then return the slot after a grace period.
fn retire_after_drain(i: usize, code: i32, server: u32) {
    glue::drain(i, code, server);
    glue::retire(i);
}

/// Destroy `r` only when `tid` owns it. A capability is the right to send, not to take the service down.
pub fn destroy_ref_as(r: u32, tid: u32) -> Result<(), EndpointCapError> {
    let mut eps = ENDPOINTS.lock_irqsave();
    let i = live_index(&eps, r)?;
    if eps[i].owner_tid != tid {
        return Err(EndpointCapError::NotOwner);
    }
    let link = eps[i].link;
    unpublish(&mut eps, i);
    drop(eps);
    // The owner destroyed it. Callers' calls end `REVOKED`.
    retire_after_drain(i, REVOKED, tid);
    post_gone(link, r, CODE_REVOKED);
    Ok(())
}

/// Free every endpoint `tid` owns. Other tasks' capabilities go stale by generation. Walking their tables would take a cap-table lock under `ENDPOINTS`.
pub fn endpoint_release_all(tid: u32) {
    // `UNCLAIMED` is not a task. `owner_tid == tid` cannot tell the sentinel from an unclaimed name.
    if tid == UNCLAIMED {
        return;
    }
    label::forget(tid);
    // One endpoint per hold. Its notice is posted after that hold, so nothing is buffered.
    let mut from = 0usize;
    while from < MAX_ENDPOINTS {
        let mut hit = None;
        {
            let mut eps = ENDPOINTS.lock_irqsave();
            while from < MAX_ENDPOINTS && hit.is_none() {
                let i = from;
                from += 1;
                if eps[i].active && eps[i].owner_tid == tid {
                    hit = Some((i, LAYOUT.pack(i as u32, eps[i].generation), eps[i].link));
                    unpublish(&mut eps, i);
                }
            }
        }
        // The server died. Callers end `PEER_DIED`. A bound port hears the endpoint is gone.
        if let Some((i, r, link)) = hit {
            retire_after_drain(i, PEER_DIED, tid);
            post_gone(link, r, CODE_PEER_DIED);
        }
    }
}

/// A restart keeps each named endpoint `tid` served, unclaimed, same slot and generation. Anonymous ones are freed. Returns how many names were kept.
/// The gap answers `Unserved`. Only a topology `READ` grant re-claims the name.
pub fn endpoint_orphan_all(tid: u32) -> usize {
    if tid == UNCLAIMED || tid == 0 {
        return 0;
    }
    label::forget(tid);
    let mut kept = 0usize;
    // One endpoint per hold, as `endpoint_release_all`.
    let mut from = 0usize;
    while from < MAX_ENDPOINTS {
        let mut hit = None;
        {
            let mut eps = ENDPOINTS.lock_irqsave();
            while from < MAX_ENDPOINTS && hit.is_none() {
                let i = from;
                from += 1;
                if !(eps[i].active && eps[i].owner_tid == tid) {
                    continue;
                }
                let o = orphan_locked(&mut eps, i);
                kept += usize::from(!o.freed);
                hit = Some(o);
            }
        }
        if let Some(o) = hit {
            orphan_finish(o, tid);
        }
    }
    kept
}

/// What [`orphan_locked`] decided, finished once `ENDPOINTS` is released.
struct Orphaned {
    slot: usize,
    /// Anonymous, and gone. A named one is kept, unclaimed.
    freed: bool,
    r: u32,
    link: crate::port_link::PortLink,
}

/// Under `ENDPOINTS`: slot `i` stops being served. Named stays unclaimed. Anonymous is unpublished.
fn orphan_locked(eps: &mut [Endpoint; MAX_ENDPOINTS], i: usize) -> Orphaned {
    // The dead server's notice binding goes with it. The successor binds its own.
    let (r, link) = (LAYOUT.pack(i as u32, eps[i].generation), eps[i].link);
    let freed = eps[i].name_len == 0;
    if freed {
        unpublish(eps, i);
    } else {
        eps[i].owner_tid = UNCLAIMED;
        eps[i].release_kmem();
        eps[i].link = crate::port_link::PortLink::NONE;
        // A death during a swap ends it. The same `set_owner` overwrites the queue. The drain below is `PEER_DIED`.
        eps[i].successor = 0;
        eps[i].handover = false;
        publish(eps, i);
        glue::set_owner(i, eps[i].generation, UNCLAIMED);
    }
    Orphaned { slot: i, freed, r, link }
}

/// `ENDPOINTS` released. Queued and in-service calls end `PEER_DIED`, so a successor starts empty. A freed slot waits out its grace period.
fn orphan_finish(o: Orphaned, server: u32) {
    if o.freed {
        retire_after_drain(o.slot, PEER_DIED, server);
    } else {
        glue::drain(o.slot, PEER_DIED, server);
    }
    post_gone(o.link, o.r, CODE_PEER_DIED);
}

/// `tid` stops serving `r` (the last `READ` was closed). Named stays unclaimed. Anonymous is freed. Calls end `PEER_DIED`.
/// `false`, nothing changed, when `r` is stale or `tid` is not the server (a successor, or a kernel host).
pub fn endpoint_orphan_ref(r: u32, tid: u32) -> bool {
    if tid == UNCLAIMED || tid == 0 {
        return false;
    }
    let o = {
        let mut eps = ENDPOINTS.lock_irqsave();
        let Ok(i) = live_index(&eps, r) else { return false };
        if eps[i].owner_tid != tid {
            return false;
        }
        orphan_locked(&mut eps, i)
    };
    orphan_finish(o, tid);
    true
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HandoverError {
    /// The reference is stale, or the slot's queue is of another generation.
    Stale,
    /// The caller is not the server, or the successor is not a task.
    NotOwner,
    /// No handover to this successor is under way.
    NotInHandover,
    /// A handover is under way already.
    Busy,
    /// The old server still has this many calls in service.
    InService(usize),
    /// The successor's signed row does not name this endpoint.
    NotGranted,
}

/// Task slot the ready masks use.
fn slot_of(tid: u32) -> usize {
    azos_sched::idx_for_tid(tid).unwrap_or(usize::MAX)
}

/// Every named endpoint `old` serves will accept a successor's `READ` grant without making it the server. Call before the successor runs. Returns how many.
pub fn endpoint_swap_open(old: u32) -> usize {
    if old == UNCLAIMED || old == 0 {
        return 0;
    }
    let mut eps = ENDPOINTS.lock_irqsave();
    let mut n = 0;
    for e in eps.iter_mut() {
        if e.active && e.owner_tid == old && e.name_len > 0 && e.successor == 0 {
            e.successor = SWAP_OPEN;
            n += 1;
        }
    }
    n
}

/// New calls wait. `old` finishes what is in service. Nothing is drained. A named endpoint must already be granted to `new`. All or none.
pub fn endpoint_handover_begin_all(old: u32, new: u32) -> Result<usize, HandoverError> {
    if old == UNCLAIMED || old == 0 || new == UNCLAIMED || new == 0 || new == old {
        return Err(HandoverError::NotOwner);
    }
    let mut eps = ENDPOINTS.lock_irqsave();
    let mut done: [usize; MAX_ENDPOINTS] = [0; MAX_ENDPOINTS];
    let mut n = 0usize;
    let mut fail = None;
    for i in 0..MAX_ENDPOINTS {
        if !(eps[i].active && eps[i].owner_tid == old) {
            continue;
        }
        let named = eps[i].name_len > 0;
        if eps[i].handover {
            fail = Some(HandoverError::Busy);
            break;
        }
        if named && eps[i].successor != new {
            fail = Some(HandoverError::NotGranted);
            break;
        }
        if let Err(e) = glue::begin_handover(i, eps[i].generation, old, new) {
            fail = Some(e);
            break;
        }
        eps[i].successor = new;
        eps[i].handover = true;
        done[n] = i;
        n += 1;
    }
    if let Some(e) = fail {
        for &i in &done[..n] {
            let _ = glue::abort_handover(i, eps[i].generation, slot_of(old));
            eps[i].successor = if eps[i].name_len > 0 { SWAP_OPEN } else { 0 };
            eps[i].handover = false;
        }
        drop(eps);
        if n != 0 {
            wake_after_abort(old);
        }
        return Err(e);
    }
    Ok(n)
}

/// Calls `old` still has in service. The supervisor waits for 0, or represents them.
pub fn endpoint_handover_in_service(old: u32) -> usize {
    let eps = ENDPOINTS.lock_irqsave();
    (0..MAX_ENDPOINTS).filter(|&i| eps[i].active && eps[i].owner_tid == old).map(|i| glue::in_service(i, old)).sum()
}

/// `(re-presented, left with the old server)`.
pub fn endpoint_handover_represent_all(old: u32) -> (usize, usize) {
    let eps = ENDPOINTS.lock_irqsave();
    let (mut moved, mut kept) = (0, 0);
    for i in 0..MAX_ENDPOINTS {
        if eps[i].active && eps[i].owner_tid == old {
            if let Ok((m, k)) = glue::represent(i, eps[i].generation, old) {
                moved += m;
                kept += k;
            }
        }
    }
    (moved, kept)
}

/// `new` serves every endpoint `old` served. No drain, no new generation, so capabilities and queued calls stay valid. The identity word changes, so a cached resolve misses. All or none.
pub fn endpoint_rebind_all(old: u32, new: u32) -> Result<usize, HandoverError> {
    // The successor's Domain takes the charge before the lock and before anything flips. A refusal leaves every endpoint with the old server (`Busy`). Unused charge goes back.
    let new_key = crate::cap_store::domain_key_of(new);
    let matching = |eps: &EndpointTable| {
        (0..MAX_ENDPOINTS)
            .filter(|&i| eps[i].active && eps[i].owner_tid == old && eps[i].handover && eps[i].successor == new)
            .count()
    };
    let want = matching(&ENDPOINTS.lock_irqsave());
    let mut kmem = KmemPrecharge::new(new_key, want).ok_or(HandoverError::Busy)?;
    let mut eps = ENDPOINTS.lock_irqsave();
    if matching(&eps) != want {
        return Err(HandoverError::Busy);
    }
    // Ask every queue first. Nothing flips unless none would refuse. `ENDPOINTS` stays held, so those answers hold. Flipping as it went would split the set.
    let mut busy = 0usize;
    for i in 0..MAX_ENDPOINTS {
        if eps[i].active && eps[i].owner_tid == old && eps[i].handover && eps[i].successor == new {
            match glue::rebind_check(i, eps[i].generation, new) {
                Ok(()) => {}
                Err(HandoverError::InService(n)) => busy += n,
                Err(e) => return Err(e),
            }
        }
    }
    if busy != 0 {
        return Err(HandoverError::InService(busy));
    }
    let (old_idx, new_idx) = (slot_of(old), slot_of(new));
    let mut n = 0usize;
    let mut owed = [(crate::port_link::PortLink::NONE, 0u32); MAX_ENDPOINTS];
    for i in 0..MAX_ENDPOINTS {
        if !(eps[i].active && eps[i].owner_tid == old && eps[i].handover && eps[i].successor == new) {
            continue;
        }
        // Identity word first, so a resolve from here names the successor. Then the queue.
        let (gen, owner_before) = (eps[i].generation, eps[i].owner_tid);
        eps[i].owner_tid = new;
        publish(&eps, i);
        // `rebind_check` already answered under this hold. The undo is for a queue that breaks that.
        match glue::rebind(i, gen, new, old_idx, new_idx) {
            Ok(link) => owed[i] = (link, LAYOUT.pack(i as u32, gen)),
            Err(e) => {
                eps[i].owner_tid = owner_before;
                publish(&eps, i);
                return Err(e);
            }
        }
        eps[i].release_kmem();
        eps[i].kmem_key = kmem.take();
        eps[i].successor = 0;
        eps[i].handover = false;
        eps[i].link = crate::port_link::PortLink::NONE;
        n += 1;
    }
    drop(eps);
    // Calls the successor's wait refused are `Deadlock` now. The successor may be blocked on one and never accept.
    for (i, &(_, r)) in owed.iter().enumerate() {
        if r != 0 {
            glue::complete_refused(i, new);
        }
    }
    // The successor's port hears the calls queued during the handover. No lock held.
    for &(link, r) in owed.iter().filter(|(l, _)| !l.is_none()) {
        let _ = crate::port::port_signal(link, crate::port::PortSourceKind::Calls(r));
    }
    Ok(n)
}

/// Undo a swap that was not rebound. `old` serves as before and gets its queued calls back.
pub fn endpoint_swap_cancel(old: u32) -> usize {
    let (n, aborted) = {
        let mut eps = ENDPOINTS.lock_irqsave();
        let (mut n, mut aborted) = (0, false);
        for i in 0..MAX_ENDPOINTS {
            if eps[i].active && eps[i].owner_tid == old && eps[i].successor != 0 {
                if eps[i].handover {
                    let _ = glue::abort_handover(i, eps[i].generation, slot_of(old));
                    aborted = true;
                }
                eps[i].successor = 0;
                eps[i].handover = false;
                n += 1;
            }
        }
        (n, aborted)
    };
    if aborted {
        wake_after_abort(old);
    }
    n
}

/// `canary=ipc-handover-abort-no-wake`: an aborted handover leaves its server asleep.
static CANARY_ABORT_NO_WAKE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `ipc-handover-abort-no-wake` canary (boot only).
pub fn canary_handover_abort_no_wake() {
    CANARY_ABORT_NO_WAKE.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// `old` may be parked in accept. The queued calls are its again and nothing else will name it, so wake it. No lock held.
fn wake_after_abort(old: u32) {
    if !CANARY_ABORT_NO_WAKE.load(core::sync::atomic::Ordering::Relaxed) {
        azos_sched::wake_fast_ipc_server(old);
    }
}

/// At `fork`, mint `child_tid` `WRITE` (no `TRANSFER`) on every endpoint `parent_tid` owns. Endpoints the parent merely holds are not inherited. A failed mint is not counted and does not fail the fork.
/// Grants happen after `ENDPOINTS` drops. No cap-table lock under that lock.
pub fn endpoint_inherit_at_fork(parent_tid: u32, child_tid: u32) -> usize {
    // `0` is not a live TID (`cap_store::NO_OWNER`). `UNCLAIMED` is a sentinel `create_core` never stamps.
    if parent_tid == 0 || parent_tid == UNCLAIMED || child_tid == 0 {
        return 0;
    }
    label::inherit(parent_tid, child_tid);
    // The per-task quota bounds how many slots can carry this owner.
    let mut matches: [u32; MAX_ENDPOINTS_PER_TASK] = [0; MAX_ENDPOINTS_PER_TASK];
    let mut n = 0usize;
    {
        let eps = ENDPOINTS.lock_irqsave();
        for (i, e) in eps.iter().enumerate() {
            if e.active && e.owner_tid == parent_tid && n < MAX_ENDPOINTS_PER_TASK {
                matches[n] = LAYOUT.pack(i as u32, e.generation);
                n += 1;
            }
        }
    }
    let mut minted = 0usize;
    for &r in &matches[..n] {
        // `WRITE` only. `move_cap` refuses a cap that lacks `TRANSFER`, so the child cannot hand the right on.
        if objref::grant_packed::<crate::cap::targets::Endpoint>(child_tid, CapPerms::WRITE, r).is_some() {
            minted += 1;
        }
    }
    minted
}

/// Slot `i` is destroyed and still waiting out its grace period.
pub fn slot_held(i: usize) -> bool {
    HELD.get(i).is_some_and(|h| h.load(Ordering::Acquire))
}

pub fn endpoint_live_count() -> usize {
    ENDPOINTS.lock_irqsave().iter().filter(|e| e.active).count()
}

/// Reset the pool and its per-slot generations. Host suites share one process.
#[doc(hidden)]
pub fn __endpoint_reset_for_tests() {
    let mut eps = ENDPOINTS.lock_irqsave();
    for i in 0..MAX_ENDPOINTS {
        eps[i] = Endpoint::empty();
        eps.next_gen[i] = 1;
        LOOKUP[i].store(0, Ordering::Relaxed);
        HELD[i].store(false, Ordering::Relaxed);
        SENDERS[i].store(0, Ordering::Relaxed);
    }
    for w in NOTICE.iter() {
        w.store(0, Ordering::Relaxed);
    }
    label::__reset_for_tests();
}

/// Fast-forward slot `i`'s generation so a host test can hit the wrap.
#[doc(hidden)]
pub fn __endpoint_set_next_gen_for_tests(i: usize, next_gen: u32) {
    ENDPOINTS.lock_irqsave().next_gen[i] = next_gen;
}

/// Who a message's data passed through. Principal, scope and envelope are plain atomics, no lock on the send path.
/// `SYS_IPC_FAST_*` has no label word, so [`label::accepted`] and [`label::answering`] read it from the tasks. Only a one-shot declassify warrant lowers a label.
pub mod label {
    use azos_abi::ipc_msg::{principal_bit, send_label};
    use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

    /// `IPC_LABELS`. Off, every function below answers "no label" and the tables have no slots.
    pub const ENABLED: bool = azos_limits::IPC_LABELS;
    const SLOTS: usize = if ENABLED { azos_sched::task::MAX_TASKS } else { 0 };
    /// Kinds the ABI knows (`LABEL_KNOWN`).
    const KINDS: usize = 4;
    /// `Envelope::Contained`.
    pub const LEVEL_MAX: u8 = 3;

    static PRINCIPAL: [AtomicU32; SLOTS] = [const { AtomicU32::new(0) }; SLOTS];
    static SCOPE: [AtomicU32; SLOTS] = [const { AtomicU32::new(0) }; SLOTS];
    static ENVELOPE: [AtomicU8; KINDS] = [const { AtomicU8::new(0) }; KINDS];

    fn slot(tid: u32) -> Option<usize> {
        if !ENABLED {
            return None;
        }
        azos_sched::idx_for_tid(tid)
    }

    /// Set `tid`'s principal to `kind`. `false` when the task is gone or the ABI does not know `kind`.
    pub fn set_principal(tid: u32, kind: u8) -> bool {
        match (slot(tid), principal_bit(kind)) {
            (Some(i), b) if b != 0 => {
                PRINCIPAL[i].store(b, Ordering::Release);
                true
            }
            _ => false,
        }
    }

    /// `tid`'s principal bits, or'd with its process leader's. A thread of an agent is an agent.
    pub fn principal_of(tid: u32) -> u32 {
        if !ENABLED {
            return 0;
        }
        let own = slot(tid).map_or(0, |i| PRINCIPAL[i].load(Ordering::Acquire));
        let lead = azos_sched::group::proc_tid(tid);
        if lead == tid {
            return own;
        }
        own | slot(lead).map_or(0, |i| PRINCIPAL[i].load(Ordering::Acquire))
    }

    /// Label of a message `tid` sends: `label`, its principal, and its scope.
    pub fn outgoing(tid: u32, label: u32) -> u32 {
        if !ENABLED {
            return 0;
        }
        send_label(label | slot(tid).map_or(0, |i| SCOPE[i].load(Ordering::Acquire)), principal_of(tid))
    }

    /// `label` sent through `h` of `t`, less what a declassify warrant on `h` lowers (spending it).
    #[inline]
    pub fn declassified(t: &crate::cap::CapTable, h: azos_abi::cap::CapHandle, label: u32) -> u32 {
        if label == 0 { 0 } else { t.take_declassify(h, label).map_or(label, |lowered| label & !lowered) }
    }

    /// `tid` accepted `label`. Its scope is exactly that until it replies.
    pub fn enter(tid: u32, label: u32) {
        if let Some(i) = slot(tid) {
            SCOPE[i].store(label, Ordering::Release);
        }
    }

    /// `tid` read an answer labelled `label`. The data it works on now includes it.
    pub fn absorb(tid: u32, label: u32) {
        if let Some(i) = slot(tid) {
            SCOPE[i].fetch_or(label, Ordering::AcqRel);
        }
    }

    /// Register-only accept. No label word, so the label is the caller's. The caller stays parked, so its scope cannot move.
    pub fn accepted(server: u32, caller: u32) {
        if ENABLED {
            enter(server, outgoing(caller, 0));
        }
    }

    /// Before the reply is published. By collect time the server may already be in the next request, and a fast-path caller never collects.
    pub fn answering(server: u32, caller: u32) {
        if ENABLED {
            absorb(caller, outgoing(server, 0));
        }
    }

    /// [`enter`] by slot. The fast path already holds the slot, under the endpoint lock.
    #[inline(always)]
    pub fn enter_slot(idx: usize, label: u32) {
        if let Some(s) = SCOPE.get(idx) {
            s.store(label, Ordering::Release);
        }
    }

    /// [`absorb`] by slot, as [`enter_slot`].
    #[inline(always)]
    pub fn absorb_slot(idx: usize, label: u32) {
        if let Some(s) = SCOPE.get(idx) {
            s.fetch_or(label, Ordering::AcqRel);
        }
    }

    /// Holds `tid`'s scope at `label` and puts the old one back, unless [`enter`] or [`absorb`] moved it meanwhile.
    pub struct Scope {
        slot: Option<usize>,
        prev: u32,
        set: u32,
    }

    pub fn scope(tid: u32, label: u32) -> Scope {
        let slot = slot(tid);
        let prev = slot.map_or(0, |i| SCOPE[i].swap(label, Ordering::AcqRel));
        Scope { slot, prev, set: label }
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            if let Some(i) = self.slot {
                let _ = SCOPE[i].compare_exchange(self.set, self.prev, Ordering::AcqRel, Ordering::Relaxed);
            }
        }
    }

    /// Scope plus own principal.
    pub fn effective(tid: u32) -> u32 {
        outgoing(tid, 0)
    }

    /// Meet `kind`'s envelope with `level`. Several classes keep the most restrictive. Clamped to [`LEVEL_MAX`].
    pub fn set_envelope(kind: u8, level: u8) {
        if !ENABLED {
            return;
        }
        if let Some(e) = ENVELOPE.get(kind as usize) {
            e.fetch_max(level.min(LEVEL_MAX), Ordering::AcqRel);
        }
    }

    /// Most restrictive envelope of the kinds in `label`. 0 (`Full`) when empty.
    pub fn envelope_of(label: u32) -> u8 {
        let mut meet = 0u8;
        for (k, e) in ENVELOPE.iter().enumerate() {
            if label >> k & 1 != 0 {
                meet = meet.max(e.load(Ordering::Acquire));
            }
        }
        meet
    }

    /// Label of the data `tid` works on, and the meet of the envelopes over it.
    pub fn provenance_of(tid: u32) -> (u32, u8) {
        if !ENABLED {
            return (0, 0);
        }
        let label = effective(tid);
        (label, envelope_of(label))
    }

    /// `tid` is gone or restarting.
    pub(super) fn forget(tid: u32) {
        if let Some(i) = slot(tid) {
            PRINCIPAL[i].store(0, Ordering::Release);
            SCOPE[i].store(0, Ordering::Release);
        }
    }

    /// A fork child keeps the parent's principal and starts with an empty scope.
    pub(super) fn inherit(parent: u32, child: u32) {
        let (Some(p), Some(c)) = (slot(parent), slot(child)) else { return };
        PRINCIPAL[c].store(PRINCIPAL[p].load(Ordering::Acquire), Ordering::Release);
        SCOPE[c].store(0, Ordering::Release);
    }

    #[doc(hidden)]
    pub fn __reset_for_tests() {
        for i in 0..SLOTS {
            PRINCIPAL[i].store(0, Ordering::Relaxed);
            SCOPE[i].store(0, Ordering::Relaxed);
        }
        for e in ENVELOPE.iter() {
            e.store(0, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: u32 = 1;
    const CLIENT: u32 = 2;
    const THIRD: u32 = 3;
    const HEIR: u32 = 4;

    /// Minting and a generation sweep walk every cap table. The host suites share them.
    fn setup() -> std::sync::MutexGuard<'static, ()> {
        let g = crate::harness::serial();
        // topology-tests resolves only bound TIDs. ipc-tests is identity-mapped and `shim_bind` only checks the slot.
        for tid in [SERVER, CLIENT, THIRD, HEIR] {
            azos_sched::shim_bind(tid, tid as usize);
        }
        __endpoint_reset_for_tests();
        crate::cap_store::reset(SERVER);
        crate::cap_store::reset(CLIENT);
        crate::cap_store::reset(THIRD);
        crate::cap_store::reset(HEIR);
        for tid in [SERVER, CLIENT, THIRD, HEIR] {
            resolve_cache::clear(tid as usize);
        }
        glue::refuse_rebind(None);
        g
    }

    /// Canaries: skip the walk in `CapTable::clear_all` and the count stays 2 after `reset(THIRD)`. Count `RW` as a sender and the first count reads 1.
    #[test]
    fn send_capabilities_are_counted_exactly_through_every_table_change() {
        use crate::cap::targets::Endpoint as Ep;
        let _g = setup();
        crate::cap::senders::set_hooks(sender_delta, flush_notices);
        let r = endpoint_create(SERVER).unwrap();
        let srv = objref::grant_packed::<Ep>(SERVER, CapPerms::RW_DELEGATE, r).unwrap();
        assert_eq!(senders_of(r), Some(0), "the server's RW is its receive right, not a sender");
        let c = objref::grant_packed::<Ep>(CLIENT, CapPerms::WRITE.union(CapPerms::TRANSFER), r).unwrap();
        assert_eq!(senders_of(r), Some(1));
        let moved = crate::cap_store::move_cap(CLIENT, THIRD, c.raw(), None).unwrap();
        assert_eq!(senders_of(r), Some(1), "a move is not a new sender");
        crate::cap_store::move_cap(SERVER, CLIENT, srv.raw(), Some(CapPerms::WRITE)).unwrap();
        assert_eq!(senders_of(r), Some(2));
        let h = crate::cap_store::with_table(THIRD, |t| t.grant_raw(ty::ENDPOINT, CapPerms::WRITE, r))
            .flatten()
            .unwrap();
        assert_eq!(senders_of(r), Some(3));
        crate::cap_store::with_table(THIRD, |t| t.clear_slot(h.slot() as usize));
        assert_eq!(senders_of(r), Some(2));
        let _ = moved;
        crate::cap_store::reset(THIRD);
        assert_eq!(senders_of(r), Some(1), "the table wipe did not count its send capability out");
        assert_eq!(NOTICE[0].load(Ordering::Relaxed), 0, "no notice with a sender left");
        assert_eq!(endpoint_inherit_at_fork(SERVER, THIRD), 1);
        assert_eq!(senders_of(r), Some(2), "the fork grant is a sender");
        crate::cap_store::reset(THIRD);
        assert_eq!(senders_of(r), Some(1));
        crate::cap_store::reset(CLIENT);
        assert_eq!(senders_of(r), Some(0));
        let stale = objref::grant_packed::<Ep>(CLIENT, CapPerms::WRITE, r).unwrap();
        destroy_ref(r).unwrap();
        crate::cap_store::revoke(CLIENT, stale);
        assert_eq!(senders_of(r), None);
    }

    /// Canaries: a new endpoint per grant makes the two references unequal. Let `host_key` accept `UNCLAIMED` and the sentinel line fails.
    #[test]
    fn a_kernel_hosted_endpoint_is_one_object_per_interface_owned_by_the_kernel() {
        use crate::cap::targets::Endpoint as Ep;
        let _g = setup();
        assert_eq!(host_key(kernel_host(7)), Some(7));
        assert_eq!(host_key(UNCLAIMED), None, "the unclaimed sentinel is not a kernel host");
        assert_eq!(host_key(SWAP_OPEN), None);
        assert_eq!(host_key(SERVER), None, "a task is not a kernel host");
        assert_eq!(host_key(KERNEL_HOST_BASE), None, "key 0 names nothing");
        let a = kernel_endpoint_cap(CLIENT, CapPerms::READ, 3, 0).expect("first grant creates");
        let b = kernel_endpoint_cap(THIRD, CapPerms::READ, 3, 9).expect("second grant reuses");
        let c = kernel_endpoint_cap(CLIENT, CapPerms::READ, 4, 0).expect("another interface");
        let r_of = |tid, cap: crate::cap::Cap<Ep>| crate::cap_store::with_table(tid, |t| t.peek_raw(cap.raw()).map(|x| x.2)).flatten();
        assert_eq!(r_of(CLIENT, a), r_of(THIRD, b), "one endpoint per interface");
        assert_ne!(r_of(CLIENT, a), r_of(CLIENT, c));
        assert_eq!(endpoint_live_count(), 2);
        assert_eq!(host_key_of_ref(r_of(CLIENT, a).unwrap()), Some(3));
        assert_eq!(host_key_of_ref(r_of(CLIENT, c).unwrap()), Some(4));
        // Badge 0 is the unbadged resource. A non-zero badge is stamped in the slot.
        assert_eq!(crate::cap_store::with_table(THIRD, |t| t.ext_of(b.raw()).map(|e| e.badge)).flatten(), Some(9));
        assert_eq!(crate::cap_store::with_table(CLIENT, |t| t.ext_of(a.raw()).map(|e| e.badge)).flatten(), Some(0));
        assert!(kernel_endpoint_cap(CLIENT, CapPerms::READ, 0, 0).is_none());
        assert!(kernel_endpoint_cap(CLIENT, CapPerms::READ, KERNEL_HOST_KEYS, 0).is_none());
    }

    #[test]
    fn racing_grants_make_one_endpoint() {
        let _g = setup();
        let tids = [SERVER, CLIENT, THIRD, HEIR];
        for round in 0..300u32 {
            __endpoint_reset_for_tests();
            for t in tids {
                crate::cap_store::reset(t);
            }
            let go = std::sync::Barrier::new(tids.len());
            let refs: Vec<Option<u32>> = std::thread::scope(|s| {
                let handles: Vec<_> = tids
                    .iter()
                    .map(|&t| {
                        let go = &go;
                        s.spawn(move || {
                            go.wait();
                            let cap = kernel_endpoint_cap(t, CapPerms::READ, 5, 0).expect("grant");
                            crate::cap_store::with_table(t, |tb| tb.peek_raw(cap.raw()).map(|x| x.2)).flatten()
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            assert_eq!(endpoint_live_count(), 1, "round {round}: a duplicate endpoint");
            assert!(refs.iter().all(|r| r.is_some() && *r == refs[0]), "round {round}: {refs:?}");
        }
    }

    /// Canaries: drop the fallback in `endpoint_resolve` and the `READ`-only and contained rows fail. Let the fallback accept a task-hosted endpoint and the last assertion fails.
    #[test]
    fn any_right_calls_a_kernel_hosted_endpoint_and_a_task_hosted_one_needs_write() {
        let _g = setup();
        crate::cap::degraded_set(false);
        let host = kernel_endpoint_cap(CLIENT, CapPerms::READ, 3, 5).unwrap();
        let d = endpoint_resolve(CLIENT, host.raw().as_raw()).expect("READ alone calls it");
        assert_eq!(host_key(d.owner), Some(3));
        let ex = kernel_endpoint_cap(CLIENT, CapPerms::EXEC, 3, 6).unwrap();
        assert!(endpoint_resolve(CLIENT, ex.raw().as_raw()).is_ok(), "EXEC alone calls it");
        let none = kernel_endpoint_cap(CLIENT, CapPerms::NONE, 3, 7).unwrap();
        assert!(endpoint_resolve(CLIENT, none.raw().as_raw()).is_err(), "no right, no call");

        let rw = kernel_endpoint_cap(CLIENT, CapPerms::RW, 3, 8).unwrap();
        crate::cap::degraded_set(true);
        let contained = endpoint_resolve(CLIENT, rw.raw().as_raw());
        crate::cap::degraded_set(false);
        assert_eq!(host_key(contained.expect("containment does not stop the call").owner), Some(3));

        let r = endpoint_create(SERVER).unwrap();
        let ro = objref::grant_packed::<crate::cap::targets::Endpoint>(CLIENT, CapPerms::READ, r).unwrap();
        assert_eq!(
            endpoint_resolve(CLIENT, ro.raw().as_raw()),
            Err(EndpointCapError::Cap(CapError::MissingPerms)),
        );
    }

    /// Canary: ignore the badge in the predicate and the wrong-badge row finds the capability.
    #[test]
    fn lookup_by_interface_and_badge_finds_the_right_capability() {
        let _g = setup();
        let a = kernel_endpoint_cap(CLIENT, CapPerms::READ, 3, 5).unwrap();
        let b = kernel_endpoint_cap(CLIENT, CapPerms::READ, 3, 6).unwrap();
        let other = kernel_endpoint_cap(CLIENT, CapPerms::READ, 4, 5).unwrap();
        let find = |key: u16, badge: u32| {
            crate::cap_store::with_table(CLIENT, |t| {
                t.lookup_where(ty::ENDPOINT, |r, bd, _| bd == badge && host_key_of_ref(r) == Some(key))
            })
            .flatten()
        };
        assert_eq!(find(3, 5), Some(a.raw()));
        assert_eq!(find(3, 6), Some(b.raw()));
        assert_eq!(find(4, 5), Some(other.raw()));
        assert_eq!(find(3, 7), None, "no capability carries badge 7");
        assert_eq!(find(5, 5), None, "no capability to interface 5");
    }

    /// Canaries: drop the `host_key_of_ref` test in `mint_badged` and the first assertion fails (the mint succeeds). Refuse every mint and the task-served row fails.
    #[test]
    fn a_badge_cannot_be_minted_on_a_kernel_hosted_endpoint() {
        let _g = setup();
        if !crate::cap::SLOT_EXT {
            return;
        }
        let gpio = kernel_endpoint_cap(CLIENT, CapPerms::RW_DELEGATE, 3, 0).unwrap();
        assert_eq!(
            mint_badged(CLIENT, gpio.raw(), 17, CapPerms::READ),
            Err(CapError::MissingPerms),
            "badge 17 would be pin 17"
        );
        assert_eq!(crate::cap_store::occupied(CLIENT), 1, "a refused mint leaves nothing behind");
        let r = endpoint_create(SERVER).unwrap();
        let own = objref::grant_packed::<crate::cap::targets::Endpoint>(CLIENT, CapPerms::RW_DELEGATE, r).unwrap();
        let b = mint_badged(CLIENT, own.raw(), 17, CapPerms::READ).expect("a task-served endpoint mints");
        assert_eq!(crate::cap_store::with_table(CLIENT, |t| t.ext_of(b).map(|e| e.badge)).flatten(), Some(17));
    }

    /// Canary: drop the principal test in `mint_badged_issued` and the agent row mints, red.
    #[test]
    fn only_a_user_principal_issues_a_declassify_warrant() {
        use crate::cap::{caveat, Caveats};
        use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_SERVICE, LABEL_USER};
        let _g = setup();
        if !crate::cap::SLOT_EXT {
            return;
        }
        let r = endpoint_create(SERVER).unwrap();
        let own = objref::grant_packed::<crate::cap::targets::Endpoint>(CLIENT, CapPerms::RW_DELEGATE, r).unwrap();
        let none = Caveats::NONE;
        let ask = |who: u32| mint_badged_issued(who, own.raw(), 9, CapPerms::READ, 0, &none, LABEL_AGENT);
        let held = |h: azos_abi::cap::CapHandle| {
            crate::cap_store::with_table(CLIENT, |t| t.warrant_of(h).map(|w| w.caveats.as_slice().to_vec())).flatten()
        };

        assert_eq!(ask(CLIENT), Err(CapError::MissingPerms), "no principal");
        for kind in [SERVICE_KIND, AGENT_KIND] {
            assert!(label::set_principal(CLIENT, kind));
            assert_eq!(ask(CLIENT), Err(CapError::MissingPerms), "kind {kind} issued a warrant");
        }
        assert_eq!(crate::cap_store::occupied(CLIENT), 1, "a refusal minted nothing");

        assert!(label::set_principal(CLIENT, USER_KIND));
        assert_eq!(
            mint_badged_issued(CLIENT, own.raw(), 9, CapPerms::READ, 0, &none, 1 << 5),
            Err(CapError::MissingPerms),
            "a bit that is no kind"
        );
        let w = ask(CLIENT).expect("a user principal issues");
        let list = held(w).unwrap();
        assert_eq!(list.last().map(|c| (c.kind, c.arg)), Some((caveat::DECLASSIFY, LABEL_AGENT as u64)));
        let plain = mint_badged_issued(CLIENT, own.raw(), 10, CapPerms::READ, 0, &none, 0).unwrap();
        assert!(held(plain).unwrap().iter().all(|c| c.kind != caveat::DECLASSIFY));

        let t = crate::cap_store::with_table(CLIENT, |t| {
            (t.take_declassify(w, LABEL_SERVICE), t.take_declassify(w, LABEL_AGENT | LABEL_USER), t.take_declassify(w, LABEL_AGENT))
        })
        .unwrap();
        assert_eq!(t, (None, Some(LABEL_AGENT), None), "none to lose, spent by the first, spent");

    }

    /// Canaries: drop the `kmem_charge` in `create_core` and "charged at create" fails. Drop `release_kmem` in `unpublish` and "given back" fails.
    #[test]
    fn an_endpoint_is_charged_to_its_owners_domain_and_given_back_when_destroyed() {
        use crate::cap_store::{kmem_fake, KMEM_EP_QUEUE};
        let _g = setup();
        kmem_fake::install();
        let key = crate::cap_store::domain_key_of(SERVER);
        kmem_fake::forget(key);
        let r = endpoint_create(SERVER).unwrap();
        assert_eq!(kmem_fake::used(key, KMEM_EP_QUEUE), EP_KMEM_BYTES, "charged at create");
        let r2 = endpoint_create(SERVER).unwrap();
        assert_eq!(kmem_fake::used(key, KMEM_EP_QUEUE), 2 * EP_KMEM_BYTES);
        destroy_ref(r).expect("the owner destroys it");
        assert_eq!(kmem_fake::used(key, KMEM_EP_QUEUE), EP_KMEM_BYTES, "given back");
        destroy_ref(r2).unwrap();
        assert_eq!(kmem_fake::used(key, KMEM_EP_QUEUE), 0);
        kmem_fake::forget(key);
    }

    #[test]
    fn an_endpoint_past_the_owners_kernel_memory_limit_is_refused_and_takes_no_slot() {
        use crate::cap_store::{kmem_fake, KMEM_EP_QUEUE};
        let _g = setup();
        kmem_fake::install();
        let key = crate::cap_store::domain_key_of(SERVER);
        kmem_fake::forget(key);
        kmem_fake::set_limit(key, EP_KMEM_BYTES);
        let live = endpoint_live_count();
        let first = endpoint_create(SERVER).expect("one fits");
        assert!(endpoint_create(SERVER).is_none(), "the second passes the limit");
        assert_eq!(endpoint_live_count(), live + 1, "a refusal takes no slot");
        assert_eq!(kmem_fake::used(key, KMEM_EP_QUEUE), EP_KMEM_BYTES, "and charges nothing");
        destroy_ref(first).unwrap();
        assert!(endpoint_create(SERVER).is_some(), "the freed bytes fit the next one");
        kmem_fake::forget(key);
    }

    /// Canary: drop the `kmem_charge` in the claim of `named_cap_core` and "the first server pays" fails.
    #[test]
    fn a_named_endpoint_is_charged_to_the_domain_that_claims_it() {
        use crate::cap_store::{kmem_fake, KMEM_EP_QUEUE};
        let _g = setup();
        kmem_fake::install();
        let (ks, kc) = (crate::cap_store::domain_key_of(SERVER), crate::cap_store::domain_key_of(CLIENT));
        kmem_fake::forget(ks);
        kmem_fake::forget(kc);
        endpoint_named_cap(CLIENT, CapPerms::WRITE, b"kmem-named").expect("client grant");
        assert_eq!((kmem_fake::used(ks, KMEM_EP_QUEUE), kmem_fake::used(kc, KMEM_EP_QUEUE)), (0, 0), "nobody's");
        endpoint_named_cap(SERVER, CapPerms::READ, b"kmem-named").expect("server grant");
        assert_eq!(kmem_fake::used(ks, KMEM_EP_QUEUE), EP_KMEM_BYTES, "the first server pays for it");
        assert_eq!(kmem_fake::used(kc, KMEM_EP_QUEUE), 0, "and the client does not");
        kmem_fake::forget(ks);
        kmem_fake::forget(kc);
    }

    #[test]
    fn an_endpoints_reference_names_the_task_that_serves_it() {
        let _g = setup();
        assert!(endpoint_create_cap(SERVER, CapPerms::RW).is_some(), "a fresh pool has room");
        let packed = endpoint_create(SERVER).expect("still room");
        assert_eq!(endpoint_owner_ref(packed), Ok(SERVER));
    }

    #[test]
    fn a_destroyed_endpoints_reference_goes_stale_and_does_not_follow_the_slot() {
        let _g = setup();
        let first = endpoint_create(SERVER).unwrap();
        assert_eq!(endpoint_owner_ref(first), Ok(SERVER));
        destroy_ref(first).expect("the owner's own reference destroys it");
        assert_eq!(
            endpoint_owner_ref(first),
            Err(EndpointCapError::Cap(CapError::Stale)),
            "a destroyed endpoint still answered",
        );

        let second = endpoint_create(CLIENT).unwrap();
        assert_eq!(
            LAYOUT.idx(second),
            LAYOUT.idx(first),
            "the test's premise is gone: the second endpoint did not reuse the slot",
        );
        assert_ne!(LAYOUT.gen(second), LAYOUT.gen(first), "the generation did not move");
        assert_eq!(endpoint_owner_ref(second), Ok(CLIENT));
        assert_eq!(
            endpoint_owner_ref(first),
            Err(EndpointCapError::Cap(CapError::Stale)),
            "the OLD reference resolved to the NEW endpoint's owner — the ABA this closes",
        );
    }

    #[test]
    fn a_bare_index_with_no_generation_resolves_to_nothing() {
        let _g = setup();
        let _live = endpoint_create(SERVER).unwrap();
        for idx in 0..MAX_ENDPOINTS as u32 {
            assert_eq!(
                endpoint_owner_ref(idx),
                Err(EndpointCapError::Cap(CapError::Stale)),
                "bare index {idx} resolved",
            );
        }
    }

    #[test]
    fn a_holder_that_is_not_the_owner_cannot_destroy_the_endpoint() {
        let _g = setup();
        let r = endpoint_create(SERVER).unwrap();
        assert_eq!(destroy_ref_as(r, CLIENT), Err(EndpointCapError::NotOwner));
        assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "the refused destroy still took it down");
        assert_eq!(destroy_ref_as(r, SERVER), Ok(()));
        assert_eq!(endpoint_owner_ref(r), Err(EndpointCapError::Cap(CapError::Stale)));
    }

    #[test]
    fn the_per_task_quota_refuses_the_next_one_and_leaves_room_for_another_task() {
        let _g = setup();
        for i in 0..MAX_ENDPOINTS_PER_TASK {
            assert!(endpoint_create(SERVER).is_some(), "own slot {i}");
        }
        assert!(
            endpoint_create(SERVER).is_none(),
            "the quota did not refuse the {}th",
            MAX_ENDPOINTS_PER_TASK + 1,
        );
        assert!(
            endpoint_create(CLIENT).is_some(),
            "the quota refused a different task as well — that is a full pool, not a quota",
        );
    }

    #[test]
    fn release_all_frees_only_the_dying_tasks_endpoints() {
        let _g = setup();
        let mine = endpoint_create(SERVER).unwrap();
        let theirs = endpoint_create(CLIENT).unwrap();
        assert_eq!(endpoint_live_count(), 2);

        endpoint_release_all(SERVER);

        assert_eq!(endpoint_owner_ref(mine), Err(EndpointCapError::Cap(CapError::Stale)));
        assert_eq!(endpoint_owner_ref(theirs), Ok(CLIENT), "the other task's endpoint was swept too");
        assert_eq!(endpoint_live_count(), 1);
    }

    #[test]
    fn two_tasks_seeded_with_one_name_reach_the_same_endpoint() {
        let _g = setup();
        let server = endpoint_named_cap(SERVER, CapPerms::READ, b"chat").expect("server grant");
        let client = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").expect("client grant");
        let r = endpoint_ref_by_name(b"chat").expect("the name is registered");
        assert_eq!(endpoint_live_count(), 1, "the second grant created a second endpoint");
        assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "READ did not claim the endpoint");
        let _ = (server, client);
    }

    #[test]
    fn a_second_server_on_the_same_name_is_refused() {
        let _g = setup();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"chat").is_some());
        assert!(
            endpoint_named_cap(CLIENT, CapPerms::READ, b"chat").is_none(),
            "two tasks both serve `chat`",
        );
        let r = endpoint_ref_by_name(b"chat").unwrap();
        assert_eq!(endpoint_owner_ref(r), Ok(SERVER));
        assert!(endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").is_some());
    }

    #[test]
    fn a_client_seeded_first_leaves_the_endpoint_unclaimed_for_its_server() {
        let _g = setup();
        assert!(endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").is_some());
        let r = endpoint_ref_by_name(b"chat").unwrap();
        assert_eq!(endpoint_owner_ref(r), Ok(UNCLAIMED), "a WRITE grant claimed the endpoint");
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"chat").is_some());
        assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "the server's grant did not claim it");
    }

    #[test]
    fn names_are_compared_whole_and_an_overlong_one_is_refused() {
        let _g = setup();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"chat").is_some());
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"chat2").is_some());
        assert_eq!(endpoint_live_count(), 2, "two names collapsed onto one endpoint");

        let too_long = [b'x'; ENDPOINT_NAME_MAX + 1];
        assert!(endpoint_named_cap(CLIENT, CapPerms::WRITE, &too_long).is_none());
        assert!(endpoint_named_cap(CLIENT, CapPerms::WRITE, b"").is_none());
        assert_eq!(endpoint_live_count(), 2, "a refused name still created something");
    }

    #[test]
    fn releasing_the_unclaimed_sentinel_frees_no_endpoint() {
        let _g = setup();
        assert!(endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").is_some());
        assert_eq!(endpoint_live_count(), 1);
        endpoint_release_all(UNCLAIMED);
        assert_eq!(
            endpoint_live_count(), 1,
            "a release of the sentinel swept every unclaimed endpoint",
        );
    }

    #[test]
    fn a_holder_reaches_the_server_and_a_task_with_no_capability_reaches_nothing() {
        let _g = setup();
        let server_ep = endpoint_named_cap(SERVER, CapPerms::READ, b"chat").unwrap();
        let client_ep = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").unwrap();

        assert_eq!(
            endpoint_dest_for(CLIENT, client_ep.raw().as_raw()),
            Ok(SERVER),
            "a WRITE holder could not reach the server",
        );
        crate::cap_store::reset(THIRD);
        assert_eq!(
            endpoint_dest_for(THIRD, client_ep.raw().as_raw()),
            Err(EndpointCapError::Cap(CapError::Stale)),
            "a task holding nothing reached the server by reusing a handle value",
        );
        let _ = server_ep;
    }

    #[test]
    fn read_alone_does_not_authorise_a_call() {
        let _g = setup();
        let ep = endpoint_named_cap(SERVER, CapPerms::READ, b"chat").unwrap();
        assert_eq!(
            endpoint_dest_for(SERVER, ep.raw().as_raw()),
            Err(EndpointCapError::Cap(CapError::MissingPerms)),
            "a READ-only capability authorised a call",
        );
    }

    #[test]
    fn a_call_to_an_unserved_endpoint_reaches_nobody() {
        let _g = setup();
        let ep = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").unwrap();
        assert_eq!(
            endpoint_dest_for(CLIENT, ep.raw().as_raw()),
            Err(EndpointCapError::Unserved),
            "unserved endpoint answered",
        );
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"chat").is_some());
        assert_eq!(endpoint_dest_for(CLIENT, ep.raw().as_raw()), Ok(SERVER));
    }

    #[test]
    fn a_clients_capability_stops_resolving_when_its_server_exits() {
        let _g = setup();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"chat").is_some());
        let ep = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"chat").unwrap();
        assert_eq!(endpoint_dest_for(CLIENT, ep.raw().as_raw()), Ok(SERVER));

        endpoint_release_all(SERVER);

        assert_eq!(
            endpoint_dest_for(CLIENT, ep.raw().as_raw()),
            Err(EndpointCapError::Cap(CapError::Stale)),
            "the capability still resolved after its server died",
        );
        assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"other").is_some());
        assert_eq!(
            endpoint_dest_for(CLIENT, ep.raw().as_raw()),
            Err(EndpointCapError::Cap(CapError::Stale)),
            "the dead capability followed its slot to the next service",
        );
    }

    /// Canary: make `endpoint_orphan_all` free named endpoints too and the client's capability answers `Stale` instead of `Unserved`.
    #[test]
    fn a_supervised_servers_named_endpoint_survives_it_for_the_successor() {
        let _g = setup();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
        let ep = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap();
        let anon = endpoint_create(SERVER).unwrap();
        assert_eq!(endpoint_dest_for(CLIENT, ep.raw().as_raw()), Ok(SERVER));

        assert_eq!(endpoint_orphan_all(SERVER), 1, "the named endpoint was not kept");

        assert_eq!(
            endpoint_dest_for(CLIENT, ep.raw().as_raw()),
            Err(EndpointCapError::Unserved),
            "the client's capability did not survive its server",
        );
        assert_eq!(endpoint_owner_ref(anon), Err(EndpointCapError::Cap(CapError::Stale)),
            "an anonymous endpoint outlived its server");
        assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
        assert_eq!(endpoint_dest_for(CLIENT, ep.raw().as_raw()), Ok(HEIR));
        assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"svc").is_none(), "a second server");
        crate::cap_store::reset(HEIR);
    }

    /// Canary: take a generation before the quota check in `create_core` and `after`'s generation jumps by more than 1 over `before`'s.
    #[test]
    fn a_refused_create_consumes_no_generation() {
        let _g = setup();
        for _ in 0..MAX_ENDPOINTS_PER_TASK {
            endpoint_create(SERVER).unwrap();
        }
        let before = endpoint_create(CLIENT).unwrap();
        let idx = LAYOUT.idx(before);
        // Free it so the next create lands on the same index.
        destroy_ref(before).unwrap();
        for _ in 0..8 {
            assert!(endpoint_create(SERVER).is_none(), "quota");
        }
        let after = endpoint_create(CLIENT).unwrap();
        assert_eq!(LAYOUT.idx(after), idx, "precondition: the refusals took no slot");
        assert_eq!(
            LAYOUT.gen(after),
            LAYOUT.gen(before) + 1,
            "eight refused creates moved the generation by more than the one grant between them",
        );
    }

    /// Canary (`quota-charge-at-resolve-canary`): the resolve takes the use, and the refund assertion goes red.
    #[test]
    fn a_calls_quota_is_taken_by_the_caller_after_the_resolve() {
        use crate::cap::{caveat, Caveat, Caveats, CapExt, Warrant};
        let _g = setup();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
        let plain = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap().raw();
        let res = crate::cap_store::with_table(CLIENT, |t| t.peek_raw(plain).unwrap().2).unwrap();
        let caveats = Caveats::NONE.with(Caveat::new(caveat::QUOTA, 2)).unwrap();
        let raw = crate::cap_store::with_table(CLIENT, |t| {
            t.grant_warranted(crate::cap::ty::ENDPOINT, CapPerms::WRITE, res, CapExt::NONE, Warrant { caveats, ..Warrant::ROOT })
        })
        .unwrap()
        .unwrap()
        .as_raw();
        for _ in 0..5 {
            assert_eq!(endpoint_resolve(CLIENT, raw).map(|d| d.charge), Ok(raw), "the call owes its use");
        }
        let d = endpoint_resolve(CLIENT, raw).unwrap();
        for _ in 0..4 {
            assert_eq!(charge_dest(CLIENT, &d), Ok(()));
            refund_dest(CLIENT, &d);
        }
        assert_eq!(charge_dest(CLIENT, &d), Ok(()));
        assert_eq!(charge_dest(CLIENT, &d), Ok(()));
        assert_eq!(charge_dest(CLIENT, &d), Err(crate::cap::CapError::Revoked), "two uses were all there was");
        assert_eq!(endpoint_resolve(CLIENT, plain.as_raw()).map(|d| d.charge), Ok(0), "no quota, nothing owed");
    }

    // `azos_syscall` is not compiled here. Hit, else the full resolution and a fill. Slot is the TID, as `setup` binds them.
    fn resolve(tid: u32, raw: u32) -> Result<Dest, EndpointCapError> {
        if let Some(d) = resolve_cache::hit(tid as usize, tid, raw) {
            return Ok(d);
        }
        let d = endpoint_resolve(tid, raw)?;
        resolve_cache::fill(tid as usize, tid, raw, d);
        Ok(d)
    }

    fn cached_client() -> u32 {
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
        let raw = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap().raw().as_raw();
        assert_eq!(resolve(CLIENT, raw).map(|d| d.owner), Ok(SERVER));
        raw
    }

    /// Canary: `hit` always `None` and the hit assertion fails.
    #[test]
    fn a_resolved_endpoint_is_kept_and_the_next_call_hits() {
        if !resolve_cache::ENABLED {
            return;
        }
        let _g = setup();
        let raw = cached_client();
        assert_eq!(resolve_cache::cached(CLIENT as usize), Some((CLIENT, raw)));
        let full = endpoint_resolve(CLIENT, raw).unwrap();
        assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), Some(full), "no hit");
        assert_eq!(resolve_cache::hit(CLIENT as usize, THIRD, raw), None, "another TID in the slot hit");
        assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw ^ 1), None, "another handle hit");
    }

    /// Canary `revoke-chain-canary` (the window never opens): the derived capability hits with its ancestor gone.
    #[test]
    fn a_descendant_of_a_revoked_capability_misses_before_the_sweep() {
        if !resolve_cache::ENABLED {
            return;
        }
        let _g = setup();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
        let root = endpoint_named_cap(CLIENT, CapPerms::WRITE.union(CapPerms::DELEGATE), b"svc").unwrap().raw();
        let x = crate::cap_store::CapXfer::new(root, true);
        let mut out = [azos_abi::cap::CapHandle::from_raw(0); 1];
        crate::cap_store::move_caps(CLIENT, THIRD, &[x], true, &mut out).expect("derive");
        let child = out[0].as_raw();
        assert_eq!(resolve(THIRD, child).map(|d| d.owner), Ok(SERVER));
        assert!(resolve_cache::hit(THIRD as usize, THIRD, child).is_some(), "precondition: a hit");

        crate::cap_store::with_table(CLIENT, |t| {
            assert!(t.revoke_raw(root));
            assert!(crate::cap::sweep_take(), "the sweep waits");
        })
        .unwrap();
        assert_eq!(resolve_cache::hit(THIRD as usize, THIRD, child), None, "a revoked descendant hit");
        assert_eq!(endpoint_resolve(THIRD, child), Err(EndpointCapError::Cap(CapError::Revoked)));

        crate::cap::sweep_owed();
        crate::cap_store::sweep();
        assert_eq!(resolve_cache::hit(THIRD as usize, THIRD, child), None, "the swept slot hit");
    }

    // Sweep and confirm whatever earlier tests left in flight.
    fn derived_and_settled() -> (azos_abi::cap::CapHandle, u32) {
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
        let root = endpoint_named_cap(CLIENT, CapPerms::WRITE.union(CapPerms::DELEGATE), b"svc").unwrap().raw();
        let x = crate::cap_store::CapXfer::new(root, true);
        let mut out = [azos_abi::cap::CapHandle::from_raw(0); 1];
        crate::cap_store::move_caps(CLIENT, THIRD, &[x], true, &mut out).expect("derive");
        let child = out[0].as_raw();
        assert_eq!(resolve(THIRD, child).map(|d| d.owner), Ok(SERVER));
        crate::cap::sweep_owed();
        crate::cap_store::sweep();
        assert!(!crate::cap::revocation_in_flight(), "precondition: no revocation in flight");
        (root, child)
    }

    fn revoke_and_sweep_between_the_loads(root: azos_abi::cap::CapHandle) {
        crate::cap::between_loads::set(move || {
            crate::cap_store::with_table(CLIENT, |t| assert!(t.revoke_raw(root))).unwrap();
            crate::cap::sweep_owed();
            crate::cap_store::sweep();
            assert!(!crate::cap::revocation_in_flight(), "precondition: the sweep confirmed");
        });
    }

    /// Canary (by hand): load the slot word before the revocation test in `hit_at`, the probe between the two, and the freed descendant hits.
    #[test]
    fn a_revocation_swept_between_the_test_and_the_word_load_misses() {
        if !resolve_cache::ENABLED {
            return;
        }
        let _g = setup();
        let (root, child) = derived_and_settled();
        revoke_and_sweep_between_the_loads(root);
        assert_eq!(resolve_cache::hit(THIRD as usize, THIRD, child), None, "a word the sweep freed hit");
        assert!(crate::cap::between_loads::ran(), "the probe did not run");
    }

    /// Canary (by hand): load the slot word before the revocation test in `CapTable::resolve`, the probe between the two, and the freed descendant resolves.
    #[test]
    fn a_lock_free_resolve_refuses_a_slot_swept_between_its_test_and_its_word_load() {
        if !azos_limits::RCU_QSBR {
            return;
        }
        let _g = setup();
        let (root, child) = derived_and_settled();
        let cap: crate::cap::Cap<crate::cap::targets::Endpoint> =
            crate::cap::Cap::from_raw(azos_abi::cap::CapHandle(child));
        assert!(crate::cap_store::read_table(THIRD, |t| t.get(cap, CapPerms::WRITE)).unwrap().is_ok(), "precondition");
        revoke_and_sweep_between_the_loads(root);
        let got = crate::cap_store::read_table(THIRD, |t| t.get(cap, CapPerms::WRITE)).unwrap();
        assert!(crate::cap::between_loads::ran(), "the probe did not run");
        assert!(got.is_err(), "a slot the sweep freed resolved: {got:?}");
    }

    /// Canary: skip the slot word compare in `hit` and the revoked handle hits.
    #[test]
    fn a_revoked_capability_misses_after_a_hit() {
        if !resolve_cache::ENABLED {
            return;
        }
        let _g = setup();
        let raw = cached_client();
        let cap: crate::cap::Cap<crate::cap::targets::Endpoint> =
            crate::cap::Cap::from_raw(azos_abi::cap::CapHandle(raw));
        crate::cap_store::revoke(CLIENT, cap);
        assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), None, "a revoked capability hit");
        assert_eq!(resolve(CLIENT, raw), Err(EndpointCapError::Cap(CapError::Stale)));
        let again = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap().raw().as_raw();
        assert_ne!(again, raw, "precondition: a new generation");
        assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), None, "the old handle hit after a re-grant");
        assert_eq!(resolve(CLIENT, again).map(|d| d.owner), Ok(SERVER));
    }

    /// Canary: skip the `LOOKUP` compare in `hit` and the re-owned endpoint still answers `SERVER`.
    #[test]
    fn an_endpoint_re_owned_or_destroyed_misses() {
        if !resolve_cache::ENABLED {
            return;
        }
        let _g = setup();
        let raw = cached_client();
        assert_eq!(endpoint_orphan_all(SERVER), 1);
        assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), None, "an orphaned endpoint hit");
        assert_eq!(resolve(CLIENT, raw), Err(EndpointCapError::Unserved));
        assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
        assert_eq!(resolve(CLIENT, raw).map(|d| d.owner), Ok(HEIR), "the call did not reach the new owner");
        assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw).map(|d| d.owner), Some(HEIR));
        let r = endpoint_ref_by_name(b"svc").unwrap();
        destroy_ref(r).unwrap();
        assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), None, "a destroyed endpoint hit");
        assert_eq!(resolve(CLIENT, raw), Err(EndpointCapError::Cap(CapError::Stale)));
        crate::cap_store::reset(HEIR);
    }

    /// Canaries: make the successor's grant claim the endpoint and `owner` is HEIR before the rebind. Skip `publish` in the rebind and the client still resolves SERVER (and the cache hits it). Bump the generation in the rebind and the client's capability answers `Stale`.
    #[test]
    fn a_rebind_changes_the_owner_and_keeps_the_endpoint() {
        let _g = setup();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
        let ep = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap();
        let raw = ep.raw().as_raw();
        let r = endpoint_ref_by_name(b"svc").unwrap();
        let anon = endpoint_create(SERVER).unwrap();
        assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"svc").is_none());
        assert_eq!(endpoint_swap_open(SERVER), 1, "the named endpoint only");
        assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some(), "the successor's grant");
        assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "a grant claims nothing during a swap");
        assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"svc").is_none(), "one successor only");
        assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Ok(2), "named and anonymous");
        assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Err(HandoverError::Busy));
        assert_eq!(endpoint_dest_for(CLIENT, raw), Ok(SERVER), "callers still resolve the old server");
        let before = LOOKUP[LAYOUT.idx(r) as usize].load(Ordering::Relaxed);
        let cached = if resolve_cache::ENABLED {
            let d = resolve(CLIENT, raw).unwrap();
            assert_eq!(d.owner, SERVER);
            assert!(resolve_cache::hit(CLIENT as usize, CLIENT, raw).is_some(), "precondition: a hit");
            true
        } else {
            false
        };

        assert_eq!(endpoint_rebind_all(SERVER, HEIR), Ok(2));

        let after = LOOKUP[LAYOUT.idx(r) as usize].load(Ordering::Relaxed);
        assert_eq!(after >> 32, before >> 32, "same generation");
        assert_eq!(after as u32, HEIR);
        assert_eq!(endpoint_owner_ref(r), Ok(HEIR));
        assert_eq!(endpoint_owner_ref(anon), Ok(HEIR), "the anonymous one moved with it");
        if cached {
            assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), None, "the old owner still hit");
        }
        assert_eq!(resolve(CLIENT, raw).map(|d| d.owner), Ok(HEIR), "the client's capability is still good");
        assert_eq!(endpoint_rebind_all(SERVER, HEIR), Ok(0), "nothing left to move");
        crate::cap_store::reset(HEIR);
    }

    /// Canary: drop the `rebind_check` pass in `endpoint_rebind_all` (flip as it goes) and the earlier endpoint is left with the successor.
    #[test]
    fn a_rebind_refused_on_one_endpoint_flips_none() {
        let _g = setup();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
        let named = endpoint_ref_by_name(b"svc").unwrap();
        let anon = endpoint_create(SERVER).unwrap();
        assert_eq!(endpoint_swap_open(SERVER), 1);
        assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
        assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Ok(2));
        let (a, b) = (LAYOUT.idx(named) as usize, LAYOUT.idx(anon) as usize);
        let words = |i: usize| LOOKUP[i].load(Ordering::Relaxed);
        let (wa, wb) = (words(a), words(b));

        glue::refuse_rebind(Some((a.max(b), HandoverError::Stale)));
        assert_eq!(endpoint_rebind_all(SERVER, HEIR), Err(HandoverError::Stale));
        assert_eq!(endpoint_owner_ref(named), Ok(SERVER), "the named endpoint flipped alone");
        assert_eq!(endpoint_owner_ref(anon), Ok(SERVER), "the anonymous endpoint flipped alone");
        assert_eq!((words(a), words(b)), (wa, wb), "an identity word changed");
        assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Err(HandoverError::Busy), "the handover is still open");

        glue::refuse_rebind(None);
        assert_eq!(endpoint_rebind_all(SERVER, HEIR), Ok(2), "the retry moves both");
        assert_eq!(endpoint_owner_ref(named), Ok(HEIR));
        assert_eq!(endpoint_owner_ref(anon), Ok(HEIR));
        crate::cap_store::reset(HEIR);
    }

    /// Canaries: skip the precharge in `endpoint_rebind_all` and the refusal row fails. Skip `kmem.take()` there and the successor is never billed.
    #[test]
    fn a_live_update_moves_the_endpoints_charge_to_the_successor_or_refuses_it_whole() {
        use crate::cap_store::{kmem_fake, KMEM_EP_QUEUE};
        let _g = setup();
        kmem_fake::install();
        let (ks, kh) = (crate::cap_store::domain_key_of(SERVER), crate::cap_store::domain_key_of(HEIR));
        kmem_fake::forget(ks);
        kmem_fake::forget(kh);
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"kmem-svc").is_some());
        let anon = endpoint_create(SERVER).unwrap();
        assert_eq!(kmem_fake::used(ks, KMEM_EP_QUEUE), 2 * EP_KMEM_BYTES);
        assert_eq!(endpoint_swap_open(SERVER), 1);
        assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"kmem-svc").is_some());
        assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Ok(2));

        kmem_fake::set_limit(kh, kmem_fake::total(kh) + EP_KMEM_BYTES);
        assert_eq!(endpoint_rebind_all(SERVER, HEIR), Err(HandoverError::Busy));
        assert_eq!(endpoint_owner_ref(anon), Ok(SERVER), "nothing flipped");
        assert_eq!(kmem_fake::used(ks, KMEM_EP_QUEUE), 2 * EP_KMEM_BYTES, "the old server keeps the charge");
        assert_eq!(kmem_fake::used(kh, KMEM_EP_QUEUE), 0, "and the refusal left none behind");

        kmem_fake::set_limit(kh, 0);
        assert_eq!(endpoint_rebind_all(SERVER, HEIR), Ok(2));
        assert_eq!(kmem_fake::used(ks, KMEM_EP_QUEUE), 0, "the old server is given it back");
        assert_eq!(kmem_fake::used(kh, KMEM_EP_QUEUE), 2 * EP_KMEM_BYTES, "the successor holds both");
        // The charge is booked to the endpoint, so the successor's destroy gives it back.
        destroy_ref(anon).expect("the successor owns it now");
        destroy_ref(endpoint_ref_by_name(b"kmem-svc").unwrap()).expect("and the named one");
        assert_eq!(kmem_fake::used(kh, KMEM_EP_QUEUE), 0);
        crate::cap_store::reset(HEIR);
        kmem_fake::forget(ks);
        kmem_fake::forget(kh);
    }

    /// Canaries: skip `orphan_finish` in `endpoint_orphan_ref` and no drain is logged. Drop the owner test and the client's `false` becomes `true`.
    #[test]
    fn a_server_giving_up_one_endpoint_ends_its_calls_peer_died() {
        let _g = setup();
        let _ = glue::drained();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"give").is_some());
        let named = endpoint_ref_by_name(b"give").unwrap();
        let client = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"give").unwrap();
        let anon = endpoint_create(SERVER).unwrap();
        let other = endpoint_create(SERVER).unwrap();

        assert!(!endpoint_orphan_ref(named, CLIENT), "a client gave up a server's endpoint");
        let stale = LAYOUT.pack(LAYOUT.idx(named), LAYOUT.gen(named) + 1);
        assert!(!endpoint_orphan_ref(stale, SERVER), "a stale reference was orphaned");
        assert_eq!(glue::drained(), vec![], "a refused give-up drained calls");
        assert_eq!(endpoint_owner_ref(named), Ok(SERVER));

        assert!(endpoint_orphan_ref(named, SERVER));
        let slot = LAYOUT.idx(named) as usize;
        assert_eq!(glue::drained(), vec![(slot, PEER_DIED, SERVER)]);
        assert_eq!(endpoint_owner_ref(named), Ok(UNCLAIMED));
        assert_eq!(endpoint_dest_for(CLIENT, client.raw().as_raw()), Err(EndpointCapError::Unserved));
        assert_eq!(endpoint_owner_ref(anon), Ok(SERVER));
        assert_eq!(endpoint_owner_ref(other), Ok(SERVER));
        assert!(!endpoint_orphan_ref(named, SERVER), "it no longer serves it");
        assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"give").is_some());
        assert_eq!(endpoint_dest_for(CLIENT, client.raw().as_raw()), Ok(HEIR));

        assert!(endpoint_orphan_ref(anon, SERVER));
        assert_eq!(glue::drained(), vec![(LAYOUT.idx(anon) as usize, PEER_DIED, SERVER)]);
        assert_eq!(endpoint_owner_ref(anon), Err(EndpointCapError::Cap(CapError::Stale)));
        assert!(!endpoint_orphan_ref(anon, SERVER), "a freed endpoint was orphaned twice");
        crate::cap_store::reset(HEIR);
    }

    #[test]
    fn an_orphaned_named_endpoint_gives_its_charge_back_and_the_next_server_pays() {
        use crate::cap_store::{kmem_fake, KMEM_EP_QUEUE};
        let _g = setup();
        kmem_fake::install();
        let (ks, kh) = (crate::cap_store::domain_key_of(SERVER), crate::cap_store::domain_key_of(HEIR));
        kmem_fake::forget(ks);
        kmem_fake::forget(kh);
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"kmem-orphan").is_some());
        assert_eq!(kmem_fake::used(ks, KMEM_EP_QUEUE), EP_KMEM_BYTES);
        assert_eq!(endpoint_orphan_all(SERVER), 1);
        assert_eq!(kmem_fake::used(ks, KMEM_EP_QUEUE), 0, "kept for a successor: nobody's");
        assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"kmem-orphan").is_some());
        assert_eq!(kmem_fake::used(kh, KMEM_EP_QUEUE), EP_KMEM_BYTES, "the next server pays");
        crate::cap_store::reset(HEIR);
        kmem_fake::forget(ks);
        kmem_fake::forget(kh);
    }

    /// Canary: leave `successor` set in `endpoint_orphan_all` and the last `endpoint_swap_open` finds no endpoint.
    #[test]
    fn a_death_during_a_swap_ends_it() {
        let _g = setup();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
        assert_eq!(endpoint_swap_open(SERVER), 1);
        assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
        assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Ok(1));
        assert_eq!(endpoint_orphan_all(SERVER), 1);
        assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"svc").is_some(), "the restart claims it");
        assert_eq!(endpoint_swap_open(THIRD), 1, "and a swap of it can be opened");
        crate::cap_store::reset(HEIR);
        crate::cap_store::reset(THIRD);
    }

    /// Canary: skip the count-out in `CapTable::clear_all` (the `ipc-no-senders-wipe` feature) and the count stays 3 after the wipe.
    #[test]
    fn a_successor_joining_the_domain_counts_its_replaced_senders_out_once() {
        use crate::cap::targets::Endpoint as Ep;
        let _g = setup();
        crate::cap::senders::set_hooks(sender_delta, flush_notices);
        let r = endpoint_create(THIRD).unwrap();
        let w = CapPerms::WRITE.union(CapPerms::DUP);
        let _a = objref::grant_packed::<Ep>(SERVER, w, r).unwrap();
        let _b = objref::grant_packed::<Ep>(SERVER, w, r).unwrap();
        let _c = objref::grant_packed::<Ep>(HEIR, w, r).unwrap();
        assert_eq!(senders_of(r), Some(3));
        crate::cap_store::reset(HEIR);
        assert_eq!(senders_of(r), Some(2), "the successor's own went, the old server's two stayed");
        crate::cap_store::reset(SERVER);
        assert_eq!(senders_of(r), Some(0), "counted once, not twice");
    }

    #[test]
    fn a_cancelled_swap_leaves_the_server_in_place() {
        let _g = setup();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
        let ep = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap();
        assert_eq!(endpoint_swap_open(SERVER), 1);
        assert!(endpoint_named_cap(HEIR, CapPerms::READ, b"svc").is_some());
        assert_eq!(endpoint_handover_begin_all(SERVER, HEIR), Ok(1));
        let _ = azos_sched::shim_take_server_wakes();
        assert_eq!(endpoint_swap_cancel(SERVER), 1);
        assert_eq!(azos_sched::shim_take_server_wakes(), [SERVER], "calls queued in the handover are its again: it is told");
        assert_eq!(endpoint_dest_for(CLIENT, ep.raw().as_raw()), Ok(SERVER));
        assert_eq!(endpoint_rebind_all(SERVER, HEIR), Ok(0), "cancelled: nothing to rebind");
        assert!(endpoint_named_cap(THIRD, CapPerms::READ, b"svc").is_none());
        crate::cap_store::reset(HEIR);
    }

    /// Canaries: `clear` a no-op and the cleared entry hits. Skip the containment test in `hit` and the contained call hits.
    #[test]
    fn a_cleared_slot_and_a_contained_task_miss() {
        if !resolve_cache::ENABLED {
            return;
        }
        let _g = setup();
        let raw = cached_client();
        crate::cap::degraded_set(true);
        let contained = resolve_cache::hit(CLIENT as usize, CLIENT, raw);
        let full = endpoint_resolve(CLIENT, raw);
        crate::cap::degraded_set(false);
        assert_eq!(contained, None, "a contained task hit");
        assert_eq!(full, Err(EndpointCapError::Cap(CapError::Contained)));
        assert!(resolve_cache::hit(CLIENT as usize, CLIENT, raw).is_some(), "precondition: a hit");
        resolve_cache::clear(CLIENT as usize);
        assert_eq!(resolve_cache::cached(CLIENT as usize), None);
        assert_eq!(resolve_cache::hit(CLIENT as usize, CLIENT, raw), None, "a cleared slot hit");
    }

    /// Canary: skip `word_grants` in `fill` and the revoked handle is kept.
    #[test]
    fn a_fill_after_a_change_keeps_nothing() {
        if !resolve_cache::ENABLED {
            return;
        }
        let _g = setup();
        assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"svc").is_some());
        let raw = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"svc").unwrap().raw().as_raw();
        let d = endpoint_resolve(CLIENT, raw).unwrap();
        let cap: crate::cap::Cap<crate::cap::targets::Endpoint> =
            crate::cap::Cap::from_raw(azos_abi::cap::CapHandle(raw));
        crate::cap_store::revoke(CLIENT, cap);
        resolve_cache::fill(CLIENT as usize, CLIENT, raw, d);
        assert_eq!(resolve_cache::cached(CLIENT as usize), None, "a stale resolution was kept");
    }

    use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_SERVICE, LABEL_SYSTEM, LABEL_USER};

    /// Kinds as the topology numbers them.
    const SYSTEM_KIND: u8 = 0;
    const SERVICE_KIND: u8 = 1;
    const USER_KIND: u8 = 2;
    const AGENT_KIND: u8 = 3;

    /// Canary: make `outgoing` ignore the scope and the actuator reads only the planner's service bit, red.
    #[test]
    fn a_label_crosses_two_hops_without_the_planner_copying_it() {
        let _g = setup();
        let (companion, planner, actuator) = (CLIENT, SERVER, THIRD);
        assert!(label::set_principal(companion, AGENT_KIND));
        assert!(label::set_principal(planner, SERVICE_KIND));
        assert!(label::set_principal(actuator, SERVICE_KIND));

        let hop1 = label::outgoing(companion, 0);
        assert_eq!(hop1, LABEL_AGENT);
        label::enter(planner, hop1);
        let hop2 = label::outgoing(planner, 0);
        assert_eq!(hop2, LABEL_AGENT | LABEL_SERVICE, "the agent survives a hop that wrote nothing");
        label::enter(actuator, hop2);
        assert_eq!(label::effective(actuator), LABEL_AGENT | LABEL_SERVICE);

        label::enter(planner, 0);
        assert_eq!(label::effective(planner), LABEL_SERVICE);
        assert_eq!(label::outgoing(planner, LABEL_USER), LABEL_SERVICE | LABEL_USER);
    }

    #[test]
    fn a_caller_that_reads_an_answer_works_on_its_data() {
        let _g = setup();
        assert!(label::set_principal(SERVER, SERVICE_KIND));
        assert_eq!(label::effective(SERVER), LABEL_SERVICE);
        label::absorb(SERVER, LABEL_AGENT);
        assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_AGENT);
        label::absorb(SERVER, LABEL_AGENT);
        assert_eq!(label::provenance_of(SERVER).0, LABEL_SERVICE | LABEL_AGENT, "absorbing twice is once");
        // The scope of a kernel-hosted call is held for the call only.
        label::enter(SERVER, 0);
        {
            let _s = label::scope(SERVER, LABEL_USER);
            assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_USER);
        }
        assert_eq!(label::effective(SERVER), LABEL_SERVICE, "the guard put the scope back");
    }

    /// Canary: make `Scope::drop` store `prev` unconditionally and the first two assertions go red.
    #[test]
    fn a_scope_guard_does_not_overwrite_what_the_op_did_to_the_scope() {
        let _g = setup();
        assert!(label::set_principal(SERVER, SERVICE_KIND));
        label::enter(SERVER, LABEL_USER);
        {
            let _s = label::scope(SERVER, LABEL_AGENT);
            label::enter(SERVER, LABEL_SYSTEM);
        }
        assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_SYSTEM, "the accept inside the guard was undone");
        label::enter(SERVER, LABEL_USER);
        {
            let _s = label::scope(SERVER, LABEL_AGENT);
            label::enter(SERVER, 0);
        }
        assert_eq!(label::effective(SERVER), LABEL_SERVICE, "the reply inside the guard was undone");
        {
            let _s = label::scope(SERVER, LABEL_AGENT);
            label::absorb(SERVER, LABEL_USER);
        }
        assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_AGENT | LABEL_USER, "an answer read inside was lost");
        label::enter(SERVER, LABEL_USER);
        drop(label::scope(SERVER, LABEL_AGENT));
        assert_eq!(label::effective(SERVER), LABEL_SERVICE | LABEL_USER);
    }

    /// Canary: make `accepted` read only the caller's principal and the second hop loses the agent, red. Make `answering` a no-op and the companion reads the planner's answer without its label, red.
    #[test]
    fn the_register_path_derives_the_label_from_the_tasks() {
        let _g = setup();
        let (companion, planner, actuator) = (CLIENT, SERVER, THIRD);
        assert!(label::set_principal(companion, AGENT_KIND));
        assert!(label::set_principal(planner, SERVICE_KIND));
        assert!(label::set_principal(actuator, SERVICE_KIND));

        label::accepted(planner, companion);
        assert_eq!(label::effective(planner), LABEL_AGENT | LABEL_SERVICE);
        label::accepted(actuator, planner);
        assert_eq!(label::effective(actuator), LABEL_AGENT | LABEL_SERVICE, "the second hop kept the companion");

        label::answering(actuator, planner);
        label::enter(actuator, 0);
        assert_eq!(label::effective(actuator), LABEL_SERVICE, "the actuator left the request");
        assert_eq!(label::effective(planner), LABEL_AGENT | LABEL_SERVICE);
        label::answering(planner, companion);
        label::enter(planner, 0);
        assert_eq!(label::effective(planner), LABEL_SERVICE);
        assert_eq!(label::effective(companion), LABEL_AGENT | LABEL_SERVICE, "the companion read the planner's answer");

        // By slot, as the fast path does under the endpoint lock.
        let i = azos_sched::idx_for_tid(companion).unwrap();
        label::enter_slot(i, 0);
        label::absorb_slot(i, LABEL_USER);
        assert_eq!(label::effective(companion), LABEL_AGENT | LABEL_USER);
    }

    /// Canary: make `set_envelope` store instead of `fetch_max` and the second declaration of the agent loosens it, red.
    #[test]
    fn the_meet_is_the_most_restrictive_envelope_of_the_kinds_in_the_label() {
        let _g = setup();
        label::set_envelope(SYSTEM_KIND, 0);
        label::set_envelope(SERVICE_KIND, 0);
        label::set_envelope(AGENT_KIND, 2);
        // Looser than 2. The tightest stays.
        label::set_envelope(AGENT_KIND, 1);
        assert_eq!(label::envelope_of(0), 0);
        assert_eq!(label::envelope_of(LABEL_SERVICE), 0);
        assert_eq!(label::envelope_of(LABEL_AGENT), 2);
        assert_eq!(label::envelope_of(LABEL_SERVICE | LABEL_AGENT), 2, "the planner is held to the companion's envelope");
        assert_eq!(label::envelope_of(LABEL_SYSTEM | LABEL_SERVICE), 0);
        label::set_envelope(AGENT_KIND, 200);
        assert_eq!(label::envelope_of(LABEL_AGENT), label::LEVEL_MAX);
        label::set_envelope(9, 3);
        assert_eq!(label::envelope_of(LABEL_SYSTEM), 0);

        label::__reset_for_tests();
        assert!(label::set_principal(CLIENT, AGENT_KIND));
        label::set_envelope(AGENT_KIND, 2);
        label::absorb(CLIENT, LABEL_SERVICE);
        assert_eq!(label::provenance_of(CLIENT), (LABEL_AGENT | LABEL_SERVICE, 2), "what the effect gate asks");
    }

    #[test]
    fn a_principal_follows_the_task_through_fork_and_exit() {
        let _g = setup();
        assert!(!label::set_principal(SERVER, 4));
        assert!(!label::set_principal(0, SERVICE_KIND), "tid 0 is no task");
        assert_eq!(label::principal_of(SERVER), 0);
        assert!(label::set_principal(SERVER, AGENT_KIND));
        label::absorb(SERVER, LABEL_USER);
        endpoint_inherit_at_fork(SERVER, HEIR);
        assert_eq!(label::principal_of(HEIR), LABEL_AGENT, "the child is the parent's principal");
        assert_eq!(label::effective(HEIR), LABEL_AGENT, "and starts with no scope");
        endpoint_release_all(SERVER);
        assert_eq!(label::effective(SERVER), 0, "the task's principal and scope go with it");
        assert_eq!(label::principal_of(HEIR), LABEL_AGENT);
    }
}
