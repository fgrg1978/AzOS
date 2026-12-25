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

/// Endpoints one Domain may own (`IPC_ENDPOINTS_PER_TASK`). Counted under the allocating lock, or two harts both pass and both take a slot.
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
    /// From this slot's `next_gen`. `0` while free. Per-slot, so a wrap sweep is `objref::sweep_index`. The epoch only tells a create's rollback its own incarnation.
    pub generation: u32,
    /// The slot holds a live endpoint.
    pub active: bool,
    /// Port the serving task bound notices to (`PORT_BIND`, source 3). [`PortLink::NONE`] for none.
    pub link: crate::port_link::PortLink,
    /// `0` none, [`SWAP_OPEN`] until the successor appears, else its TID. `owner_tid` stays the old server until [`endpoint_rebind_all`].
    pub successor: u32,
    /// Handover has begun. New calls wait for `successor`.
    pub handover: bool,
    /// Tasks besides the owner serve it (the identity word's [`GROUPED`] bit): a call picks the member it is for.
    pub grouped: bool,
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
            grouped: false,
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

    /// Whether the quota of `tid` counts this endpoint: its Domain (`key`) pays for it, or, outside every Domain, it owns it.
    fn counts_for(&self, key: u32, tid: u32) -> bool {
        if key != 0 { self.kmem_key == key } else { self.owner_tid == tid }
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
    /// Bumped when the slot wraps. With the generation it names one incarnation, which a rollback needs after a wrap.
    epoch: [u32; MAX_ENDPOINTS],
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
    epoch: [0u32; MAX_ENDPOINTS],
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

/// The bit of the identity word that says the endpoint has a server group. The generation has 24 bits, so the bits above it are free.
const GROUPED_SHIFT: u32 = 63;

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

/// Slots whose serve capability left a table since the last [`flush_serve`].
static SERVE_NOTICE: [AtomicU64; NOTICE_WORDS] = [const { AtomicU64::new(0) }; NOTICE_WORDS];

/// A `READ` capability to `r` left a table. Under the cap-table lock, takes none. `true` when `r` has a group: it is marked for [`flush_serve`]. Registered only with `IPC_GROUP_MAX` above 1.
pub fn serve_gone(r: u32) -> bool {
    let i = LAYOUT.idx(r) as usize;
    // The slot was cleared before this load; a join publishes the group bit before it reads the table again (`endpoint_join`).
    core::sync::atomic::fence(Ordering::SeqCst);
    match (SERVE_NOTICE.get(i), lookup_group(r)) {
        (Some(word), Ok((_, true))) => {
            word.fetch_or(1u64 << (i % 64), Ordering::AcqRel);
            true
        }
        _ => false,
    }
}

/// For each endpoint [`serve_gone`] marked: if the Domain of its server holds no serve capability to it any more, the members leave. No cap-table lock held.
pub fn flush_serve() {
    for (wi, word) in SERVE_NOTICE.iter().enumerate() {
        let mut bits = word.swap(0, Ordering::AcqRel);
        while bits != 0 {
            let i = wi * 64 + bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let target = {
                let eps = ENDPOINTS.lock_irqsave();
                let e = &eps[i];
                (e.active && e.grouped).then(|| (LAYOUT.pack(i as u32, e.generation), e.owner_tid, e.generation))
            };
            let Some((r, owner, gen)) = target else { continue };
            // A server that left the table (its exit) takes its members out itself.
            let held = crate::cap_store::read_table(owner, |t| t.holds_serve(r)).unwrap_or(true);
            if !held {
                group_revoked(i, gen);
            }
        }
    }
}

/// The group of slot `i` lost its serve capability: every member is out at once, the calls queued for them go to the owner, the calls they held in service end `Revoked`, and the endpoint is no longer grouped. A member that was in its accept finds nothing for it from here.
fn group_revoked(i: usize, gen: u32) {
    let gone = {
        let mut eps = ENDPOINTS.lock_irqsave();
        if i >= MAX_ENDPOINTS || !eps[i].active || eps[i].generation != gen {
            return;
        }
        let Some(gone) = glue::group_revoke(i, gen) else { return };
        if eps[i].grouped {
            eps[i].grouped = false;
            publish(&eps, i);
        }
        gone
    };
    for &t in &gone.gone[..gone.n] {
        glue::drain_served(i, REVOKED, t);
    }
    glue::wake_each(&gone.gone[..gone.n]);
    if gone.woke != 0 {
        glue::wake_members(&gone.tids[..gone.woke]);
    }
}

/// The members [`glue::group_revoke`] took out, and the tasks to wake for calls that wait.
struct GroupRevoked {
    gone: GroupTids,
    n: usize,
    tids: GroupTids,
    woke: usize,
}

/// Call `handle` ended (`Canceled` or `TimedOut`): one `PORT_EVENT_CALL_NOTICE`, `source_id` the handle. Nothing if unbound or `IPC_PORT_NOTICES` is off. Takes `ENDPOINTS`, then the port lock.
pub fn post_call_notice(i: usize, handle: u64, code: u16, hand: crate::lend::Hand) {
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
            handle,
            hand,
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
    let w = if e.active { (u64::from(e.generation) << 32) | u64::from(e.owner_tid) | (u64::from(e.grouped) << GROUPED_SHIFT) } else { 0 };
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
    use super::GroupError;
    fn group_map(e: crate::ep_queue::GroupError) -> GroupError {
        use crate::ep_queue::GroupError as Q;
        match e {
            Q::Stale => GroupError::Cap(super::CapError::Stale),
            Q::Unserved => GroupError::Unserved,
            Q::Handover => GroupError::Handover,
            Q::Member => GroupError::Member,
            Q::NotMember => GroupError::NotMember,
            Q::Owner => GroupError::Owner,
            Q::Full => GroupError::Full,
            Q::InService(n) => GroupError::InService(n),
        }
    }
    pub fn group_join(i: usize, gen: u32, tid: u32, idx: usize) -> Result<usize, GroupError> {
        crate::ep_queue::join(i, gen, tid, idx).map_err(group_map)
    }
    pub fn group_leave(i: usize, gen: u32, tid: u32) -> Result<usize, GroupError> {
        crate::ep_queue::leave(i, gen, tid).map_err(group_map)
    }
    /// The founder `old` of slot `i` is gone: its first member takes over. The new owner, the members left, the tasks to wake and how many.
    pub fn promote(i: usize, gen: u32, old: u32) -> Option<(u32, usize, super::GroupTids, usize)> {
        let p = crate::ep_queue::promote_owner(i, gen, old)?;
        Some((p.tid, p.left, p.tids, p.woke))
    }
    /// Every member of the group of slot `i` out at once.
    pub fn group_revoke(i: usize, gen: u32) -> Option<super::GroupRevoked> {
        let r = crate::ep_queue::revoke_members(i, gen)?;
        Some(super::GroupRevoked { gone: r.gone, n: r.n, tids: r.tids, woke: r.woke })
    }
    pub fn drain_served(i: usize, code: i32, server: u32) {
        crate::fastcall::drain_served_endpoint(i, code, server)
    }
    pub fn wake_members(tids: &[u32]) {
        crate::fastcall::wake_members(0, tids)
    }
    pub fn wake_each(tids: &[u32]) {
        crate::fastcall::wake_each(tids)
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

    /// Sleep between two looks at the slots a grace period holds. `false` once that period would be a stall, where the
    /// caller cannot sleep, and for a task told to stop.
    pub fn look_again(looks: &mut u64) -> bool {
        *looks += 1;
        *looks * qsbr::GP_POLL_MS <= qsbr::STALL_TIMEOUT_MS
            && azos_sync::wait_seam::block_until_killable(azos_time::deadline_after_ms(qsbr::GP_POLL_MS))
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
    use super::GroupError;
    /// The members the host stands in for the queue's table: `(slot, tid)`, in join order.
    #[cfg(test)]
    static GROUP: std::sync::Mutex<Vec<(usize, u32)>> = std::sync::Mutex::new(Vec::new());
    #[cfg(test)]
    pub fn group_reset() {
        GROUP.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
    #[cfg(test)]
    pub fn group_join(i: usize, _gen: u32, tid: u32, _idx: usize) -> Result<usize, GroupError> {
        let mut g = GROUP.lock().unwrap_or_else(|e| e.into_inner());
        if g.contains(&(i, tid)) {
            return Err(GroupError::Member);
        }
        if g.iter().filter(|m| m.0 == i).count() + 1 >= 3 {
            return Err(GroupError::Full);
        }
        g.push((i, tid));
        Ok(g.iter().filter(|m| m.0 == i).count() + 1)
    }
    #[cfg(test)]
    pub fn group_leave(i: usize, _gen: u32, tid: u32) -> Result<usize, GroupError> {
        let mut g = GROUP.lock().unwrap_or_else(|e| e.into_inner());
        let pos = g.iter().position(|m| *m == (i, tid)).ok_or(GroupError::NotMember)?;
        g.remove(pos);
        Ok(g.iter().filter(|m| m.0 == i).count() + 1)
    }
    #[cfg(test)]
    pub fn group_revoke(i: usize, _gen: u32) -> Option<super::GroupRevoked> {
        let mut g = GROUP.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = super::GroupRevoked { gone: [0; azos_limits::IPC_GROUP_MAX], n: 0, tids: [0; azos_limits::IPC_GROUP_MAX], woke: 0 };
        g.retain(|m| {
            let mine = m.0 == i;
            if mine {
                if let Some(slot) = out.gone.get_mut(out.n) {
                    *slot = m.1;
                    out.n += 1;
                }
            }
            !mine
        });
        (out.n != 0).then_some(out)
    }
    #[cfg(not(test))]
    pub fn group_revoke(_i: usize, _gen: u32) -> Option<super::GroupRevoked> { None }
    #[cfg(test)]
    pub fn promote(i: usize, _gen: u32, _old: u32) -> Option<(u32, usize, super::GroupTids, usize)> {
        let mut g = GROUP.lock().unwrap_or_else(|e| e.into_inner());
        let pos = g.iter().position(|m| m.0 == i)?;
        let (_, tid) = g.remove(pos);
        Some((tid, g.iter().filter(|m| m.0 == i).count(), [0; azos_limits::IPC_GROUP_MAX], 0))
    }
    #[cfg(not(test))]
    pub fn promote(_i: usize, _gen: u32, _old: u32) -> Option<(u32, usize, super::GroupTids, usize)> { None }
    /// The in-service calls the host would have completed: `(slot, code, server)`.
    #[cfg(test)]
    static SERVED: std::sync::Mutex<Vec<(usize, i32, u32)>> = std::sync::Mutex::new(Vec::new());
    #[cfg(test)]
    pub fn drain_served(i: usize, code: i32, server: u32) {
        SERVED.lock().unwrap_or_else(|e| e.into_inner()).push((i, code, server));
    }
    #[cfg(not(test))]
    pub fn drain_served(_i: usize, _code: i32, _server: u32) {}
    #[cfg(test)]
    pub fn drained_served() -> Vec<(usize, i32, u32)> {
        core::mem::take(&mut *SERVED.lock().unwrap_or_else(|e| e.into_inner()))
    }
    pub fn wake_members(_tids: &[u32]) {}
    pub fn wake_each(_tids: &[u32]) {}
    #[cfg(not(test))]
    pub fn group_join(_i: usize, _gen: u32, _tid: u32, _idx: usize) -> Result<usize, GroupError> { Ok(2) }
    #[cfg(not(test))]
    pub fn group_leave(_i: usize, _gen: u32, _tid: u32) -> Result<usize, GroupError> { Ok(1) }
    /// Looks a grace period of the tests lasts; 0 for none, `u64::MAX` for one that never ends.
    #[cfg(test)]
    pub static GRACE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    #[cfg(test)]
    pub fn look_again(looks: &mut u64) -> bool {
        use core::sync::atomic::Ordering::SeqCst;
        *looks += 1;
        if *looks == GRACE.load(SeqCst) {
            super::HELD.iter().for_each(|h| h.store(false, SeqCst));
        }
        *looks <= 100
    }
    #[cfg(not(test))]
    pub fn look_again(_looks: &mut u64) -> bool { false }
    pub fn retire(i: usize) {
        #[cfg(test)]
        if GRACE.load(core::sync::atomic::Ordering::SeqCst) != 0 {
            return;
        }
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
    /// The pool is full, or this Domain already owns `MAX_ENDPOINTS_PER_TASK`.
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

/// `(packed reference, wrap epoch)` of a new endpoint. A slot at `gen_max` is marked `next_gen = 0`, swept with `ENDPOINTS` dropped (`sweep_index` revokes only stale caps at that index), its epoch bumped, then reset to 1. Do not call with a cap-table lock held.
fn create_core(owner_tid: u32, name: Option<&[u8]>, quota: bool) -> Option<(u32, u32)> {
    create_or_find(owner_tid, name, quota, false).map(|(r, epoch, _)| (r, epoch))
}

/// [`create_core`], or with `reuse_owner` the endpoint `owner_tid` already owns, found under the same `ENDPOINTS` hold. `(reference, epoch, created)`.
fn create_or_find(owner_tid: u32, name: Option<&[u8]>, quota: bool, reuse_owner: bool) -> Option<(u32, u32, bool)> {
    // Charged before the table lock. A kernel-served or unclaimed endpoint is nobody's until the claim. Any refusal below gives it back.
    let key = crate::cap_store::domain_key_of(owner_tid);
    let mut kmem = KmemPrecharge::new(key, 1)?;
    let mut looks = 0;
    // Again only after this call's own per-slot wrap sweep, or for a slot that is on its way back.
    loop {
        let mut eps = ENDPOINTS.lock_irqsave();
        if reuse_owner {
            if let Some(i) = eps.iter().position(|e| e.active && e.owner_tid == owner_tid) {
                return Some((LAYOUT.pack(i as u32, eps[i].generation), eps.epoch[i], false));
            }
        }
        // A name is one object. A second create of the same name is refused.
        if let Some(n) = name {
            if eps.iter().any(|e| e.active && e.name_bytes() == n) {
                return None;
            }
        }
        if quota {
            let held = eps.iter().filter(|e| e.active && e.counts_for(key, owner_tid)).count();
            if held >= MAX_ENDPOINTS_PER_TASK {
                return None;
            }
        }
        // `next_gen[i] == 0` is a slot this call marked mid-sweep.
        let Some(slot) = (0..MAX_ENDPOINTS)
            .find(|&i| !eps[i].active && eps.next_gen[i] != 0 && !HELD[i].load(Ordering::Acquire))
        else {
            let coming = (0..MAX_ENDPOINTS).any(|i| !eps[i].active && HELD[i].load(Ordering::Acquire));
            drop(eps);
            // Only a task's own create may sleep: others run at boot or for the kernel.
            if quota && coming && glue::look_again(&mut looks) {
                continue;
            }
            return None;
        };
        // Taken only once a free slot is known, so a full pool or a quota refusal burns no generation.
        let gen = match objref::take_slot_gen(eps.next_gen[slot], LAYOUT) {
            objref::SlotGen::Gen(g) => g,
            objref::SlotGen::Wrap => {
                eps.next_gen[slot] = 0;
                drop(eps);
                objref::sweep_index(ty::ENDPOINT, slot as u32);
                eps = ENDPOINTS.lock_irqsave();
                eps.epoch[slot] = eps.epoch[slot].wrapping_add(1);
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
        return Some((LAYOUT.pack(slot as u32, gen), eps.epoch[slot], true));
    }
}

/// Packed reference, no capability minted. Ring 3 never sees this. A handle names a table slot. This is what that slot holds.
pub fn endpoint_create(owner_tid: u32) -> Option<u32> {
    create_core(owner_tid, None, true).map(|(r, _)| r)
}

/// Create an endpoint and mint it into `tid`'s table. `perms` is what the topology asked, not forced `RW`. A refused grant destroys the endpoint, or the slot leaks with nobody able to name it. Do not call with a cap-table lock held.
pub fn endpoint_create_cap(
    tid: u32,
    perms: CapPerms,
) -> Option<crate::cap::Cap<crate::cap::targets::Endpoint>> {
    // `DELEGATE`: the creator of an anonymous endpoint may copy and gift it. Fork inheritance never grants `TRANSFER`, and a named grant is the topology's.
    create_granted(tid, |r| objref::grant_packed::<crate::cap::targets::Endpoint>(tid, perms.union(CapPerms::DELEGATE), r))
}

/// Create an endpoint for `tid`, then `grant` its reference. A refused grant destroys the endpoint it drew, and only that incarnation.
fn create_granted(
    tid: u32,
    grant: impl FnOnce(u32) -> Option<crate::cap::Cap<crate::cap::targets::Endpoint>>,
) -> Option<crate::cap::Cap<crate::cap::targets::Endpoint>> {
    let (r, epoch) = create_core(tid, None, true)?;
    let cap = grant(r);
    if cap.is_none() {
        let _ = destroy_in_epoch(r, Some(epoch));
    }
    cap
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

/// The word an accept names `r` by.
pub const fn word_of_ref(r: u32) -> u64 {
    azos_abi::ipc_msg::endpoint_word(LAYOUT.idx(r), LAYOUT.gen(r))
}

/// Host key of `r` when the kernel serves it and `r` is live.
pub fn host_key_of_ref(r: u32) -> Option<u16> {
    let i = LAYOUT.idx(r) as usize;
    if i >= MAX_ENDPOINTS {
        return None;
    }
    host_key(lookup_ref(r).ok()?)
}

/// `table` holds every right in `need` on the kernel endpoint `key`. The console gates, which run in a kernel task, ask this.
/// While containment is armed, a `need` with `WRITE` is false even if the capability is held. `bool` cannot tell "no grant" from "contained".
pub fn table_holds_host_right(table: &CapTable, key: u16, need: CapPerms) -> bool {
    if need.contains(CapPerms::WRITE) && crate::cap::degraded_active() {
        return false;
    }
    table
        .handles_where(ty::ENDPOINT, move |r, _, perms| perms.contains(need) && host_key_of_ref(r) == Some(key))
        .any(|h| table.hosted_admits(h, need, 0))
}

/// As [`table_holds_host_right`], and the capability's badge is `badge`. The badge is the resource, so the endpoint and pin 17 are different questions.
pub fn table_holds_host_badge_right(table: &CapTable, key: u16, badge: u32, need: CapPerms) -> bool {
    if need.contains(CapPerms::WRITE) && crate::cap::degraded_active() {
        return false;
    }
    table_holds_host_badge_right_uncontained(table, key, badge, need)
}

/// [`table_holds_host_badge_right`] without the containment step. The caller refuses one level down.
/// A capability of a disk that was taken out is not held, even if the disk is back.
pub fn table_holds_host_badge_right_uncontained(table: &CapTable, key: u16, badge: u32, need: CapPerms) -> bool {
    let now = if key == azos_common::devgen::KEY_BLOCK { azos_common::devgen::current(key, badge) } else { 0 };
    table
        .handles_where(ty::ENDPOINT, move |r, b, perms| {
            b == badge && perms.contains(need) && host_key_of_ref(r) == Some(key)
        })
        .any(|h| {
            table.hosted_admits(h, need, 0)
                && (key != azos_common::devgen::KEY_BLOCK
                    || cfg!(feature = "endpoint-block-gen-unchecked-canary")
                    || table.ext_of(h).map_or(0, |e| e.gen) == now)
        })
}

/// The badge of the endpoint `handle` names, if it passes what [`table_holds_host_badge_right_uncontained`] asks of a capability to `key`.
pub fn host_badge_of_uncontained(table: &CapTable, handle: azos_abi::cap::CapHandle, key: u16, need: CapPerms) -> Option<u32> {
    let cap = crate::cap::Cap::<crate::cap::targets::Endpoint>::from_raw(handle);
    let r = table.get_hosted_uncontained(cap, need).ok()?;
    if host_key_of_ref(r) != Some(key) || !table.hosted_admits(handle, need, 0) {
        return None;
    }
    Some(table.hosted_view(handle).ok()?.ext.badge)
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
    let (r, _, _) = if cfg!(feature = "endpoint-find-then-create-canary") {
        let found = {
            let eps = ENDPOINTS.lock_irqsave();
            eps.iter().position(|e| e.active && e.owner_tid == owner).map(|i| (LAYOUT.pack(i as u32, eps[i].generation), eps.epoch[i], false))
        };
        match found {
            Some(f) => f,
            None => {
                // The window between the scan and the create.
                (0..2000).for_each(|_| core::hint::spin_loop());
                create_or_find(owner, None, false, false)?
            }
        }
    } else {
        create_or_find(owner, None, false, true)?
    };
    grant_device_cap(tid, perms, key, badge, ops, r, || {})
}

/// Grant `r` and stamp the device generation read before the grant: a `devgen::bump` that lands between the read and the grant leaves the capability stale, as a bump after the grant would. `window` runs between the read and the grant.
fn grant_device_cap(
    tid: u32,
    perms: CapPerms,
    key: u16,
    badge: u32,
    ops: u64,
    r: u32,
    window: impl FnOnce(),
) -> Option<crate::cap::Cap<crate::cap::targets::Endpoint>> {
    let read = azos_common::devgen::current(key, badge);
    window();
    let granted = if ops != 0 {
        crate::cap_store::grant_op_masked::<crate::cap::targets::Endpoint>(tid, perms, r, badge, ops)
    } else if badge == 0 {
        objref::grant_packed::<crate::cap::targets::Endpoint>(tid, perms, r)
    } else {
        crate::cap_store::grant_badged::<crate::cap::targets::Endpoint>(tid, perms, r, badge)
    };
    let gen = if cfg!(feature = "endpoint-device-gen-after-grant-canary") { azos_common::devgen::current(key, badge) } else { read };
    if let Some(cap) = granted {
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
    mint_badged_issued(tid, handle, badge, rights, expiry_ns, caveats, crate::cap::Stamp::NONE)
}

/// [`mint_badged_caveated`] plus what the issuer stamps (`Stamp`). A one-shot declassify warrant for bits `declassify` (`0` none): only a user principal may ask, `MissingPerms` otherwise, and with labels off; the copy moves, presenting it spends it. `files`: the copy's server takes open files; only the endpoint's own unbadged capability may add it.
pub fn mint_badged_issued(
    tid: u32,
    handle: azos_abi::cap::CapHandle,
    badge: u32,
    rights: CapPerms,
    expiry_ns: u64,
    caveats: &crate::cap::Caveats,
    stamp: crate::cap::Stamp,
) -> Result<azos_abi::cap::CapHandle, CapError> {
    let declassify = stamp.declassify;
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
    crate::cap_store::mint_badged_issued(tid, handle, badge, rights, expiry_ns, caveats, stamp)
}

/// Why a group step was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GroupError {
    /// The capability does not name a live endpoint, lacks `READ` (receiving), or its `OP_MASK` leaves out the op.
    Cap(CapError),
    /// Nobody serves it, or the kernel does: there is no group to join.
    Unserved,
    /// A live update is under way.
    Handover,
    /// The task is not in the owner's Domain. A call moves its capabilities into the owner's table, which the members must share.
    Domain,
    /// The task serves it already.
    Member,
    /// The task is not in the group.
    NotMember,
    /// The owner ends the endpoint, it does not leave it.
    Owner,
    /// The group has `IPC_GROUP_MAX` tasks.
    Full,
    /// The member holds `n` calls in service: it answers them first.
    InService(usize),
}

/// The endpoint `cap_raw` names for a group step of `tid`: `READ` on the capability (the right to receive) and `op` in its `OP_MASK`, as every resolve of the syscall layer asks.
fn group_ref(tid: u32, cap_raw: azos_abi::cap::HandleWord, op: u16) -> Result<u32, GroupError> {
    let cap: crate::cap::Cap<crate::cap::targets::Endpoint> =
        crate::cap::Cap::from_raw(azos_abi::cap::CapHandle::from_word(cap_raw).unwrap_or(azos_abi::cap::CAP_NULL));
    match crate::cap_store::read_table(tid, |t| t.get_op(cap, CapPerms::READ, op)) {
        None => Err(GroupError::Cap(CapError::Stale)),
        Some(Err(e)) => Err(GroupError::Cap(e)),
        Some(Ok(r)) => Ok(r),
    }
}

/// `tid` joins the server group of the endpoint `cap_raw` names, `op` being the op the caller invoked (the join of the serve class). Returns the tasks that serve it now. Refused unless the capability may receive and the op is in its mask, the endpoint is served by a task of `tid`'s own Domain, no live update is open and the group has room. Do not call with a cap-table lock held.
pub fn endpoint_join(tid: u32, cap_raw: azos_abi::cap::HandleWord, op: u16) -> Result<usize, GroupError> {
    let r = group_ref(tid, cap_raw, op)?;
    let mut eps = ENDPOINTS.lock_irqsave();
    let i = live_index(&eps, r).map_err(|_| GroupError::Cap(CapError::Stale))?;
    let owner = eps[i].owner_tid;
    if owner == UNCLAIMED || owner == 0 || host_key(owner).is_some() {
        return Err(GroupError::Unserved);
    }
    if eps[i].handover {
        return Err(GroupError::Handover);
    }
    let key = crate::cap_store::domain_key_of(owner);
    if key == 0 || key != crate::cap_store::domain_key_of(tid) {
        return Err(GroupError::Domain);
    }
    let idx = azos_sched::idx_for_tid(tid).ok_or(GroupError::Cap(CapError::Stale))?;
    let gen = eps[i].generation;
    let n = glue::group_join(i, gen, tid, idx)?;
    if !eps[i].grouped {
        eps[i].grouped = true;
        publish(&eps, i);
    }
    drop(eps);
    // The capability may have gone between the resolve above and the join, before the group bit was out for [`serve_gone`] to see.
    core::sync::atomic::fence(Ordering::SeqCst);
    if !crate::cap_store::read_table(tid, |t| t.holds_serve(r)).unwrap_or(false) {
        group_revoked(i, gen);
        return Err(GroupError::Cap(CapError::Revoked));
    }
    Ok(n)
}

/// `tid` leaves the server group of the endpoint `cap_raw` names. Returns the tasks that serve it now. The owner does not leave (it destroys the endpoint), and a member with calls in service answers them first. Do not call with a cap-table lock held.
pub fn endpoint_leave(tid: u32, cap_raw: azos_abi::cap::HandleWord, op: u16) -> Result<usize, GroupError> {
    let r = group_ref(tid, cap_raw, op)?;
    let mut eps = ENDPOINTS.lock_irqsave();
    let i = live_index(&eps, r).map_err(|_| GroupError::Cap(CapError::Stale))?;
    let n = glue::group_leave(i, eps[i].generation, tid)?;
    if n == 1 && eps[i].grouped {
        eps[i].grouped = false;
        publish(&eps, i);
    }
    Ok(n)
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
    named_cap_in(tid, perms, name, badge, sticky, || {})
}

/// `r` is the live endpoint of epoch `epoch`, with `ENDPOINTS` held. A reused slot that drew the same generation after a wrap is another endpoint, and its epoch tells.
fn live_in_epoch(eps: &EndpointTable, r: u32, epoch: u32) -> Result<usize, EndpointCapError> {
    let i = live_index(eps, r)?;
    if eps.epoch[i] != epoch {
        return Err(EndpointCapError::Cap(CapError::Stale));
    }
    Ok(i)
}

/// [`named_cap_core`] with `window` run after the endpoint is found or made and claimed, before the grant.
fn named_cap_in(
    tid: u32,
    perms: CapPerms,
    name: &[u8],
    badge: u32,
    sticky: bool,
    window: impl FnOnce(),
) -> Option<crate::cap::Cap<crate::cap::targets::Endpoint>> {
    if name.is_empty() || name.len() > ENDPOINT_NAME_MAX {
        return None;
    }
    let serves = perms.contains(CapPerms::READ);

    // `created` so a failed mint rolls back only what this call made. An endpoint another task uses must survive.
    // The epoch of an endpoint found is read in the hold that found it: `(r, epoch)` names one incarnation.
    let (r, epoch, created) = {
        let found = {
            let eps = ENDPOINTS.lock_irqsave();
            eps.iter()
                .position(|e| e.active && e.name_bytes() == name)
                .map(|i| (LAYOUT.pack(i as u32, eps[i].generation), eps.epoch[i]))
        };
        match found {
            Some((r, epoch)) => (r, epoch, false),
            None => {
                // No per-task quota. The name comes from the topology, and the quota would bill whoever was seeded first.
                let owner = if serves { tid } else { UNCLAIMED };
                let (r, epoch) = create_core(owner, Some(name), false)?;
                (r, epoch, true)
            }
        }
    };

    // A server grant on an endpoint this call did not create claims it.
    let mut claimed = None;
    if serves && !created {
        // The first server pays. Charged before the table lock, given back unless used.
        let mut kmem = KmemPrecharge::new(crate::cap_store::domain_key_of(tid), 1)?;
        let mut eps = ENDPOINTS.lock_irqsave();
        let i = live_in_epoch(&eps, r, epoch).ok()?;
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

    window();

    // Granted with the table's lock held and the endpoint checked live in its epoch there: a destroy
    // and wrap sweep walks this table under the same lock, so a capability cannot land behind it.
    let live = |_: &crate::cap::CapTable| cfg!(feature = "named-grant-unguarded-canary") || {
        let eps = ENDPOINTS.lock_irqsave();
        live_in_epoch(&eps, r, epoch).is_ok()
    };
    let granted = crate::cap_store::grant_live::<crate::cap::targets::Endpoint>(tid, perms, r, badge, sticky, &live);
    match granted {
        Some(cap) => Some(cap),
        None => {
            if created {
                let _ = destroy_in_epoch(r, Some(epoch));
            } else if serves {
                // The grant failed, so this task serves nothing. Leaving its TID would lock the name.
                let mut eps = ENDPOINTS.lock_irqsave();
                let found = if cfg!(feature = "serves-rollback-epochless-canary") {
                    live_index(&eps, r)
                } else {
                    live_in_epoch(&eps, r, epoch)
                };
                if let Ok(i) = found {
                    if eps[i].owner_tid == tid {
                        eps[i].owner_tid = UNCLAIMED;
                        eps[i].grouped = false;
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
// `inline`: a kernel where nothing calls it carries no copy of it.
#[inline]
pub fn endpoint_dest_for(caller_tid: u32, cap_raw: azos_abi::cap::HandleWord) -> Result<u32, EndpointCapError> {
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
    pub charge: azos_abi::cap::HandleWord,
    /// The badge of the capability the call goes through, `0` unbadged (always `0` without Kconfig `CAP_SLOT_EXT`). The resolve cache keeps only unbadged ones, so a hit is `0`.
    pub badge: u32,
    /// The endpoint has a server group: the call picks the member it is for (`fastcall::call`), and the fast path does not take it.
    pub grouped: bool,
}

/// Take the `QUOTA` use `d` owes. A call refused after it was queued keeps the charge. It reached the queue.
#[inline]
pub fn charge_dest(caller_tid: u32, d: &Dest) -> Result<(), crate::cap::CapError> {
    if d.charge == 0 {
        return Ok(());
    }
    crate::cap_store::charge_call(caller_tid, azos_abi::cap::CapHandle::from_word(d.charge).unwrap_or(azos_abi::cap::CAP_NULL))
}

/// Give back a use [`charge_dest`] took for a call that was not made.
#[inline]
pub fn refund_dest(caller_tid: u32, d: &Dest) {
    if d.charge != 0 {
        crate::cap_store::refund_call(caller_tid, azos_abi::cap::CapHandle::from_word(d.charge).unwrap_or(azos_abi::cap::CAP_NULL));
    }
}

/// Pass a call's outcome through: a refused call was not made, so its use goes back, once. Any other outcome keeps the charge.
#[inline]
pub fn refund_if_refused<T, E>(caller_tid: u32, d: &Dest, outcome: Result<T, E>) -> Result<T, E> {
    if outcome.is_err() {
        refund_dest(caller_tid, d);
    }
    outcome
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
pub fn endpoint_resolve(caller_tid: u32, cap_raw: azos_abi::cap::HandleWord) -> Result<Dest, EndpointCapError> {
    let cap: crate::cap::Cap<crate::cap::targets::Endpoint> =
        crate::cap::Cap::from_raw(azos_abi::cap::CapHandle::from_word(cap_raw).unwrap_or(azos_abi::cap::CAP_NULL));
    let (r, pending) = match crate::cap_store::get_call(caller_tid, cap, CapPerms::WRITE) {
        Ok(r) => r,
        // A kernel-hosted endpoint is called with any right. Op class and containment are checked inside the call. Only a missing `WRITE` or containment lands here.
        Err(e @ (CapError::MissingPerms | CapError::Contained | CapError::Spent)) => {
            return kernel_hosted(caller_tid, cap).ok_or(EndpointCapError::Cap(e));
        }
        Err(e) => return Err(EndpointCapError::Cap(e)),
    };
    let (owner, grouped) = lookup_group(r)?;
    if owner == UNCLAIMED {
        return Err(EndpointCapError::Unserved);
    }
    // A task serves it, so the caller owes the quota and takes it in [`charge_dest`] once nothing else can refuse the call. A kernel interface spends it in `khost::admit`.
    let served_by_task = host_key(owner).is_none();
    let charge = if pending && served_by_task { cap.raw().to_word() } else { 0 };
    let badge = if crate::cap::SLOT_EXT && served_by_task {
        crate::cap_store::read_table(caller_tid, |t| t.ext_of(cap.raw()))
            .flatten()
            .ok_or(EndpointCapError::Cap(CapError::Stale))?
            .badge
    } else {
        0
    };
    let d = Dest { r, owner, charge, badge, grouped };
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
    Some(Dest { r, owner, charge: 0, badge: 0, grouped: false })
}

/// Serving task of `r`, one QSBR load, no `ENDPOINTS`. `Stale` unless the generation matches.
#[inline]
fn lookup_ref(r: u32) -> Result<u32, EndpointCapError> {
    lookup_group(r).map(|(owner, _)| owner)
}

/// [`lookup_ref`] and whether the endpoint has a server group, from the same load.
#[inline]
fn lookup_group(r: u32) -> Result<(u32, bool), EndpointCapError> {
    let i = LAYOUT.idx(r) as usize;
    let g = LAYOUT.gen(r);
    let w = glue::load_word(i);
    if g == 0 || (w >> 32) as u32 & !(1 << (GROUPED_SHIFT - 32)) != g {
        return Err(EndpointCapError::Cap(CapError::Stale));
    }
    Ok((w as u32, w >> GROUPED_SHIFT != 0))
}

/// Last destination a task resolved, plus the cap-slot word and `LOOKUP[i]` (`IPC_RESOLVE_CACHE`). A hit requires both words unchanged and containment off.
/// Keyed by TID, cleared at exit and exec. Only that task writes it, key cleared first and stored last, so the words are `Relaxed`.
pub mod resolve_cache {
    use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering::Relaxed};

    use azos_abi::cap::CapHandle;

    use super::{Dest, LAYOUT, LOOKUP, UNCLAIMED};
    use crate::cap::{ty, CapPerms, CapTable};

    /// `IPC_RESOLVE_CACHE`.
    pub const ENABLED: bool = azos_limits::IPC_RESOLVE_CACHE;

    const SLOTS: usize = azos_sched::task::MAX_TASKS;
    const NO_SERVER: u16 = u16::MAX;
    const _: () = assert!(SLOTS < NO_SERVER as usize);

    /// One task slot, one 32-byte line.
    #[repr(C, align(32))]
    struct Entry {
        /// The handle word, whole: two generations of a slot differ above bit 31 too. 0 is empty. A null handle never fills.
        key: AtomicU64,
        tid: AtomicU32,
        /// Table slot the word was read from.
        table: AtomicU16,
        /// Serving task's slot at fill ([`NO_SERVER`] if none). A hint for [`hit_at`].
        server: AtomicU16,
        /// Cap slot word the resolution accepted.
        cap: AtomicU64,
        /// `LOOKUP[i]` as the resolution accepted it.
        lookup: AtomicU64,
    }

    const EMPTY: Entry =
        Entry {
            key: AtomicU64::new(0),
            tid: AtomicU32::new(0),
            table: AtomicU16::new(0),
            server: AtomicU16::new(NO_SERVER),
            cap: AtomicU64::new(0),
            lookup: AtomicU64::new(0),
        };
    static ENTRIES: [Entry; if ENABLED { SLOTS } else { 0 }] = [EMPTY; if ENABLED { SLOTS } else { 0 }];

    #[inline(always)]
    fn key(cap_raw: azos_abi::cap::HandleWord) -> Option<u64> {
        CapHandle::from_word(cap_raw).filter(|h| !h.is_null()).map(CapHandle::to_wire)
    }

    /// Last destination `tid` in slot `idx` resolved for `cap_raw`, if both words still match and containment is off.
    #[inline(always)]
    pub fn hit(idx: usize, tid: u32, cap_raw: azos_abi::cap::HandleWord) -> Option<Dest> {
        hit_at(idx, tid, cap_raw).map(|(d, _)| d)
    }

    /// [`hit`] plus the server slot recorded at fill (`u32::MAX` if none). A hint. An exec can move a TID to another slot, which this entry does not see.
    #[inline(always)]
    pub fn hit_at(idx: usize, tid: u32, cap_raw: azos_abi::cap::HandleWord) -> Option<(Dest, u32)> {
        if !ENABLED {
            return None;
        }
        let e = ENTRIES.get(idx)?;
        if e.key.load(Relaxed) != key(cap_raw)? || e.tid.load(Relaxed) != tid {
            return None;
        }
        // A revoked ancestor is in the warrant, not the slot word. While a revocation is in flight the full resolution decides. Asked before the load.
        if crate::cap::revocation_in_flight() {
            return None;
        }
        #[cfg(test)]
        crate::cap::between_loads::run();
        let w = crate::cap_store::slot_word(e.table.load(Relaxed) as usize, CapHandle::from_word(cap_raw).unwrap_or(azos_abi::cap::CAP_NULL));
        if w != e.cap.load(Relaxed) {
            return None;
        }
        let r = CapTable::word_resource(w);
        // A plain load. The word is one atomic and nothing it names is dereferenced here. The call re-checks generation and owner under the queue lock.
        let lw = LOOKUP.get(LAYOUT.idx(r) as usize)?.load(core::sync::atomic::Ordering::Acquire);
        if lw != e.lookup.load(Relaxed) || crate::cap::degraded_active() {
            return None;
        }
        let server = match e.server.load(Relaxed) {
            NO_SERVER => u32::MAX,
            s => s.into(),
        };
        Some((Dest { r, owner: lw as u32, charge: 0, badge: 0, grouped: lw >> super::GROUPED_SHIFT != 0 }, server))
    }

    /// Keep `d` with the two words it was read from, if they still say that. A badged destination is never kept: a hit would have to carry its badge.
    #[inline(never)]
    pub fn fill(idx: usize, tid: u32, cap_raw: azos_abi::cap::HandleWord, d: Dest) {
        if !ENABLED {
            return;
        }
        let Some(e) = ENTRIES.get(idx) else { return };
        if d.badge != 0 {
            return;
        }
        let Some(table) = crate::cap_store::table_of(tid) else { return };
        let raw = CapHandle::from_word(cap_raw).unwrap_or(azos_abi::cap::CAP_NULL);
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
        e.tid.store(tid, Relaxed);
        e.table.store(table as u16, Relaxed);
        e.server.store(azos_sched::idx_for_tid(d.owner).map_or(NO_SERVER, |s| s as u16), Relaxed);
        e.cap.store(w, Relaxed);
        e.lookup.store(lw, Relaxed);
        if let Some(key) = key(cap_raw) {
            e.key.store(key, Relaxed);
        }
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
    pub fn cached(idx: usize) -> Option<(u32, azos_abi::cap::HandleWord)> {
        let e = ENTRIES.get(idx)?;
        let k = e.key.load(Relaxed);
        (k != 0).then_some((e.tid.load(Relaxed), k as azos_abi::cap::HandleWord))
    }
}

/// Name, length and server of the live named endpoint at `i`. `UNCLAIMED` when nobody has taken it. Boot reads this once. [`VIEW_HOOK`] keeps it after.
pub fn endpoint_name_owner(i: usize) -> Option<([u8; ENDPOINT_NAME_MAX], usize, u32)> {
    let eps = ENDPOINTS.lock_irqsave();
    let e = eps.get(i)?;
    (e.active && e.name_len != 0).then(|| (e.name, e.name_len as usize, e.owner_tid))
}

/// Index and name when `cap_raw` is a live named `WRITE` endpoint with no server. `None` for every other case, including the capability's own refusals.
pub fn unserved_name(caller_tid: u32, cap_raw: azos_abi::cap::HandleWord) -> Option<(usize, [u8; ENDPOINT_NAME_MAX], usize)> {
    let cap: crate::cap::Cap<crate::cap::targets::Endpoint> =
        crate::cap::Cap::from_raw(azos_abi::cap::CapHandle::from_word(cap_raw).unwrap_or(azos_abi::cap::CAP_NULL));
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
    destroy_in_epoch(r, None)
}

/// [`destroy_ref`], and with `Some(epoch)` only the incarnation drawn under that wrap epoch: a rollback must not take an endpoint that reused the same generation after a wrap.
fn destroy_in_epoch(r: u32, epoch: Option<u32>) -> Result<(), EndpointCapError> {
    let (i, owner, link) = {
        let mut eps = ENDPOINTS.lock_irqsave();
        let i = live_index(&eps, r)?;
        if epoch.is_some_and(|e| e != eps.epoch[i]) && !cfg!(feature = "create-rollback-epochless-canary") {
            return Err(EndpointCapError::Cap(CapError::Stale));
        }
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
        let mut promoted = None;
        {
            let mut eps = ENDPOINTS.lock_irqsave();
            while from < MAX_ENDPOINTS && hit.is_none() {
                let i = from;
                from += 1;
                if eps[i].active && eps[i].owner_tid == tid {
                    if let Some(p) = promote_locked(&mut eps, i, tid) {
                        promoted = Some(p);
                        break;
                    }
                    hit = Some((i, LAYOUT.pack(i as u32, eps[i].generation), eps[i].link));
                    unpublish(&mut eps, i);
                }
            }
        }
        if let Some(p) = promoted.take() {
            promote_finish(p, tid);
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
                if let Some(p) = promote_locked(&mut eps, i, tid) {
                    kept += 1;
                    hit = Some(Left::Promoted(p));
                    continue;
                }
                let o = orphan_locked(&mut eps, i);
                kept += usize::from(!o.freed);
                hit = Some(Left::Orphaned(o));
            }
        }
        match hit {
            Some(Left::Orphaned(o)) => orphan_finish(o, tid),
            Some(Left::Promoted(p)) => promote_finish(p, tid),
            None => {}
        }
    }
    kept
}

/// The tasks of a group, as many as `IPC_GROUP_MAX` allows.
pub type GroupTids = [u32; azos_limits::IPC_GROUP_MAX];

/// Endpoint slot `ep` (generation `gen`) has no member left: its identity word drops the group bit.
pub fn group_emptied(ep: usize, gen: u32) {
    let mut eps = ENDPOINTS.lock_irqsave();
    if ep < MAX_ENDPOINTS && eps[ep].active && eps[ep].generation == gen && eps[ep].grouped {
        eps[ep].grouped = false;
        publish(&eps, ep);
    }
}

/// What an exit found at an endpoint it served: the endpoint stopped, or a member took it over.
enum Left {
    Orphaned(Orphaned),
    Promoted(Promotion),
}

/// What [`promote_locked`] decided, finished once `ENDPOINTS` is released.
struct Promotion {
    slot: usize,
    r: u32,
    link: crate::port_link::PortLink,
    tids: GroupTids,
    woke: usize,
}

/// Under `ENDPOINTS`: the founder `old` of slot `i` stopped serving and members remain: the first becomes the owner and the endpoint lives, queued calls and all. `None` with nothing changed when it has no member.
fn promote_locked(eps: &mut [Endpoint; MAX_ENDPOINTS], i: usize, old: u32) -> Option<Promotion> {
    if !eps[i].grouped {
        return None;
    }
    let (tid, left, tids, woke) = glue::promote(i, eps[i].generation, old)?;
    let (r, link) = (LAYOUT.pack(i as u32, eps[i].generation), eps[i].link);
    eps[i].owner_tid = tid;
    eps[i].grouped = left != 0;
    eps[i].link = crate::port_link::PortLink::NONE;
    eps[i].successor = 0;
    eps[i].handover = false;
    publish(eps, i);
    Some(Promotion { slot: i, r, link, tids, woke })
}

/// `ENDPOINTS` released. The calls the founder had in service end `PEER_DIED`, its port hears the endpoint's server is gone, and the members that serve the queued calls are woken.
fn promote_finish(p: Promotion, old: u32) {
    glue::drain_served(p.slot, PEER_DIED, old);
    post_gone(p.link, p.r, CODE_PEER_DIED);
    if p.woke != 0 {
        glue::wake_members(&p.tids[..p.woke]);
    }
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
        eps[i].grouped = false;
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
        if let Some(p) = promote_locked(&mut eps, i, tid) {
            drop(eps);
            promote_finish(p, tid);
            return true;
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
#[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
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
        eps.epoch[i] = 0;
        LOOKUP[i].store(0, Ordering::Relaxed);
        HELD[i].store(false, Ordering::Relaxed);
        SENDERS[i].store(0, Ordering::Relaxed);
    }
    for w in NOTICE.iter().chain(SERVE_NOTICE.iter()) {
        w.store(0, Ordering::Relaxed);
    }
    #[cfg(test)]
    glue::group_reset();
    label::__reset_for_tests();
}

/// The in-service calls a group step completed since the last call, as `(slot, code, server)`.
#[cfg(test)]
#[doc(hidden)]
pub fn __drained_served_for_tests() -> std::vec::Vec<(usize, i32, u32)> {
    glue::drained_served()
}

/// Fast-forward slot `i`'s generation so a host test can hit the wrap.
#[doc(hidden)]
pub fn __endpoint_set_next_gen_for_tests(i: usize, next_gen: u32) {
    ENDPOINTS.lock_irqsave().next_gen[i] = next_gen;
}

/// Who a message's data passed through. Principal, scope and envelope are plain atomics, no lock on the send path.
/// `SYS_IPC_FAST_*` has no label word, so [`label::accepted`] and [`label::answering`] read it from the tasks. Only a one-shot declassify warrant lowers a label.
pub mod label {
    use azos_abi::ipc_msg::{principal_bit, send_label, LABEL_KNOWN};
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
    /// In a scope word: an IPC request or a call guard set this scope, and no socket request replaces it. Never part of a label.
    const SERVING: u32 = 1 << 31;
    /// A scope word's upper half: labels read off sockets by a task that does not keep its requests [`apart`]. No accept, reply or read takes them out.
    const KEPT_SHIFT: u32 = 16;
    const KEPT: u32 = LABEL_KNOWN << KEPT_SHIFT;
    /// In a scope word: a call guard set it, and no accept or reply has replaced it since.
    const GUARD: u32 = 1 << 30;
    /// In the scope word of the task [`set_apart`] named: its row keeps its requests apart. In the word, so the fast
    /// path reads it from the line it writes.
    const APART: u32 = 1 << 29;
    /// What no accept, reply or request takes out of a word.
    const STICKY: u32 = KEPT | APART;
    const _: () = assert!(LABEL_KNOWN < 1 << KEPT_SHIFT && STICKY & (SERVING | GUARD) == 0 && KEPT & APART == 0);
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

    /// The thread in slot `from` execs, and its process's leader in `to` runs the image: it sheds neither who the thread
    /// was besides the process nor what it had read. The leader's own scope was the old image's. The new image declared no
    /// [`apart`], so its socket reads add to its scope.
    #[cfg(any(test, feature = "personality-linux"))]
    pub fn carry(from: usize, to: usize) {
        if cfg!(feature = "exec-principal-lost-canary") {
            return;
        }
        if let (Some(a), Some(b)) = (PRINCIPAL.get(from), PRINCIPAL.get(to)) {
            b.fetch_or(a.load(Ordering::Acquire), Ordering::AcqRel);
        }
        if let (Some(a), Some(b)) = (SCOPE.get(from), SCOPE.get(to)) {
            b.store(a.load(Ordering::Acquire) & !APART, Ordering::Release);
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

    /// The labels of a scope word, kept or not.
    fn labels_in(word: u32) -> u32 {
        (word | (word >> KEPT_SHIFT)) & LABEL_KNOWN
    }

    /// Label of a message `tid` sends: `label`, its principal, and its scope.
    pub fn outgoing(tid: u32, label: u32) -> u32 {
        if !ENABLED {
            return 0;
        }
        send_label(label | slot(tid).map_or(0, |i| labels_in(SCOPE[i].load(Ordering::Acquire))), principal_of(tid))
    }

    /// The badge and outgoing label of a call resolved through this handle.
    pub fn call_metadata(tid: u32, h: azos_abi::cap::CapHandle, label: u32) -> Option<(u32, u32)> {
        crate::cap_store::with_table(tid, |t| {
            let badge = t.ext_of(h)?.badge;
            Some((badge, declassified(t, h, label)))
        })?
    }

    /// `label` sent through `h` of `t`, less what a declassify warrant on `h` lowers (spending it).
    #[inline]
    pub fn declassified(t: &crate::cap::CapTable, h: azos_abi::cap::CapHandle, label: u32) -> u32 {
        if label == 0 { 0 } else { t.take_declassify(h, label).map_or(label, |lowered| label & !lowered) }
    }

    /// `tid` accepted `label`. Its scope is that, and what it keeps of its sockets, until it replies ([`leave`]).
    pub fn enter(tid: u32, label: u32) {
        if let Some(i) = slot(tid) {
            enter_slot(i, label);
        }
    }

    /// `tid` replied: out of the request. Its scope is what it keeps of its sockets.
    pub fn leave(tid: u32) {
        if let Some(i) = slot(tid) {
            leave_slot(i);
        }
    }

    /// `tid` read an answer labelled `label`: data like a socket [`read`], held as one.
    pub fn absorb(tid: u32, label: u32) {
        read(tid, label);
    }

    /// `tid`'s row says it keeps its socket requests apart (`requests_apart`): one request's data never reaches the next.
    pub fn set_apart(tid: u32, on: bool) {
        if let Some(i) = slot(tid) {
            if on {
                SCOPE[i].fetch_or(APART, Ordering::AcqRel);
            } else {
                SCOPE[i].fetch_and(!APART, Ordering::AcqRel);
            }
        }
    }

    /// `tid`'s process keeps its requests apart: the row is the process's, and each thread has a scope of its own.
    pub fn apart(tid: u32) -> bool {
        slot(azos_sched::group::proc_tid(tid)).is_some_and(|i| SCOPE[i].load(Ordering::Acquire) & APART != 0)
    }

    /// `tid` took a request of its own off a socket (an unconnected datagram, a new connection). Its label adds to the
    /// scope. Only a task that keeps its requests [`apart`] starts again from that label, and only outside an IPC
    /// request or a call guard, whose scope a socket request never lowers.
    pub fn request(tid: u32, label: u32) {
        let Some(i) = slot(tid) else { return };
        if !apart(tid) {
            return read(tid, label);
        }
        let label = label & LABEL_KNOWN;
        let _ = SCOPE[i].fetch_update(Ordering::AcqRel, Ordering::Acquire, |s| {
            Some(if s & SERVING != 0 { s | label } else { (s & STICKY) | label })
        });
    }

    /// `tid` read bytes labelled `label` off a socket. They add to its scope, and stay in it past the next accept or
    /// reply unless `tid` keeps its requests [`apart`].
    pub fn read(tid: u32, label: u32) {
        let Some(i) = slot(tid) else { return };
        let label = label & LABEL_KNOWN;
        if label != 0 {
            SCOPE[i].fetch_or(if apart(tid) { label } else { label << KEPT_SHIFT }, Ordering::AcqRel);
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
            // One step: a ring's pass on another hart may add to the word, or read it.
            let _ = s.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |w| Some((w & STICKY) | label | SERVING));
        }
    }

    /// [`leave`] by slot, as [`enter_slot`].
    #[inline(always)]
    pub fn leave_slot(idx: usize) {
        if let Some(s) = SCOPE.get(idx) {
            s.fetch_and(STICKY, Ordering::AcqRel);
        }
    }

    /// [`absorb`] by slot, as [`enter_slot`]. The opt-in is read from the slot's own word: a thread other than the one
    /// the row named keeps the answer, the safe side of [`apart`].
    #[inline(always)]
    pub fn absorb_slot(idx: usize, label: u32) {
        let label = label & LABEL_KNOWN;
        if let (Some(s), true) = (SCOPE.get(idx), label != 0) {
            let _ = s.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |w| {
                Some(w | if w & APART != 0 { label } else { label << KEPT_SHIFT })
            });
        }
    }

    /// Holds `tid`'s scope at `label` for one call. The drop gives back the scope it held, plus what was read meanwhile;
    /// after an accept or a reply inside the call, only what `tid` keeps of its sockets comes back.
    pub struct Scope {
        slot: Option<usize>,
        prev: u32,
        set: u32,
    }

    pub fn scope(tid: u32, label: u32) -> Scope {
        let slot = slot(tid);
        let set = (label & LABEL_KNOWN) | SERVING | GUARD;
        let swap = |w: u32| Some(set | (w & APART));
        let prev = slot.map_or(0, |i| SCOPE[i].fetch_update(Ordering::AcqRel, Ordering::Acquire, swap).unwrap_or_else(|w| w));
        Scope { slot, prev, set: set | (prev & APART) }
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            if let Some(i) = self.slot {
                let (prev, set) = (self.prev, self.set);
                let _ = SCOPE[i].fetch_update(Ordering::AcqRel, Ordering::Relaxed, |w| {
                    Some(if w & GUARD != 0 { prev | (w & !set) } else { w | (prev & KEPT) })
                });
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

    /// A fork child keeps the parent's principal, how it serves requests and every label the parent holds: the bytes are
    /// in its copy of the memory, so no reply of the child's takes them out. It starts out of any request.
    #[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
    pub(super) fn inherit(parent: u32, child: u32) {
        let (Some(p), Some(c)) = (slot(parent), slot(child)) else { return };
        PRINCIPAL[c].store(PRINCIPAL[p].load(Ordering::Acquire), Ordering::Release);
        let opt = if apart(parent) { APART } else { 0 };
        SCOPE[c].store(opt | labels_in(SCOPE[p].load(Ordering::Acquire)) << KEPT_SHIFT, Ordering::Release);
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
#[path = "endpoint/tests.rs"]
mod tests;
