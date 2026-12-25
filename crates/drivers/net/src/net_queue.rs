// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ready NICs, numbered by [`select`] (board Ethernet, PCI Intel, virtio-net, USB last). A driver may bring up several.
//! [`on_nic!`] compares and branches (`lto = false`). [`register_usb`] takes the first free number; later numbers do not move.

pub use azos_drv_api::net::{NetError, RxFilter};
use azos_drv_api::net::{NetQueue, TxDoorbell};
use azos_sync::SpinLock;

use crate::place::Place;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

const BACKEND_NONE: u8 = 0;
const BACKEND_VIRTIO: u8 = 2;
const BACKEND_DWMAC: u8 = 3;
const BACKEND_E1000E: u8 = 4;
const BACKEND_IGC: u8 = 5;
const BACKEND_USB: u8 = 6;

/// NICs the table holds (Kconfig `NET_MAX_NICS`), and the places each PCI driver has.
pub const MAX_NICS: usize = azos_limits::NET_MAX_NICS as usize;

const UNIT_SHIFT: u8 = 4;
const _: () = assert!(MAX_NICS >= 1 && MAX_NICS <= 1 << UNIT_SHIFT);
/// The canary has the poller run on its period for every NIC that is not on PCI or on the board (host row only).
const GLOBAL_POLL_CANARY: bool = cfg!(all(test, feature = "net-queue-global-poll-canary"));
/// The canary leaves every NIC of a driver but the first unnumbered (host row only).
const ONE_A_DRIVER_CANARY: bool = cfg!(all(test, feature = "net-queue-one-a-driver-canary"));

/// NIC `unit` of backend `kind`, as the table keeps it.
const fn id(kind: u8, unit: usize) -> u8 {
    kind | if ONE_A_DRIVER_CANARY { 0 } else { (unit as u8) << UNIT_SHIFT }
}

/// The kind and the unit of an [`id`].
#[inline]
const fn split(id: u8) -> (u8, usize) {
    (id & ((1 << UNIT_SHIFT) - 1), (id >> UNIT_SHIFT) as usize)
}

/// The [`id`] of each NIC, in the order [`select`] numbered them.
static NIC_BACKEND: [AtomicU8; MAX_NICS] = [const { AtomicU8::new(BACKEND_NONE) }; MAX_NICS];

/// Number the NICs of `ready`, in order, after those `table` has: a number never moves. How many found no room.
fn number(table: &[AtomicU8], ready: impl Iterator<Item = u8>) -> usize {
    let mut left_out = 0;
    for nic in ready {
        if table.iter().any(|t| t.load(Ordering::Acquire) == nic) {
            continue;
        }
        if !table.iter().any(|t| t.compare_exchange(BACKEND_NONE, nic, Ordering::AcqRel, Ordering::Acquire).is_ok()) {
            left_out += 1;
        }
    }
    left_out
}

static USB_NIC: SpinLock<Option<&'static dyn NetQueue>> = SpinLock::new(None);

/// Copy of the USB NIC so the call runs without the lock.
#[inline]
fn usb_nic() -> Option<&'static dyn NetQueue> {
    *USB_NIC.lock()
}

/// Register a ready USB NIC. Its number, or `None` if one is registered or the table is full.
pub fn register_usb(dev: &'static dyn NetQueue) -> Option<usize> {
    let mut slot = USB_NIC.lock();
    if slot.is_some() {
        return None;
    }
    *slot = Some(dev);
    let nic = NIC_BACKEND.iter().zip(&DOORBELL).position(|(b, db)| {
        if b.load(Ordering::Acquire) != BACKEND_NONE {
            return false;
        }
        // A previous function's open batches are not this one's.
        if !cfg!(feature = "net-queue-no-slot-reset") {
            db.reset();
        }
        b.compare_exchange(BACKEND_NONE, BACKEND_USB, Ordering::AcqRel, Ordering::Acquire).is_ok()
    });
    let Some(nic) = nic else {
        *slot = None;
        return None;
    };
    drop(slot);
    // The poller may be asleep with no period.
    kick_worker();
    Some(nic)
}

/// Drop the USB NIC; the number it had stops naming anything.
pub fn unregister_usb() -> Option<usize> {
    let mut slot = USB_NIC.lock();
    let mut had = None;
    for (nic, (b, db)) in NIC_BACKEND.iter().zip(DOORBELL.iter()).enumerate() {
        if b.compare_exchange(BACKEND_USB, BACKEND_NONE, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            had = Some(nic);
            if !cfg!(feature = "net-queue-no-slot-reset") {
                db.reset();
            }
        }
    }
    *slot = None;
    had
}

#[cfg(feature = "starfive")]
fn dwmac_ready() -> bool {
    crate::dwmac::board::DwmacNetQueue.is_ready()
}
#[cfg(not(feature = "starfive"))]
fn dwmac_ready() -> bool {
    false
}

fn e1000e_ready(unit: usize) -> bool {
    #[cfg(feature = "e1000e")]
    { crate::e1000e::NICS.get(unit).is_some_and(|n| n.is_ready()) }
    #[cfg(not(feature = "e1000e"))]
    { let _ = unit; false }
}

fn igc_ready(unit: usize) -> bool {
    #[cfg(feature = "igc")]
    { crate::igc::NICS.get(unit).is_some_and(|n| n.is_ready()) }
    #[cfg(not(feature = "igc"))]
    { let _ = unit; false }
}

/// The NICs brought up at boot, physical first (dwmac, e1000e, igc), then virtio-net.
fn boot_nics() -> impl Iterator<Item = u8> {
    let e1000e = (0..MAX_NICS).filter(|&u| e1000e_ready(u)).map(|u| id(BACKEND_E1000E, u));
    let igc = (0..MAX_NICS).filter(|&u| igc_ready(u)).map(|u| id(BACKEND_IGC, u));
    let virtio = azos_drv_virtio::virtio::net::VirtioNetQueue.is_ready();
    dwmac_ready().then_some(BACKEND_DWMAC).into_iter().chain(e1000e).chain(igc).chain(virtio.then_some(BACKEND_VIRTIO))
}

/// Number the NICs that are ready and have no number yet. NIC 0 is primary. Returns how many the table holds.
pub fn select() -> usize {
    let left_out = number(&NIC_BACKEND, boot_nics());
    if left_out != 0 {
        azos_records::kwarn!("[NET] {} NIC(s) left unused: NET_MAX_NICS ({}) reached", left_out, MAX_NICS);
    }
    count()
}

#[inline]
pub fn count() -> usize {
    NIC_BACKEND.iter().filter(|b| b.load(Ordering::Relaxed) != BACKEND_NONE).count()
}

#[inline]
pub fn is_ready() -> bool {
    count() != 0
}

/// The backend of NIC `nic`, and which of that driver's it is.
#[inline]
fn backend(nic: usize) -> (u8, usize) {
    split(NIC_BACKEND.get(nic).map_or(BACKEND_NONE, |b| b.load(Ordering::Relaxed)))
}

/// [`Place`] of the PCI virtio-net, which is one: its bits, 0 for none.
static VIRTIO_PLACE: AtomicU64 = AtomicU64::new(0);

pub fn note_virtio_place(at: Option<Place>) {
    VIRTIO_PLACE.store(at.map_or(0, Place::to_bits), Ordering::Release);
}

/// Where the NIC the table keeps as `(kind, unit)` sits. `None` off the PCI bus.
fn place_of((kind, unit): (u8, usize)) -> Option<Place> {
    let _ = unit;
    match kind {
        BACKEND_VIRTIO => Place::from_bits(VIRTIO_PLACE.load(Ordering::Acquire)),
        #[cfg(feature = "e1000e")]
        BACKEND_E1000E => crate::e1000e::NICS.get(unit)?.place(),
        #[cfg(feature = "igc")]
        BACKEND_IGC => crate::igc::NICS.get(unit)?.place(),
        _ => None,
    }
}

/// The number of the NIC at `at`.
pub fn by_place(at: Place) -> Option<usize> {
    find_place(&NIC_BACKEND, place_of, at)
}

fn find_place(table: &[AtomicU8], place_of: impl Fn((u8, usize)) -> Option<Place>, at: Place) -> Option<usize> {
    table.iter().position(|t| place_of(split(t.load(Ordering::Acquire))) == Some(at))
}

macro_rules! on_nic {
    ($nic:expr, $d:ident => $e:expr, else $none:expr) => {
        match backend($nic) {
            #[cfg(feature = "starfive")]
            (BACKEND_DWMAC, _) => { let $d = &crate::dwmac::board::DwmacNetQueue; $e }
            #[cfg(feature = "e1000e")]
            (BACKEND_E1000E, unit) => match crate::e1000e::NICS.get(unit) { Some($d) => $e, None => $none },
            #[cfg(feature = "igc")]
            (BACKEND_IGC, unit) => match crate::igc::NICS.get(unit) { Some($d) => $e, None => $none },
            (BACKEND_VIRTIO, _) => { let $d = &azos_drv_virtio::virtio::net::VirtioNetQueue; $e }
            (BACKEND_USB, _) => match usb_nic() { Some($d) => $e, None => $none },
            _ => $none,
        }
    };
}

/// Frames posted in a batch before the doorbell rings anyway (Kconfig `NET_TX_BATCH_MAX`).
const TX_BATCH_MAX: u16 = azos_limits::NET_TX_BATCH_MAX as u16;

static DOORBELL: [TxDoorbell; MAX_NICS] = [const { TxDoorbell::new() }; MAX_NICS];

#[inline]
pub fn submit(nic: usize, frame: &[u8]) -> Result<usize, NetError> {
    posted(nic, on_nic!(nic, d => d.post(frame), else Err(NetError::NotReady)))
}

/// [`submit`] a frame whose departure the NIC should stamp. The number [`tx_left_at`] takes after the doorbell; `None`: it will not be stamped.
pub fn submit_stamped(nic: usize, frame: &[u8]) -> Result<Option<u32>, NetError> {
    posted(nic, on_nic!(nic, d => d.post_stamped(frame), else Err(NetError::NotReady)))
}

/// Whether NIC `nic` stamps frames itself.
pub fn stamps(nic: usize) -> bool {
    on_nic!(nic, d => d.stamps(), else false)
}

/// When the frame `ticket` left, in monotonic ns. Waits a bounded time.
pub fn tx_left_at(nic: usize, ticket: u32) -> Option<u64> {
    on_nic!(nic, d => d.tx_left_at(ticket), else None)
}

/// While [`reap_rx_on`] lends a frame of `queue`: when it came, in monotonic ns, if the NIC stamped it.
#[inline]
pub fn rx_came_at(nic: usize, queue: usize) -> Option<u64> {
    on_nic!(nic, d => d.rx_came_at(queue), else None)
}

/// The most receive queues a NIC of this build has.
#[cfg(feature = "igc")]
pub const RX_QUEUES: usize = crate::igc::RX_QUEUES;
#[cfg(not(feature = "igc"))]
pub const RX_QUEUES: usize = 1;

/// Receive queues of NIC `nic` that can have a consumer of their own.
#[inline]
pub fn queues(nic: usize) -> usize {
    if RX_QUEUES == 1 {
        return 1;
    }
    on_nic!(nic, d => d.queues(), else 0)
}

/// The consumer of `queue` runs: every NIC that has it may send flows there. `key` is the secret of the hash; the first one stays.
pub fn join(queue: usize, key: &[u8; 40]) {
    for nic in 0..MAX_NICS {
        on_nic!(nic, d => d.join(queue, key), else ());
    }
}

/// The doorbell rule on what the driver answered.
#[inline]
fn posted<T>(nic: usize, r: Result<T, NetError>) -> Result<T, NetError> {
    if let Some(db) = DOORBELL.get(nic) {
        match r {
            Ok(_) if db.posted(TX_BATCH_MAX) => ring(nic),
            Err(NetError::QueueFull) if !cfg!(feature = "net-queue-no-full-ring") => {
                db.rang();
                ring(nic);
                stall(nic);
            }
            _ => {}
        }
    }
    r
}

/// NICs whose ring a send found full, one bit each, until the poller finds room ([`look_for_room`]).
static STALLED: AtomicU32 = AtomicU32::new(0);
/// The tick each of them stalled at.
static STALLED_AT: [AtomicU64; MAX_NICS] = [const { AtomicU64::new(0) }; MAX_NICS];
/// A stalled NIC has room again, and [`tx_room_again`] has not said so yet.
static ROOM_AGAIN: AtomicBool = AtomicBool::new(false);
/// A NIC that cannot tell when it has room is tried again after this long.
const TX_RETRY_US: u64 = 1_000;

/// The ring is announced in full, so it will drain: the poller is woken once to watch for the room.
#[cold]
fn stall(nic: usize) {
    if STALLED.load(Ordering::Relaxed) & (1 << nic) == 0 {
        STALLED_AT[nic].store(azos_time::now(), Ordering::Relaxed);
        STALLED.fetch_or(1 << nic, Ordering::AcqRel);
        kick_worker();
    }
}

#[cfg(test)]
pub(crate) fn forget_stall(nic: usize) {
    STALLED.fetch_and(!(1 << nic), Ordering::AcqRel);
}

#[cfg(test)]
pub(crate) fn tx_stalled() -> bool {
    STALLED.load(Ordering::Acquire) != 0
}

/// Once per stall that ended: whoever waits for room in a transmit ring may send again.
pub fn tx_room_again() -> bool {
    ROOM_AGAIN.load(Ordering::Relaxed) && ROOM_AGAIN.swap(false, Ordering::AcqRel)
}

/// End the stall of NIC `nic` when its ring has room. `Some` is the tick a NIC that cannot tell is tried again.
fn look_for_room(nic: usize) -> Option<u64> {
    if STALLED.load(Ordering::Relaxed) & (1 << nic) == 0 {
        return None;
    }
    let again = STALLED_AT[nic].load(Ordering::Relaxed) + TX_RETRY_US * azos_time::TIMER_FREQ / 1_000_000;
    // Before the look: a send refused after it must find no stall, so that it wakes the poller again.
    STALLED.fetch_and(!(1 << nic), Ordering::AcqRel);
    let retry = match on_nic!(nic, d => d.tx_room(), else Some(true)) {
        Some(false) => None,
        None if azos_time::now() < again => Some(again),
        _ => {
            ROOM_AGAIN.store(true, Ordering::Release);
            return None;
        }
    };
    STALLED.fetch_or(1 << nic, Ordering::AcqRel);
    retry
}

/// Set the multicast filter of NIC `nic`. `false` when there is none, or it lets every multicast frame up.
pub fn set_rx_filter(nic: usize, filter: RxFilter<'_>) -> bool {
    on_nic!(nic, d => d.set_rx_filter(filter), else false)
}

#[inline]
fn ring(nic: usize) {
    on_nic!(nic, d => d.ring(), else ())
}

/// Announce what NIC `nic` has posted: a frame that must not wait for its batch.
#[inline]
pub fn flush(nic: usize) {
    if let Some(db) = DOORBELL.get(nic) {
        db.rang();
    }
    ring(nic);
}

/// Nests. Do not hold it across a block or a yield.
#[inline]
pub fn batch_begin(nic: usize) {
    if let Some(db) = DOORBELL.get(nic) {
        db.begin();
    }
}

#[inline]
pub fn batch_end(nic: usize) {
    if let Some(db) = DOORBELL.get(nic) {
        db.end();
        if !cfg!(feature = "net-queue-no-end-ring") && !END_SILENT.load(Ordering::Relaxed) {
            ring(nic);
        }
    }
}

/// NICs [`batch_begin_all`] opened. Drop closes them, so a `?` cannot leave a batch open.
#[must_use = "the batch stays open until batch_end_all closes it"]
pub struct TxBatch(u32);

impl Drop for TxBatch {
    #[inline]
    fn drop(&mut self) {
        close_batches(core::mem::take(&mut self.0));
    }
}

#[inline]
fn close_batches(mask: u32) {
    if mask == 0 {
        return;
    }
    for nic in 0..MAX_NICS {
        if mask & (1 << nic) != 0 && (!cfg!(feature = "net-queue-gated-end") || backend(nic).0 != BACKEND_NONE) {
            batch_end(nic);
        }
    }
}

#[inline]
pub fn batch_begin_all() -> TxBatch {
    let mut opened = 0;
    for nic in 0..MAX_NICS {
        if backend(nic).0 != BACKEND_NONE {
            batch_begin(nic);
            opened |= 1 << nic;
        }
    }
    TxBatch(opened)
}

/// [`batch_end`] on the NICs `batch` opened, even if one was unplugged since.
#[inline]
pub fn batch_end_all(mut batch: TxBatch) {
    close_batches(core::mem::take(&mut batch.0));
}

#[cfg(test)]
pub(crate) fn batch_open(nic: usize) -> bool {
    DOORBELL.get(nic).is_some_and(|db| db.batching())
}

/// Up to `max` frames of NIC `nic`, lent where the driver can and copied otherwise.
/// 0 if there is no such NIC or the ring is empty. Outside a batch, re-posted buffers are announced before return.
#[inline]
pub fn reap_rx(nic: usize, max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
    reap_rx_on(nic, 0, max, f)
}

/// [`reap_rx`] of one receive queue. One consumer a queue.
#[inline]
pub fn reap_rx_on(nic: usize, queue: usize, max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
    let n = on_nic!(nic, d => d.reap_rx_on(queue, max, f), else 0);
    if DOORBELL.get(nic).is_some_and(|db| !db.batching()) {
        ring(nic);
    }
    n
}

/// MAC of NIC `nic`; all-zero if there is no such NIC.
#[inline]
pub fn mac(nic: usize) -> [u8; 6] {
    on_nic!(nic, d => d.mac(), else [0u8; 6])
}

/// Runtime canary `net-no-end-ring`: batch end announces nothing, so a lone frame waits for the bound or the next pass.
static END_SILENT: AtomicBool = AtomicBool::new(false);

/// Arm the `net-no-end-ring` canary. Inert unless `CANARY_RUNTIME`.
pub fn set_batch_end_silent(on: bool) {
    END_SILENT.store(on && azos_limits::CANARY_RUNTIME, Ordering::Relaxed);
}

/// canary `net-kick-per-frame`: every NIC rings per frame; batches and virtio-net `NO_NOTIFY` are ignored.
pub fn set_kick_every_frame(on: bool) {
    for db in DOORBELL.iter() {
        db.set_every_frame(on);
    }
    azos_drv_virtio::virtio::net::set_kick_every_frame(on);
}

/// Ticks between looks at a transmit ring that still holds frames (`recovery::TX_LOOK_US`).
pub fn tx_look_ticks() -> u64 {
    azos_drv_api::recovery::TX_LOOK_US * azos_time::TIMER_FREQ / 1_000_000
}

pub use azos_drv_api::net::{kick_worker, set_tx_kick};

/// Reap every NIC's transmit completions. `Some` is the next tick a ring that still holds frames must be looked at.
pub fn reap_tx() -> Option<u64> {
    let mut due: Option<u64> = None;
    for nic in 0..MAX_NICS {
        let looks = [on_nic!(nic, d => d.reap_tx(), else None), look_for_room(nic)];
        due = looks.into_iter().flatten().chain(due).min();
    }
    due
}

/// Arm the board Ethernet interrupt on source `line` before it is unmasked. `false` if it has none.
#[cfg(feature = "starfive")]
pub fn enable_irq(line: u32) -> bool {
    crate::dwmac::board::enable_irq(line)
}

/// Interrupt hook. `true` when `line` is a NIC's: acknowledged, receive gate open. Lock-free.
#[inline]
pub fn irq(line: u32) -> bool {
    #[cfg(feature = "starfive")]
    if crate::dwmac::board::irq(line) {
        return true;
    }
    azos_drv_virtio::virtio::net::mmio_irq(line)
}

/// The receive queue whose vector `token` is, on an e1000e or igc NIC (acknowledged, receive causes counted). Lock-free; `None` if neither driver is built in.
#[inline]
pub fn pci_msi_irq(token: u32) -> Option<usize> {
    #[cfg(feature = "e1000e")]
    if let Some(q) = crate::e1000e::msi_irq(token) {
        return Some(q);
    }
    #[cfg(feature = "igc")]
    if let Some(q) = crate::igc::msi_irq(token) {
        return Some(q);
    }
    let _ = token;
    None
}

/// Start the PCI NICs that brought no station address, each under the one `source` gives for where it sits.
/// Before [`select`]: a NIC still without one is not numbered.
pub fn name_pci_stations(source: &dyn Fn(&[u8]) -> Option<[u8; 6]>) {
    let _ = source;
    #[cfg(feature = "e1000e")]
    crate::e1000e::name_station(source);
    #[cfg(feature = "igc")]
    crate::igc::name_station(source);
}

/// The vectors of the e1000e and igc NICs that are unmasked, each passed to `each`: what [`pci_msi_irq`] answers for.
pub fn pci_msi_tokens(mut each: impl FnMut(u32)) {
    #[cfg(feature = "e1000e")]
    crate::e1000e::msi_tokens(&mut each);
    #[cfg(feature = "igc")]
    crate::igc::msi_tokens(&mut each);
    let _ = &mut each;
}

/// Whether an e1000e or igc NIC came up. Read after PCI bring-up binds them.
#[inline]
pub fn pci_nic_ready() -> bool {
    (0..MAX_NICS).any(|u| e1000e_ready(u) || igc_ready(u))
}

/// Whether NIC `nic` wakes the poller when a frame comes.
fn wakes_poller(nic: usize) -> bool {
    match backend(nic) {
        (BACKEND_VIRTIO, _) => azos_drv_virtio::virtio::net::irq_driven(),
        #[cfg(feature = "starfive")]
        (BACKEND_DWMAC, _) => crate::dwmac::board::irq_driven(),
        #[cfg(feature = "e1000e")]
        (BACKEND_E1000E, unit) => crate::e1000e::NICS.get(unit).is_some_and(|n| n.irq_driven()),
        #[cfg(feature = "igc")]
        (BACKEND_IGC, unit) => crate::igc::NICS.get(unit).is_some_and(|n| n.irq_driven()),
        (BACKEND_USB, _) if !GLOBAL_POLL_CANARY => usb_nic().is_some_and(|d| d.wakes_poller()),
        _ => false,
    }
}

/// A NIC is here whose frames nobody announces, so the poller runs on its period. It asks at every pass: NICs come and go.
pub fn polled() -> bool {
    (0..MAX_NICS).any(|nic| backend(nic).0 != BACKEND_NONE && !wakes_poller(nic))
}

/// Receive interrupts taken so far, whichever NIC took them.
pub fn rx_irq_count() -> u32 {
    #[cfg(feature = "e1000e")]
    let intel = crate::e1000e::rx_irq_count();
    #[cfg(not(feature = "e1000e"))]
    let intel = 0;
    #[cfg(feature = "igc")]
    let igc = crate::igc::rx_irq_count();
    #[cfg(not(feature = "igc"))]
    let igc = 0;
    azos_drv_virtio::virtio::net::rx_irq_count().wrapping_add(intel).wrapping_add(igc)
}

/// Interrupt after `frames` received frames on the NICs that count them (the virtio one), 1 for every frame. `false`: none does, and the
/// caller keeps every frame's interrupt. See `virtio::net::moderate_rx` for what the caller owes.
pub fn moderate_rx(frames: u16) -> bool {
    virtio_nic().is_some() && azos_drv_virtio::virtio::net::moderate_rx(frames)
}

/// Whether a NIC's receive interrupt is an MSI (rather than a wired line).
pub fn msi_armed() -> bool {
    #[cfg(feature = "e1000e")]
    if crate::e1000e::irq_driven() {
        return true;
    }
    #[cfg(feature = "igc")]
    if crate::igc::irq_driven() {
        return true;
    }
    azos_drv_virtio::virtio::net::msi_armed()
}

pub fn virtio_nic() -> Option<usize> {
    (0..MAX_NICS).find(|&nic| backend(nic).0 == BACKEND_VIRTIO)
}

pub fn virtio_queue_stats() -> Option<azos_drv_virtio::virtio::net::NetQueueStats> {
    virtio_nic().map(|_| azos_drv_virtio::virtio::net::queue_stats())
}

#[cfg(test)]
mod tests {
    use super::*;

    const E1000E_1: u8 = id(BACKEND_E1000E, 1);

    fn table<const N: usize>() -> [AtomicU8; N] {
        [const { AtomicU8::new(BACKEND_NONE) }; N]
    }

    fn numbers(table: &[AtomicU8]) -> impl Iterator<Item = u8> + '_ {
        table.iter().map(|t| t.load(Ordering::Relaxed)).take_while(|&n| n != BACKEND_NONE)
    }

    /// Canary `net-queue-one-a-driver-canary`: the second one is never numbered.
    #[test]
    fn two_e1000e_get_two_numbers() {
        let t = table::<4>();
        assert_eq!(number(&t, [id(BACKEND_E1000E, 0), id(BACKEND_E1000E, 1), BACKEND_VIRTIO].into_iter()), 0);
        assert!(numbers(&t).eq([0x04, 0x14, BACKEND_VIRTIO]));
    }

    #[test]
    fn full_table_counts_the_rest() {
        let t = table::<2>();
        assert_eq!(number(&t, [BACKEND_DWMAC, BACKEND_E1000E, E1000E_1, BACKEND_VIRTIO].into_iter()), 2);
        assert!(numbers(&t).eq([BACKEND_DWMAC, BACKEND_E1000E]));
    }

    /// `select` runs again after a NIC failed and another came: what has a number keeps it.
    #[test]
    fn numbering_again_moves_no_nic() {
        let t = table::<4>();
        assert_eq!(number(&t, [BACKEND_IGC, BACKEND_VIRTIO].into_iter()), 0);
        assert_eq!(number(&t, [BACKEND_E1000E, BACKEND_VIRTIO].into_iter()), 0);
        assert!(numbers(&t).eq([BACKEND_IGC, BACKEND_VIRTIO, BACKEND_E1000E]));
    }

    /// The first igc of two did not come up: the other has its number now, and its place still names it.
    #[test]
    fn a_place_outlives_the_order() {
        let places = [Place::new(&[(2, 0)]), Place::new(&[(3, 0)])];
        let (both, one) = (table::<4>(), table::<4>());
        number(&both, [id(BACKEND_IGC, 0), id(BACKEND_IGC, 1)].into_iter());
        number(&one, [id(BACKEND_IGC, 0)].into_iter());
        let second = places[1].unwrap();
        assert_eq!(find_place(&both, |(_, unit)| places[unit], second), Some(1));
        // Alone, it is the driver's first.
        let shifted = |(kind, unit): (u8, usize)| (kind == BACKEND_IGC && unit == 0).then_some(second);
        assert_eq!(find_place(&one, shifted, second), Some(0));
        assert_eq!(find_place(&one, shifted, places[0].unwrap()), None, "a NIC that is not there is not another one");
    }

    #[test]
    fn an_unnumbered_nic_is_refused_not_a_panic() {
        assert_eq!(submit(MAX_NICS, &[0u8; 60]), Err(NetError::NotReady));
        assert_eq!(reap_rx(MAX_NICS + 7, 4, &mut |_| {}), 0);
        assert_eq!(mac(MAX_NICS), [0u8; 6]);
    }
}
