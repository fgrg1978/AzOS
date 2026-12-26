// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! TPM commands can take milliseconds, so the sealer runs outside the real-time band.
//! Without a hardware backend, the boot anchor records why seals are forward-only.

use azos_records::{kerr, kprintln};
use azos_seclog::ack::Page;
use azos_seclog::pass::{land, Config, Note, Pass};
use azos_seclog::{kind, Backend, Hash, Reason, CLASSES, FLAG_HARDWARE, FLAG_UNDELETABLE};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

mod start;

// The log tells what the kernel says of a device by these causes, and has no other way to know them.
const _: () = assert!(azos_seclog::CAUSE_STALE as u64 == azos_devhost::bus_stale::CAUSE_STALE);
#[cfg(feature = "effect-gate")]
const _: () = assert!(azos_seclog::CAUSE_DEADLINE as u64 == azos_actuation::safe_state::CAUSE_DEADLINE);

pub(crate) struct Hw {
    /// Counter value after the increment, or `None` when not taken.
    pub increment: fn() -> Option<u64>,
    /// Extend the anchor with a seal. False when not taken.
    pub extend: fn(&Hash) -> bool,
    /// The anchor now, or `None` when it cannot be read.
    pub read: fn() -> Option<Hash>,
}

azos_common::ro_hook! {
    static HW: &'static Hw;
}
azos_common::ro_hook! {
    static SINK: &'static Page;
}
/// Anchor, counter, and whether the anchor index is undeletable, as read at boot with [`HW`].
static BOOT: azos_sync::SpinLock<(Hash, u64, bool)> = azos_sync::SpinLock::new(([0; 32], 0, false));
static REASON: AtomicU8 =
    AtomicU8::new(if azos_limits::SEC_LOG_SEAL_FORWARD { Reason::Configured as u8 } else { Reason::NoTpm as u8 });

/// Records the sealer remembers, by sequence number: what a `sink-loss` can name.
const CLASS_LOG: usize = 2 * azos_limits::SEC_LOG_ENTRIES as usize;

/// Called once at boot with the anchor and counter just read from `hw`.
#[cfg(feature = "tpm")]
pub(crate) fn install_hw(hw: &'static Hw, anchor: Hash, counter: u64, undeletable: bool) {
    *BOOT.lock() = (anchor, counter, undeletable);
    REASON.store(Reason::Hardware as u8, Ordering::Relaxed);
    HW.set(hw);
}

/// The TPM was found and its indexes could not be used.
#[cfg(feature = "tpm")]
pub(crate) fn forward_because(r: Reason) {
    REASON.store(r as u8, Ordering::Relaxed);
}

/// Install the sink page (`MemObj klog.ack`). Boot, once, before the task.
pub(crate) fn install_sink(page: &'static Page) {
    SINK.set(page);
}

struct HexHash<'a>(&'a Hash);

impl core::fmt::Display for HexHash<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in self.0 {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}

fn publish(k: u16, payload: &[u8]) -> Option<u64> {
    let w = azos_records::writer(azos_records::SOURCE_SECURITY)?;
    let h = azos_records::Head {
        ts: azos_time::now(),
        clock: azos_records::CLOCK_TIMEBASE,
        kind: k,
        len: payload.len() as u16,
        cpu: 0,
        flags: 0,
    };
    w.try_publish(&h, |p| p.bytes(0, payload)).ok()
}

/// The deadline limits when a TPM command may start. The device has its own completion timeout.
struct KHw(&'static Hw, Option<u64>);

impl KHw {
    fn in_time(&self) -> bool {
        self.1.is_none_or(|end| azos_time::now() < end)
    }
}

impl azos_seclog::pass::Hw for KHw {
    fn increment(&mut self) -> Option<u64> {
        self.in_time().then(|| (self.0.increment)()).flatten()
    }
    fn extend(&mut self, data: &Hash) -> bool {
        self.in_time() && (self.0.extend)(data)
    }
    fn read(&mut self) -> Option<Hash> {
        self.in_time().then(|| (self.0.read)()).flatten()
    }
}

struct KHost;

impl azos_seclog::pass::Host for KHost {
    fn now(&self) -> u64 {
        azos_time::now()
    }
    fn awake_now(&self) -> u64 {
        azos_time::awake_now()
    }
    fn tally(&self) -> ([u32; CLASSES], [u32; CLASSES], [(u32, u32); azos_seclog::Held::SUBJECTS]) {
        azos_decision::security_tally()
    }
    fn publish(&mut self, k: u16, payload: &[u8]) -> Option<u64> {
        publish(k, payload)
    }
    fn sealed(&mut self, seal: &azos_seclog::Seal, hardware: bool) {
        kprintln!(
            "seclog: seal {} through {} counter {} nonce {:016x} head {} anchor {} {}",
            seal.count,
            seal.through,
            seal.counter,
            seal.nonce,
            HexHash(&seal.head),
            HexHash(&seal.anchor),
            if hardware { seal.backend.name() } else { "advisory" }
        );
    }
    fn note(&mut self, n: Note) {
        match n {
            Note::Refused => kerr!("[SECLOG] the TPM did not take a seal after every try: the seals of this boot are advisory from here"),
            Note::Retrying => kerr!("[SECLOG] the TPM did not take a seal: trying again after a wait"),
            Note::Diverged => kerr!("[SECLOG] the TPM's anchor is not the one this seal extended: something else extended the index"),
            Note::ClaimsLapped => kerr!("[SECLOG] logd's page lapped the sealer: a sink-loss claim was not read"),
            Note::UrgentBudget => {}
            Note::Unrecorded => kerr!("[SECLOG] the ring dropped a seal or a declaration on every try: the log lacks it"),
        }
    }
}

const CONFIG: Config = Config {
    hz: azos_time::TIMER_FREQ,
    seal_s: azos_limits::SEC_LOG_SEAL_S as u64,
    urgent_s: azos_limits::SEC_LOG_SEAL_URGENT_S as u64,
    waiting_s: azos_limits::SEC_LOG_SEAL_WAITING_S as u64,
    urgent_per_day: azos_limits::SEC_LOG_URGENT_PER_DAY as u32,
    declaration_per_day: azos_limits::SEC_LOG_DECLARATION_SEALS_PER_DAY as u32,
};

static STATE: azos_sync::kmutex::Mutex<Option<Pass<CLASS_LOG>>> = azos_sync::kmutex::Mutex::new(None);
static CRITICAL: AtomicBool = AtomicBool::new(false);

pub(crate) fn create_task() {
    if !azos_records::SECURITY {
        return;
    }
    azos_sched::task_create("seclog", seclog_task, 0, azos_limits::LOG_FLUSHER_PRIORITY as u32);
}

fn ring() -> Option<azos_records::record::Ring> {
    azos_records::reader(azos_records::SOURCE_SECURITY)
}

/// Caller holds the state lock. Returns the sequence number of the seal, if any.
fn run(st: &mut Pass<CLASS_LOG>, force: bool, deadline: Option<u64>) -> Option<u64> {
    let ring = ring()?;
    let mut hw = HW.get().map(|h| KHw(h, deadline));
    st.run(&ring, SINK.get(), hw.as_mut().map(|h| h as &mut dyn azos_seclog::pass::Hw), &mut KHost, &CONFIG, force)
}

fn seclog_task(_: usize) {
    if ring().is_none() {
        return;
    }
    let hw = HW.get();
    let (anchor, counter, undeletable) = *BOOT.lock();
    let (backend, anchor, counter) = match hw {
        Some(_) => (Backend::TpmNv, anchor, counter),
        None => (Backend::Forward, [0; 32], 0),
    };
    let reason = Reason::from_u8(REASON.load(Ordering::Relaxed)).unwrap_or(Reason::NoTpm);
    let mut flags = if hw.is_some() { FLAG_HARDWARE } else { 0 };
    if hw.is_some() && undeletable {
        flags |= FLAG_UNDELETABLE;
    }
    let (boot, sealer) = start::begin(backend, flags, reason, counter, anchor);
    let nonce = boot.nonce;
    land(&mut KHost, CLASS_LOG, kind::ANCHOR, &boot.encode());
    kprintln!(
        "[SECLOG] sealing to {}{} every {} s, boot {:016x}, anchor {}, counter {}",
        backend.name(),
        if hw.is_some() { "" } else { " (advisory: no hardware holds the seals, the console carries them)" },
        azos_limits::SEC_LOG_SEAL_S,
        nonce,
        HexHash(&anchor),
        counter
    );
    if hw.is_none() {
        kprintln!("[SECLOG] forward-only because: {}", reason.name());
    }
    *STATE.lock() = Some(Pass::new(sealer, flags & FLAG_UNDELETABLE, &KHost));
    loop {
        if let Some(st) = STATE.lock().as_mut() {
            run(st, false, None);
        }
        let end = azos_time::now() + azos_time::TIMER_FREQ;
        while azos_time::now() < end {
            azos_sched::task_block(azos_sched::WaitReason::Timer(end));
        }
    }
}

/// A thermal critical trip is powering off. The seal and the wait for logd are skipped.
#[cfg(any(feature = "energy", feature = "thermal"))]
pub(crate) fn critical() {
    CRITICAL.store(true, Ordering::Relaxed);
}

/// Called before filesystem shutdown, while `logd` can still persist the final seal.
/// Wait at most two poll periods and only within the remaining power-off budget.
pub(crate) fn seal_at_power_off() {
    if !azos_records::SECURITY || CRITICAL.load(Ordering::Relaxed) {
        return;
    }
    let ms = |n: u64| n * azos_time::TIMER_FREQ / 1000;
    let start = azos_time::now();
    let budget_end = start + ms(azos_limits::POWER_OFF_STEP_TIMEOUT_MS as u64);
    let mut g = loop {
        if let Some(g) = STATE.try_lock() {
            break g;
        }
        if azos_time::now() >= budget_end {
            kerr!("[SECLOG] the sealer was busy past the power-off step's budget: no last seal");
            return;
        }
        azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + ms(1)));
    };
    let Some(st) = g.as_mut() else { return };
    let seq = run(st, true, Some(budget_end));
    let alive = azos_time::awake_now().wrapping_sub(st.sink_alive_at()) <= ms(2 * azos_limits::LOGD_POLL_MS as u64);
    drop(g);
    let (Some(seq), Some(page)) = (seq, SINK.get()) else { return };
    if !alive {
        kerr!("[SECLOG] logd's heartbeat stopped: the last seal is on the console and the TPM only");
        return;
    }
    let end = budget_end.min(start + ms(2 * azos_limits::LOGD_POLL_MS as u64));
    while page.next.load(Ordering::Acquire) <= seq && azos_time::now() < end {
        let at = (azos_time::now() + ms(10)).min(end);
        azos_sched::task_block(azos_sched::WaitReason::Timer(at));
    }
    if page.next.load(Ordering::Acquire) <= seq {
        kerr!("[SECLOG] logd did not write the last seal before the power-off: the console line carries it");
    }
}
