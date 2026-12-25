// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The errors PCI Express functions report (Kconfig `PCIE_ERRORS`). A root port that can interrupts when a function below it reports one; what is
//! below no such port is looked at every `PCIE_ERRORS_POLL_MS`. One task asks the function, says what it found and records what was not mended.
//! What becomes of the function is its driver's business.
//! Whose the errors are is the firmware's to say, where it has a say (`boot_hooks::FIRMWARE_ERRORS`): what it keeps, or takes before the kernel,
//! is not touched.

use azos_drv_base::kit_irq::MsiIrq;
use azos_drv_virtio::virtio::pci::msix_selftest::{messages_off, MsiRoute};
use azos_drvkit::Irq as _;
use azos_irq::lease::Lease;
use azos_pci::aer::{self, Answer, Report, Severity};
use azos_pci::{Bdf, ConfigSpace, FunctionInfo};
use azos_records::{kprintln, kwarn};
use azos_sync::SpinLock;

use super::pci::RunningConfig;

const FUNCTIONS: usize = azos_limits::PCI_MAX_FUNCTIONS;
/// Root ports that interrupt. What is below one more is looked at instead.
const PORTS: usize = 16;

#[derive(Clone, Copy)]
struct Watched {
    bdf: Bdf,
    at: u16,
    /// It is below an interrupting root port, or is one.
    told: bool,
}

#[derive(Clone, Copy)]
struct Port {
    bdf: Bdf,
    at: u16,
    buses: (u8, u8),
}

impl Port {
    fn above(&self, f: Bdf) -> bool {
        f == self.bdf || (self.buses.0..=self.buses.1).contains(&f.bus)
    }
}

#[derive(Clone, Copy)]
struct Tables {
    watched: [Option<Watched>; FUNCTIONS],
    ports: [Option<Port>; PORTS],
}

/// Written once, before the task looks at any.
static TABLES: SpinLock<Tables> = SpinLock::new(Tables { watched: [None; FUNCTIONS], ports: [None; PORTS] });

static BELL: MsiIrq = MsiIrq::new();

/// The handler of every port's vector: the task finds out which one spoke.
fn ring_bell(_token: u32) -> Option<bool> {
    BELL.notify();
    Some(true)
}

/// A function that reports errors, or a bridge.
#[derive(Clone, Copy)]
struct Seen {
    bdf: Bdf,
    at: Option<u16>,
    buses: Option<(u8, u8)>,
}

/// The functions found at boot, and the root ports among them that can say an error came.
struct Found {
    seen: [Option<Seen>; FUNCTIONS],
    roots: [Option<FunctionInfo>; PORTS],
}

static FOUND: SpinLock<Found> = SpinLock::new(Found { seen: [None; FUNCTIONS], roots: [None; PORTS] });

/// What the firmware answered, by the first bus of each root bridge.
pub(crate) type Answers = [Answer; 256];

/// How the kernel learns whose the errors are, on a machine whose firmware has a say.
pub(crate) struct Firmware {
    /// The Hardware Error Source Table. `None`: there is none. Empty: there is one, and it was not read.
    pub sources: fn() -> Option<alloc::vec::Vec<u8>>,
    /// Will the answers come once tasks run?
    pub asked: fn() -> bool,
    /// The answers. `false`: not yet.
    pub answers: fn(&mut Answers) -> bool,
}

/// Find every function that reports errors, once the drivers have settled: a driver resets its function, which clears what it is told here.
/// `route` is a function's own message route. With nobody to ask, the errors are taken here; else the task takes them when it has the answer.
pub(crate) fn watch<C: ConfigSpace, R: MsiRoute>(cfg: &mut C, funcs: &[Option<FunctionInfo>], route: impl Fn(&FunctionInfo) -> R) {
    if !azos_limits::PCIE_ERRORS {
        return;
    }
    let mut found = FOUND.lock();
    let (mut n, mut n_roots) = (0, 0);
    for f in funcs.iter().flatten() {
        let (at, buses) = (aer::find(cfg, f.bdf), azos_pci::bridge_buses(cfg, f));
        if let Some(slot) = found.seen.get_mut(n).filter(|_| at.is_some() || buses.is_some()) {
            *slot = Some(Seen { bdf: f.bdf, at, buses });
            n += 1;
        }
        if let Some(slot) = found.roots.get_mut(n_roots).filter(|_| aer::find_root(cfg, f.bdf).is_some()) {
            *slot = Some(*f);
            n_roots += 1;
        }
    }
    drop(found);
    if !asked() {
        take(cfg, route, &[Answer::None; 256]);
    }
}

fn asked() -> bool {
    crate::boot_hooks::FIRMWARE_ERRORS.is_some_and(|f| watching() && (f.asked)())
}

/// Take the errors that are the kernel's, by `answers` and by what the firmware's table says it takes first. The rest is left as it is.
fn take<C: ConfigSpace, R: MsiRoute>(cfg: &mut C, route: impl Fn(&FunctionInfo) -> R, answers: &Answers) {
    let sources = crate::boot_hooks::FIRMWARE_ERRORS.and_then(|f| (f.sources)());
    let (found, mut t) = (FOUND.lock(), TABLES.lock());
    let first = |cfg: &C, bdf| sources.as_ref().is_some_and(|s| azos_pci::hest::firmware_first(s, aer::source_kind(cfg, bdf), bdf));
    let bridges = || found.seen.iter().flatten().filter_map(|s| Some((s.bdf, s.buses?)));
    let answer = |bdf: Bdf| answers[usize::from(azos_pci::groups::root_bus(bdf.bus, bridges().map(|(b, buses)| (b.bus, buses))))];
    // Is `bdf`, or a root port above it, the firmware's?
    let kept = |cfg: &C, bdf: Bdf| {
        let mut above = bridges().map(|(bdf, buses)| Port { bdf, at: 0, buses }).filter(|p| p.above(bdf));
        first(cfg, bdf) || answer(bdf) == Answer::Kept
            || above.any(|p| !aer::is_ours(answer(bdf), first(cfg, p.bdf), aer::platform_hears(cfg, p.bdf)))
    };
    let mut n_ports = 0;
    for f in found.roots.iter().flatten() {
        let (Some(buses), Some(at)) = (azos_pci::bridge_buses(cfg, f), aer::find_root(cfg, f.bdf)) else { continue };
        if kept(cfg, f.bdf) {
            continue;
        }
        if answer(f.bdf) == Answer::Given {
            aer::quiet_platform(cfg, f.bdf);
        }
        if arm_port(cfg, f, at, &mut route(f)) {
            t.ports[n_ports] = Some(Port { bdf: f.bdf, at, buses });
            n_ports += 1;
        }
    }
    let (mut n, mut polled, mut left) = (0, 0, 0);
    for s in found.seen.iter().flatten() {
        if kept(cfg, s.bdf) {
            left += u32::from(s.at.is_some());
            continue;
        }
        let told = t.ports.iter().flatten().any(|p| p.above(s.bdf));
        if told && s.buses.is_some() {
            aer::pass_errors_up(cfg, s.bdf);
        }
        let Some(at) = s.at else { continue };
        aer::arm(cfg, s.bdf, at);
        t.watched[n] = Some(Watched { bdf: s.bdf, at, told });
        n += 1;
        polled += usize::from(!told);
    }
    drop((found, t));
    kprintln!("[PCI] {} function(s) report their errors: {} root port(s) interrupt on one, {} function(s) looked at every {} ms, {} left to the firmware",
        n, n_ports, polled, azos_limits::PCIE_ERRORS_POLL_MS, left);
}

/// Give root port `f` its message and have it interrupt. `false`, with its messages off: it has none to send, or nothing would deliver it.
fn arm_port<C: ConfigSpace, R: MsiRoute>(cfg: &mut C, f: &FunctionInfo, at: u16, route: &mut R) -> bool {
    let Some(msi) = f.msi else { return false };
    let mut lease = Lease::new(route, R::release_quiesced);
    if !lease.prepare(1) {
        return false;
    }
    let message = lease.target(0);
    let token = lease.isr_token(0);
    // The handler first: the port may send as soon as it is armed.
    let armed = super::line_handlers::serve_vector(token, ring_bell)
        && super::dma::port_message(f.bdf.requester_id(), message)
            .is_some_and(|(address, data)| azos_pci::program_msi(cfg, f.bdf, &msi, address, data))
        && azos_pci::msi_is_enabled(cfg, f.bdf, &msi)
        && aer::arm_root(cfg, f.bdf, at);
    if armed {
        lease.running();
    } else if messages_off(cfg, f) {
        super::line_handlers::unbind(super::line_handlers::vector_hwirq(token));
        lease.quiet();
    }
    armed
}

/// Is there a function to watch, and so a task to create?
pub(crate) fn watching() -> bool {
    FOUND.lock().seen.iter().flatten().any(|s| s.at.is_some())
}

/// A line about mended errors is for a link that keeps failing, not for each of them.
const MENDED_A_LINE: u32 = 100;
/// Looks at one port in a row. One that still has something to say then is asked again at the next turn.
const ROUNDS: usize = 8;

fn severe(bdf: Bdf, severity: Severity, uncorrectable: u32, corrected: u32) {
    kwarn!("[PCI] {}: {:?} error, uncorrectable status {:#x}", bdf, severity, uncorrectable);
    azos_decision::record_pcie_error(bdf.requester_id(), severity as u8, uncorrectable, corrected);
}

/// Ask `w` what it found.
fn ask(w: &Watched, mended: &mut u32) -> Option<Report> {
    let r = aer::take(&mut RunningConfig, w.bdf, w.at)?;
    if r.severity != Severity::Corrected {
        severe(w.bdf, r.severity, r.uncorrectable, r.corrected);
        return Some(r);
    }
    *mended = mended.wrapping_add(1);
    if *mended % MENDED_A_LINE == 1 {
        kwarn!("[PCI] {}: {} look(s) found errors the link mended, the last {:#x}", w.bdf, mended, r.corrected);
    }
    Some(r)
}

/// `false`: the port still had something to say.
fn hear(p: &Port, t: &Tables, mended: &mut [u32; FUNCTIONS]) -> bool {
    for _ in 0..ROUNDS {
        let Some(raised) = aer::take_root(&mut RunningConfig, p.bdf, p.at) else { return true };
        let mut said = false;
        for (w, mended) in t.watched.iter().flatten().zip(mended.iter_mut()) {
            let rid = w.bdf.requester_id() as u16;
            if p.above(w.bdf) && raised.asks(rid) {
                let found = ask(w, mended).is_some_and(|r| r.severity != Severity::Corrected);
                said |= found && raised.uncorrectable.is_some_and(|u| u.0 == rid);
            }
        }
        // A function whose link is gone answers nothing, and one without the registers has nothing to ask: the port's word is all there is.
        if let Some((rid, severity)) = raised.uncorrectable.filter(|_| !said) {
            severe(Bdf::new((rid >> 8) as u8, (rid >> 3) as u8, rid as u8), severity, 0, 0);
        }
    }
    false
}

fn sleep(us: u64) {
    let end = azos_time::now() + (azos_time::TIMER_FREQ * us / 1_000_000).max(1);
    while azos_time::now() < end {
        azos_sched::task_block(azos_sched::WaitReason::Timer(end));
    }
}

/// How often the answer is looked for.
const ANSWER_LOOK_MS: u64 = 100;

/// Wait for the firmware's answer. A service that never gives one leaves the machine as if nobody could be asked.
fn answers(f: &Firmware) -> Answers {
    let mut answers = [Answer::None; 256];
    for _ in 0..(azos_limits::PCIE_ERRORS_FIRMWARE_WAIT_MS as u64).div_ceil(ANSWER_LOOK_MS) {
        if (f.answers)(&mut answers) {
            return answers;
        }
        sleep(ANSWER_LOOK_MS * 1000);
    }
    kwarn!("[PCI] nobody said whose the errors are: a root port that raises system errors stays the firmware's");
    answers
}

pub(crate) fn task(_arg: usize) {
    if let Some(f) = crate::boot_hooks::FIRMWARE_ERRORS.as_ref().filter(|_| asked()) {
        let answers = answers(f);
        take(&mut RunningConfig, super::pci::boot_route, &answers);
    }
    let t = *TABLES.lock();
    let mut mended = [0u32; FUNCTIONS];
    let period_us = azos_limits::PCIE_ERRORS_POLL_MS as u64 * 1000;
    let polled = t.watched.iter().flatten().any(|w| !w.told);
    let mut rang = false;
    loop {
        // Every port, not only the one that rang: it costs a read each. Before the first wait too: a port that spoke before this task ran does
        // not speak again until it is asked.
        let left = t.ports.iter().flatten().fold(false, |left, p| !hear(p, &t, &mut mended) | left);
        for (w, mended) in t.watched.iter().flatten().zip(mended.iter_mut()).filter(|(w, _)| !w.told) {
            let _ = ask(w, mended);
        }
        if rang {
            // The first error is seen at once. A link that keeps failing gets one turn a period, not the CPU.
            sleep(period_us);
        }
        rang = BELL.wait(if polled || left { period_us } else { u64::MAX });
    }
}
