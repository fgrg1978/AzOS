// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! System suspend: the order, and what undoes what.
//!
//! The machine goes to RAM in one sequence, and comes back by its reverse:
//!
//! ```text
//!   gates      the build allows it; the platform can sleep and come back; no
//!              task holds a system power assertion; no row to freeze holds a
//!              live effect; no vCPU of a guest runs; one CPU is online (the
//!              firmware sleep only); the caller holds a wake source
//!   record     Rule::Suspend, Admit, state ENTER
//!   freeze     user tasks stop at their next return to user mode; the tasks
//!              that serve a device, and who they call, run on
//!   storage    the mounted volumes are made durable and every storage writer
//!              (file write-back, swap) is held, while every driver still runs
//!   notify     ring-3 drivers take their devices down, then stop like the
//!              rest; what a gate counts is read again
//!   quiesce    devices go down through runtime PM (DevicePower::suspend)
//!   save       the CPU and interrupt state the sleep will not keep; a wake
//!              source that fired by now undoes the steps (WAKE_PENDING)
//!   enter      the sleep; it returns on a refusal or a wake. A partial wake
//!              (state WAKE_PARTIAL) thaws one wake set; once it is idle the
//!              machine goes down again (state REDARK) until a full wake
//!   restore    reverse of save
//!   unquiesce  reverse of quiesce
//!   thaw       reverse of freeze
//!   unnotify   reverse of notify
//!   storage    the writers let go
//!   boot clock the suspended time is added to the boot offset (CLOCK_BOOTTIME)
//!   record     Rule::Suspend, Admit, state RESUME
//! ```
//!
//! A step that fails undoes the steps before it, newest first, and the suspend
//! is refused with a `Rule::Suspend` Refuse record: the machine is as it was.
//! A refusal at a gate does nothing at all.
//!
//! The order belongs to this file. The kernel (`kernel/src/boot/energy.rs`)
//! implements [`Platform`] with firmware, the scheduler, and the capability
//! store; the host suite (`tests/host/power-tests/src/suspend.rs`) implements
//! it as a script and checks that order. No allocation, no clock of its own,
//! nothing that needs a target.

/// Why a suspend was refused. The value is the `reason` in
/// `Out::new(REFUSED, reason)` and the low byte of the record's third number.
/// That numbering belongs to the record format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    /// Not in this build (`SYSTEM_SUSPEND`). Robot, industrial, and automotive
    /// images leave it off; their safety loop has to keep running.
    Disabled = 1,
    /// Firmware has no suspend call (PSCI `SYSTEM_SUSPEND`, SBI `SUSP`).
    /// The firmware probe said so.
    NoFirmware = 2,
    /// No resume entry for the firmware. A suspend that drops CPU context
    /// has nowhere to return.
    NoResumeEntry = 3,
    /// x86_64 S3 needs `\_S3` in the DSDT. Only an AML interpreter can read
    /// that object, and this kernel has none.
    NoAcpiS3 = 4,
    /// Some CPU besides the caller is online. Both firmware calls need the
    /// others off. Offlining is the caller's job (`CPU_HOTPLUG`, `cpu_online`,
    /// `Rule::CpuHotplug`); this gate refuses while any remain.
    CpusOnline = 5,
    /// No wake source on the caller, so nothing could end the sleep.
    NoWakeSource = 6,
    /// User tasks could not be frozen.
    FreezeFailed = 7,
    /// A device stayed up: a wakelock is held, or its callback failed.
    DeviceBusy = 8,
    /// CPU or interrupt state could not be saved.
    SaveFailed = 9,
    /// Firmware returned an error and never entered suspend.
    EnterFailed = 10,
    /// The scheduler cannot keep user tasks off the CPU yet. No dispatch path
    /// honours a freeze, and the dispatcher the kernel runs never reads the
    /// stop class's per-CPU slot.
    NoFreezer = 11,
    /// A suspend is already running.
    InProgress = 12,
    /// A task holds a system power assertion (`powerassert`,
    /// `azos_energy::assertion`) so the machine stays awake while it works.
    /// Blockers are the live assertions.
    Asserted = 13,
    /// A row that would stay frozen still holds a live effect: a non-Safe
    /// effect in flight, or an effect lease it must renew. Blockers are
    /// those rows.
    EffectLive = 14,
    /// A wake source fired before the suspend and its line is not acknowledged (one blocker, the line in
    /// `detail`), or fired on the way down. Steps already taken are undone
    /// and the machine stays up.
    WakePending = 15,
    /// A ring-3 driver's device stayed up, or its driver did not answer.
    DriverBusy = 16,
    /// A vCPU of a guest runs, a held one too: its thread is the kernel's, which no freeze stops.
    /// Blockers are those vCPUs. 17 is the endpoint's own (`SUSPEND_REFUSED_PROVENANCE`).
    GuestRuns = 18,
}

impl Reason {
    /// Number shared by the interface answer and the record.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Reason for a code: the low byte of the record's third number.
    pub const fn of(code: u8) -> Option<Reason> {
        Some(match code {
            1 => Reason::Disabled,
            2 => Reason::NoFirmware,
            3 => Reason::NoResumeEntry,
            4 => Reason::NoAcpiS3,
            5 => Reason::CpusOnline,
            6 => Reason::NoWakeSource,
            7 => Reason::FreezeFailed,
            8 => Reason::DeviceBusy,
            9 => Reason::SaveFailed,
            10 => Reason::EnterFailed,
            11 => Reason::NoFreezer,
            12 => Reason::InProgress,
            13 => Reason::Asserted,
            14 => Reason::EffectLive,
            15 => Reason::WakePending,
            16 => Reason::DriverBusy,
            18 => Reason::GuestRuns,
            _ => return None,
        })
    }

    /// Label for the console line.
    pub const fn name(self) -> &'static str {
        match self {
            Reason::Disabled => "not built in",
            Reason::NoFirmware => "firmware has no system suspend",
            Reason::NoResumeEntry => "no resume entry",
            Reason::NoAcpiS3 => "ACPI S3 needs AML",
            Reason::CpusOnline => "other CPUs online",
            Reason::NoWakeSource => "no wake source",
            Reason::FreezeFailed => "freeze failed",
            Reason::DeviceBusy => "device busy",
            Reason::SaveFailed => "save failed",
            Reason::EnterFailed => "firmware refused",
            Reason::NoFreezer => "no task freezer",
            Reason::InProgress => "another suspend is running",
            Reason::Asserted => "a task holds a power assertion",
            Reason::EffectLive => "a row to freeze holds a live effect",
            Reason::DriverBusy => "a ring-3 driver's device stayed up",
            Reason::WakePending => "a wake source fired",
            Reason::GuestRuns => "a virtual machine runs",
        }
    }
}

/// A suspend that did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: Reason,
    /// How many things blocked it. Online CPUs, devices that stayed up, or 1
    /// for a missing wake source or capability.
    pub blockers: u32,
    /// Firmware status when the reason is [`Reason::EnterFailed`]. Otherwise 0.
    pub detail: i32,
}

impl Refusal {
    const fn of(reason: Reason) -> Refusal {
        Refusal { reason, blockers: 0, detail: 0 }
    }
}

/// Clocks read on the way into sleep and on the way out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clocks {
    /// Monotonic nanoseconds, from the kernel's timer counter.
    pub mono_ns: u64,
    /// Nanoseconds from a clock that runs through suspend (an RTC, or an
    /// always-on counter). Origin is arbitrary. `None` if the platform has none.
    pub persistent_ns: Option<u64>,
    /// How far that clock moves at once: a real-time clock counts seconds. 0 for one as fine as the monotonic clock.
    pub persistent_step_ns: u64,
}

/// Slept time the monotonic clock missed: persistent advance minus monotonic
/// advance. If that counter ran through the sleep, both moved together, this
/// is 0, and `CLOCK_BOOTTIME` already matches `CLOCK_MONOTONIC`: a difference
/// below the persistent clock's step is its rounding. Without a persistent
/// reading on both sides the length is unknown, and is not invented.
pub fn slept_ns(before: Clocks, after: Clocks) -> u64 {
    let (Some(b), Some(a)) = (before.persistent_ns, after.persistent_ns) else { return 0 };
    let missed = a.saturating_sub(b).saturating_sub(after.mono_ns.saturating_sub(before.mono_ns));
    if missed < after.persistent_step_ns { 0 } else { missed }
}

/// What the resume record says: the time the monotonic clock missed, or, when it missed none, the time it counted.
fn asleep_ns(missed: u64, before: Clocks, after: Clocks) -> u64 {
    if missed != 0 { missed } else { after.mono_ns.saturating_sub(before.mono_ns) }
}

/// Admit or refuse. The rest of a `Rule::Suspend` record is `state`,
/// `blockers`, and `reason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Admit,
    Refuse,
}

/// Entered suspend, or refused while attempting it.
pub const STATE_ENTER: u64 = 1;
/// Machine is back. Milliseconds spent asleep sit above the low byte.
pub const STATE_RESUME: u64 = 2;

/// One wake set thawed and the other rows stayed frozen. A later call into a
/// frozen row can widen that set. The root row's topology index sits above
/// the low byte.
pub const STATE_WAKE_PARTIAL: u64 = 3;
/// The woken set went idle and the machine slept again, with no full resume.
/// Milliseconds spent awake sit above the low byte.
pub const STATE_REDARK: u64 = 4;

/// Full resume, or a single thawed wake set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wake {
    /// Every row thaws, and the sequence comes back up.
    Full,
    /// Only the wake set of the row at topology index `root` thawed.
    Partial { root: u32 },
}

/// The woken set froze again, or a full wake arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dark {
    /// A full wake was asked for, or a source that thaws every row fired.
    Full,
    /// Woken set went idle with no assertion or wakelock, `up_ms` after the
    /// wake, and is frozen again.
    Idle { up_ms: u64 },
}

/// One `Rule::Suspend` record. The recorder fills in the subject (the caller's
/// domain) and the stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub verdict: Verdict,
    /// Low byte is [`STATE_ENTER`], [`STATE_RESUME`], [`STATE_WAKE_PARTIAL`], or
    /// [`STATE_REDARK`]. Above it: slept milliseconds, the wake root, or how
    /// long a partial wake stayed up.
    pub state: u64,
    /// [`Refusal::blockers`]. On the resume record, devices that stayed down.
    pub blockers: u64,
    /// [`Reason::code`] `| detail << 8`; 0 on an Admit.
    pub reason: u64,
}

/// Steps the kernel supplies. This file picks the order and the undo.
/// `&self` only: the kernel platform keeps its state in statics, the host
/// script in cells.
pub trait Platform {
    /// This build includes system suspend (`SYSTEM_SUSPEND`).
    fn enabled(&self) -> bool;

    /// Firmware call and kernel resume entry are both present, or why not.
    fn support(&self) -> Result<(), Reason>;

    /// System power assertions held right now (`azos_energy::assertion`).
    /// Each one is a task asking to keep the machine awake.
    fn assertions(&self) -> u32;

    /// No CPU goes offline or comes online until [`release_cpus`](Platform::release_cpus). `false` while one is changing.
    fn hold_cpus(&self) -> bool;

    /// Reverse of [`hold_cpus`](Platform::hold_cpus).
    fn release_cpus(&self);

    /// CPUs online, including the caller. Asked with the CPUs held.
    fn online_cpus(&self) -> u32;

    /// The sleep needs every other CPU off (the firmware's does). In suspend to idle each CPU goes idle by itself.
    fn one_cpu(&self) -> bool;

    /// Wake sources that can end the sleep: interrupt capabilities `caller`
    /// holds. Topology sources (`thaws`, `wakes`) only thaw their own sets.
    fn wake_sources(&self, caller: u32) -> u32;

    /// A wake line of `caller` that fired and is not acknowledged: masked, so it cannot end the sleep. Asked after
    /// [`wake_sources`](Platform::wake_sources), from which on an interrupt is seen by [`wake_pending`](Platform::wake_pending).
    fn masked_wake_line(&self, caller: u32) -> Option<u32>;

    /// Rows a freeze would stop while a live effect is still held: a non-Safe
    /// effect in flight, or an effect lease to renew.
    fn live_effects(&self) -> u32;

    /// vCPUs of guests that have a thread now.
    fn running_vcpus(&self) -> u32;

    /// A wake source fired since the freeze.
    fn wake_pending(&self) -> bool;

    /// The storage step, while every driver still runs: the mounted volumes made durable, then every writer of
    /// storage held (file write-back, swap). One that did not stop in time is said; its writes wait for the resume.
    fn hold_storage(&self);

    /// Reverse of [`hold_storage`](Platform::hold_storage), once the drivers run again.
    fn release_storage(&self);

    /// Ask every ring-3 driver to take its device down (`DevicePower::suspend`), while it can run.
    /// All or nothing, as [`quiesce`](Platform::quiesce).
    fn notify(&self) -> Result<(), u32>;

    /// Reverse of [`notify`](Platform::notify), once the drivers run again. Returns how many devices stayed down.
    fn unnotify(&self) -> u32;

    /// User tasks stop at their next return to user mode. The ring-3 drivers [`notify`](Platform::notify) asks, and whoever
    /// they call, run on; so do the caller, in its call, and kernel tasks. It waits until none of the others runs on any CPU:
    /// what one of them still wrote would miss the storage step. `Err` leaves none frozen.
    fn freeze(&self) -> Result<(), ()>;

    /// The drivers stop as well.
    fn freeze_drivers(&self);

    /// Reverse of [`freeze`](Platform::freeze) and [`freeze_drivers`](Platform::freeze_drivers).
    fn thaw(&self);

    /// Take every device down through runtime PM (`DevicePower::suspend`).
    /// All or nothing: `Err(n)` means `n` devices refused, and any that had
    /// gone down are already back up.
    fn quiesce(&self) -> Result<(), u32>;

    /// Bring devices back up. Returns how many stayed down.
    fn unquiesce(&self) -> u32;

    /// Save state the firmware drops, and mask what must not interrupt the sleep.
    fn save(&self) -> Result<(), ()>;

    /// Reverse of [`save`](Platform::save).
    fn restore(&self);

    /// The firmware call, or the deepest idle state. `Ok` carries how it woke.
    /// `Err(code)` means the firmware refused; nothing slept.
    fn enter(&self) -> Result<Wake, i32>;

    /// After a partial wake, wait until that set goes idle (then freeze it
    /// again) or a full wake is asked for.
    fn stay_dark(&self) -> Dark;

    /// Monotonic and persistent clocks right now.
    fn clocks(&self) -> Clocks;

    /// Add `ns` the monotonic clock missed to the boot offset (`CLOCK_BOOTTIME`).
    fn add_boot_ns(&self, ns: u64);

    /// Record a `Rule::Suspend` decision about `subject`, the caller's domain.
    fn record(&self, subject: u32, r: Record);
}

/// Slept and resumed, or refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The machine slept and is back. `slept_ns` was added to the boot offset.
    /// `unresumed` devices stayed down.
    Resumed { slept_ns: u64, unresumed: u32 },
    Refused(Refusal),
}

impl Outcome {
    /// Answer from `Power::suspend`: 0 after a resume, otherwise the reason.
    pub const fn code(&self) -> u32 {
        match self {
            Outcome::Resumed { .. } => 0,
            Outcome::Refused(r) => r.reason.code(),
        }
    }
}

fn refuse<P: Platform + ?Sized>(p: &P, subject: u32, r: Refusal) -> Outcome {
    p.record(subject, Record {
        verdict: Verdict::Refuse,
        state: STATE_ENTER,
        blockers: r.blockers as u64,
        reason: r.reason.code() as u64 | (r.detail as u32 as u64) << 8,
    });
    Outcome::Refused(r)
}

/// Sleep until a full wake. A partial wake is recorded; once its set is idle
/// the machine sleeps again. A live effect on a row that would stay frozen, or
/// a guest the set started, turns that wake into a full resume.
fn sleep<P: Platform + ?Sized>(p: &P, subject: u32) -> Result<(), i32> {
    loop {
        let root = match p.enter()? {
            Wake::Full => return Ok(()),
            Wake::Partial { root } => root,
        };
        p.record(subject, Record { verdict: Verdict::Admit, state: STATE_WAKE_PARTIAL | (root as u64) << 8, blockers: 0, reason: 0 });
        let up_ms = match p.stay_dark() {
            Dark::Full => return Ok(()),
            Dark::Idle { up_ms } => up_ms,
        };
        if let Some(r) = effect_live(p).or_else(|| guest_runs(p)) {
            p.record(subject, Record {
                verdict: Verdict::Refuse,
                state: STATE_REDARK,
                blockers: r.blockers as u64,
                reason: r.reason.code() as u64,
            });
            return Ok(());
        }
        p.record(subject, Record { verdict: Verdict::Admit, state: STATE_REDARK | up_ms << 8, blockers: 0, reason: 0 });
    }
}

fn asserted<P: Platform + ?Sized>(p: &P) -> Option<Refusal> {
    let held = p.assertions();
    (held > 0).then_some(Refusal { reason: Reason::Asserted, blockers: held, detail: 0 })
}

fn effect_live<P: Platform + ?Sized>(p: &P) -> Option<Refusal> {
    let effects = p.live_effects();
    let skipped = cfg!(feature = "suspend-effect-gate-canary");
    (effects > 0 && !skipped).then_some(Refusal { reason: Reason::EffectLive, blockers: effects, detail: 0 })
}

fn guest_runs<P: Platform + ?Sized>(p: &P) -> Option<Refusal> {
    let vcpus = p.running_vcpus();
    (vcpus > 0).then_some(Refusal { reason: Reason::GuestRuns, blockers: vcpus, detail: 0 })
}

/// The tasks back, their devices, then the storage writers. How many devices stayed down.
fn thaw<P: Platform + ?Sized>(p: &P) -> u32 {
    p.thaw();
    let down = p.unnotify();
    p.release_storage();
    down
}

/// Suspend for `caller`. Returns when the machine is back, or why it stayed
/// up. Records are about `subject`, the caller's domain.
pub fn run<P: Platform + ?Sized>(p: &P, caller: u32, subject: u32) -> Outcome {
    // Gate checks only. A refusal here leaves the machine as it was.
    if !p.enabled() {
        return refuse(p, subject, Refusal::of(Reason::Disabled));
    }
    if let Err(reason) = p.support() {
        return refuse(p, subject, Refusal::of(reason));
    }
    if let Some(r) = asserted(p) {
        return refuse(p, subject, r);
    }
    if !p.hold_cpus() {
        return refuse(p, subject, Refusal { reason: Reason::CpusOnline, blockers: 1, detail: 0 });
    }
    let out = run_held(p, caller, subject);
    p.release_cpus();
    out
}

/// The rest of [`run`], with the CPUs held: the count taken here is the one the machine sleeps with.
fn run_held<P: Platform + ?Sized>(p: &P, caller: u32, subject: u32) -> Outcome {
    let others = if p.one_cpu() { p.online_cpus().saturating_sub(1) } else { 0 };
    if others > 0 {
        return refuse(p, subject, Refusal { reason: Reason::CpusOnline, blockers: others, detail: 0 });
    }
    if let Some(r) = effect_live(p).or_else(|| guest_runs(p)) {
        return refuse(p, subject, r);
    }
    if p.wake_sources(caller) == 0 {
        return refuse(p, subject, Refusal { reason: Reason::NoWakeSource, blockers: 1, detail: 0 });
    }
    if let Some(line) = p.masked_wake_line(caller) {
        return refuse(p, subject, Refusal { reason: Reason::WakePending, blockers: 1, detail: line as i32 });
    }

    p.record(subject, Record { verdict: Verdict::Admit, state: STATE_ENTER, blockers: 0, reason: 0 });
    // Before the sync: what a program writes after it would live only in RAM through the sleep.
    if p.freeze().is_err() {
        return refuse(p, subject, Refusal::of(Reason::FreezeFailed));
    }
    if !cfg!(feature = "suspend-storage-late-canary") {
        p.hold_storage();
    }
    if !cfg!(feature = "suspend-skips-notice-canary") {
        if let Err(up) = p.notify() {
            p.thaw();
            p.release_storage();
            return refuse(p, subject, Refusal { reason: Reason::DriverBusy, blockers: up, detail: 0 });
        }
    }
    if cfg!(feature = "suspend-storage-late-canary") {
        p.hold_storage();
    }
    p.freeze_drivers();
    // Programs ran until the freeze, and the drivers until now.
    if let Some(r) = asserted(p).or_else(|| effect_live(p)).or_else(|| guest_runs(p)) {
        thaw(p);
        return refuse(p, subject, r);
    }
    if let Err(busy) = p.quiesce() {
        thaw(p);
        return refuse(p, subject, Refusal { reason: Reason::DeviceBusy, blockers: busy, detail: 0 });
    }
    if p.save().is_err() {
        p.unquiesce();
        thaw(p);
        return refuse(p, subject, Refusal::of(Reason::SaveFailed));
    }

    if p.wake_pending() {
        p.restore();
        p.unquiesce();
        thaw(p);
        return refuse(p, subject, Refusal { reason: Reason::WakePending, blockers: 0, detail: 0 });
    }

    let before = p.clocks();
    let entered = sleep(p, subject);

    // Newest step first: restore, then devices, then tasks, then the drivers among them, then the storage writers.
    p.restore();
    let unresumed = p.unquiesce() + thaw(p);
    if let Err(code) = entered {
        return refuse(p, subject, Refusal { reason: Reason::EnterFailed, blockers: 0, detail: code });
    }
    let after = p.clocks();
    let slept = slept_ns(before, after);
    if slept != 0 {
        p.add_boot_ns(slept);
    }
    p.record(subject, Record {
        verdict: Verdict::Admit,
        state: STATE_RESUME | (asleep_ns(slept, before, after) / 1_000_000) << 8,
        blockers: unresumed as u64,
        reason: 0,
    });
    Outcome::Resumed { slept_ns: slept, unresumed }
}
