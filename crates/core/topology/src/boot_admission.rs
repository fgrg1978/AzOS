// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pure half of the kernel's boot admission (`kernel/src/boot/topology.rs`,
//! `admit` and the install-time refusal records): what it decides about a
//! topology on `ncpus` CPUs and the decision records it writes for that,
//! before it reserves a frame.
//!
//! The kernel and the host dry boot (`tools/gate/azos_sim`, `make sim`) call these
//! same functions, so a topology mistake the kernel would refuse is answered
//! on the host first, with the records the boot would write. What needs the
//! machine (the DMA pool and the 2 MiB regions reserved from the page
//! allocator, the halt) stays in the kernel.

use azos_decision::{Rule, Verdict};

use crate::deadline::{profile_density, Booking, LevelOrder, Report, MAX_BOOKINGS, RT_BAND_THRESHOLD};
use crate::{AdmissionError, DeadlineRefusal, RowKind, TaskSpec, Topology};

/// One decision record the boot admission writes: the arguments of
/// `azos_decision::record`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Receipt {
    /// The rule that decided.
    pub rule: Rule,
    /// What it decided.
    pub verdict: Verdict,
    /// The record's subject (the rule's `subject` field names it).
    pub subject: u32,
    /// The record's three numbers (the rule's `fields`).
    pub numbers: [u64; 3],
}

impl Receipt {
    /// Write it to the decision ring (a no-op in a build without records).
    pub fn record(&self) {
        azos_decision::record(self.rule, self.verdict, self.subject, self.numbers);
    }

    /// The record as `why list` reads it back, with sequence number `seq`
    /// (`azos_decision::ProvenanceRecord::write_line` prints it).
    pub fn provenance(&self, seq: u64) -> azos_decision::ProvenanceRecord {
        let mut p = azos_decision::ProvenanceRecord::new(self.rule as u8, self.verdict as u8, self.subject, self.numbers);
        p.seq = seq;
        p
    }
}

/// How the deadline step ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DeadlineOutcome {
    /// Every profiled row placed, and the band under the cap on every CPU.
    Admitted(Report),
    /// Some row cannot meet its deadline on these CPUs (or a profile is
    /// malformed): `Topology::deadline_admission` refused.
    Refused(AdmissionError),
    /// Placed, but the band's rows on one CPU exceed `RT_BAND_CAP_PCT`.
    BandRefused(Report, DeadlineRefusal),
}

/// The boot admission's first step: its outcome and the records it writes,
/// in the order it writes them.
#[derive(Clone, Copy, Debug)]
pub struct DeadlineStep {
    /// What was decided.
    pub outcome: DeadlineOutcome,
    receipts: [Option<Receipt>; 3],
}

impl DeadlineStep {
    /// The records, in write order: `Rule::DeadlineAdmission`, then
    /// `Rule::RtBandCap` when some row was placed, then `Rule::IrqInline`
    /// (cause `Booking`) when the rows were refused only because of the
    /// IRQ thread's booked share.
    pub fn receipts(&self) -> impl Iterator<Item = &Receipt> {
        self.receipts.iter().flatten()
    }
}

/// Step 1 of the boot admission: the deadlines of `topo`'s profiled rows on
/// `ncpus` CPUs, then the real-time band cap (Kconfig `RT_BAND_CAP_PCT`) on
/// the CPUs they were placed on. `order` is the scheduler's level order
/// (`classes::level_order` in the kernel): the cross-level rule binds only
/// under `LevelOrder::Fixed`, as at run-time `reserve`.
///
/// Records: `DeadlineAdmission` (subject = `ncpus`; `placed`, rows, 0; on a
/// refusal `placed` is 0 and the third number names the first row refused,
/// `DeadlineRefusal::record_row`), then, when some row was placed,
/// `RtBandCap` (subject = `ncpus`; `placed`, the cap, the row refused or 0).
///
/// With [`deadline_step_booked`], `irq` is the shared interrupt thread's share ([`irq_booking`]). It and the share of every
/// `[irq_thread.CLASS]` row are booked on their CPUs before any row is placed, so no row order can leave a thread without the
/// room its reservation asks for at run time. When the rows are refused with
/// them and would be admitted without them, one more record, `IrqInline` (Refuse,
/// cause `Booking`), names the share as the reason. An `[irq_thread.CLASS]` row on a CPU this machine does not have, or in a kernel
/// whose lines are not threaded, is refused: it asks for a guarantee nobody would give.
pub fn deadline_step(topo: &Topology<'_>, ncpus: usize, order: LevelOrder, classes: &[u8]) -> DeadlineStep {
    deadline_step_booked(topo, ncpus, order, classes, None)
}

/// [`deadline_step`] with the shared interrupt thread's share booked first.
pub fn deadline_step_booked(topo: &Topology<'_>, ncpus: usize, order: LevelOrder, classes: &[u8], irq: Option<Booking>) -> DeadlineStep {
    deadline_step_threaded(topo, ncpus, order, classes, irq, azos_limits::IRQ_THREADED)
}

/// [`deadline_step_booked`] with Kconfig `IRQ_THREADED` as an argument.
pub fn deadline_step_threaded(
    topo: &Topology<'_>, ncpus: usize, order: LevelOrder, classes: &[u8], irq: Option<Booking>, threaded: bool,
) -> DeadlineStep {
    let rows = topo.irq_threads();
    if rows.iter().any(|r| !threaded || r.cpu as usize >= ncpus) {
        let refused = Receipt {
            rule: Rule::DeadlineAdmission, verdict: Verdict::Refuse, subject: ncpus as u32, numbers: [0, topo.tasks().len() as u64, 0],
        };
        let outcome = DeadlineOutcome::Refused(AdmissionError::BadRow(RowKind::IrqThread));
        return DeadlineStep { outcome, receipts: [Some(refused), None, None] };
    }
    let mut list = [Booking { cpu: 0, runtime_us: 0, period_us: 0, level: 0, band: false }; MAX_BOOKINGS];
    let mut n = 0;
    if !cfg!(feature = "irq-book-skipped-canary") {
        for (slot, b) in list.iter_mut().zip(irq.into_iter().chain(rows.iter().map(|r| r.booking()))) {
            *slot = b;
            n += 1;
        }
    }
    let bookings = &list[..n];
    let mut step = step_with(topo, ncpus, order, classes, bookings);
    let refused = matches!(step.outcome, DeadlineOutcome::Refused(_) | DeadlineOutcome::BandRefused(..));
    if let (true, Some(b)) = (refused, bookings.first()) {
        let alone = step_with(topo, ncpus, order, classes, &[]);
        if matches!(alone.outcome, DeadlineOutcome::Admitted(_)) {
            let rc = irq_inline_receipt(b.cpu as u32, 0, InlineCause::Booking, rt_rows(topo), true);
            step.receipts[2] = Some(rc);
        }
    }
    step
}

fn step_with(topo: &Topology<'_>, ncpus: usize, order: LevelOrder, classes: &[u8], bookings: &[Booking]) -> DeadlineStep {
    let rows = topo.tasks().len() as u64;
    let cpus = ncpus as u32;
    if let Err(e) = core_class_check(topo, classes) {
        let refused = Receipt { rule: Rule::DeadlineAdmission, verdict: Verdict::Refuse, subject: cpus, numbers: [0, rows, e.record_row()] };
        return DeadlineStep { outcome: DeadlineOutcome::Refused(AdmissionError::Deadline(e)), receipts: [Some(refused), None, None] };
    }
    let r = match topo.deadline_admission_booked(ncpus, order, bookings) {
        Ok(r) => r,
        Err(e) => {
            let row = if let AdmissionError::Deadline(d) = &e { d.record_row() } else { 0 };
            let refused = Receipt { rule: Rule::DeadlineAdmission, verdict: Verdict::Refuse, subject: cpus, numbers: [0, rows, row] };
            return DeadlineStep { outcome: DeadlineOutcome::Refused(e), receipts: [Some(refused), None, None] };
        }
    };
    let admitted = Receipt { rule: Rule::DeadlineAdmission, verdict: Verdict::Admit, subject: cpus, numbers: [r.placed as u64, rows, 0] };
    if r.placed == 0 {
        return DeadlineStep { outcome: DeadlineOutcome::Admitted(r), receipts: [Some(admitted), None, None] };
    }
    let band = band_check(topo, &r);
    let band_receipt = Receipt {
        rule: Rule::RtBandCap,
        verdict: if band.is_ok() { Verdict::Admit } else { Verdict::Refuse },
        subject: cpus,
        numbers: [r.placed as u64, azos_limits::RT_BAND_CAP_PCT as u64, band.err().map_or(0, |e| e.record_row())],
    };
    let outcome = match band {
        Ok(()) => DeadlineOutcome::Admitted(r),
        Err(e) => DeadlineOutcome::BandRefused(r, e),
    };
    DeadlineStep { outcome, receipts: [Some(admitted), Some(band_receipt), None] }
}

/// Single-type cluster: where the CPUs differ in core class (`classes[c]` is
/// CPU `c`'s, empty when the build does not tell them apart), a profiled row
/// names the class its budget was measured on and a non-empty `cpu_mask` of
/// CPUs of that class only. Budgets are not scaled across classes.
pub fn core_class_check(topo: &Topology<'_>, classes: &[u8]) -> Result<(), DeadlineRefusal> {
    if classes.iter().all(|&c| c == classes[0]) {
        return Ok(());
    }
    for (ti, t) in topo.tasks().iter().enumerate() {
        if !t.profile.is_declared() {
            continue;
        }
        let refused = DeadlineRefusal::CoreClass { task: ti as u16 };
        let Some(k) = t.profile.core_class else { return Err(refused) };
        let mut any = false;
        for (c, &cc) in classes.iter().enumerate().take(64) {
            if t.profile.cpu_mask >> c & 1 != 0 {
                if cc != k {
                    return Err(refused);
                }
                any = true;
            }
        }
        if !any {
            return Err(refused);
        }
    }
    Ok(())
}

/// The band condition of [`deadline_step`]: on every CPU, the placed rows
/// whose priority (clamped into their class) is in the real-time band
/// ([`RT_BAND_THRESHOLD`], the scheduler's `RT_PRIORITY_THRESHOLD`) sum to at
/// most `RT_BAND_CAP_PCT` of it.
pub fn band_check(topo: &Topology<'_>, r: &Report) -> Result<(), DeadlineRefusal> {
    let tasks = topo.tasks();
    let in_band = |ti: u16| {
        let Some(t) = tasks.get(ti as usize) else { return false };
        let Some(c) = topo.find_class(&t.class_name) else { return false };
        let (lo, hi) = c.priority_range;
        t.priority.clamp(lo, hi.max(lo)) < RT_BAND_THRESHOLD
    };
    let density = |ti: u16| tasks.get(ti as usize)
        .and_then(|t| profile_density(&t.profile))
        .unwrap_or(u32::MAX);
    let limit = (azos_limits::RT_BAND_CAP_PCT as u32).saturating_mul(10_000);
    r.band_check(in_band, density, limit)
}

/// Step 2: the first row that asks for a 2 MiB-leaf region on a kernel built
/// without Kconfig `LOCKED_HUGE_LEAVES`, which is refused rather than run
/// without the region it was written for.
pub fn huge_leaves_refusal<'t, 'a>(topo: &'t Topology<'a>) -> Option<(usize, &'t TaskSpec<'a>)> {
    if azos_limits::LOCKED_HUGE_LEAVES {
        return None;
    }
    topo.tasks().iter().enumerate().find(|(_, t)| t.mem_huge_mib != 0)
}

/// Step 3's kernel reserve, in topology pages: Kconfig `MEM_KERNEL_RESERVE_KB`
/// plus one vDSO frame per task slot.
pub const fn kernel_reserve_pages() -> u64 {
    (azos_limits::MEM_KERNEL_RESERVE_KB as u64).div_ceil(4)
        + crate::units_for(azos_limits::MAX_TASKS as u64, 1 << azos_limits::PAGE_SHIFT)
}

/// Step 3 with Kconfig `DRIVER_SWAP`: the pages a live update needs while the old server and its successor both run, on top of
/// `instances`. Only the component manager is updated in place: the one program the kernel itself supervises.
pub fn live_update_pages(topo: &Topology<'_>, default_pages: u32) -> u64 {
    topo.tasks().iter().find(|t| t.name.as_bytes() == crate::builder::TASK_COMPMGR_IMAGE)
        .and_then(|t| Some(t.budget_pages(default_pages)?.max(t.mem_pages_max)))
        .map_or(0, u64::from)
}

/// Step 3: does row `t` pay for a COW copy per instance? `can_fork` is the
/// seccomp answer for an image name, `None` when the build ships no profile
/// of it; such a row, and the generic `autorun` row, may run any image.
pub fn may_fork(t: &TaskSpec<'_>, can_fork: impl Fn(&[u8]) -> Option<bool>) -> bool {
    let name = t.name.as_bytes();
    name == crate::AUTORUN_ROW || can_fork(name).unwrap_or(true)
}

/// The record of an install-time refusal (`admission_check`) by a
/// `neverallow` rule: the row as subject; the rule, the kind of the grant
/// that matched and its index in the row as the numbers.
pub fn neverallow_receipt(e: &AdmissionError) -> Option<Receipt> {
    let AdmissionError::Neverallow(r) = e else { return None };
    Some(Receipt {
        rule: Rule::Neverallow,
        verdict: Verdict::Refuse,
        subject: r.row as u32,
        numbers: [r.rule as u64, r.kind as u64, r.grant as u64],
    })
}

/// The record of an install-time refusal of a row with `isolated = true` and
/// no CPU (`Deadline(IsolatedWithoutCpu)`) or of an EDF class's row without a
/// profile (`Deadline(EdfWithoutProfile)`): the boot admission's rule,
/// subject = `ncpus`, `[0, 0, row + 1]` (the refused topology is already gone,
/// so no row count). The row index plus one sits in the low 32 bits and
/// nothing above them: a reason in bits 32.. would read as a run-time
/// reservation's refusal (`ProvenanceRecord::is_rt_refusal`).
pub fn undeclared_row_receipt(e: &AdmissionError, ncpus: usize) -> Option<Receipt> {
    let AdmissionError::Deadline(
        DeadlineRefusal::IsolatedWithoutCpu { task } | DeadlineRefusal::EdfWithoutProfile { task },
    ) = e else { return None };
    Some(Receipt {
        rule: Rule::DeadlineAdmission,
        verdict: Verdict::Refuse,
        subject: ncpus as u32,
        numbers: [0, 0, *task as u64 + 1],
    })
}

/// `Rule::DeviceAdmission` `bus` of a `[device.NAME]` row refused by the
/// topology's own admission (no hardware was detected).
pub const BUS_DEVICE_ROW: u64 = 5;

/// The record of an install-time refusal of a `[device.NAME]` row's effect
/// lease (`AdmissionError::Lease`): `Rule::DeviceAdmission`, refuse, the bus
/// of a topology device row, the reason (`LeaseRefusal::why`) as the numbers'
/// `why`. The refused topology is already gone, so the row has no index.
pub fn lease_receipt(e: &AdmissionError) -> Option<Receipt> {
    let AdmissionError::Lease(r) = e else { return None };
    Some(Receipt { rule: Rule::DeviceAdmission, verdict: Verdict::Refuse, subject: 0, numbers: [BUS_DEVICE_ROW, 0, r.why()] })
}

/// The topology's real-time rows: the rows with a deadline profile, which
/// the deadline step places and the scheduler admits with a reservation.
pub fn rt_rows(topo: &Topology<'_>) -> u64 {
    topo.tasks().iter().filter(|t| t.profile.is_declared()).count() as u64
}

/// Why the kernel's own interrupt lines stay in the interrupt handler,
/// unbudgeted (`kernel/src/irq_thread.rs`, Kconfig `IRQ_THREADED`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InlineCause {
    /// The IRQ thread's reservation was refused: the refusal's code. The
    /// reservation's own `deadline-admission` record says why.
    Reservation(u8),
    /// The IRQ thread got no event port.
    NoPort,
    /// A line's bind to the thread's port was refused when the thread
    /// started.
    Bind(u32),
    /// A line registered after the thread started was refused its bind.
    LateBind(u32),
    /// The ISA threads no kernel line.
    NoThread,
    /// Boot admission could not book the thread's share beside the
    /// real-time rows: they were refused with it and fit without it.
    Booking,
    /// No task slot was free for the IRQ thread.
    NoSpawn,
}

impl InlineCause {
    /// The record's `cause`: `kind << 32 | detail`.
    pub const fn code(self) -> u64 {
        match self {
            InlineCause::Reservation(c) => 1 << 32 | c as u64,
            InlineCause::NoPort => 2 << 32,
            InlineCause::Bind(line) => 3 << 32 | line as u64,
            InlineCause::LateBind(line) => 4 << 32 | line as u64,
            InlineCause::NoThread => 5 << 32,
            InlineCause::Booking => 6 << 32,
            InlineCause::NoSpawn => 7 << 32,
        }
    }

    /// A cause at the boot, which the real-time rows refuse. A late line does
    /// not stop a machine that is running them, and an ISA that threads no
    /// line would refuse every such image.
    const fn at_boot(self) -> bool {
        matches!(self, InlineCause::Reservation(_) | InlineCause::NoPort | InlineCause::Bind(_) | InlineCause::Booking | InlineCause::NoSpawn)
    }
}

/// The shared interrupt thread's share as boot admission books it on `cpu`: its Kconfig
/// budget of its period at its priority, in the band when that priority is.
/// `None` unless the kernel threads its lines (`IRQ_THREADED`, and the ISA
/// threads one: `threads_lines`) and a refused thread would stop the boot
/// (`IRQ_INLINE_REFUSES_RT`): without that a share that does not fit costs
/// the boot nothing, so admission does not reserve it.
pub fn irq_booking(cpu: usize, threads_lines: bool) -> Option<Booking> {
    irq_booking_if(cpu, threads_lines && azos_limits::IRQ_THREADED && azos_limits::IRQ_INLINE_REFUSES_RT)
}

/// [`irq_booking`] with the options already decided.
pub fn irq_booking_if(cpu: usize, on: bool) -> Option<Booking> {
    let period = azos_limits::IRQ_THREAD_PERIOD_US as u32;
    let level = azos_limits::IRQ_THREAD_PRIORITY as u32;
    on.then(|| Booking {
        cpu: cpu.min(u8::MAX as usize) as u8,
        runtime_us: (period as u64 * azos_limits::IRQ_THREAD_BUDGET_PCT as u64 / 100).max(1) as u32,
        period_us: period,
        level,
        band: level < RT_BAND_THRESHOLD as u32,
    })
}

/// The `irq-inline` record of `lines` kernel lines left in the interrupt
/// handler on `cpu`, beside `rt_rows` real-time rows: Refuse (the boot stops)
/// when `refuses_rt` (Kconfig `IRQ_INLINE_REFUSES_RT`), the topology has
/// real-time rows and the cause is at the boot; Admit otherwise.
pub fn irq_inline_receipt(cpu: u32, lines: u64, cause: InlineCause, rt_rows: u64, refuses_rt: bool) -> Receipt {
    let refused = refuses_rt && rt_rows > 0 && cause.at_boot() && !cfg!(feature = "irq-inline-runs-rt-canary");
    Receipt {
        rule: Rule::IrqInline,
        verdict: if refused { Verdict::Refuse } else { Verdict::Admit },
        subject: cpu,
        numbers: [lines, cause.code(), rt_rows],
    }
}

/// Write [`irq_inline_receipt`]; `true` when it refused the boot and the
/// caller must stop the machine.
pub fn irq_inline(cpu: u32, lines: u64, cause: InlineCause, rt_rows: u64, refuses_rt: bool) -> bool {
    let rc = irq_inline_receipt(cpu, lines, cause, rt_rows, refuses_rt);
    let refused = rc.verdict == Verdict::Refuse;
    if refused || !cfg!(feature = "irq-inline-unrecorded-canary") {
        rc.record();
    }
    refused
}

/// The partition ids `topo`'s rows declare, for `azos_arch_api::qos::Plan::publish`.
pub fn partition_ids<'a>(topo: &'a Topology<'_>) -> impl Iterator<Item = u16> + 'a {
    topo.tasks().iter().map(|t| t.partition_id).filter(|&p| p != 0)
}

/// The `partition` record of row `row` that declares `want`. `iso` is the
/// hardware's answer (`azos_arch_api::qos::isolation`, its refusal as
/// `Refusal::code`), `controller` the record's `kind << 16 | highest id`,
/// `refuse` Kconfig `QOS_PARTITION_REFUSE`.
pub fn partition_receipt(row: usize, want: u16, iso: Result<(), u8>, controller: u64, refuse: bool) -> Receipt {
    let iso = if cfg!(feature = "partition-claims-isolation-canary") { Ok(()) } else { iso };
    let verdict = match iso {
        Ok(()) => Verdict::Admit,
        Err(_) if refuse && !cfg!(feature = "partition-refuse-skipped-canary") => Verdict::Refuse,
        Err(_) => Verdict::Place,
    };
    let why = iso.err().unwrap_or(0) as u64;
    Receipt { rule: Rule::Partition, verdict, subject: row as u32 + 1, numbers: [want as u64, controller, why] }
}

/// The partition step of the boot admission, after the plan is published:
/// one record per row that declares a partition ([`partition_receipt`],
/// handed to `each` in row order; `isolation` answers for an id), and under
/// `refuse` the first row that is not isolated with why, which refuses the
/// topology.
pub fn partition_step(
    topo: &Topology<'_>,
    isolation: impl Fn(u16) -> Result<(), u8>,
    controller: u64,
    refuse: bool,
    mut each: impl FnMut(&Receipt),
) -> Result<(), (usize, u8)> {
    let mut first = None;
    for (i, t) in topo.tasks().iter().enumerate().filter(|(_, t)| t.partition_id != 0) {
        let r = partition_receipt(i, t.partition_id, isolation(t.partition_id), controller, refuse);
        each(&r);
        if r.verdict == Verdict::Refuse && first.is_none() {
            first = Some((i, r.numbers[2] as u8));
        }
    }
    first.map_or(Ok(()), Err)
}
