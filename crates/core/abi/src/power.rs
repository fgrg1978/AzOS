// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The words of the `Power` and `EnergyPolicy` interfaces (`azos_devif::power`), which the kernel serves on the `power` and
//! `energypolicy` endpoints: limits, selectors and refusal codes.

// The energy policy. User space owns it and the kernel only enforces limits: a value outside the kernel's hard floors is
// refused and recorded. Each setter of `EnergyPolicy` needs `WRITE`, each reader `READ`, and all of them the kernel feature
// `energy` (else `UNSUPPORTED`). A setter answers applied (`OK`, 0), `REFUSED` with a `POLICY_REFUSED_*` reason, or another
// outcome (the right, a malformed call).

/// Setter ids: what a refusal record names. Each is the op number of its method of `EnergyPolicy`.
pub const POLICY_SETTER_GOVERNOR: u64 = 1;
/// The lowest and highest clock of a domain.
pub const POLICY_SETTER_OPP_RANGE: u64 = 2;
/// Spare capacity kept over the load.
pub const POLICY_SETTER_HEADROOM: u64 = 3;
/// Shortest time between two clock changes.
pub const POLICY_SETTER_RATE_LIMIT: u64 = 4;
/// The deepest idle state allowed.
pub const POLICY_SETTER_IDLE_DEPTH: u64 = 5;
/// The power ceiling.
pub const POLICY_SETTER_POWER_CAP: u64 = 6;
/// The CPUs to park.
pub const POLICY_SETTER_PARK: u64 = 7;
/// The domains a service class may use.
pub const POLICY_SETTER_QOS_DOMAINS: u64 = 8;
/// The battery thresholds.
pub const POLICY_SETTER_BATTERY: u64 = 9;

/// Words of 64 bits in a set of CPUs, or of performance domains, as these interfaces carry it: one word a call, with its
/// index. Bit `n` of word `w` is number `64 * w + n`.
pub const POWER_CPU_WORDS: u32 = 16;

/// Governor: no frequency request (the boot clock).
pub const POLICY_GOV_FIXED: u64 = 0;
/// Governor: the bare schedutil. It cannot honour the real-time floor, so it is
/// always refused.
pub const POLICY_GOV_SCHEDUTIL_REFUSED: u64 = 1;
/// Governor: schedutil with the deadline and safety floors.
pub const POLICY_GOV_DEADLINE_FLOOR: u64 = 2;

/// Refusal: the machine has no energy model (nothing to govern).
pub const POLICY_REFUSED_NO_MODEL: u32 = 1;
/// Refusal: not a governor the kernel lets user space choose.
pub const POLICY_REFUSED_GOVERNOR: u32 = 2;
/// Refusal: no such performance domain.
pub const POLICY_REFUSED_DOMAIN: u32 = 3;
/// Refusal: `min > max`, or an OPP index the domain does not have.
pub const POLICY_REFUSED_RANGE: u32 = 4;
/// Refusal: the cap is below the domain's WCET reference frequency (the
/// safety path is never throttled, I6).
pub const POLICY_REFUSED_SAFETY_FLOOR: u32 = 5;
/// Refusal: the cap is below what the admitted real-time reservations need
/// (I1).
pub const POLICY_REFUSED_DEADLINE_FLOOR: u32 = 6;
/// Refusal: headroom outside `POLICY_HEADROOM_MIN_PCT..=POLICY_HEADROOM_MAX_PCT`.
pub const POLICY_REFUSED_HEADROOM: u32 = 7;
/// Refusal: rate limit outside `POLICY_RATE_LIMIT_MIN_US..=POLICY_RATE_LIMIT_MAX_US`.
pub const POLICY_REFUSED_RATE_LIMIT: u32 = 8;
/// Refusal: deeper than any idle state the model lists.
pub const POLICY_REFUSED_IDLE_DEPTH: u32 = 9;
/// Refusal: the parking mask names a CPU that cannot be parked (CPU 0, which
/// keeps the watchdog; a CPU outside the model; the last unparked CPU of its
/// domain). A CPU with admitted real-time work is `POLICY_REFUSED_DEADLINE_FLOOR`.
pub const POLICY_REFUSED_PARK: u32 = 10;
/// Refusal: not a QoS class, an empty domain mask, or a mask that exiles the
/// default or latency class from the fastest domain.
pub const POLICY_REFUSED_QOS: u32 = 11;
/// Refusal: a charge above 100 %, a level that is none of the topology's
/// `[degrade.NAME]` levels, a level below what the charge requires there, or a
/// machine whose topology declares no such row.
pub const POLICY_REFUSED_BATTERY: u32 = 12;
/// Number of refusal codes plus one (index bound for per-reason counters).
pub const POLICY_REFUSED_COUNT: usize = 13;

/// Hard limit: least headroom, percent.
pub const POLICY_HEADROOM_MIN_PCT: u32 = 10;
/// Hard limit: most headroom, percent.
pub const POLICY_HEADROOM_MAX_PCT: u32 = 100;
/// Hard limit: shortest evaluation interval, microseconds.
pub const POLICY_RATE_LIMIT_MIN_US: u32 = 1_000;
/// Hard limit: longest evaluation interval, microseconds.
pub const POLICY_RATE_LIMIT_MAX_US: u32 = 1_000_000;

/// State selector: the energy mode the signed topology chose (0 performance,
/// 1 balanced, 2 endurance).
pub const POLICY_STATE_MODE: u64 = 0;
/// State selector: the governor in force (0, 1 or 2).
pub const POLICY_STATE_GOVERNOR: u64 = 1;
/// State selector: number of performance domains.
pub const POLICY_STATE_DOMAINS: u64 = 2;
/// State selector: headroom, percent.
pub const POLICY_STATE_HEADROOM: u64 = 3;
/// State selector: rate limit, microseconds.
pub const POLICY_STATE_RATE_LIMIT: u64 = 4;
/// State selector: idle depth limit (`POLICY_IDLE_UNLIMITED` = none).
pub const POLICY_STATE_IDLE_DEPTH: u64 = 5;
/// State selector: the battery, packed `soc_pct | level << 8 |
/// reserve_held << 16 | rows << 24 | stale << 32 | reserve_pct << 40`.
/// `soc_pct` is 255 until the power service reported one; `level` is the
/// degrade level the service holds (0 = none); `reserve_held` is set at and
/// below the reserve and while the report is stale; `stale` is set when the
/// last accepted report is older than the kernel's timeout; `reserve_pct` is
/// the reserve (Kconfig `ENERGY_BATTERY_RESERVE_PCT`).
pub const POLICY_STATE_BATTERY: u64 = 7;
/// State selector: presses of the machine's power key since the kernel took it.
/// The first answer to the power service leaves out a press of the last 60 s that nobody has answered.
/// `UNSUPPORTED` when it serves none. Served with or without `energy`.
pub const POLICY_STATE_POWER_KEY: u64 = 8;
/// State selector: the watchdog in force, packed `timeout_ms | kind << 32`, kind one of `WATCHDOG_*`. The timeout is
/// the armed one, 0 with [`WATCHDOG_NONE`]. Served with or without `energy`.
pub const POLICY_STATE_WATCHDOG: u64 = 9;
/// [`POLICY_STATE_WATCHDOG`] kind: nothing resets a hung machine, only the software watchdog runs.
pub const WATCHDOG_NONE: u64 = 0;
/// [`POLICY_STATE_WATCHDOG`] kind: a hardware watchdog is armed.
pub const WATCHDOG_HARDWARE: u64 = 1;
/// [`POLICY_STATE_WATCHDOG`] kind: no hardware; a build that simulates one for its keepalive.
pub const WATCHDOG_SIMULATED: u64 = 2;

/// Kinds of [`policy_sel`]: domain `unit`, packed `n_opps | cur_opp << 8 | min << 16 | max << 24 | safety_floor << 32 |
/// n_idle << 40` (`cur_opp` = 255 before the governor's first decision, `max` = 255 for no cap).
pub const POLICY_SEL_DOMAIN: u32 = 1;
/// Word `index` of the set of CPUs of domain `unit`.
pub const POLICY_SEL_CPUS: u32 = 2;
/// OPP `index` of domain `unit`, packed `power_mw | capacity << 32` (capacity on a scale of 1024 for the fastest CPU of the
/// machine at its fastest OPP).
pub const POLICY_SEL_OPP: u32 = 3;
/// The power cap of domain `unit` in mW (0 = none).
pub const POLICY_SEL_POWER_CAP: u32 = 4;
/// Word `index` of the set of domains QoS class `unit` may be placed on.
pub const POLICY_SEL_QOS: u32 = 5;
/// `[degrade.NAME]` row `unit` of the topology (file order), packed `level | battery_pct << 8 | clear_pct << 16`: the level is
/// entered at or below `battery_pct` and left above `clear_pct`.
pub const POLICY_SEL_BATTERY_ROW: u32 = 6;
/// Word `index` of the set of parked CPUs; `unit` is 0.
pub const POLICY_SEL_PARKED: u32 = 7;

/// The state selector of a word that has a number: `kind << 24 | unit << 8 | index`. One that does not fit names no word.
pub const fn policy_sel(kind: u32, unit: u32, index: u32) -> u32 {
    if kind > 0xFE || unit > 0xFFFF || index > 0xFF {
        return u32::MAX;
    }
    kind << 24 | unit << 8 | index
}

/// `(kind, unit, index)` of a selector.
pub const fn policy_sel_parts(sel: u32) -> (u32, u32, u32) {
    (sel >> 24, sel >> 8 & 0xFFFF, sel & 0xFF)
}

/// The idle depth meaning "no limit".
pub const POLICY_IDLE_UNLIMITED: u32 = 255;

/// Stats selector: governor evaluations.
pub const POLICY_STATS_EVALS: u64 = 0;
/// Stats selector: evaluations that changed a domain's OPP.
pub const POLICY_STATS_CHANGES: u64 = 1;
/// Stats selector: setter calls applied.
pub const POLICY_STATS_APPLIED: u64 = 2;
/// Stats selector: setter calls refused.
pub const POLICY_STATS_REFUSED: u64 = 3;
/// Stats selector: evaluations where a floor overrode the user's cap.
pub const POLICY_STATS_FLOOR_WINS: u64 = 4;
/// Stats selector: degrade level changes the battery reports caused (each left
/// a `Rule::BatteryDegrade` record).
pub const POLICY_STATS_DEGRADES: u64 = 5;
/// Stats selector: times the battery reserve was entered.
pub const POLICY_STATS_RESERVE_ENTRIES: u64 = 6;
/// Stats selector: times the power service's report went stale (older than
/// Kconfig `ENERGY_BATTERY_REPORT_TIMEOUT_MS`), each holding the reserve.
pub const POLICY_STATS_STALE_ENTRIES: u64 = 7;
/// Stats selector: governor choices the board's apply step put on the clock
/// (at the choice, or at the heat's cap or a floor).
pub const POLICY_STATS_OPP_REACHED: u64 = 8;
/// Stats selector: of those, the ones the heat capped below the choice.
pub const POLICY_STATS_OPP_CAPPED: u64 = 9;
/// Stats selector: governor choices the actuator refused or failed (each first
/// one of a run leaves a `Rule::OppApply` record).
pub const POLICY_STATS_OPP_UNAPPLIED: u64 = 10;
/// Stats selector: governor choices no apply step answered by the deadline, on a
/// domain the board can move (the governor's assertion; must stay 0).
pub const POLICY_STATS_OPP_OVERDUE: u64 = 11;
/// Stats selector base: `POLICY_STATS_LOG_BASE + i` is the `i`-th most recent
/// refusal record, packed `setter << 56 | reason << 48 | seq << 32 | first`
/// (0 = none): `setter` is a `POLICY_SETTER_*`, `first` the call's first
/// argument and `seq` counts refusals, modulo 65536.
pub const POLICY_STATS_LOG_BASE: u64 = 0x10;
/// Stats selector base: `POLICY_STATS_BY_REASON_BASE + r` counts refusals with
/// reason `r`.
pub const POLICY_STATS_BY_REASON_BASE: u64 = 0x20;
/// Stats selector base: `POLICY_STATS_LOG_REST_BASE + i` is the rest of that
/// call: the maximum over the minimum (`max << 32 | min`), the milliwatts, the
/// word of a set, or the level; 0 for a setter of one argument.
pub const POLICY_STATS_LOG_REST_BASE: u64 = 0x40;

/// `soc_pct` before the power service reported one.
pub const POLICY_SOC_UNKNOWN: u32 = 255;
/// Most degrade rows a topology declares (`azos_topology::MAX_DEGRADE_ROWS`).
pub const POLICY_DEGRADE_ROWS_MAX: usize = 3;

/// Lowest rate `Power::set_sched_hz` takes; the console's `sched_hz` range.
pub const POWER_SCHED_HZ_MIN: u64 = 10;
/// Highest rate `Power::set_sched_hz` takes.
pub const POWER_SCHED_HZ_MAX: u64 = 10_000;

// `Power::suspend` answers `REFUSED` with one of these. The number is also the record's.
/// Not in this build.
pub const SUSPEND_REFUSED_DISABLED: u32 = 1;
/// The firmware has no suspend call.
pub const SUSPEND_REFUSED_NO_FIRMWARE: u32 = 2;
/// The firmware has nowhere to return to.
pub const SUSPEND_REFUSED_NO_RESUME_ENTRY: u32 = 3;
/// S3 needs `\\_S3` of the DSDT, which only an AML interpreter reads.
pub const SUSPEND_REFUSED_NO_ACPI_S3: u32 = 4;
/// Another CPU is online.
pub const SUSPEND_REFUSED_CPUS_ONLINE: u32 = 5;
/// The caller holds nothing that could end the sleep.
pub const SUSPEND_REFUSED_NO_WAKE_SOURCE: u32 = 6;
/// A user task could not be frozen.
pub const SUSPEND_REFUSED_FREEZE_FAILED: u32 = 7;
/// A device of the kernel's stayed up.
pub const SUSPEND_REFUSED_DEVICE_BUSY: u32 = 8;
/// The CPU or interrupt state could not be saved.
pub const SUSPEND_REFUSED_SAVE_FAILED: u32 = 9;
/// The firmware refused and never slept.
pub const SUSPEND_REFUSED_ENTER_FAILED: u32 = 10;
/// Nothing keeps user tasks off the CPUs.
pub const SUSPEND_REFUSED_NO_FREEZER: u32 = 11;
/// A suspend is already running.
pub const SUSPEND_REFUSED_IN_PROGRESS: u32 = 12;
/// A task holds a power assertion.
pub const SUSPEND_REFUSED_ASSERTED: u32 = 13;
/// A row that would freeze holds a live effect.
pub const SUSPEND_REFUSED_EFFECT_LIVE: u32 = 14;
/// A wake source fired on the way down.
pub const SUSPEND_REFUSED_WAKE_PENDING: u32 = 15;
/// A ring-3 driver's device stayed up, or its driver did not answer.
pub const SUSPEND_REFUSED_DRIVER_BUSY: u32 = 16;
/// The envelope of the data the caller works on is tighter than `full`. The record is the effect gate's.
pub const SUSPEND_REFUSED_PROVENANCE: u32 = 17;
/// A vCPU of a guest runs.
pub const SUSPEND_REFUSED_GUEST_RUNS: u32 = 18;

// `Power::cpu_online` answers `REFUSED` with one of these. The number is also the record's.
/// No such CPU.
pub const HOTPLUG_REFUSED_NOT_POSSIBLE: u32 = 1;
/// It is already in that state.
pub const HOTPLUG_REFUSED_NO_CHANGE: u32 = 2;
/// The boot CPU stays.
pub const HOTPLUG_REFUSED_BOOT_CPU: u32 = 3;
/// It is the last one online.
pub const HOTPLUG_REFUSED_LAST_CPU: u32 = 4;
/// The caller runs on it.
pub const HOTPLUG_REFUSED_CALLER_CPU: u32 = 5;
/// It holds real-time state.
pub const HOTPLUG_REFUSED_REAL_TIME: u32 = 6;
/// It is isolated.
pub const HOTPLUG_REFUSED_ISOLATED: u32 = 7;
/// A task is pinned to it.
pub const HOTPLUG_REFUSED_PINNED: u32 = 8;
/// Only the CPU at the edge of the online prefix changes.
pub const HOTPLUG_REFUSED_NOT_AT_PREFIX_EDGE: u32 = 9;
/// The firmware cannot stop or start a CPU.
pub const HOTPLUG_REFUSED_NO_FIRMWARE: u32 = 10;
/// Another change is running.
pub const HOTPLUG_REFUSED_BUSY: u32 = 11;
/// It did not reach the point where it can stop or start in time.
pub const HOTPLUG_REFUSED_TIMEOUT: u32 = 12;
/// The firmware refused.
pub const HOTPLUG_REFUSED_FIRMWARE_REFUSED: u32 = 13;
/// It never ran here, so there is nothing to resume.
pub const HOTPLUG_REFUSED_NEVER_STOPPED: u32 = 14;
/// An interrupt that lands on it would not move; it stays online with all of them.
pub const HOTPLUG_REFUSED_INTERRUPT_STAYS: u32 = 15;
/// One past the last reason: a number at or above it is not one the kernel sends.
pub const HOTPLUG_REFUSED_COUNT: u32 = 16;
