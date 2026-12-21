// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What user space may change, and what the kernel will not give up. Seams are fixed at boot. Setters refuse anything outside them and keep a record. Schedutil on its own cannot honour I1, so it is not a choice. Idle depth only shortens the state list. I3 still applies. [`Policy::clamp`] reapplies the range on every evaluation, then lets the floors win. A cap can turn illegal after it was accepted.
//! Degrade rows come from the topology. The reported level may not be lighter than those rows require. At or below the reserve, or when the last accepted report is older than the timeout, every domain is held at its lowest legal OPP under the deadline-floor governor. The timeout is how a stalled service is caught. Age starts at boot. The floors still win. A refused report does not refresh that age. A cap below the WCET reference (I6) or the admitted real-time floor (I1) is refused. So is parking CPU 0, the last CPU of a domain, or a CPU with admitted real-time work. Default and latency QoS stay on the fastest domain.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering::Relaxed};

use azos_abi::power::*;

use crate::governor::{self, Decision, HEADROOM_PCT, RATE_LIMIT_US};
use crate::model::{EnergyMode, EnergyModel, MAX_DOMAINS, MAX_MODEL_CPUS};

pub use azos_abi::power::POLICY_DEGRADE_ROWS_MAX;
use crate::seams::Governor;

/// Why a setter refused (the `POLICY_REFUSED_*` code it travels as).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Refusal {
    /// The machine has no energy model.
    NoModel = POLICY_REFUSED_NO_MODEL as u8,
    /// Not a governor user space may choose.
    Governor = POLICY_REFUSED_GOVERNOR as u8,
    /// No such domain.
    Domain = POLICY_REFUSED_DOMAIN as u8,
    /// Empty or out-of-table OPP range.
    Range = POLICY_REFUSED_RANGE as u8,
    /// Cap below the WCET reference OPP (I6).
    SafetyFloor = POLICY_REFUSED_SAFETY_FLOOR as u8,
    /// Cap below the admitted real-time floor (I1).
    DeadlineFloor = POLICY_REFUSED_DEADLINE_FLOOR as u8,
    /// Headroom outside its limits.
    Headroom = POLICY_REFUSED_HEADROOM as u8,
    /// Rate limit outside its limits.
    RateLimit = POLICY_REFUSED_RATE_LIMIT as u8,
    /// Deeper than any idle state.
    IdleDepth = POLICY_REFUSED_IDLE_DEPTH as u8,
    /// A CPU that cannot be parked.
    Park = POLICY_REFUSED_PARK as u8,
    /// A QoS mapping the kernel does not allow.
    Qos = POLICY_REFUSED_QOS as u8,
    /// A battery report the topology's declaration cannot take.
    Battery = POLICY_REFUSED_BATTERY as u8,
}

impl Refusal {
    /// The wire code.
    pub const fn code(self) -> u32 {
        self as u8 as u32
    }
}

/// Which setter a record is about, as its `POWER_OP_POLICY_*` number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    /// [`Policy::set_governor`].
    Governor = POWER_OP_POLICY_GOVERNOR as u8,
    /// [`Policy::set_opp_range`].
    OppRange = POWER_OP_POLICY_OPP_RANGE as u8,
    /// [`Policy::set_headroom`].
    Headroom = POWER_OP_POLICY_HEADROOM as u8,
    /// [`Policy::set_rate_limit`].
    RateLimit = POWER_OP_POLICY_RATE_LIMIT as u8,
    /// [`Policy::set_idle_depth`].
    IdleDepth = POWER_OP_POLICY_IDLE_DEPTH as u8,
    /// [`Policy::set_power_cap`].
    PowerCap = POWER_OP_POLICY_POWER_CAP as u8,
    /// [`Policy::set_parked`].
    Park = POWER_OP_POLICY_PARK as u8,
    /// [`Policy::set_qos_domains`].
    QosDomains = POWER_OP_POLICY_QOS_DOMAINS as u8,
    /// [`Policy::report_battery`].
    Battery = POWER_OP_POLICY_BATTERY as u8,
}

/// Refusal records kept (the most recent).
pub const LOG_LEN: usize = 8;
/// Governor value as stored.
const GOV_FIXED: u8 = 0;
const GOV_SCHEDUTIL: u8 = 1;
const GOV_DEADLINE: u8 = 2;
/// "No cap" / "no limit" in the 8-bit fields.
pub const NONE_U8: u8 = u8::MAX;
/// QoS classes (`azos_abi::syscall_nr::QOS_DEFAULT..=QOS_BACKGROUND`).
pub const QOS_CLASSES: usize = azos_abi::syscall_nr::QOS_BACKGROUND as usize + 1;

/// One `[degrade.NAME]` row of the signed topology, as the policy keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DegradeRow {
    /// The level entered, `1..=3` (`DEGRADE_LEVEL_*`).
    pub level: u8,
    /// Entered at or below this charge, percent.
    pub battery_pct: u8,
    /// Left above this charge, percent (`battery_pct` itself: no hysteresis).
    pub clear_pct: u8,
}

/// Battery limits the kernel keeps even when the power service disagrees. They come from Kconfig and are handed over at boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatteryLimits {
    /// Reserve, percent: at and below it every domain is held at its lowest legal OPP.
    pub reserve_pct: u8,
    /// Oldest an accepted report may be, in timer ticks, before the reserve is held anyway.
    pub report_timeout_ticks: u64,
}

impl DegradeRow {
    const fn pack(self) -> u32 {
        1 << 24 | self.level as u32 | (self.battery_pct as u32) << 8 | (self.clear_pct as u32) << 16
    }
    const fn unpack(w: u32) -> Option<Self> {
        if w >> 24 == 0 {
            return None;
        }
        Some(Self { level: w as u8, battery_pct: (w >> 8) as u8, clear_pct: (w >> 16) as u8 })
    }
}

/// A change in the degrade level the power service holds. The caller records it (`Rule::BatteryDegrade`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LevelChange {
    /// The charge reported, percent.
    pub soc_pct: u8,
    /// The level before.
    pub from: u8,
    /// The level now.
    pub to: u8,
}

/// Live policy. Loads and stores are relaxed. A setter can race an evaluation, and [`Policy::clamp`] re-checks the floors every time.
pub struct Policy {
    governor: AtomicU8,
    opp_min: [AtomicU8; MAX_DOMAINS],
    opp_max: [AtomicU8; MAX_DOMAINS],
    headroom_pct: AtomicU32,
    rate_limit_us: AtomicU32,
    idle_depth: AtomicU8,
    power_cap_mw: [AtomicU32; MAX_DOMAINS],
    power_cap_opp: [AtomicU8; MAX_DOMAINS],
    parked: AtomicU64,
    qos_domains: [AtomicU8; QOS_CLASSES],
    rows: [AtomicU32; POLICY_DEGRADE_ROWS_MAX],
    soc_pct: AtomicU8,
    level: AtomicU8,
    reserve_charge: AtomicBool,
    stale: AtomicBool,
    reserve_pct: AtomicU8,
    report_timeout_ticks: AtomicU64,
    report_at: AtomicU64,
    degrades: AtomicU32,
    reserve_entries: AtomicU32,
    stale_entries: AtomicU32,
    applied: AtomicU32,
    refused: AtomicU32,
    floor_wins: AtomicU32,
    by_reason: [AtomicU32; POLICY_REFUSED_COUNT],
    log: [AtomicU64; LOG_LEN],
    log_hi: [AtomicU32; LOG_LEN],
}

impl Policy {
    /// Boot state: governor `g`, no OPP cap, the default headroom and rate limit, no idle limit.
    pub const fn new(g: Governor) -> Self {
        Self {
            governor: AtomicU8::new(gov_code(g)),
            opp_min: [const { AtomicU8::new(0) }; MAX_DOMAINS],
            opp_max: [const { AtomicU8::new(NONE_U8) }; MAX_DOMAINS],
            headroom_pct: AtomicU32::new(HEADROOM_PCT),
            rate_limit_us: AtomicU32::new(RATE_LIMIT_US as u32),
            idle_depth: AtomicU8::new(NONE_U8),
            power_cap_mw: [const { AtomicU32::new(0) }; MAX_DOMAINS],
            power_cap_opp: [const { AtomicU8::new(NONE_U8) }; MAX_DOMAINS],
            parked: AtomicU64::new(0),
            qos_domains: [const { AtomicU8::new(u8::MAX) }; QOS_CLASSES],
            rows: [const { AtomicU32::new(0) }; POLICY_DEGRADE_ROWS_MAX],
            soc_pct: AtomicU8::new(NONE_U8),
            level: AtomicU8::new(0),
            reserve_charge: AtomicBool::new(false),
            stale: AtomicBool::new(false),
            reserve_pct: AtomicU8::new(0),
            report_timeout_ticks: AtomicU64::new(0),
            report_at: AtomicU64::new(0),
            degrades: AtomicU32::new(0),
            reserve_entries: AtomicU32::new(0),
            stale_entries: AtomicU32::new(0),
            applied: AtomicU32::new(0),
            refused: AtomicU32::new(0),
            floor_wins: AtomicU32::new(0),
            by_reason: [const { AtomicU32::new(0) }; POLICY_REFUSED_COUNT],
            log: [const { AtomicU64::new(0) }; LOG_LEN],
            log_hi: [const { AtomicU32::new(0) }; LOG_LEN],
        }
    }

    /// Install the boot governor, the seams' choice, before the scheduler runs.
    pub fn init(&self, g: Governor) {
        self.governor.store(gov_code(g), Relaxed);
    }

    /// Install the topology's degrade rows and the battery limits. Rows past [`POLICY_DEGRADE_ROWS_MAX`] are dropped. `now` starts the report age. With no row, a missing report cannot go stale.
    pub fn init_battery(&self, rows: &[DegradeRow], limits: BatteryLimits, now: u64) {
        for (slot, r) in self.rows.iter().zip(rows) {
            slot.store(r.pack(), Relaxed);
        }
        self.reserve_pct.store(limits.reserve_pct, Relaxed);
        self.report_at.store(now, Relaxed);
        let watched = !rows.is_empty();
        self.report_timeout_ticks.store(if watched { limits.report_timeout_ticks } else { 0 }, Relaxed);
    }

    /// The governor in force.
    pub fn governor(&self) -> Governor {
        match self.governor.load(Relaxed) {
            GOV_DEADLINE => Governor::DeadlineFloor,
            GOV_SCHEDUTIL => Governor::Schedutil,
            _ => Governor::Fixed,
        }
    }
    /// The governor that was requested, or the deadline floor while the reserve hold is on.
    pub fn effective_governor(&self) -> Governor {
        if self.reserve_active() {
            Governor::DeadlineFloor
        } else {
            self.governor()
        }
    }
    /// Schedutil headroom, percent.
    pub fn headroom_pct(&self) -> u32 {
        self.headroom_pct.load(Relaxed)
    }
    /// Shortest interval between evaluations of a domain, microseconds.
    pub fn rate_limit_us(&self) -> u32 {
        self.rate_limit_us.load(Relaxed)
    }
    /// Deepest idle state the idle governor may pick ([`NONE_U8`] = no limit).
    pub fn idle_depth(&self) -> u8 {
        self.idle_depth.load(Relaxed)
    }
    /// Domain `d`'s user range, `(min, max)` ([`NONE_U8`] max = no cap).
    pub fn opp_range(&self, d: usize) -> (u8, u8) {
        match (self.opp_min.get(d), self.opp_max.get(d)) {
            (Some(lo), Some(hi)) => (lo.load(Relaxed), hi.load(Relaxed)),
            _ => (0, NONE_U8),
        }
    }
    /// Domain `d`'s power cap, `(mw, opp)`: 0 mW and [`NONE_U8`] when none.
    pub fn power_cap(&self, d: usize) -> (u32, u8) {
        match (self.power_cap_mw.get(d), self.power_cap_opp.get(d)) {
            (Some(mw), Some(opp)) => (mw.load(Relaxed), opp.load(Relaxed)),
            _ => (0, NONE_U8),
        }
    }
    /// The mask of parked CPUs.
    pub fn parked(&self) -> u64 {
        self.parked.load(Relaxed)
    }
    /// Domains QoS class `class` may be placed on. Until a mapping is set, that is every domain.
    pub fn qos_domains(&self, class: usize) -> u8 {
        self.qos_domains.get(class).map_or(u8::MAX, |m| m.load(Relaxed))
    }
    /// The topology's degrade rows, in file order.
    pub fn degrade_rows(&self) -> impl Iterator<Item = DegradeRow> + '_ {
        self.rows.iter().map_while(|w| DegradeRow::unpack(w.load(Relaxed)))
    }
    /// The charge last reported, percent ([`NONE_U8`] before the first report).
    pub fn soc_pct(&self) -> u8 {
        self.soc_pct.load(Relaxed)
    }
    /// The degrade level the power service holds (0 = none).
    pub fn level(&self) -> u8 {
        self.level.load(Relaxed)
    }
    /// Charge at or below the reserve, or the last report is stale.
    pub fn reserve_active(&self) -> bool {
        self.reserve_charge.load(Relaxed) || self.stale.load(Relaxed)
    }
    /// The last accepted report is older than the timeout.
    pub fn stale(&self) -> bool {
        self.stale.load(Relaxed)
    }
    /// The battery reserve, percent ([`BatteryLimits::reserve_pct`]).
    pub fn reserve_pct(&self) -> u8 {
        self.reserve_pct.load(Relaxed)
    }
    /// Times a report went stale.
    pub fn stale_entries(&self) -> u32 {
        self.stale_entries.load(Relaxed)
    }
    /// Level changes the battery reports caused.
    pub fn degrades(&self) -> u32 {
        self.degrades.load(Relaxed)
    }
    /// Times the reserve was entered.
    pub fn reserve_entries(&self) -> u32 {
        self.reserve_entries.load(Relaxed)
    }
    /// Deepest degrade level whose threshold `soc_pct` is at or below (0: none).
    pub fn required_level(&self, soc_pct: u32) -> u8 {
        self.degrade_rows().filter(|r| soc_pct <= r.battery_pct as u32).map(|r| r.level).max().unwrap_or(0)
    }
    /// Setter calls applied.
    pub fn applied(&self) -> u32 {
        self.applied.load(Relaxed)
    }
    /// Setter calls refused.
    pub fn refused(&self) -> u32 {
        self.refused.load(Relaxed)
    }
    /// Refusals with reason code `r`.
    pub fn refused_by(&self, r: usize) -> u32 {
        self.by_reason.get(r).map_or(0, |c| c.load(Relaxed))
    }
    /// Evaluations where a floor overrode the cap user space asked for.
    pub fn floor_wins(&self) -> u32 {
        self.floor_wins.load(Relaxed)
    }
    /// Refusal `i` back from the newest (0 is the latest). Layout is `op << 56 | reason << 48 | seq << 32 | arg`. 0 means there is no such record.
    pub fn refusal(&self, i: usize) -> u64 {
        let n = self.refused.load(Relaxed) as usize;
        if i >= n.min(LOG_LEN) {
            return 0;
        }
        self.log[(n - 1 - i) % LOG_LEN].load(Relaxed)
    }

    /// Bits 63..32 of the argument of the `i`-th most recent refusal record.
    pub fn refusal_arg_hi(&self, i: usize) -> u32 {
        let n = self.refused.load(Relaxed) as usize;
        if i >= n.min(LOG_LEN) {
            return 0;
        }
        self.log_hi[(n - 1 - i) % LOG_LEN].load(Relaxed)
    }

    /// State word `sel` (`POLICY_STATE_*`). `None` when `sel` is unknown. `cur_opp(d)` is the OPP last recorded for domain `d`, or 255 before the first decision.
    pub fn state_word(
        &self,
        m: &EnergyModel,
        mode: EnergyMode,
        cur_opp: impl Fn(usize) -> u8,
        sel: u64,
    ) -> Option<u64> {
        Some(match sel {
            POLICY_STATE_MODE => match mode {
                EnergyMode::Performance => 0,
                EnergyMode::Balanced => 1,
                EnergyMode::Endurance => 2,
            },
            POLICY_STATE_GOVERNOR => gov_code(self.governor()) as u64,
            POLICY_STATE_DOMAINS => m.domains().len() as u64,
            POLICY_STATE_HEADROOM => self.headroom_pct() as u64,
            POLICY_STATE_RATE_LIMIT => self.rate_limit_us() as u64,
            POLICY_STATE_IDLE_DEPTH => self.idle_depth() as u64,
            POLICY_STATE_PARKED => self.parked(),
            POLICY_STATE_BATTERY => {
                self.soc_pct() as u64
                    | (self.level() as u64) << 8
                    | (self.reserve_active() as u64) << 16
                    | (self.degrade_rows().count() as u64) << 24
                    | (self.stale() as u64) << 32
                    | (self.reserve_pct() as u64) << 40
            }
            s if (POLICY_STATE_BATTERY_ROW_BASE..POLICY_STATE_BATTERY_ROW_BASE + POLICY_DEGRADE_ROWS_MAX as u64)
                .contains(&s) =>
            {
                let r = self.degrade_rows().nth((s - POLICY_STATE_BATTERY_ROW_BASE) as usize)?;
                r.level as u64 | (r.battery_pct as u64) << 8 | (r.clear_pct as u64) << 16
            }
            s if (POLICY_STATE_QOS_BASE..POLICY_STATE_QOS_BASE + QOS_CLASSES as u64).contains(&s) => {
                self.qos_domains((s - POLICY_STATE_QOS_BASE) as usize) as u64
            }
            s if (POLICY_STATE_POWER_CAP_BASE..POLICY_STATE_POWER_CAP_BASE + MAX_DOMAINS as u64).contains(&s) => {
                let di = (s - POLICY_STATE_POWER_CAP_BASE) as usize;
                m.domains().get(di)?;
                self.power_cap(di).0 as u64
            }
            s if (POLICY_STATE_CPUS_BASE..POLICY_STATE_CPUS_BASE + MAX_DOMAINS as u64).contains(&s) => {
                m.domains().get((s - POLICY_STATE_CPUS_BASE) as usize)?.cpus as u64
            }
            s if (POLICY_STATE_OPP_BASE..POLICY_STATE_OPP_BASE + MAX_DOMAINS as u64 * POLICY_STATE_OPP_STRIDE)
                .contains(&s) =>
            {
                let k = s - POLICY_STATE_OPP_BASE;
                let d = m.domains().get((k / POLICY_STATE_OPP_STRIDE) as usize)?;
                let o = d.opps().get((k % POLICY_STATE_OPP_STRIDE) as usize)?;
                o.power_mw as u64 | (o.capacity as u64) << 32
            }
            s if (POLICY_STATE_DOMAIN_BASE..POLICY_STATE_DOMAIN_BASE + MAX_DOMAINS as u64).contains(&s) => {
                let di = (s - POLICY_STATE_DOMAIN_BASE) as usize;
                let d = m.domains().get(di)?;
                let (lo, hi) = self.opp_range(di);
                d.opps().len() as u64
                    | (cur_opp(di) as u64) << 8
                    | (lo as u64) << 16
                    | (hi as u64) << 24
                    | (governor::safety_floor_opp(d) as u64) << 32
                    | (d.idle_states().len() as u64) << 40
            }
            _ => return None,
        })
    }

    /// Statistics word `sel` (`POLICY_STATS_*`). `None` when `sel` is unknown. `evals` and `changes` are kept by the scheduler, not here.
    pub fn stats_word(&self, evals: u32, changes: u32, sel: u64) -> Option<u64> {
        Some(match sel {
            POLICY_STATS_EVALS => evals as u64,
            POLICY_STATS_CHANGES => changes as u64,
            POLICY_STATS_APPLIED => self.applied() as u64,
            POLICY_STATS_REFUSED => self.refused() as u64,
            POLICY_STATS_FLOOR_WINS => self.floor_wins() as u64,
            POLICY_STATS_DEGRADES => self.degrades() as u64,
            POLICY_STATS_RESERVE_ENTRIES => self.reserve_entries() as u64,
            POLICY_STATS_STALE_ENTRIES => self.stale_entries() as u64,
            s if (POLICY_STATS_LOG_BASE..POLICY_STATS_LOG_BASE + LOG_LEN as u64).contains(&s) => {
                self.refusal((s - POLICY_STATS_LOG_BASE) as usize)
            }
            s if (POLICY_STATS_LOG_HI_BASE..POLICY_STATS_LOG_HI_BASE + LOG_LEN as u64).contains(&s) => {
                self.refusal_arg_hi((s - POLICY_STATS_LOG_HI_BASE) as usize) as u64
            }
            s if (POLICY_STATS_BY_REASON_BASE..POLICY_STATS_BY_REASON_BASE + POLICY_REFUSED_COUNT as u64)
                .contains(&s) =>
            {
                self.refused_by((s - POLICY_STATS_BY_REASON_BASE) as usize) as u64
            }
            _ => return None,
        })
    }

    fn done(&self, op: Op, arg: u64, r: Result<(), Refusal>) -> Result<(), Refusal> {
        match r {
            Ok(()) => {
                self.applied.fetch_add(1, Relaxed);
            }
            Err(why) => {
                let n = self.refused.fetch_add(1, Relaxed);
                self.by_reason[why as usize].fetch_add(1, Relaxed);
                if !cfg!(feature = "pl-record-canary") {
                    let rec = (op as u64) << 56
                        | (why as u64) << 48
                        | ((n as u64) & 0xFFFF) << 32
                        | (arg & 0xFFFF_FFFF);
                    self.log[n as usize % LOG_LEN].store(rec, Relaxed);
                    self.log_hi[n as usize % LOG_LEN].store((arg >> 32) as u32, Relaxed);
                }
            }
        }
        r
    }

    /// Choose the frequency governor (`POLICY_GOV_*`).
    pub fn set_governor(&self, model: &EnergyModel, gov: u32) -> Result<(), Refusal> {
        let r = if !model.is_present() {
            Err(Refusal::NoModel)
        } else {
            match gov as u64 {
                POLICY_GOV_FIXED => {
                    self.governor.store(GOV_FIXED, Relaxed);
                    Ok(())
                }
                POLICY_GOV_DEADLINE_FLOOR => {
                    self.governor.store(GOV_DEADLINE, Relaxed);
                    Ok(())
                }
                _ => Err(Refusal::Governor),
            }
        };
        self.done(Op::Governor, gov as u64, r)
    }

    /// Restrict domain `domain` to OPPs `min..=max`. `admitted_ppm` is the real-time density on that domain's busiest hart.
    pub fn set_opp_range(
        &self,
        model: &EnergyModel,
        domain: u32,
        min: u32,
        max: u32,
        admitted_ppm: u32,
    ) -> Result<(), Refusal> {
        // Packed in the `POWER_OP_POLICY_OPP_RANGE` argument layout.
        let arg = (domain & 0xFF) | (min & 0xFF) << 8 | (max & 0xFF) << 16;
        let r = (|| {
            if !model.is_present() {
                return Err(Refusal::NoModel);
            }
            let Some(d) = model.domains().get(domain as usize) else {
                return Err(Refusal::Domain);
            };
            if min > max || max as usize >= d.opps().len() {
                return Err(Refusal::Range);
            }
            if (max as usize) < governor::safety_floor_opp(d) && !cfg!(feature = "pl-floor-canary") {
                return Err(Refusal::SafetyFloor);
            }
            if (max as usize) < governor::deadline_floor_opp(d, admitted_ppm) && !cfg!(feature = "pl-floor-canary") {
                return Err(Refusal::DeadlineFloor);
            }
            self.opp_min[domain as usize].store(min as u8, Relaxed);
            self.opp_max[domain as usize].store(max as u8, Relaxed);
            Ok(())
        })();
        self.done(Op::OppRange, arg as u64, r)
    }

    /// Set the schedutil headroom, percent.
    pub fn set_headroom(&self, pct: u32) -> Result<(), Refusal> {
        let r = if (POLICY_HEADROOM_MIN_PCT..=POLICY_HEADROOM_MAX_PCT).contains(&pct) {
            self.headroom_pct.store(pct, Relaxed);
            Ok(())
        } else {
            Err(Refusal::Headroom)
        };
        self.done(Op::Headroom, pct as u64, r)
    }

    /// Set the shortest interval between governor evaluations, microseconds.
    pub fn set_rate_limit(&self, us: u32) -> Result<(), Refusal> {
        let r = if (POLICY_RATE_LIMIT_MIN_US..=POLICY_RATE_LIMIT_MAX_US).contains(&us) {
            self.rate_limit_us.store(us, Relaxed);
            Ok(())
        } else {
            Err(Refusal::RateLimit)
        };
        self.done(Op::RateLimit, us as u64, r)
    }

    /// Limit idle to states `0..=depth`. [`POLICY_IDLE_UNLIMITED`] clears the limit. Refused when `depth` is past every listed state.
    pub fn set_idle_depth(&self, model: &EnergyModel, depth: u32) -> Result<(), Refusal> {
        let deepest = model.domains().iter().map(|d| d.idle_states().len()).max().unwrap_or(0).saturating_sub(1);
        let r = if !model.is_present() {
            Err(Refusal::NoModel)
        } else if depth == POLICY_IDLE_UNLIMITED {
            self.idle_depth.store(NONE_U8, Relaxed);
            Ok(())
        } else if depth as usize > deepest {
            Err(Refusal::IdleDepth)
        } else {
            self.idle_depth.store(depth as u8, Relaxed);
            Ok(())
        };
        self.done(Op::IdleDepth, depth as u64, r)
    }

    /// Cap domain `domain` at `mw` milliwatts. 0 clears the cap. The highest OPP that fits is a ceiling beside the range, and the floors still win. Refused when even the slowest OPP costs more, or when that OPP is below the WCET OPP (I6) or the admitted real-time floor (I1).
    pub fn set_power_cap(&self, model: &EnergyModel, domain: u32, mw: u32, admitted_ppm: u32) -> Result<(), Refusal> {
        let arg = (domain & 0xFF) | mw << 8;
        let r = (|| {
            if !model.is_present() {
                return Err(Refusal::NoModel);
            }
            let Some(d) = model.domains().get(domain as usize) else {
                return Err(Refusal::Domain);
            };
            let opp = if mw == 0 {
                NONE_U8
            } else {
                let Some(top) = d.opps().iter().rposition(|o| o.power_mw <= mw) else {
                    return Err(Refusal::Range);
                };
                if top + 1 == d.opps().len() {
                    NONE_U8
                } else {
                    if top < governor::safety_floor_opp(d) && !cfg!(feature = "pl-limit-canary") {
                        return Err(Refusal::SafetyFloor);
                    }
                    if top < governor::deadline_floor_opp(d, admitted_ppm) && !cfg!(feature = "pl-limit-canary") {
                        return Err(Refusal::DeadlineFloor);
                    }
                    top as u8
                }
            };
            self.power_cap_mw[domain as usize].store(mw, Relaxed);
            self.power_cap_opp[domain as usize].store(opp, Relaxed);
            Ok(())
        })();
        self.done(Op::PowerCap, arg as u64, r)
    }

    /// Park `mask` (bit n is CPU n) and unpark the rest. Parked CPUs are left out of EAS wake placement. They may idle as deep as real-time slack allows. `find_best_cpu` and the fair balancer ignore the mask, so work already queued there stays. With EAS off, nothing is steered away. Taking a CPU offline is hotplug (`Rule::CpuHotplug`).
    /// Refused for CPU 0 (the watchdog), a CPU outside the model, the last CPU of a domain, or a CPU with admitted real-time work (I1). `admitted_ppm[c]` is the density on CPU `c`.
    pub fn set_parked(&self, model: &EnergyModel, mask: u64, admitted_ppm: &[u32]) -> Result<(), Refusal> {
        let r = (|| {
            if !model.is_present() {
                return Err(Refusal::NoModel);
            }
            let covered = model.domains().iter().fold(0u64, |a, d| a | d.cpus);
            if mask & 1 != 0 || mask & !covered != 0 {
                return Err(Refusal::Park);
            }
            if model.domains().iter().any(|d| d.cpus & !mask == 0) {
                return Err(Refusal::Park);
            }
            let rt = (0..MAX_MODEL_CPUS.min(admitted_ppm.len()))
                .any(|c| mask & (1u64 << c) != 0 && admitted_ppm[c] != 0);
            if rt && !cfg!(feature = "pl-limit-canary") {
                return Err(Refusal::DeadlineFloor);
            }
            self.parked.store(mask, Relaxed);
            Ok(())
        })();
        self.done(Op::Park, mask, r)
    }

    /// QoS class `class` may be placed only on domains in `domains` (bit d is domain d). Only wake placement reads this. Refused for an unknown class, an empty mask, a bit past the last domain, or default or latency missing the fastest domain.
    pub fn set_qos_domains(&self, model: &EnergyModel, class: u32, domains: u32) -> Result<(), Refusal> {
        let arg = (class & 0xFF) | domains << 8;
        let r = (|| {
            if !model.is_present() {
                return Err(Refusal::NoModel);
            }
            let n = model.domains().len();
            if class as usize >= QOS_CLASSES || domains == 0 || domains >> n != 0 {
                return Err(Refusal::Qos);
            }
            let fastest = model
                .domains()
                .iter()
                .enumerate()
                .max_by_key(|(i, d)| (d.max_capacity(), core::cmp::Reverse(*i)))
                .map_or(0, |(i, _)| i);
            let must_reach = class as u64 == azos_abi::syscall_nr::QOS_DEFAULT as u64
                || class as u64 == azos_abi::syscall_nr::QOS_LATENCY as u64;
            if must_reach && domains & (1 << fastest) == 0 && !cfg!(feature = "pl-limit-canary") {
                return Err(Refusal::Qos);
            }
            self.qos_domains[class as usize].store(domains as u8, Relaxed);
            Ok(())
        })();
        self.done(Op::QosDomains, arg as u64, r)
    }

    /// Charge in percent, and the degrade level the service holds. Returns the level change, or `None` when the level did not move. Refused above 100%, when no row was declared, or for a level the rows do not name (0 is always allowed) or lighter than they require. At or below the reserve, the reserve hold comes on. After an accepted report, call [`Policy::battery_alive`].
    pub fn report_battery(&self, soc_pct: u32, level: u32) -> Result<Option<LevelChange>, Refusal> {
        let arg = (soc_pct & 0xFF) | level << 8;
        let known = level == 0 || self.degrade_rows().any(|r| r.level as u32 == level);
        let verdict = if self.degrade_rows().next().is_none()
            || soc_pct > 100
            || !known
            || (level as u8) < self.required_level(soc_pct) && !cfg!(feature = "pl-limit-canary")
        {
            Err(Refusal::Battery)
        } else {
            Ok(())
        };
        self.done(Op::Battery, arg as u64, verdict)?;
        let held = soc_pct <= self.reserve_pct() as u32 && !cfg!(feature = "pl-reserve-canary");
        self.soc_pct.store(soc_pct as u8, Relaxed);
        if held && !self.reserve_charge.swap(true, Relaxed) {
            self.reserve_entries.fetch_add(1, Relaxed);
        } else if !held {
            self.reserve_charge.store(false, Relaxed);
        }
        let from = self.level.swap(level as u8, Relaxed);
        if from == level as u8 {
            return Ok(None);
        }
        self.degrades.fetch_add(1, Relaxed);
        Ok(Some(LevelChange { soc_pct: soc_pct as u8, from, to: level as u8 }))
    }

    /// An accepted report arrived at `now` (timer ticks). The age restarts and a stale hold ends. From here the charge alone decides the reserve.
    pub fn battery_alive(&self, now: u64) {
        self.report_at.store(now, Relaxed);
        self.stale.store(false, Relaxed);
    }

    /// At `now`, a report older than the timeout holds the reserve. Returns whether that hold changed. An age equal to the timeout is still fresh.
    pub fn check_report_age(&self, now: u64) -> bool {
        let timeout = self.report_timeout_ticks.load(Relaxed);
        if timeout == 0 {
            return false;
        }
        let stale = now.saturating_sub(self.report_at.load(Relaxed)) > timeout && !cfg!(feature = "pl-stale-canary");
        if self.stale.swap(stale, Relaxed) == stale {
            return false;
        }
        if stale {
            self.stale_entries.fetch_add(1, Relaxed);
        }
        true
    }

    /// Apply domain `d`'s range to `dec`, then let the deadline floor (I1) and the safety floor (I6) win. A cap the floors override is counted.
    pub fn clamp(&self, d: usize, dec: Decision) -> Decision {
        let (lo, hi) = self.opp_range(d);
        // The power cap and a held reserve are extra ceilings. Reserve forces OPP 0. Floors inside `combine` still win.
        let hi = hi.min(self.power_cap(d).1);
        let (lo, hi) = if self.reserve_active() { (0, 0) } else { (lo as usize, hi as usize) };
        let hi = hi.max(lo);
        let su = dec.schedutil.max(lo).min(hi);
        if cfg!(feature = "pl-clamp-canary") {
            // canary: the cap applies to the whole decision, floors included.
            return Decision { opp: dec.opp.max(lo).min(hi), ..dec };
        }
        let out = governor::combine(su, Some(dec.deadline), dec.safety);
        if out.opp > hi {
            self.floor_wins.fetch_add(1, Relaxed);
        }
        out
    }
}

const fn gov_code(g: Governor) -> u8 {
    match g {
        Governor::Fixed => GOV_FIXED,
        Governor::Schedutil => GOV_SCHEDUTIL,
        Governor::DeadlineFloor => GOV_DEADLINE,
    }
}
