// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What each performance domain can run at, and what that costs. A domain is the CPUs that share one clock. OPPs are `{freq_khz, capacity, power_mw}`, slowest first. Idle states are shallowest first. Capacity is on [`CAPACITY_SCALE`]: 1024 is the fastest CPU at its fastest OPP.
//!
//! [`resolve`] tries the signed topology, then the DTB, then CPUID core types (only when the DTB has no OPP table), then a firmware clock range. A model that fails [`EnergyModel::validate`] is dropped. A topology failure does not fall through. The signed file named that model, and a substitute is one the signer never saw.

/// Performance domains one model holds. A set of them is a `u32`.
pub const MAX_DOMAINS: usize = azos_limits::ENERGY_MAX_DOMAINS as usize;
const _: () = assert!(MAX_DOMAINS >= 1 && MAX_DOMAINS <= 32);
/// Operating points per domain. An index is a `u8`, and 255 means none.
pub const MAX_OPPS: usize = azos_limits::ENERGY_MAX_OPPS as usize;
const _: () = assert!(MAX_OPPS >= 2 && MAX_OPPS < 255);
/// Idle states per domain.
pub const MAX_IDLE_STATES: usize = 4;
/// Bytes of an idle-state name.
pub const IDLE_NAME_LEN: usize = 16;
/// Capacity of the fastest CPU at its fastest OPP.
pub const CAPACITY_SCALE: u16 = 1024;
/// CPUs a domain's mask can name (`cpus` is a `u64`).
pub const MAX_MODEL_CPUS: usize = 64;

/// One operating point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opp {
    /// Core clock, kHz.
    pub freq_khz: u32,
    /// Work per unit time at this OPP, on [`CAPACITY_SCALE`].
    pub capacity: u16,
    /// Power of one CPU in the domain, running flat out at this OPP, mW. Not the whole domain.
    pub power_mw: u32,
}

impl Opp {
    /// All zero.
    pub const EMPTY: Self = Self { freq_khz: 0, capacity: 0, power_mw: 0 };
}

/// One idle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdleState {
    name: [u8; IDLE_NAME_LEN],
    name_len: u8,
    /// Time from the wake-up event to running again, us.
    pub exit_latency_us: u32,
    /// Shortest stay for which entering the state saves energy, us.
    pub target_residency_us: u32,
    /// Power of one CPU in this state, mW. 0 means unknown. A DTB does not carry it.
    pub power_mw: u32,
    /// Context is lost on entry. The DTB does not say so. PSCI `power_state` does, and boot copies that from the state the arch actually enters. Real-time never enters one ([`crate::idle::allowed`]).
    pub loses_context: bool,
}

impl IdleState {
    /// All zero, no name.
    pub const EMPTY: Self = Self {
        name: [0; IDLE_NAME_LEN],
        name_len: 0,
        exit_latency_us: 0,
        target_residency_us: 0,
        power_mw: 0,
        loses_context: false,
    };

    /// A state named `name` (truncated to [`IDLE_NAME_LEN`] bytes).
    pub fn new(name: &[u8], exit_latency_us: u32, target_residency_us: u32, power_mw: u32) -> Self {
        let mut s = Self { exit_latency_us, target_residency_us, power_mw, ..Self::EMPTY };
        let n = name.len().min(IDLE_NAME_LEN);
        s.name[..n].copy_from_slice(&name[..n]);
        s.name_len = n as u8;
        s
    }

    /// The name's bytes.
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
}

/// CPUs sharing one clock, with their OPPs and idle states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerfDomain {
    /// Member CPUs. Bit `n` is CPU `n`, the same encoding as a profile's `cpu_mask`.
    pub cpus: u64,
    /// Clock the WCET bounds were measured at, kHz (I6). 0: nobody stated it, and Kconfig `ENERGY_WCET_UNSTATED` says the floor.
    pub wcet_ref_khz: u32,
    opps: [Opp; MAX_OPPS],
    n_opps: u8,
    idle: [IdleState; MAX_IDLE_STATES],
    n_idle: u8,
}

impl PerfDomain {
    /// No CPU, no OPP, no idle state.
    pub const EMPTY: Self = Self {
        cpus: 0,
        wcet_ref_khz: 0,
        opps: [Opp::EMPTY; MAX_OPPS],
        n_opps: 0,
        idle: [IdleState::EMPTY; MAX_IDLE_STATES],
        n_idle: 0,
    };

    /// An empty domain over `cpus`.
    pub const fn new(cpus: u64) -> Self {
        Self { cpus, ..Self::EMPTY }
    }

    /// Operating points, in declaration order. [`EnergyModel::validate`] requires slowest first.
    pub fn opps(&self) -> &[Opp] {
        &self.opps[..self.n_opps as usize]
    }

    /// Idle states, in declaration order. [`EnergyModel::validate`] requires shallowest first.
    pub fn idle_states(&self) -> &[IdleState] {
        &self.idle[..self.n_idle as usize]
    }

    /// Append an OPP. `Err(())` when [`MAX_OPPS`] are already there.
    pub fn push_opp(&mut self, opp: Opp) -> Result<(), ()> {
        if self.n_opps as usize >= MAX_OPPS {
            return Err(());
        }
        self.opps[self.n_opps as usize] = opp;
        self.n_opps += 1;
        Ok(())
    }

    /// Bit `d - 1` of `depths` marks listed state `d` as losing context. Depth 0 (`wfi`) never does. Bits past the states this domain has are ignored.
    pub fn mark_context_loss(&mut self, depths: u8) {
        for d in 1..self.n_idle as usize {
            if depths >> (d - 1) & 1 != 0 {
                self.idle[d].loses_context = true;
            }
        }
    }

    /// Append an idle state. `Err(())` when [`MAX_IDLE_STATES`] are there.
    pub fn push_idle(&mut self, s: IdleState) -> Result<(), ()> {
        if self.n_idle as usize >= MAX_IDLE_STATES {
            return Err(());
        }
        self.idle[self.n_idle as usize] = s;
        self.n_idle += 1;
        Ok(())
    }

    /// Capacity of the fastest OPP. Once validated that is the last one. 0 when the domain has none.
    pub fn max_capacity(&self) -> u16 {
        self.opps().last().map_or(0, |o| o.capacity)
    }
}

/// Where a model came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelSource {
    /// No model. Every CPU keeps today's behaviour.
    None,
    /// The signed topology's `[energy.domain.*]` sections.
    Topology,
    /// The DTB's `operating-points-v2` / `idle-states`.
    Dtb,
    /// CPUID core types on a hybrid x86 part. Capacity comes from the class. Power is in relative units ([`EnergyModel::from_core_classes`]).
    Cpuid,
    /// A firmware clock range, from the Pi VideoCore mailbox. Power is a placeholder ([`EnergyModel::from_clock_range`]).
    Firmware,
}

impl ModelSource {
    /// Short name for the boot log, in lower case.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Topology => "topology",
            Self::Dtb => "dtb",
            Self::Cpuid => "cpuid",
            Self::Firmware => "firmware",
        }
    }
}

/// The energy model of the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnergyModel {
    /// Where it came from; [`ModelSource::None`] for an empty model.
    pub source: ModelSource,
    domains: [PerfDomain; MAX_DOMAINS],
    n_domains: u8,
}

impl EnergyModel {
    /// No model.
    pub const NONE: Self =
        Self { source: ModelSource::None, domains: [PerfDomain::EMPTY; MAX_DOMAINS], n_domains: 0 };

    /// An empty model that will be filled from `source`.
    pub const fn from_source(source: ModelSource) -> Self {
        Self { source, ..Self::NONE }
    }

    /// Whether any model was declared. Validity is a separate question.
    #[inline]
    pub fn is_present(&self) -> bool {
        !matches!(self.source, ModelSource::None)
    }

    /// The domains, in declaration order.
    pub fn domains(&self) -> &[PerfDomain] {
        &self.domains[..self.n_domains as usize]
    }

    /// The domain most recently pushed, so a parser can fill it in. `None` when the model is still empty.
    pub fn last_domain_mut(&mut self) -> Option<&mut PerfDomain> {
        match self.n_domains {
            0 => None,
            n => Some(&mut self.domains[n as usize - 1]),
        }
    }

    /// [`PerfDomain::mark_context_loss`] for domain `domain`. A domain index past the end is ignored.
    pub fn mark_context_loss(&mut self, domain: usize, depths: u8) {
        if domain < self.n_domains as usize {
            self.domains[domain].mark_context_loss(depths);
        }
    }

    /// Append a domain. `Err(())` when [`MAX_DOMAINS`] are already there.
    pub fn push_domain(&mut self, d: PerfDomain) -> Result<(), ()> {
        if self.n_domains as usize >= MAX_DOMAINS {
            return Err(());
        }
        self.domains[self.n_domains as usize] = d;
        self.n_domains += 1;
        Ok(())
    }

    /// How many OPPs the model holds, across every domain. The boot log prints this.
    pub fn opp_count(&self) -> usize {
        self.domains().iter().map(|d| d.opps().len()).sum()
    }

    /// The domain CPU `cpu` belongs to.
    pub fn domain_of(&self, cpu: usize) -> Option<&PerfDomain> {
        if cpu >= MAX_MODEL_CPUS {
            return None;
        }
        self.domains().iter().find(|d| d.cpus & (1u64 << cpu) != 0)
    }

    /// Check the model against `num_cpus` CPUs. Every CPU sits in exactly one domain. OPPs get strictly faster, no less capable, and strictly more expensive, and some domain reaches 1024. Idle exit latency does not fall. Residency is at least that latency. Known idle power does not rise. The first fault is returned, in that order.
    pub fn validate(&self, num_cpus: usize) -> Result<(), ModelFault> {
        if cfg!(feature = "validate-canary") {
            return Ok(());
        }
        let num_cpus = num_cpus.min(MAX_MODEL_CPUS);
        if self.n_domains == 0 {
            return Err(ModelFault::NoDomains);
        }
        let mut seen = 0u64;
        let mut full = false;
        for (di, d) in self.domains().iter().enumerate() {
            let di = di as u8;
            if d.cpus == 0 {
                return Err(ModelFault::EmptyCpuMask { domain: di });
            }
            let past = if num_cpus >= 64 { 0 } else { d.cpus >> num_cpus };
            if past != 0 {
                return Err(ModelFault::CpuAbsent { domain: di, cpu: (past.trailing_zeros() as usize + num_cpus) as u8 });
            }
            if d.cpus & seen != 0 {
                return Err(ModelFault::CpuInTwoDomains { domain: di, cpu: (d.cpus & seen).trailing_zeros() as u8 });
            }
            seen |= d.cpus;
            if d.opps().is_empty() {
                return Err(ModelFault::NoOpps { domain: di });
            }
            let mut prev = Opp::EMPTY;
            for (oi, o) in d.opps().iter().enumerate() {
                let at = (di, oi as u8);
                if o.freq_khz == 0 {
                    return Err(ModelFault::ZeroFrequency { domain: at.0, opp: at.1 });
                }
                if o.capacity == 0 || o.capacity > CAPACITY_SCALE {
                    return Err(ModelFault::CapacityOutOfRange { domain: at.0, opp: at.1 });
                }
                if o.power_mw == 0 {
                    return Err(ModelFault::ZeroPower { domain: at.0, opp: at.1 });
                }
                if oi > 0 {
                    if o.freq_khz <= prev.freq_khz {
                        return Err(ModelFault::FrequencyNotIncreasing { domain: at.0, opp: at.1 });
                    }
                    if o.capacity < prev.capacity {
                        return Err(ModelFault::CapacityDecreasing { domain: at.0, opp: at.1 });
                    }
                    if o.power_mw <= prev.power_mw {
                        return Err(ModelFault::PowerNotIncreasing { domain: at.0, opp: at.1 });
                    }
                }
                prev = *o;
            }
            full |= d.max_capacity() == CAPACITY_SCALE;
            let mut prev_idle: Option<IdleState> = None;
            for (si, s) in d.idle_states().iter().enumerate() {
                let at = (di, si as u8);
                if s.name_len == 0 {
                    return Err(ModelFault::IdleNameEmpty { domain: at.0, state: at.1 });
                }
                if s.target_residency_us < s.exit_latency_us {
                    return Err(ModelFault::ResidencyBelowLatency { domain: at.0, state: at.1 });
                }
                if let Some(p) = prev_idle {
                    if s.exit_latency_us < p.exit_latency_us {
                        return Err(ModelFault::ExitLatencyDecreasing { domain: at.0, state: at.1 });
                    }
                    if s.power_mw != 0 && p.power_mw != 0 && s.power_mw > p.power_mw {
                        return Err(ModelFault::IdlePowerIncreasing { domain: at.0, state: at.1 });
                    }
                }
                prev_idle = Some(*s);
            }
        }
        let all = if num_cpus >= 64 { u64::MAX } else { (1u64 << num_cpus) - 1 };
        if seen & all != all {
            return Err(ModelFault::CpuUncovered { cpu: (!seen & all).trailing_zeros() as u8 });
        }
        if !full {
            return Err(ModelFault::NoFullCapacity);
        }
        Ok(())
    }
}

/// Core type reported by CPUID. Intel leaf 0x1A, AMD leaf 0x80000026.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreClass {
    /// The CPU does not claim to be part of a hybrid machine.
    Uniform,
    /// A performance core. Intel P-core, or AMD Zen 5.
    Performance,
    /// An efficiency core. Intel E-core, or AMD Zen 5c.
    Efficiency,
    /// A core type this code does not recognise, or no answer at all because the CPU never came up.
    Unknown,
}

/// Efficiency-core capacity on [`CAPACITY_SCALE`]. CPUID names the class, not the speed. About 0.6 of a sibling performance core. A machine that can read the real figure should put that number in the topology.
pub const CPUID_EFFICIENCY_CAPACITY: u16 = 600;
/// Relative power of one performance core. Not milliwatts. CPUID cannot read power, so only the ratio against [`CPUID_EFFICIENCY_POWER_MW`] is meaningful. A cap expressed in mW does not apply to these numbers.
pub const CPUID_PERFORMANCE_POWER_MW: u32 = 6000;
/// Relative power of one efficiency core. Same caveat as [`CPUID_PERFORMANCE_POWER_MW`].
pub const CPUID_EFFICIENCY_POWER_MW: u32 = 1800;

impl EnergyModel {
    /// One domain per core class, and one OPP at `ref_khz`. That frequency is the TSC rate: a label, not a clock this code sets. CPUs past [`MAX_MODEL_CPUS`] are dropped.
    ///
    /// `Ok(None)` means the machine is symmetric and there is nothing to add. `Err(CoreClassUnknown)` means some CPU is `Unknown` among CPUs that do report a type. Guessing the class could put a task on the wrong kind of core.
    pub fn from_core_classes(classes: &[CoreClass], ref_khz: u32) -> Result<Option<Self>, ModelFault> {
        let classes = &classes[..classes.len().min(MAX_MODEL_CPUS)];
        let typed = classes.iter().any(|c| matches!(c, CoreClass::Performance | CoreClass::Efficiency));
        if let Some(cpu) = classes.iter().position(|c| match c {
            CoreClass::Unknown => true,
            CoreClass::Uniform => typed,
            _ => false,
        }) {
            return Err(ModelFault::CoreClassUnknown { cpu: cpu as u8 });
        }
        let mask = |want: CoreClass| {
            classes.iter().enumerate().filter(|(_, c)| **c == want).fold(0u64, |m, (i, _)| m | 1u64 << i)
        };
        let (perf, eff) = (mask(CoreClass::Performance), mask(CoreClass::Efficiency));
        if perf == 0 || eff == 0 {
            return Ok(None);
        }
        let mut m = Self::from_source(ModelSource::Cpuid);
        for (cpus, capacity, power_mw) in [
            (perf, CAPACITY_SCALE, CPUID_PERFORMANCE_POWER_MW),
            (eff, CPUID_EFFICIENCY_CAPACITY, CPUID_EFFICIENCY_POWER_MW),
        ] {
            let mut d = PerfDomain::new(cpus);
            // One OPP and two domains fit inside [`MAX_OPPS`] and [`MAX_DOMAINS`].
            let _ = d.push_opp(Opp { freq_khz: ref_khz, capacity, power_mw });
            let _ = m.push_domain(d);
        }
        Ok(Some(m))
    }

    /// [`Self::from_core_classes`] for CPUs `0..n`. `None` from `report` is treated as `Unknown`, which refuses the model. `missing` names those CPUs.
    pub fn from_core_reports(
        n: usize,
        ref_khz: u32,
        report: impl Fn(usize) -> Option<CoreClass>,
    ) -> CoreReports {
        let n = n.min(MAX_MODEL_CPUS);
        let mut classes = [CoreClass::Unknown; MAX_MODEL_CPUS];
        let mut missing = 0u64;
        for (cpu, c) in classes.iter_mut().enumerate().take(n) {
            match report(cpu) {
                Some(k) => *c = k,
                None => missing |= 1u64 << cpu,
            }
        }
        CoreReports { model: Self::from_core_classes(&classes[..n], ref_khz).transpose(), missing }
    }
}

/// Placeholder top-of-table power, mW, about a Cortex-A76. Nobody measured it. A signed topology replaces the whole table.
pub const FIRMWARE_PLACEHOLDER_MAX_POWER_MW: u32 = 2000;

impl EnergyModel {
    /// One domain over `cpus`, built from a firmware clock range (the Pi mailbox). Points start at `min_khz`, step by `step_khz`, and end on `max_khz` so capacity reaches [`CAPACITY_SCALE`]. A range that will not fit is given a coarser step, down to [`MAX_OPPS`] points.
    ///
    /// Capacity is linear in the clock. Power starts from the placeholder and falls with the cube of the clock, because voltage tracks frequency, then each step is bumped so it costs more than the one below. The figures only order the OPPs. This model has a single domain. `Err(ClockRangeDegenerate)` covers a zero or inverted range, a zero step, or no CPU.
    pub fn from_clock_range(cpus: u64, min_khz: u32, max_khz: u32, step_khz: u32) -> Result<Self, ModelFault> {
        if !cfg!(feature = "firmware-model-canary") && (cpus == 0 || step_khz == 0 || min_khz == 0 || min_khz >= max_khz) {
            return Err(ModelFault::ClockRangeDegenerate);
        }
        let span = u64::from(max_khz.saturating_sub(min_khz));
        let wanted = span.div_ceil(u64::from(step_khz.max(1)));
        // [`MAX_OPPS`] points leave [`MAX_OPPS`] - 1 gaps between them.
        let step = u64::from(step_khz) * wanted.div_ceil((MAX_OPPS - 1) as u64).max(1);
        let mut m = Self::from_source(ModelSource::Firmware);
        let mut d = PerfDomain::new(cpus);
        let mut prev_power = 0u32;
        for i in 0..MAX_OPPS as u64 {
            let grid = u64::from(min_khz) + i * step;
            // The last OPP is `max_khz` itself, rather than the next grid point past it.
            let top = grid >= u64::from(max_khz);
            let at = if top && !cfg!(feature = "firmware-model-canary") { max_khz } else { grid as u32 };
            let capacity = (u64::from(at) * u64::from(CAPACITY_SCALE) / u64::from(max_khz.max(1))).clamp(1, u64::from(u16::MAX)) as u16;
            let cubic = (u128::from(FIRMWARE_PLACEHOLDER_MAX_POWER_MW) * u128::from(at).pow(3))
                .div_ceil(u128::from(max_khz.max(1)).pow(3)) as u32;
            let power_mw = cubic.max(prev_power + 1);
            prev_power = power_mw;
            d.push_opp(Opp { freq_khz: at, capacity, power_mw }).map_err(|_| ModelFault::TooManyOpps { domain: 0 })?;
            if top {
                break;
            }
        }
        m.push_domain(d).map_err(|_| ModelFault::TooManyDomains)?;
        Ok(m)
    }
}

/// What [`EnergyModel::from_core_reports`] made of the CPUs' reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreReports {
    /// The shape [`resolve`] expects. `None` when the machine is symmetric.
    pub model: Option<Result<EnergyModel, ModelFault>>,
    /// CPUs that reported nothing, one bit per CPU.
    pub missing: u64,
}

// Utilisation here is capacity-invariant: a share of the fastest CPU at its fastest OPP.

/// A CPU counts as full at this percent of its domain's fastest OPP. Same 80% Linux uses.
pub const EAS_FIT_PCT: u64 = 80;

/// Same headroom schedutil uses, so placement predicts the OPP the governor will pick.
const EAS_HEADROOM_PCT: u64 = crate::governor::HEADROOM_PCT as u64;

/// A migration has to save more than `1/EAS_STAY_DIV` of the cost of staying. The model cannot see the cold cache the move pays for.
const EAS_STAY_DIV: u64 = 16;

/// What [`EnergyModel::eas_pick`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EasChoice {
    /// Place the task on this CPU.
    Cpu(usize),
    /// A candidate is already full, or the task fits nowhere. The energy comparison does not hold, and the caller falls back to balancing load.
    Overutilised,
}

/// Busy fraction `busy` (on [`crate::SCALE`]) of a CPU whose capacity is `capacity`, as a share of the fastest CPU at its fastest OPP.
#[inline]
pub fn invariant_util(busy: u32, capacity: u16) -> u32 {
    (busy as u64 * capacity as u64 / crate::SCALE as u64) as u32
}

#[inline]
fn eas_fits(util: u64, cap: u16) -> bool {
    util * 100 < cap as u64 * EAS_FIT_PCT
}

/// Utilisation of `cpu` from `util`. A CPU past the end of the slice counts as 0.
#[inline]
fn eas_util_of(util: &[u32], cpu: usize) -> u64 {
    util.get(cpu).copied().unwrap_or(0) as u64
}

impl EnergyModel {
    /// True when two domains disagree on their fastest OPP. Only then does placement move the cost by more than the choice of idle state.
    pub fn is_asymmetric(&self) -> bool {
        match self.domains().split_first() {
            Some((first, rest)) => rest.iter().any(|d| d.max_capacity() != first.max_capacity()),
            None => false,
        }
    }

    /// True when some CPU in `cpus` does not fit on its domain's fastest OPP. A CPU that belongs to no domain is skipped.
    pub fn eas_overutilised(&self, util: &[u32], cpus: u64) -> bool {
        self.domains().iter().any(|d| {
            let mut m = d.cpus & cpus;
            while m != 0 {
                let c = m.trailing_zeros() as usize;
                m &= m - 1;
                if !eas_fits(eas_util_of(util, c), d.max_capacity()) {
                    return true;
                }
            }
            false
        })
    }

    /// Cheapest CPU for a task whose utilisation is `task_util`. `util` is each CPU without that task. Only candidates may be chosen. Other CPUs still count in the cost, but they are not tested for being full.
    ///
    /// A domain runs at the lowest OPP that covers its busiest CPU plus headroom. Cost is `power(OPP) * sum(util) / capacity(OPP)`. Only the task's own domain changes, so only that domain is compared. In each domain the roomiest candidate the task fits, and `prev_cpu`, are tried. A move happens only when the saving beats [`EAS_STAY_DIV`]. [`EasChoice::Overutilised`] when a candidate is full or the task fits nowhere.
    pub fn eas_pick(&self, util: &[u32], task_util: u32, prev_cpu: usize, candidates: u64) -> EasChoice {
        if self.eas_overutilised(util, candidates) {
            return EasChoice::Overutilised;
        }
        let task = task_util as u64;
        // Cost of `d` with the task placed on `at`. Each CPU is counted once.
        let cost = |d: &PerfDomain, at: Option<usize>| -> u64 {
            let (mut max, mut sum) = (0u64, 0u64);
            let mut m = d.cpus;
            while m != 0 {
                let c = m.trailing_zeros() as usize;
                m &= m - 1;
                let u = eas_util_of(util, c) + if at == Some(c) { task } else { 0 };
                max = max.max(u);
                sum += u;
            }
            let need = (max * (100 + EAS_HEADROOM_PCT)).div_ceil(100);
            let opps = d.opps();
            let Some(top) = opps.len().checked_sub(1) else { return 0 };
            let o = &opps[crate::governor::lowest_opp_with_capacity(d, need).min(top)];
            o.power_mw as u64 * sum * 1024 / o.capacity.max(1) as u64
        };
        let mut best: Option<(u64, usize)> = None;
        let mut prev: Option<u64> = None;
        for d in self.domains() {
            let mut reach = d.cpus & candidates;
            if reach == 0 {
                continue;
            }
            // Roomiest candidate the task still fits. That choice lifts the domain OPP the least.
            let mut roomiest: Option<(u64, usize)> = None;
            while reach != 0 {
                let c = reach.trailing_zeros() as usize;
                reach &= reach - 1;
                let u = eas_util_of(util, c);
                if eas_fits(u + task, d.max_capacity()) && roomiest.is_none_or(|(least, _)| u < least) {
                    roomiest = Some((u, c));
                }
            }
            let Some((_, room)) = roomiest else { continue };
            let before = cost(d, None);
            let mut try_cpu = |c: usize| {
                let delta = cost(d, Some(c)).saturating_sub(before);
                if c == prev_cpu {
                    prev = Some(delta);
                }
                if best.is_none_or(|(b, _)| delta < b) {
                    best = Some((delta, c));
                }
            };
            try_cpu(room);
            if prev_cpu != room
                && prev_cpu < MAX_MODEL_CPUS
                && d.cpus & candidates & (1u64 << prev_cpu) != 0
                && eas_fits(eas_util_of(util, prev_cpu) + task, d.max_capacity())
            {
                try_cpu(prev_cpu);
            }
        }
        match (best, prev) {
            (None, _) => EasChoice::Overutilised,
            (Some((_, cpu)), None) => EasChoice::Cpu(cpu),
            (Some((delta, cpu)), Some(stay)) => {
                if cpu != prev_cpu && stay - delta > stay / EAS_STAY_DIV {
                    EasChoice::Cpu(cpu)
                } else {
                    EasChoice::Cpu(prev_cpu)
                }
            }
        }
    }
}

/// Why a model was refused, or could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelFault {
    /// No domain declared.
    NoDomains,
    /// More than [`MAX_DOMAINS`] domains.
    TooManyDomains,
    /// More than [`MAX_OPPS`] OPPs in a domain.
    TooManyOpps {
        /// Domain index.
        domain: u8,
    },
    /// More than [`MAX_IDLE_STATES`] idle states in a domain.
    TooManyIdleStates {
        /// Domain index.
        domain: u8,
    },
    /// A domain names no CPU.
    EmptyCpuMask {
        /// Domain index.
        domain: u8,
    },
    /// A domain names a CPU this machine does not have.
    CpuAbsent {
        /// Domain index.
        domain: u8,
        /// The first such CPU.
        cpu: u8,
    },
    /// A CPU is in two domains.
    CpuInTwoDomains {
        /// The second domain naming it.
        domain: u8,
        /// The CPU.
        cpu: u8,
    },
    /// A CPU of this machine is in no domain.
    CpuUncovered {
        /// The first such CPU.
        cpu: u8,
    },
    /// A domain has no OPP.
    NoOpps {
        /// Domain index.
        domain: u8,
    },
    /// An OPP's frequency is zero.
    ZeroFrequency {
        /// Domain index.
        domain: u8,
        /// OPP index.
        opp: u8,
    },
    /// An OPP is not faster than the one before it.
    FrequencyNotIncreasing {
        /// Domain index.
        domain: u8,
        /// OPP index.
        opp: u8,
    },
    /// An OPP's capacity is 0 or above 1024.
    CapacityOutOfRange {
        /// Domain index.
        domain: u8,
        /// OPP index.
        opp: u8,
    },
    /// A faster OPP has less capacity than a slower one.
    CapacityDecreasing {
        /// Domain index.
        domain: u8,
        /// OPP index.
        opp: u8,
    },
    /// An OPP's power is zero. From a DTB, that usually means the property was absent.
    ZeroPower {
        /// Domain index.
        domain: u8,
        /// OPP index.
        opp: u8,
    },
    /// A faster OPP does not cost more power than a slower one.
    PowerNotIncreasing {
        /// Domain index.
        domain: u8,
        /// OPP index.
        opp: u8,
    },
    /// No domain reaches capacity 1024 at its fastest OPP.
    NoFullCapacity,
    /// An idle state has no name.
    IdleNameEmpty {
        /// Domain index.
        domain: u8,
        /// State index.
        state: u8,
    },
    /// A deeper idle state wakes faster than a shallower one.
    ExitLatencyDecreasing {
        /// Domain index.
        domain: u8,
        /// State index.
        state: u8,
    },
    /// An idle state's target residency is below its exit latency.
    ResidencyBelowLatency {
        /// Domain index.
        domain: u8,
        /// State index.
        state: u8,
    },
    /// A deeper idle state costs more power than a shallower one.
    IdlePowerIncreasing {
        /// Domain index.
        domain: u8,
        /// State index.
        state: u8,
    },
    /// DTB: an OPP has no `opp-hz`, or the frequency does not fit in kHz in a `u32`.
    DtBadFrequency,
    /// DTB: a phandle (`operating-points-v2` or `cpu-idle-states`) names no node that was read.
    DtUnknownPhandle,
    /// DTB: some CPUs name an OPP table and others do not.
    DtPartialTables,
    /// DTB: a table that was read overflowed what the extractor keeps.
    DtTruncated,
    /// CPUID: this CPU's core type is unknown, or it reports none while its siblings do ([`EnergyModel::from_core_classes`]).
    CoreClassUnknown {
        /// The first such CPU.
        cpu: u8,
    },
    /// The firmware clock range cannot make a table ([`EnergyModel::from_clock_range`]). Zero minimum, minimum not below maximum, zero step, or no CPU.
    ClockRangeDegenerate,
}

/// Energy policy. Only the signed topology sets it. No Kconfig symbol and no `CONFIG.INI` key does. `Performance` is today's behaviour (I4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnergyMode {
    /// No energy decision is taken. Today's behaviour (I4).
    Performance,
    /// Save energy only where that costs no admitted guarantee.
    Balanced,
    /// Prefer battery life over throughput.
    Endurance,
}

/// CPU a misfit task should move to, or `None` to stay. `eas` is the wake placement. `Some(None)` means the task fits nothing. Wake and migration have to agree, or the task pays both costs every period. On `Endurance` a task that fits nothing stays. Capacities are at the current OPP, so heat can leave a big CPU no bigger than the one the task is already on.
pub fn misfit_policy(
    mode: EnergyMode,
    eas: Option<Option<usize>>,
    here: Option<u16>,
    capacity_of: impl Fn(usize) -> Option<u16>,
    to: usize,
) -> Option<usize> {
    let to = match eas {
        Some(Some(c)) => c,
        Some(None) if mode == EnergyMode::Endurance => return None,
        _ => to,
    };
    match (here, capacity_of(to)) {
        (Some(h), Some(t)) if t <= h => None,
        _ => Some(to),
    }
}

impl EnergyMode {
    /// The mode of a topology that names none (Kconfig `ENERGY_MODE`).
    pub const UNSTATED: Self = Self::from_kconfig(azos_limits::ENERGY_MODE_BALANCED, azos_limits::ENERGY_MODE_ENDURANCE);

    /// The mode the two Kconfig choices name; neither is `Performance`.
    pub const fn from_kconfig(balanced: bool, endurance: bool) -> Self {
        if balanced {
            Self::Balanced
        } else if endurance {
            Self::Endurance
        } else {
            Self::Performance
        }
    }

    /// Parse the topology's spelling.
    pub fn from_str(s: &[u8]) -> Option<Self> {
        match s {
            b"performance" => Some(Self::Performance),
            b"balanced" => Some(Self::Balanced),
            b"endurance" => Some(Self::Endurance),
            _ => None,
        }
    }

    /// The topology's spelling.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Performance => "performance",
            Self::Balanced => "balanced",
            Self::Endurance => "endurance",
        }
    }
}

/// What a topology declares about energy: the mode and, optionally, a model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnergySpec {
    /// The energy mode.
    pub mode: EnergyMode,
    /// The model. [`EnergyModel::NONE`] when the topology declares none.
    pub model: EnergyModel,
}

impl EnergySpec {
    /// A topology that says nothing of energy.
    pub const DEFAULT: Self = Self { mode: EnergyMode::UNSTATED, model: EnergyModel::NONE };
}

/// How [`resolve`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolution {
    /// The source of the model in use ([`ModelSource::None`] = no model).
    pub source: ModelSource,
    /// The topology declared a model, and that model was refused.
    pub topology_fault: Option<ModelFault>,
    /// The DTB carried a model, the topology had none, and the DTB model was refused or could not be built.
    pub dtb_fault: Option<ModelFault>,
    /// Topology and DTB declared nothing. CPUID core types were refused, or could not be built.
    pub cpuid_fault: Option<ModelFault>,
    /// Nothing earlier applied. The firmware clock range was refused, or could not be built.
    pub firmware_fault: Option<ModelFault>,
}

/// Take the topology when it declares a valid model. A failure there does not fall through. Otherwise the DTB, then CPUID, then the firmware clock range, then none. Firmware power is a placeholder. Measured numbers belong in the signed topology. `None` means that source said nothing. `Some(Err)` means it spoke and the model was refused.
pub fn resolve(
    topology: &EnergyModel,
    dtb: Option<Result<EnergyModel, ModelFault>>,
    cpuid: Option<Result<EnergyModel, ModelFault>>,
    firmware: Option<Result<EnergyModel, ModelFault>>,
    num_cpus: usize,
) -> (EnergyModel, Resolution) {
    let mut r = Resolution {
        source: ModelSource::None,
        topology_fault: None,
        dtb_fault: None,
        cpuid_fault: None,
        firmware_fault: None,
    };
    if topology.is_present() {
        match topology.validate(num_cpus) {
            Ok(()) => {
                r.source = ModelSource::Topology;
                let mut m = *topology;
                m.source = ModelSource::Topology;
                return (m, r);
            }
            Err(f) => {
                r.topology_fault = Some(f);
                return (EnergyModel::NONE, r);
            }
        }
    }
    match dtb {
        None => resolve_reported(cpuid, firmware, num_cpus, r),
        Some(Err(f)) => {
            r.dtb_fault = Some(f);
            (EnergyModel::NONE, r)
        }
        Some(Ok(m)) => match m.validate(num_cpus) {
            Ok(()) => {
                r.source = ModelSource::Dtb;
                let mut m = m;
                m.source = ModelSource::Dtb;
                (m, r)
            }
            Err(f) => {
                r.dtb_fault = Some(f);
                (EnergyModel::NONE, r)
            }
        },
    }
}

/// CPUID when it offered a model, otherwise the firmware clock range. Either way, only if it validates.
fn resolve_reported(
    cpuid: Option<Result<EnergyModel, ModelFault>>,
    firmware: Option<Result<EnergyModel, ModelFault>>,
    num_cpus: usize,
    mut r: Resolution,
) -> (EnergyModel, Resolution) {
    let (source, candidate) = match (cpuid, firmware) {
        (None, None) => return (EnergyModel::NONE, r),
        (Some(c), _) => (ModelSource::Cpuid, c),
        (None, Some(f)) => (ModelSource::Firmware, f),
    };
    let checked = candidate.and_then(|m| m.validate(num_cpus).map(|()| m));
    match checked {
        Ok(mut m) => {
            r.source = source;
            m.source = source;
            (m, r)
        }
        Err(f) => {
            match source {
                ModelSource::Firmware => r.firmware_fault = Some(f),
                _ => r.cpuid_fault = Some(f),
            }
            (EnergyModel::NONE, r)
        }
    }
}
