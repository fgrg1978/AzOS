// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Decisions for the power policy server. This file makes no syscalls.
//! Profiles, the steps that push one through [`PowerPolicy`], and the reply to a refusal.
//! `main.rs` implements the trait on the kernel `Power` interface.
//! `tests/host/power-tests` runs this same code against a scripted kernel.
//!
//! A profile asks. The kernel answers with a verdict. [`fallback`] is the only
//! choice this program makes about a refusal.

use azos_power::*;

/// Three presets. The signed topology's `[energy] mode` names one (`POLICY_STATE_MODE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    /// No frequency request, nothing capped. The machine's ordinary behaviour.
    Performance,
    /// Schedutil, bounded by the deadline and safety floors.
    Balanced,
    /// Balanced, with a lower OPP cap, less headroom, and a slower governor.
    Endurance,
}

impl Preset {
    /// Preset the kernel mode word (`POLICY_STATE_MODE`) names.
    pub fn from_mode(w: u64) -> Option<Self> {
        match w {
            0 => Some(Self::Performance),
            1 => Some(Self::Balanced),
            2 => Some(Self::Endurance),
            _ => None,
        }
    }
    /// Preset named on the command line.
    pub fn from_name(s: &[u8]) -> Option<Self> {
        match s {
            b"performance" => Some(Self::Performance),
            b"balanced" => Some(Self::Balanced),
            b"endurance" => Some(Self::Endurance),
            _ => None,
        }
    }
    /// Saving rank, same numbering as the kernel mode word: 0 performance, 1 balanced, 2 endurance.
    pub const fn rank(self) -> u32 {
        match self {
            Self::Performance => 0,
            Self::Balanced => 1,
            Self::Endurance => 2,
        }
    }
    /// Name used on the command line and in logs.
    pub fn name(self) -> &'static str {
        match self {
            Self::Performance => "performance",
            Self::Balanced => "balanced",
            Self::Endurance => "endurance",
        }
    }
}

/// Headroom the kernel boots with, percent. `Performance` puts this back.
pub const DEFAULT_HEADROOM_PCT: u32 = 25;
/// Rate limit the kernel boots with, microseconds.
pub const DEFAULT_RATE_LIMIT_US: u32 = 4_000;

/// What a preset asks the kernel for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    /// `POLICY_GOV_*`.
    pub governor: u32,
    /// OPP cap for every domain, percent of its table. 100 means no cap.
    pub cap_pct: u32,
    /// Schedutil headroom, percent.
    pub headroom_pct: u32,
    /// How often the governor runs, microseconds.
    pub rate_limit_us: u32,
    /// Deepest idle state allowed. [`POLICY_IDLE_UNLIMITED`] means any.
    pub idle_depth: u32,
}

/// Profile baked in for this preset.
pub const fn profile(p: Preset) -> Profile {
    match p {
        Preset::Performance => Profile {
            governor: POLICY_GOV_FIXED as u32,
            cap_pct: 100,
            headroom_pct: DEFAULT_HEADROOM_PCT,
            rate_limit_us: DEFAULT_RATE_LIMIT_US,
            idle_depth: POLICY_IDLE_UNLIMITED,
        },
        Preset::Balanced => Profile {
            governor: POLICY_GOV_DEADLINE_FLOOR as u32,
            cap_pct: 100,
            headroom_pct: DEFAULT_HEADROOM_PCT,
            rate_limit_us: DEFAULT_RATE_LIMIT_US,
            idle_depth: POLICY_IDLE_UNLIMITED,
        },
        Preset::Endurance => Profile {
            governor: POLICY_GOV_DEADLINE_FLOOR as u32,
            cap_pct: 60,
            headroom_pct: 10,
            rate_limit_us: 20_000,
            idle_depth: POLICY_IDLE_UNLIMITED,
        },
    }
}

/// OPP index at `pct` percent of an `n`-point table, rounded up.
/// Rounding up keeps the cap from landing under the request.
pub const fn cap_index(n: u32, pct: u32) -> u32 {
    if n == 0 {
        0
    } else {
        ((n - 1) * pct).div_ceil(100)
    }
}

/// A press since the count was `seen`. A machine with no key answers `WORD_ERR`, which is no count.
pub fn key_pressed(seen: u64, now: u64) -> bool {
    seen != WORD_ERR && now != WORD_ERR && now != seen
}

/// What guards the machine against a hang, from the kernel's `POLICY_STATE_WATCHDOG` word.
pub fn watchdog_name(word: u64) -> &'static str {
    match word >> 32 {
        WATCHDOG_HARDWARE => "watchdog hardware ",
        WATCHDOG_SIMULATED => "watchdog simulated ",
        _ => "watchdog none ",
    }
}

/// Answers in a row that say this row may not use the `energypolicy` endpoint. A kernel without a key, or without `energy`, is no such answer.
#[derive(Default)]
pub struct Denials(u32);

impl Denials {
    const MAX: u32 = 3;

    /// The reading of one pass ended with `code`. `true`: the row holds no right to serve, so asking on is only noise.
    pub fn enough(&mut self, code: u32) -> bool {
        self.0 = if matches!(code, outcome::DENIED | outcome::NO_SERVER) { self.0 + 1 } else { 0 };
        self.0 >= Self::MAX
    }
}

/// One domain, unpacked from its `POLICY_SEL_DOMAIN` word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainInfo {
    /// How many OPPs the table holds.
    pub n_opps: u32,
    /// Last chosen OPP. 255 until the first decision.
    pub cur: u32,
    /// User minimum in force.
    pub min: u32,
    /// User maximum in force. 255 means no cap.
    pub max: u32,
    /// Kernel safety floor, as an OPP index.
    pub safety: u32,
    /// How many idle states the domain has.
    pub n_idle: u32,
}

impl DomainInfo {
    /// Split one domain state word.
    pub const fn of(w: u64) -> Self {
        Self {
            n_opps: (w & 0xFF) as u32,
            cur: ((w >> 8) & 0xFF) as u32,
            min: ((w >> 16) & 0xFF) as u32,
            max: ((w >> 24) & 0xFF) as u32,
            safety: ((w >> 32) & 0xFF) as u32,
            n_idle: ((w >> 40) & 0xFF) as u32,
        }
    }
}

/// One setter call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// `set_governor`.
    Governor(u32),
    /// `set_opp_range`.
    OppRange {
        /// Domain index.
        domain: u32,
        /// Lowest OPP.
        min: u32,
        /// Highest OPP.
        max: u32,
    },
    /// `set_headroom`.
    Headroom(u32),
    /// `set_rate_limit`.
    RateLimit(u32),
    /// `set_idle_depth`.
    IdleDepth(u32),
    /// `set_power_cap`.
    PowerCap {
        /// Domain index.
        domain: u32,
        /// Milliwatts. 0 lifts the cap.
        mw: u32,
    },
    /// `set_parked`.
    Parked(u64),
    /// `set_qos_domains`.
    QosDomains {
        /// QoS class.
        class: u32,
        /// Domains this class may run on. Bit d is domain d.
        domains: u64,
    },
}

/// One call, as the server logs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    /// The setter that ran.
    pub step: Step,
    /// Kernel verdict for that setter.
    pub verdict: Verdict,
    /// Set when this call is the fallback for a refusal.
    pub retry: bool,
}

/// Totals for one apply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Calls the kernel applied, fallbacks included.
    pub applied: u32,
    /// Calls the kernel refused, fallbacks included.
    pub refused: u32,
    /// Fallback calls attempted.
    pub fallbacks: u32,
    /// The machine has no energy model, or the kernel gave no reading of one, so nothing was asked.
    pub no_model: bool,
    /// A call or a state read failed outright: no capability, or no `energy` in the kernel.
    /// The run stopped.
    pub failed: bool,
}

impl Outcome {
    /// Whether `power serve` stays resident: no reading only leaves the governing out. The devices and the power key are answered without it.
    pub fn serves(&self) -> bool {
        !self.failed || self.no_model
    }
}

/// The preset `power serve` takes from the kernel's mode word. No reading asks for nothing.
pub fn serve_preset(mode: u64) -> Option<Preset> {
    if mode == WORD_ERR { Some(Preset::Performance) } else { Preset::from_mode(mode) }
}

/// What to ask after a refusal, or `None` to leave the previous value.
/// One try only. A refused fallback is not sent again.
///
/// An OPP range refused for the safety floor is raised to that floor.
/// Refused for the deadline floor, the cap comes off (top of the table).
/// Any other range refusal is left alone: the range itself was wrong.
/// A governor refusal with no model is left alone. Any other governor refusal
/// falls back to `Fixed`. Headroom and the rate limit fall back to the boot
/// value. Idle depth falls back to no limit.
pub fn fallback(step: Step, why: u32, info: Option<DomainInfo>) -> Option<Step> {
    if cfg!(feature = "pw-fallback-canary") {
        return None;
    }
    match (step, why) {
        (Step::OppRange { domain, min, max }, POLICY_REFUSED_SAFETY_FLOOR) => {
            let floor = info?.safety;
            (floor > max).then_some(Step::OppRange { domain, min: min.min(floor), max: floor })
        }
        (Step::OppRange { domain, min: _, max }, POLICY_REFUSED_DEADLINE_FLOOR) => {
            let top = info?.n_opps.checked_sub(1)?;
            (top > max).then_some(Step::OppRange { domain, min: 0, max: top })
        }
        (Step::OppRange { .. }, _) => None,
        (Step::Governor(_), POLICY_REFUSED_NO_MODEL) => None,
        (Step::Governor(g), _) => (g != POLICY_GOV_FIXED as u32).then_some(Step::Governor(POLICY_GOV_FIXED as u32)),
        (Step::Headroom(h), _) => (h != DEFAULT_HEADROOM_PCT).then_some(Step::Headroom(DEFAULT_HEADROOM_PCT)),
        (Step::RateLimit(r), _) => (r != DEFAULT_RATE_LIMIT_US).then_some(Step::RateLimit(DEFAULT_RATE_LIMIT_US)),
        (Step::IdleDepth(d), _) => (d != POLICY_IDLE_UNLIMITED).then_some(Step::IdleDepth(POLICY_IDLE_UNLIMITED)),
        // Budget steps are answered in [`budget_fallback`], which has the machine.
        (Step::PowerCap { .. } | Step::Parked(_) | Step::QosDomains { .. }, _) => None,
    }
}

fn call<P: PowerPolicy + ?Sized>(p: &mut P, s: Step) -> u32 {
    match s {
        Step::Governor(g) => p.set_governor(g),
        Step::OppRange { domain, min, max } => p.set_opp_range(domain, min, max),
        Step::Headroom(h) => p.set_headroom(h),
        Step::RateLimit(r) => p.set_rate_limit(r),
        Step::IdleDepth(d) => p.set_idle_depth(d),
        Step::PowerCap { domain, mw } => p.set_power_cap(domain, mw),
        Step::Parked(mask) => p.set_parked(0, mask),
        Step::QosDomains { class, domains } => p.set_qos_domains(class, 0, domains),
    }
}

fn domain<P: PowerPolicy + ?Sized>(p: &P, d: u32) -> Option<DomainInfo> {
    match p.state(policy_sel(POLICY_SEL_DOMAIN, d, 0)) {
        WORD_ERR => None,
        w => Some(DomainInfo::of(w)),
    }
}

/// Log one call. On refusal, try `fallback_of` once.
/// `false` when the call failed outright and the run should stop.
fn run_step<P: PowerPolicy + ?Sized>(
    p: &mut P,
    first: Step,
    log: &mut dyn FnMut(&Decision),
    out: &mut Outcome,
    fallback_of: &dyn Fn(Step, u32) -> Option<Step>,
) -> bool {
    let mut step = first;
    let mut retry = false;
    loop {
        let verdict = Verdict::of(call(p, step));
        log(&Decision { step, verdict, retry });
        match verdict {
            Verdict::Applied => {
                out.applied += 1;
                return true;
            }
            Verdict::Failed(_) => {
                out.failed = true;
                return cfg!(feature = "pw-stop-canary");
            }
            Verdict::Refused(why) => {
                out.refused += 1;
                match (retry, fallback_of(step, why)) {
                    (false, Some(next)) => {
                        out.fallbacks += 1;
                        step = next;
                        retry = true;
                    }
                    _ => return true,
                }
            }
        }
    }
}

/// Governor, headroom, rate limit, idle depth, then each domain's OPP cap.
/// Every call is logged. [`fallback`] answers a refusal.
/// An outright failure stops the run. With no energy model, nothing is asked.
pub fn apply<P: PowerPolicy + ?Sized>(p: &mut P, prof: &Profile, log: &mut dyn FnMut(&Decision)) -> Outcome {
    let mut out = Outcome::default();
    let n = match p.state(POLICY_STATE_DOMAINS as u32) {
        WORD_ERR => {
            (out.failed, out.no_model) = (true, true);
            return out;
        }
        0 if !cfg!(feature = "pw-nomodel-canary") => {
            out.no_model = true;
            return out;
        }
        n => n as u32,
    };
    let mut run = |p: &mut P, step: Step, info: Option<DomainInfo>, out: &mut Outcome| -> bool {
        run_step(p, step, log, out, &|s, why| fallback(s, why, info))
    };
    let head = [
        Step::Governor(prof.governor),
        Step::Headroom(prof.headroom_pct),
        Step::RateLimit(prof.rate_limit_us),
        Step::IdleDepth(prof.idle_depth),
    ];
    for s in head {
        if !run(p, s, None, &mut out) {
            return out;
        }
    }
    for d in 0..n {
        let Some(info) = domain(p, d) else {
            out.failed = true;
            return out;
        };
        let step = Step::OppRange { domain: d, min: 0, max: cap_index(info.n_opps, prof.cap_pct) };
        if !run(p, step, Some(info), &mut out) {
            return out;
        }
    }
    out
}

/// Profile words as the kernel reports them now.
/// The serve loop stores this after [`apply`] and re-applies when it changes.
/// Another client moving the policy counts. A fallback the kernel substituted does not.
pub fn signature<P: PowerPolicy + ?Sized>(p: &P) -> [u64; 4] {
    [
        p.state(POLICY_STATE_GOVERNOR as u32),
        p.state(POLICY_STATE_HEADROOM as u32),
        p.state(POLICY_STATE_RATE_LIMIT as u32),
        p.state(POLICY_STATE_IDLE_DEPTH as u32),
    ]
}

/// Upper bound on domains in the kernel model (`azos_energy::model::MAX_DOMAINS`).
pub const MAX_DOMAINS: usize = azos_limits::ENERGY_MAX_DOMAINS as usize;
/// QoS classes: `QOS_DEFAULT` is 0, then `QOS_LATENCY`, `QOS_THROUGHPUT`,
/// and `QOS_BACKGROUND` at 3.
pub const QOS_CLASSES: u32 = 4;
/// QoS class for work nobody is waiting on.
pub const QOS_BACKGROUND: u32 = 3;
/// QoS class for work that wants throughput.
pub const QOS_THROUGHPUT: u32 = 2;


/// What the machine asks for beyond the clock [`Profile`]: power per domain,
/// how many CPUs stay parked, and which QoS classes stay off the fastest domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Power cap of every domain, percent of its top OPP. 100 means no cap.
    pub power_cap_pct: u32,
    /// How many CPUs to park, highest numbers first.
    /// CPU 0 and a domain's last CPU stay online. A larger count parks as many as those rules allow.
    pub park: u32,
    /// QoS classes kept off the fastest domain, one bit per class.
    pub efficient_qos: u32,
}

/// Budget a preset adds on top of its profile.
pub const fn budget(p: Preset) -> Budget {
    match p {
        Preset::Performance => Budget { power_cap_pct: 100, park: 0, efficient_qos: 0 },
        Preset::Balanced => Budget { power_cap_pct: 100, park: 0, efficient_qos: 1 << QOS_BACKGROUND },
        Preset::Endurance => {
            Budget { power_cap_pct: 100, park: 0, efficient_qos: 1 << QOS_BACKGROUND | 1 << QOS_THROUGHPUT }
        }
    }
}


/// Deepest degrade level (`DEGRADE_LEVEL_CONTAINED`). A larger number is this same level: fail closed.
pub const LEVEL_MAX: u8 = 3;

/// Stand-in for the kernel reserve when the state word cannot be read.
/// The largest `ENERGY_BATTERY_RESERVE_PCT` allows, so an unknown reserve makes every level ask for less power.
pub const RESERVE_UNKNOWN_PCT: u8 = 50;

/// Least power a level may ask, percent of the domain's top OPP.
const SHARE_MIN_PCT: u32 = 1;

/// Power share of each degrade level, taken from the machine's own numbers.
///
/// The kernel holds the last `reserve` percent of the pack for a safe stop
/// (`ENERGY_BATTERY_RESERVE_PCT`). At or below that, every domain sits on its
/// lowest legal OPP. Charge above the reserve is what's left to spend. A full
/// pack can burn `100 - reserve` percent of capacity at full power for some
/// time `T`. A level entered at charge `b` (`[degrade.NAME] battery_pct`) has
/// `b - reserve` left. Spending that remainder at
///
/// ```text
/// share = (b - reserve) / (100 - reserve)
/// ```
///
/// lasts the same `T`. Pack capacity cancels, so the rows and the reserve are
/// the only inputs. A deeper level declares a lower threshold, and the share
/// shrinks with it: the topology requires a stricter level to declare a
/// strictly lower threshold.
///
/// A level with no row uses the lowest threshold any row declares. No rows
/// at all means the reserve, the smallest ask. A share under the slowest OPP
/// is raised to that OPP in `budget_fallback`. CPUs parked for the rest
/// ([`Machine::park_for`]) skip CPU 0 and each domain's last CPU.
///
/// Mission draw is not a fixed fraction of machine power, and usable pack
/// energy falls with load and age. The share follows charge left above the
/// reserve, which is all the rows and the reserve record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Levels {
    /// Percent of full power each level asks. Level 0 asks for all of it.
    share_pct: [u32; LEVEL_MAX as usize + 1],
}

impl Levels {
    /// Shares for rows `(level, battery_pct)`, in any order, against a kernel reserve of `reserve_pct`.
    pub fn derive(entries: &[(u8, u8)], reserve_pct: u8) -> Levels {
        let reserve = reserve_pct.min(99) as u32;
        let share_at = |b: u32| -> u32 {
            if cfg!(feature = "pw-levels-canary") {
                return 50;
            }
            (b.saturating_sub(reserve) * 100 / (100 - reserve)).clamp(SHARE_MIN_PCT, 100)
        };
        let tightest = entries.iter().map(|(_, b)| *b as u32).min().unwrap_or(reserve);
        let mut share_pct = [100; LEVEL_MAX as usize + 1];
        for level in 1..=LEVEL_MAX {
            let entry = entries.iter().find(|(l, _)| *l == level).map(|(_, b)| *b as u32);
            share_pct[level as usize] = share_at(entry.unwrap_or(tightest));
        }
        Levels { share_pct }
    }

    /// Percent of full power this level asks for.
    pub fn share_pct(&self, level: u8) -> u32 {
        self.share_pct[level.min(LEVEL_MAX) as usize]
    }
}

/// Lightest preset a degrade level may run.
/// One rung of [`Preset::rank`] per level, then the last rung for anything deeper.
pub const fn floor(level: u8) -> Preset {
    match level {
        0 => Preset::Performance,
        1 => Preset::Balanced,
        _ => Preset::Endurance,
    }
}

/// Preset in force for `base` at degrade `level`.
/// A level may only move the machine toward more saving.
pub const fn preset_at(base: Preset, level: u8) -> Preset {
    let f = floor(level);
    if f.rank() > base.rank() { f } else { base }
}

/// A preset plus the budget it runs at a degrade level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Preset in force: the base one, or the level's floor when that saves more.
    pub preset: Preset,
    /// Budget for that preset, including the level's cap and parking.
    pub budget: Budget,
}

/// Plan for `base` at degrade `level`.
/// `m` is `None` when the kernel has no model and there is no budget to size.
/// The level's share ([`Levels`]) caps every domain. Parked CPUs are whatever
/// that share still needs past the slowest OPP ([`Machine::park_for`]).
pub fn plan(base: Preset, level: u8, levels: &Levels, m: Option<&Machine>) -> Plan {
    let preset = preset_at(base, level);
    let mut b = budget(preset);
    if level != 0 {
        let share = levels.share_pct(level);
        b.power_cap_pct = share;
        b.park = m.map_or(0, |m| m.park_for(share));
    }
    Plan { preset, budget: b }
}

/// The machine, as far as the budget needs it, from the kernel model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Machine {
    /// How many domains the model has.
    pub domains: usize,
    /// CPUs belonging to each domain.
    pub cpus: [u64; MAX_DOMAINS],
    /// Power of each domain's top OPP, milliwatts.
    pub top_mw: [u32; MAX_DOMAINS],
    /// Capacity of each domain's top OPP.
    pub top_capacity: [u32; MAX_DOMAINS],
    /// Kernel safety floor of each domain, as an OPP index.
    pub safety: [u32; MAX_DOMAINS],
    /// Power of that safety-floor OPP, milliwatts.
    pub safety_mw: [u32; MAX_DOMAINS],
    /// Power of each domain's slowest OPP, milliwatts. The least a cap can ask.
    pub low_mw: [u32; MAX_DOMAINS],
}

impl Machine {
    /// Domain with the most capacity at its top OPP.
    /// The lowest index wins a tie, matching the kernel.
    pub fn fastest(&self) -> usize {
        (0..self.domains).fold(0, |best, d| if self.top_capacity[d] > self.top_capacity[best] { d } else { best })
    }

    /// Read the machine from the kernel. `None` with no model, or when a read fails.
    pub fn read<P: PowerPolicy + ?Sized>(p: &P) -> Option<Machine> {
        let n = match p.state(POLICY_STATE_DOMAINS as u32) {
            WORD_ERR | 0 => return None,
            n => (n as usize).min(MAX_DOMAINS),
        };
        let mut m = Machine {
            domains: n,
            cpus: [0; MAX_DOMAINS],
            top_mw: [0; MAX_DOMAINS],
            top_capacity: [0; MAX_DOMAINS],
            safety: [0; MAX_DOMAINS],
            safety_mw: [0; MAX_DOMAINS],
            low_mw: [0; MAX_DOMAINS],
        };
        let opp = |d: usize, i: u32| match p.state(policy_sel(POLICY_SEL_OPP, d as u32, i)) {
            WORD_ERR => None,
            w => Some((w as u32, (w >> 32) as u32)),
        };
        for d in 0..n {
            m.cpus[d] = match p.state(policy_sel(POLICY_SEL_CPUS, d as u32, 0)) {
                WORD_ERR => return None,
                w => w,
            };
            let info = domain(p, d as u32)?;
            let (mw, cap) = opp(d, info.n_opps.checked_sub(1)?)?;
            m.top_mw[d] = mw;
            m.top_capacity[d] = cap;
            m.safety[d] = info.safety;
            m.safety_mw[d] = opp(d, info.safety)?.0;
            m.low_mw[d] = opp(d, 0)?.0;
        }
        Some(m)
    }

    /// CPUs to park so domains land near `share_pct` percent of top power,
    /// past what the cap can do alone. The cap stops at the slowest OPP
    /// (`low_mw`); the rest comes off the CPUs. Power is taken to scale with
    /// the CPUs still up: keep `ceil(cpus * share / (low_mw / top_mw))`, and
    /// at least one. Sum across domains. [`park_mask`](Self::park_mask) then
    /// leaves CPU 0 and each domain's last CPU online.
    pub fn park_for(&self, share_pct: u32) -> u32 {
        let mut total = 0;
        for d in 0..self.domains {
            let (cpus, top, low) = (self.cpus[d].count_ones() as u64, self.top_mw[d] as u64, self.low_mw[d] as u64);
            let want = share_pct as u64 * top;
            // The cap already reaches this (`share * top >= 100 * low`).
            if cpus == 0 || top == 0 || want >= 100 * low {
                continue;
            }
            let keep = (cpus * want).div_ceil(100 * low).max(1);
            total += (cpus - keep.min(cpus)) as u32;
        }
        total
    }

    /// Mask of the CPUs `count` asks to park, highest numbers first, and only as many as the rules allow.
    /// CPU 0, a CPU in no domain, and the last CPU of a domain stay online.
    pub fn park_mask(&self, count: u32) -> u64 {
        let covered = self.cpus[..self.domains].iter().fold(0, |a, c| a | c);
        let mut mask = 0u64;
        let mut parked = 0;
        for cpu in (1..64).rev() {
            let bit = 1u64 << cpu;
            if parked >= count || covered & bit == 0 {
                continue;
            }
            let next = mask | bit;
            if self.cpus[..self.domains].iter().any(|d| d & !next == 0) {
                continue;
            }
            mask = next;
            parked += 1;
        }
        mask
    }

    /// Domains QoS class `class` may use under `b`.
    /// Every domain, except the fastest when the budget keeps that class efficient.
    /// One domain leaves nowhere else to put the class.
    pub fn qos_domains(&self, class: u32, b: &Budget) -> u64 {
        let all = (1u64 << self.domains) - 1;
        if b.efficient_qos >> class & 1 != 0 && self.domains > 1 {
            all & !(1 << self.fastest())
        } else {
            all
        }
    }

    /// Domain `d`'s power cap under `b`, milliwatts. 0 means no cap.
    pub fn cap_mw(&self, d: usize, b: &Budget) -> u32 {
        if b.power_cap_pct >= 100 {
            0
        } else {
            (self.top_mw[d] as u64 * b.power_cap_pct as u64 / 100).max(1) as u32
        }
    }
}

/// What to ask after a budget step is refused, or `None` to leave it.
/// One try, same rule as [`fallback`].
///
/// A power cap refused for the safety floor is raised to that OPP's power.
/// Refused for the deadline floor, the cap comes off. Below the slowest OPP,
/// it is raised to the lowest power the kernel allows: that OPP, or the safety
/// floor when the floor draws more. Any other cap refusal is left alone.
/// Parking, for any reason, falls back to parking nothing. An admitted
/// real-time reservation may sit on a CPU the mask names. QoS placement is
/// left alone. The kernel's mapping limits are fixed.
pub fn budget_fallback(step: Step, why: u32, m: &Machine) -> Option<Step> {
    if cfg!(feature = "pw-budget-canary") {
        return None;
    }
    match (step, why) {
        (Step::PowerCap { domain, mw }, POLICY_REFUSED_RANGE) => {
            // Lowest power the kernel will allow: the slowest OPP, or the safety
            // floor when that draws more. A share from [`Levels`] can sit under
            // both, and a second refusal would leave the level with no cap.
            let low = (*m.low_mw.get(domain as usize)?).max(*m.safety_mw.get(domain as usize)?);
            (low > mw).then_some(Step::PowerCap { domain, mw: low })
        }
        (Step::PowerCap { domain, mw }, POLICY_REFUSED_SAFETY_FLOOR) => {
            let floor = *m.safety_mw.get(domain as usize)?;
            (floor > mw).then_some(Step::PowerCap { domain, mw: floor })
        }
        (Step::PowerCap { domain, mw }, POLICY_REFUSED_DEADLINE_FLOOR) => {
            (mw != 0).then_some(Step::PowerCap { domain, mw: 0 })
        }
        (Step::Parked(mask), _) => (mask != 0).then_some(Step::Parked(0)),
        _ => None,
    }
}

/// Each domain's power cap, then the parked CPUs, then QoS placement for every class.
/// Calls are logged. [`budget_fallback`] answers a refusal.
/// An outright failure stops the run.
pub fn apply_budget<P: PowerPolicy + ?Sized>(
    p: &mut P,
    b: &Budget,
    m: &Machine,
    log: &mut dyn FnMut(&Decision),
) -> Outcome {
    let mut out = Outcome::default();
    let fb = |s: Step, why: u32| budget_fallback(s, why, m);
    for d in 0..m.domains {
        let step = Step::PowerCap { domain: d as u32, mw: m.cap_mw(d, b) };
        if !run_step(p, step, log, &mut out, &fb) {
            return out;
        }
    }
    if !run_step(p, Step::Parked(m.park_mask(b.park)), log, &mut out, &fb) {
        return out;
    }
    for class in 0..QOS_CLASSES {
        let step = Step::QosDomains { class, domains: m.qos_domains(class, b) };
        if !run_step(p, step, log, &mut out, &fb) {
            return out;
        }
    }
    out
}

/// Budget words as the kernel reports them: the parked CPUs, a digest of the power caps, a digest of the QoS placements.
/// Compared the same way as [`signature`]. The serve loop re-applies when it moves.
pub fn budget_signature<P: PowerPolicy + ?Sized>(p: &P, m: &Machine) -> [u64; 3] {
    // FNV-1a over whole words: no cap of a machine with many domains falls off the end.
    let digest = |kind: u32, n: u32| {
        (0..n).fold(0xcbf2_9ce4_8422_2325u64, |h, i| (h ^ p.state(policy_sel(kind, i, 0))).wrapping_mul(0x100_0000_01b3))
    };
    [p.state(policy_sel(POLICY_SEL_PARKED, 0, 0)), digest(POLICY_SEL_POWER_CAP, m.domains as u32), digest(POLICY_SEL_QOS, QOS_CLASSES)]
}

/// Profile for `base` at degrade `level`, then the budget when the machine has a model and the profile found one.
/// Every call goes to `log`.
pub fn apply_plan<P: PowerPolicy + ?Sized>(
    p: &mut P,
    base: Preset,
    level: u8,
    levels: &Levels,
    machine: Option<&Machine>,
    log: &mut dyn FnMut(&Decision),
) -> (Plan, Outcome) {
    let plan = plan(base, level, levels, machine);
    let mut o = apply(p, &profile(plan.preset), log);
    if let (Some(m), false, false) = (machine, o.no_model, o.failed) {
        let b = apply_budget(p, &plan.budget, m, log);
        o.applied += b.applied;
        o.refused += b.refused;
        o.fallbacks += b.fallbacks;
        o.failed |= b.failed;
    }
    (plan, o)
}
