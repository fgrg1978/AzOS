// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SpacemiT K1 (X60): the thermal board object. Five-channel `TSEN` as a
//! [`SensorBank`], and an [`OppActuator`] that moves a cluster's clock and
//! its supply together.
//!
//! The K1 rail can move. The Pi asks firmware for the clock, and the JH7110
//! stays at or below the voltage firmware left. A K1 cluster has an APMU
//! `CPU_C0` / `CPU_C1` clock and a PMIC buck on I2C, so a frequency is half
//! of an operating point. The other half is the voltage the cores need there.
//!
//! [`K1Table::from_dt`] takes each OPP's voltage from `operating-points-v2`
//! (`opp-microvolt`, kept on `azos_dtb::DtOpp`). The table is keyed by kHz,
//! the same number `azos_energy::model::Opp` uses, so the energy model stays
//! voltage-free. A frequency with no row is [`ActuateError::Refused`]. A
//! voltage nobody wrote down is not guessed.
//!
//! An OPP whose target sits above its own `opp-microvolt` maximum, or above
//! the rail's `regulator-max-microvolt` (the second argument of
//! [`K1Table::from_dt`]), is dropped, counted in [`K1Table::dropped`], and
//! refused if asked for. It is never clamped. Running the frequency below
//! the voltage the DT requires is the failure, and clamping the other way
//! is the Linux 7.3 K1 maximum-voltage bug. A faster OPP must not ask for
//! less voltage than a slower one ([`TableError::NotMonotonic`]). The
//! up and down ordering depends on that. The DT does not sort its OPPs.
//! The table is slowest first.
//!
//! Clock and rail are read back before every move. A step the rail refused
//! last time, or the frequency firmware booted at, must not leave the
//! ordering wrong. The frequency that counts is the one the clock will make
//! ([`K1Hw::round_khz`]). A DT row of 819000000 Hz can come back as
//! 819200000 from the PLL divider, so the voltage for a move is the slowest
//! row at or above the frequency that results ([`K1Table::need_uv`]), not
//! the row's own voltage when the clock lands above it.
//!
//! On the way up the rail is raised first, and it is not lowered on the way
//! (if it already sits above what is needed, it stays). The actuator waits
//! the rail's ramp (`regulator-ramp-delay`, microvolts per microsecond),
//! then raises the clock. If the clock will not move, the rail is put back
//! and the cluster is left as it was found. On the way down, or at the same
//! frequency, the clock moves first and the rail follows. Nothing above the
//! ceiling is written. A refused request writes nothing.
//!
//! `azos_energy::opp::Dvfs` treats the domain as sitting on the OPP of the
//! last `Ok`, and on the previous OPP after an `Err`. Heat caps and restores
//! by that belief, so the answer is about the clock. That is what the heat
//! and the governor asked about.
//!
//! `Err` means the clock did not move. A rail raised for the attempt is put
//! back. If that put-back fails too, the rail stays higher than the clock
//! needs. That is safe. It is counted in [`K1Opp::lagged`] and left for
//! [`K1Opp::take_lag`].
//!
//! `Ok` means the clock is at the OPP asked, as far as the clock reports.
//! The rail may be a step behind. A rail that will not follow the clock
//! down, or will not rise after the clock has fallen, is not a refusal of
//! the throttle. The throttle is done. Answering `Err` would make the
//! runtime treat the domain as still on the old OPP, raise the degrade
//! level for a cap that took effect, and skip restoring a clock it thinks
//! it never lowered. Extra supply voltage wastes power and breaks nothing.
//! It comes out through [`K1Opp::take_lag`]. The next move reads the state
//! again and retries the rail. The exception is the same-frequency case
//! where the rail is below what the clock needs and cannot be raised.
//! Nothing moved, and that is an `Err`.
//!
//! The Milk-V Jupiter tree puts all eight CPUs on one buck
//! (`cpu-supply = <&buck1_0v9>`), so lowering cluster 0 must not take the
//! rail from cluster 1. [`K1Hw::rail_of`] says which domains share a rail.
//! The voltage asked for is the larger of what this cluster needs at its
//! new clock and what every other cluster on the rail needs at the clock
//! it is running (the slowest row at or above its read-back). A cluster
//! that is not bound, or whose clock is above its fastest row, holds the
//! rail where it is. The rail is not taken below what that cluster is
//! running at. A cluster on the rail that cannot be read stops the move
//! before anything is written.
//!
//! [`K1Hw`] covers up to two clusters ([`MAX_K1_DOMAINS`], domain `n` is
//! cluster `Cn`). [`crate::k1_soc::SocK1Hw`] implements it on the SoC clock
//! framework, one operation at a time, and on the P1 PMIC buck. The buck is
//! driven with no lock held, because a voltage step is several I2C
//! transfers. [`crate::k1_soc::k1_plan`] builds the tables and the wires
//! from the device tree. `Documentation/energy.md` lists what the board
//! still has to confirm.
//!
//! [`K1Tsensor`] is the `TSEN` block (`spacemit,k1-tsensor`): five channels,
//! polled. The thermal tick polls, so the interrupt lines stay masked. The
//! kernel starts the block at probe (`kernel/src/boot/hwbus.rs`,
//! `k1-tsensor`) through [`K1Tsensor::start`], which refuses a window that
//! does not hold what was written. Zones name a channel by the
//! `thermal-sensors` cell ([`sensor_of`]). The kernel thermal task
//! (`kernel/src/boot/thermal.rs`, `Board::K1`) builds a [`K1Opp`] for each
//! tick and the runtime from [`runtime_from_dt`].

use azos_dtb::{DtOppTable, DtThermal, DT_ENERGY_OPPS};
use azos_energy::model::{EnergyModel, Opp};
use azos_energy::opp::{ActuateError, OppActuator};

use crate::dt;
use crate::runtime::{Report, Runtime};
use crate::sensor::{SensorBank, SensorError};
use azos_drvkit::Mmio;

/// Clusters this actuator drives. The K1 has two, `C0` and `C1`.
pub const MAX_K1_DOMAINS: usize = 2;
/// OPPs one table can hold. Same bound `azos_dtb` records.
pub const MAX_K1_OPPS: usize = DT_ENERGY_OPPS;

/// One operating point: the clock, and the voltage the cores need at it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct K1Row {
    /// Core clock, kHz.
    pub freq_khz: u32,
    /// Supply the cores need at that clock, microvolts.
    pub uv: u32,
}

/// Why [`K1Table::from_dt`] refused the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableError {
    /// Nothing left: the DT had no OPPs, or every one was over the ceiling.
    Empty,
    /// An OPP has no usable `opp-microvolt`. A hole in the voltages cannot be run, so the whole table is refused.
    NoVoltage,
    /// An OPP's `opp-hz` is zero, or does not fit in kHz in a `u32`.
    BadFrequency,
    /// Two OPPs share a kHz.
    Duplicate,
    /// A faster OPP asks for less voltage than a slower one.
    NotMonotonic,
    /// The rail has no `regulator-max-microvolt`, so there is no ceiling to hold the table to.
    NoCeiling,
    /// Ramp rate is zero, so the wait after a raise cannot be computed.
    ZeroRamp,
}

/// One cluster's OPPs, slowest first, plus the limits they were checked against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct K1Table {
    rows: [K1Row; MAX_K1_OPPS],
    n: u8,
    dropped: u8,
    ceiling_uv: u32,
    ramp_uv_per_us: u32,
}

impl K1Table {
    /// Table of `t`. `rail_max_uv` is the rail's `regulator-max-microvolt`.
    /// `ramp_uv_per_us` is its `regulator-ramp-delay`, microvolts per microsecond.
    pub fn from_dt(t: &DtOppTable, rail_max_uv: u32, ramp_uv_per_us: u32) -> Result<Self, TableError> {
        if rail_max_uv == 0 {
            return Err(TableError::NoCeiling);
        }
        if ramp_uv_per_us == 0 {
            return Err(TableError::ZeroRamp);
        }
        let mut out = Self {
            rows: [K1Row { freq_khz: 0, uv: 0 }; MAX_K1_OPPS],
            n: 0,
            dropped: 0,
            ceiling_uv: rail_max_uv,
            ramp_uv_per_us,
        };
        for o in &t.opps[..t.n_opps as usize] {
            let khz = u32::try_from(o.hz / 1000).ok().filter(|&k| k != 0).ok_or(TableError::BadFrequency)?;
            if o.uv == 0 {
                return Err(TableError::NoVoltage);
            }
            // This OPP's ceiling is its own maximum (a one-cell `opp-microvolt` makes that the target) and the rail's.
            if o.uv > o.uv_max || o.uv > rail_max_uv {
                out.dropped = out.dropped.saturating_add(1);
                continue;
            }
            // The DT does not sort by frequency. Keep the table slowest first.
            let mut i = out.n as usize;
            out.rows[i] = K1Row { freq_khz: khz, uv: o.uv };
            while i > 0 && out.rows[i - 1].freq_khz > out.rows[i].freq_khz {
                out.rows.swap(i - 1, i);
                i -= 1;
            }
            out.n += 1;
        }
        if out.n == 0 {
            return Err(TableError::Empty);
        }
        for w in out.rows().windows(2) {
            if w[0].freq_khz == w[1].freq_khz {
                return Err(TableError::Duplicate);
            }
            if w[0].uv > w[1].uv {
                return Err(TableError::NotMonotonic);
            }
        }
        Ok(out)
    }

    /// Rows, slowest first.
    pub fn rows(&self) -> &[K1Row] {
        &self.rows[..self.n as usize]
    }

    /// OPPs left out because their voltage is over a ceiling. They are refused if asked for.
    pub fn dropped(&self) -> u8 {
        self.dropped
    }

    /// Highest voltage the actuator will ask the rail for.
    pub fn ceiling_uv(&self) -> u32 {
        self.ceiling_uv
    }

    /// Row whose frequency is exactly `khz`. A near miss is not a row.
    pub fn row(&self, khz: u32) -> Option<K1Row> {
        self.rows().iter().copied().find(|r| r.freq_khz == khz)
    }

    /// Voltage a cluster needs at `khz`: the slowest row at or above it.
    ///
    /// `None` when `khz` is above the fastest row. No voltage in the table is known to carry that clock.
    pub fn need_uv(&self, khz: u32) -> Option<u32> {
        self.rows().iter().find(|r| r.freq_khz >= khz).map(|r| r.uv)
    }

    /// Microseconds the rail needs to rise by `delta_uv`, rounded up so a short step still waits.
    fn ramp_us(&self, delta_uv: u32) -> u32 {
        delta_uv.div_ceil(self.ramp_uv_per_us)
    }
}

/// Clocks and rails of the clusters. The board supplies this.
pub trait K1Hw {
    /// Cluster clock as it reads back, kHz.
    fn cpu_khz(&mut self, domain: usize) -> Result<u32, ActuateError>;
    /// Program the cluster PLL/divider toward `khz`. The rate that sticks may differ. See [`K1Hw::round_khz`].
    fn set_cpu_khz(&mut self, domain: usize, khz: u32) -> Result<(), ActuateError>;
    /// Cluster supply as it reads back, microvolts.
    fn voltage_uv(&mut self, domain: usize) -> Result<u32, ActuateError>;
    /// Set the cluster supply to exactly `uv` microvolts. Not "the closest the buck can make".
    fn set_voltage_uv(&mut self, domain: usize, uv: u32) -> Result<(), ActuateError>;
    /// Frequency `set_cpu_khz(domain, khz)` will read back.
    ///
    /// The clock makes the closest rate it can, which is not always the one asked. Writes nothing.
    fn round_khz(&mut self, domain: usize, khz: u32) -> Result<u32, ActuateError>;
    /// Rail id, compared only for equality. Clusters that return the same id share a buck.
    ///
    /// `None` means the board does not say, and the cluster is taken to have a rail of its own.
    fn rail_of(&self, domain: usize) -> Option<u8>;
    /// Busy-wait at least `us` microseconds.
    fn delay_us(&mut self, us: u32);
}

/// A move that left the rail off the clock's plan: the supply did not reach `want_uv`.
///
/// This is not a refusal of the throttle. `Ok` still means the clock moved. See the module docs for when a lag is an `Err` instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RailLag {
    /// Cluster whose rail fell short.
    pub domain: u8,
    /// Clock after the move, kHz. The rate the throttle asked for when the
    /// move answered `Ok`. The rate the cluster was found at when it did
    /// not (the clock would not move after the rail had been raised for it).
    pub khz: u32,
    /// Supply read before the write that failed, microvolts. A write that
    /// failed its read-back may still have taken effect, so this is the last
    /// value known to be on the rail, not a fresh measurement.
    pub last_uv: u32,
    /// Voltage the move wanted on the rail.
    pub want_uv: u32,
    /// What the rail answered.
    pub err: ActuateError,
}

/// K1 actuator: one table per cluster, over one [`K1Hw`].
pub struct K1Opp<H> {
    /// Board access to the clocks and rails.
    pub hw: H,
    tables: [Option<K1Table>; MAX_K1_DOMAINS],
    lag: Option<RailLag>,
    lagged: u32,
}

impl<H: K1Hw> K1Opp<H> {
    /// No cluster bound yet. Every request is `Unsupported` until [`K1Opp::bind`].
    pub const fn new(hw: H) -> Self {
        Self { hw, tables: [None; MAX_K1_DOMAINS], lag: None, lagged: 0 }
    }

    /// Give `domain` its table. False for a domain past [`MAX_K1_DOMAINS`].
    pub fn bind(&mut self, domain: usize, table: K1Table) -> bool {
        match self.tables.get_mut(domain) {
            Some(slot) => {
                *slot = Some(table);
                true
            }
            None => false,
        }
    }

    /// Last move that left a rail short, if the caller has not taken it yet.
    pub fn take_lag(&mut self) -> Option<RailLag> {
        self.lag.take()
    }

    /// Moves that left a rail short since this actuator was made. Wraps.
    pub fn lagged(&self) -> u32 {
        self.lagged
    }

    fn note_lag(&mut self, domain: usize, khz: u32, last_uv: u32, want_uv: u32, err: ActuateError) {
        self.lagged = self.lagged.wrapping_add(1);
        self.lag = Some(RailLag { domain: domain as u8, khz, last_uv, want_uv, err });
    }

    /// Voltage the other clusters on `domain`'s rail need at the clock they are running. Zero if this cluster has the rail to itself.
    ///
    /// A cluster with no table, or whose clock no row carries, needs the rail left where it is: `cur_uv`.
    fn shared_need(&mut self, domain: usize, cur_uv: u32) -> Result<u32, ActuateError> {
        let Some(rail) = self.hw.rail_of(domain) else { return Ok(0) };
        let mut need = 0;
        for other in 0..MAX_K1_DOMAINS {
            if other == domain || self.hw.rail_of(other) != Some(rail) {
                continue;
            }
            let known = match self.tables[other] {
                Some(t) => t.need_uv(self.hw.cpu_khz(other)?),
                None => None,
            };
            need = need.max(known.unwrap_or(cur_uv));
        }
        Ok(need)
    }
}

impl<H: K1Hw> OppActuator for K1Opp<H> {
    fn set_opp(&mut self, domain: usize, opp: &Opp) -> Result<(), ActuateError> {
        let t = self.tables.get(domain).copied().flatten().ok_or(ActuateError::Unsupported)?;
        let row = t.row(opp.freq_khz).ok_or(ActuateError::Refused)?;
        // Already dropped at construction. Checked again so no path to the rail depends on how the table was built.
        if row.uv > t.ceiling_uv {
            return Err(ActuateError::Refused);
        }
        // The clock that will result, and the voltage it needs: the slowest
        // row at or above it. Above the fastest row, nobody wrote a voltage down.
        let target_khz = self.hw.round_khz(domain, row.freq_khz)?;
        let own_uv = t.need_uv(target_khz).ok_or(ActuateError::Refused)?;
        let cur_khz = self.hw.cpu_khz(domain)?;
        let cur_uv = self.hw.voltage_uv(domain)?;
        // What the rail must carry: this cluster, and every other cluster on the same buck.
        let want_uv = own_uv.max(self.shared_need(domain, cur_uv)?);
        if want_uv > t.ceiling_uv {
            return Err(ActuateError::Refused);
        }

        if target_khz > cur_khz {
            // Up: rail first, and only ever upwards.
            let raised = want_uv > cur_uv;
            if raised {
                self.hw.set_voltage_uv(domain, want_uv)?;
                self.hw.delay_us(t.ramp_us(want_uv - cur_uv));
            }
            if let Err(e) = self.hw.set_cpu_khz(domain, row.freq_khz) {
                // Leave the cluster as it was found: put the rail back to the
                // voltage it was already running at. That voltage is
                // firmware's, so it is not checked against the table. If the
                // put-back fails too, the higher voltage stays. It is under
                // the ceiling, so it is safe. The clock did not move, so this
                // is an `Err` with the rail off the plan.
                if raised {
                    if let Err(back) = self.hw.set_voltage_uv(domain, cur_uv) {
                        self.note_lag(domain, cur_khz, want_uv, cur_uv, back);
                    }
                }
                return Err(e);
            }
            Ok(())
        } else {
            // Down, or the same frequency: clock first, then the rail.
            let moved = target_khz < cur_khz;
            if moved {
                self.hw.set_cpu_khz(domain, row.freq_khz)?;
            }
            if want_uv != cur_uv {
                match self.hw.set_voltage_uv(domain, want_uv) {
                    Ok(()) => {
                        if want_uv > cur_uv {
                            self.hw.delay_us(t.ramp_us(want_uv - cur_uv));
                        }
                    }
                    // The clock is where it was asked. The supply is short of the
                    // plan, or it was meant to fall and did not. Either way
                    // the throttle is done.
                    Err(e) if moved || want_uv < cur_uv => self.note_lag(domain, target_khz, cur_uv, want_uv, e),
                    // The clock did not move, and the supply is below what it needs and cannot be raised. That is not an operating point.
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }
    }
}

/// Register offsets of the `TSEN` block, from Linux v7.3 `drivers/thermal/spacemit/k1_tsensor.c` (`K1_TSENSOR_*`).
mod reg {
    /// `K1_TSENSOR_PCTRL_REG`. Mode, tune and the enable bit share this word.
    pub const PCTRL: usize = 0x00;
    pub const PCTRL_ENABLE: u32 = 1 << 0;
    pub const PCTRL_TEMP_MODE: u32 = 1 << 3;
    pub const PCTRL_RAW_SEL: u32 = 1 << 7;
    /// `CTUNE`, bits 11:8. Cleared at start. The Linux init does not program a tune.
    pub const PCTRL_CTUNE: u32 = 0xf << 8;
    /// `SW_CTRL`, bits 21:18. Cleared so the block runs in hardware auto mode.
    pub const PCTRL_SW_CTRL: u32 = 0xf << 18;
    pub const PCTRL_HW_AUTO_MODE: u32 = 1 << 23;
    /// `K1_TSENSOR_EN_REG`. One bit per sensor.
    pub const EN: usize = 0x08;
    /// `K1_TSENSOR_TIME_REG`. `K1_TSENSOR_TIME_MASK` is bits 23:0. Init writes the three fields below to all ones, the same `GENMASK`s the Linux driver uses.
    pub const TIME: usize = 0x0c;
    pub const TIME_MASK: u32 = 0x00ff_ffff;
    pub const TIME_FIELDS: u32 = (0x3 << 20) | (0xf << 4) | 0xf;
    /// `K1_TSENSOR_INT_EN_REG`. Written as all ones, which masks every interrupt. The tick polls.
    pub const INT_EN: usize = 0x14;
    /// `K1_TSENSOR_DATA_REG(x)` at `0x20 + (x / 2) * 4`. Even sensors sit in the low half-word, odd sensors in the high one.
    pub const DATA_BASE: usize = 0x20;
}

/// Sensors in the block (`MAX_SENSOR_NUMBER`): 0 soc, 1 package, 2 gpu, 3 cluster 0, 4 cluster 1. That order is the binding's `#thermal-sensor-cells`.
pub const K1_SENSORS: u8 = 5;
/// `TEMPERATURE_OFFSET`. The raw reading is degrees Celsius plus 278.
const TEMPERATURE_OFFSET: i32 = 278;

/// Why [`K1Tsensor::start`] left the block alone, or found it not converting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    /// `PCTRL` read as all ones: nothing answers behind the window. No register was written.
    NoWindow,
    /// The block answers but did not keep the write (held in reset, or its clock off). The registers were written, and it is not converting.
    NotHeld,
}

/// K1 `TSEN` block.
pub struct K1Tsensor<B> {
    bus: B,
}

impl<B: Mmio> K1Tsensor<B> {
    /// Window behind `bus`. Nothing is converting until [`K1Tsensor::start`].
    pub const fn new(bus: B) -> Self {
        Self { bus }
    }

    /// `k1_tsensor_init`: mask interrupts, set the sample time and filter,
    /// put every sensor in hardware auto mode, power the block, enable each sensor.
    ///
    /// Clock and reset belong to the platform (`CLK_TSEN`, `CLK_TSEN_BUS`,
    /// `RESET_TSEN` on the APBC controller, which has no provider here), so
    /// the window is checked instead of assumed. Before any write, `PCTRL`
    /// is read. All ones is what an empty window returns, and the block is
    /// refused ([`StartError::NoWindow`]) with no register touched. After
    /// the last write, `PCTRL` and `EN` are read back. A block held in reset
    /// reads zeros no matter what was written, and is refused
    /// ([`StartError::NotHeld`]).
    ///
    /// That read-back catches a window that answers and drops the write. It
    /// cannot catch a window that does not answer at all. An unclocked APB
    /// peripheral may stall the bus instead of returning, and nothing at
    /// this level can tell those apart. The platform has to enable the APBC
    /// clock and release reset before probe.
    pub fn start(&mut self) -> Result<(), StartError> {
        let p = self.bus.read32(reg::PCTRL);
        if p == 0xffff_ffff {
            return Err(StartError::NoWindow);
        }
        self.bus.write32(reg::INT_EN, 0xffff_ffff);
        let t = self.bus.read32(reg::TIME);
        self.bus.write32(reg::TIME, (t & !reg::TIME_MASK) | reg::TIME_FIELDS);
        let p = (p & !(reg::PCTRL_SW_CTRL | reg::PCTRL_CTUNE))
            | reg::PCTRL_RAW_SEL
            | reg::PCTRL_TEMP_MODE
            | reg::PCTRL_HW_AUTO_MODE
            | reg::PCTRL_ENABLE;
        self.bus.write32(reg::PCTRL, p);
        let all = (1 << K1_SENSORS) - 1;
        let en = self.bus.read32(reg::EN);
        self.bus.write32(reg::EN, en | all);
        let held = reg::PCTRL_ENABLE | reg::PCTRL_HW_AUTO_MODE;
        if self.bus.read32(reg::PCTRL) & held != held || self.bus.read32(reg::EN) & all != all {
            return Err(StartError::NotHeld);
        }
        Ok(())
    }
}

impl<B: Mmio> SensorBank for K1Tsensor<B> {
    /// Sensor `sensor`, milli-degrees Celsius.
    ///
    /// [`SensorError::Invalid`] when the block is not running (control or
    /// enable bit clear), the conversion has not landed (0), or the half-word
    /// is all ones (an empty window reads that way).
    fn read_mdeg(&mut self, sensor: u8) -> Result<i32, SensorError> {
        if sensor >= K1_SENSORS {
            return Err(SensorError::Absent);
        }
        if self.bus.read32(reg::PCTRL) & reg::PCTRL_ENABLE == 0 || self.bus.read32(reg::EN) & (1 << sensor) == 0 {
            return Err(SensorError::Invalid);
        }
        let w = self.bus.read32(reg::DATA_BASE + (sensor as usize / 2) * 4);
        let raw = if sensor % 2 == 1 { w >> 16 } else { w & 0xffff };
        if raw == 0 || raw == 0xffff {
            return Err(SensorError::Invalid);
        }
        Ok((raw as i32 - TEMPERATURE_OFFSET) * 1000)
    }
}

/// Channel a zone's `thermal-sensors = <&tsensor N>` names.
///
/// The K1 binding makes the cell the channel (`#thermal-sensor-cells = <1>`),
/// so a zone on channel 3 reads channel 3.
/// [`crate::runtime::single_sensor`] only accepts cell 0 and would drop the
/// other four zones of the Jupiter tree. The phandle is not compared. A K1
/// tree has one sensor controller.
pub fn sensor_of(_phandle: u32, cell: u32) -> Option<u8> {
    u8::try_from(cell).ok().filter(|&c| c < K1_SENSORS)
}

/// Runtime for a K1 whose device tree is `dt`.
///
/// Same shape as [`Runtime::from_dt`], but the sensor cell is a channel
/// ([`sensor_of`]). Each domain's boot OPP comes from `boot_khz(domain)`,
/// the cluster clock read back.
pub fn runtime_from_dt(
    dt: &DtThermal,
    model: &EnergyModel,
    boot_khz: impl Fn(usize) -> Option<u32>,
) -> (Runtime, Report) {
    let (mut rt, report) = Runtime::from_built(dt::build(dt, model, sensor_of));
    rt.assume_boot(model, boot_khz);
    (rt, report)
}
