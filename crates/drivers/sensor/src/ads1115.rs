// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// ADS1115, a 16-bit 4-channel I2C ADC. Single-ended channels 0-3. Default is single-shot, gain 4.096 V, 128 SPS.

use azos_devif::i2c::{read_regs, write_bytes, I2cDirect};
use azos_devif::I2cCall;
use azos_drv_bus::i2c_port::I2cPort;
use azos_sync::SpinLock;
use azos_sync::waitqueue::WaitQueue;
use azos_sync::waitstat::Site;
use core::sync::atomic::{AtomicU32, Ordering};

// The active-low ADDR pin selects the I2C address.
pub const ADS1115_ADDR_GND: u8 = 0x48;
pub const ADS1115_ADDR_VDD: u8 = 0x49;
pub const ADS1115_ADDR_SDA: u8 = 0x4A;
pub const ADS1115_ADDR_SCL: u8 = 0x4B;

/// Conversion result. Read-only, signed 16-bit.
pub const REG_CONVERSION: u8 = 0x00;
pub const REG_CONFIG:     u8 = 0x01;
pub const REG_LO_THRESH:  u8 = 0x02;
pub const REG_HI_THRESH:  u8 = 0x03;

/// Write 1 to start one conversion. Reads as 1 when the result is ready.
const CONFIG_OS_START: u16 = 1 << 15;

/// AIN0 vs GND
const MUX_SINGLE_0: u16 = 0b100 << 12;
/// AIN1 vs GND
const MUX_SINGLE_1: u16 = 0b101 << 12;
/// AIN2 vs GND
const MUX_SINGLE_2: u16 = 0b110 << 12;
/// AIN3 vs GND
const MUX_SINGLE_3: u16 = 0b111 << 12;

/// FSR = +/- 6.144 V  (LSB = 187.5 uV)
pub const GAIN_6_144V: u16 = 0b000 << 9;
/// FSR = +/- 4.096 V  (LSB = 125.0 uV)
pub const GAIN_4_096V: u16 = 0b001 << 9;
/// FSR = +/- 2.048 V  (LSB = 62.5 uV), the default
pub const GAIN_2_048V: u16 = 0b010 << 9;
/// FSR = +/- 1.024 V  (LSB = 31.25 uV)
pub const GAIN_1_024V: u16 = 0b011 << 9;
/// FSR = +/- 0.512 V  (LSB = 15.625 uV)
pub const GAIN_0_512V: u16 = 0b100 << 9;
/// FSR = +/- 0.256 V  (LSB = 7.8125 uV)
pub const GAIN_0_256V: u16 = 0b101 << 9;

const GAIN_SHIFT: u16 = 9;
const GAIN_MASK:  u16 = 0b111 << 9;

/// Single-shot. The part powers down after the conversion.
const MODE_SINGLE: u16 = 1 << 8;

pub const RATE_8:   u16 = 0b000 << 5;
pub const RATE_16:  u16 = 0b001 << 5;
pub const RATE_32:  u16 = 0b010 << 5;
pub const RATE_64:  u16 = 0b011 << 5;
pub const RATE_128: u16 = 0b100 << 5;
pub const RATE_250: u16 = 0b101 << 5;
pub const RATE_475: u16 = 0b110 << 5;
pub const RATE_860: u16 = 0b111 << 5;

const RATE_MASK: u16 = 0b111 << 5;

/// Comparator off. ALERT/RDY stays high-Z.
const COMP_DISABLE: u16 = 0b11 << 0;  // COMP_QUE = 11

/// Full-scale range in microvolts, indexed by the PGA bits (0..=5).
const FSR_UV: [i32; 6] = [
    6_144_000,  // GAIN_6_144V
    4_096_000,  // GAIN_4_096V
    2_048_000,  // GAIN_2_048V
    1_024_000,  // GAIN_1_024V
      512_000,  // GAIN_0_512V
      256_000,  // GAIN_0_256V
];

const ADC_MAX: i32 = 32767;

/// Polls of CONFIG while a conversion runs. Each poll is a locked I2C read. At 8 SPS the conversion takes 125 ms.
/// Kconfig `ADS1115_CONVERSION_POLL_ITERS` (default 150000).
const CONVERSION_POLL_ITERS: u32 = azos_limits::ADS1115_CONVERSION_POLL_ITERS as u32;

struct Ads1115State {
    bus:         u8,
    addr:        u8,
    gain:        u16,
    rate:        u16,
    initialized: bool,
    /// Channel the last unit started, if no later unit has consumed or replaced it.
    inflight:    Option<u8>,
}

impl Ads1115State {
    const fn new() -> Self {
        Ads1115State {
            bus:         0,
            addr:        ADS1115_ADDR_GND,
            gain:        GAIN_4_096V,
            rate:        RATE_128,
            initialized: false,
            inflight:    None,
        }
    }

    fn config_word(&self, channel: u8) -> u16 {
        let mux = match channel {
            0 => MUX_SINGLE_0,
            1 => MUX_SINGLE_1,
            2 => MUX_SINGLE_2,
            3 => MUX_SINGLE_3,
            _ => MUX_SINGLE_0,
        };
        CONFIG_OS_START | mux | self.gain | MODE_SINGLE | self.rate | COMP_DISABLE
    }
}

/// One conversion, with the voltage the gain it ran at gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Counts {
    raw: i16,
    mv: i32,
}

impl Counts {
    /// `cfg` is the config word read back with the result, so a gain set since the start does not rescale it. `None` for a
    /// gain code the part does not have.
    fn new(cfg: u16, raw: i16) -> Option<Counts> {
        let fsr_uv = *FSR_UV.get(((cfg & GAIN_MASK) >> GAIN_SHIFT) as usize)?;
        // Multiply in i64 before dividing. `raw * fsr_uv` does not fit in i32.
        let uv = raw as i64 * fsr_uv as i64 / ADC_MAX as i64;
        Some(Counts { raw, mv: (uv / 1000) as i32 })
    }
}

/// Settings and the conversion in flight. A unit copies this out and back. Never held across a bus transaction.
static ADC: SpinLock<Ads1115State> = SpinLock::new(Ads1115State::new());

/// One bus access per unit, run to completion, in ticket order. Nobody jumps the queue, so the 10 Hz battery path and a `SYS_SENSOR` read cannot starve each other.
/// Waiters sleep on `wq`. No priority inheritance: a blocking unit is waiting on the bus, and no real-time task reads this ADC.
struct UnitQueue {
    next: AtomicU32,
    serving: AtomicU32,
    wq: WaitQueue,
}

static QUEUE: UnitQueue = UnitQueue { next: AtomicU32::new(0), serving: AtomicU32::new(0), wq: WaitQueue::new() };

impl UnitQueue {
    fn enter(&self) {
        let t = self.next.fetch_add(1, Ordering::SeqCst);
        while self.serving.load(Ordering::SeqCst) != t {
            self.wq.wait_if_for(Site::Ads1115, || self.serving.load(Ordering::SeqCst) != t);
        }
    }
    fn leave(&self) {
        self.serving.fetch_add(1, Ordering::SeqCst);
        self.wq.wake_all();
    }
}

/// MUX field in the config register.
const MUX_MASK: u16 = 0b111 << 12;

fn mux_of(channel: u8) -> u16 {
    match channel {
        1 => MUX_SINGLE_1,
        2 => MUX_SINGLE_2,
        3 => MUX_SINGLE_3,
        _ => MUX_SINGLE_0,
    }
}

/// One queued bus unit. The variant holds the channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unit {
    /// Mux, start, wait, then read.
    Blocking(u8),
    /// If this channel's in-flight sample is still the one and ready, read it, then start the next.
    Pipelined(u8),
}

/// Return the sample only when the config word that showed ready, read in this unit, still names the channel.
fn checked(channel: u8, cfg_readback: u16, v: Option<u16>) -> Option<Counts> {
    if cfg_readback & MUX_MASK == mux_of(channel) { Counts::new(cfg_readback, v? as i16) } else { None }
}

/// Run one unit on a copy of the device state. The queue turn is already held.
fn run_unit<B: I2cCall>(st: &mut Ads1115State, bus: &mut B, unit: Unit) -> Option<Counts> {
    match unit {
        Unit::Blocking(ch) => {
            // A blocking conversion replaces one a pipelined unit left in flight.
            st.inflight = None;
            if !write_reg(bus, REG_CONFIG, st.config_word(ch)) {
                return None;
            }
            for _ in 0..CONVERSION_POLL_ITERS {
                if let Some(cfg) = read_reg(bus, REG_CONFIG) {
                    if cfg & CONFIG_OS_START != 0 {
                        return checked(ch, cfg, read_reg(bus, REG_CONVERSION));
                    }
                }
            }
            None
        }
        Unit::Pipelined(ch) => {
            let mut out = None;
            if st.inflight.take() == Some(ch) {
                if let Some(cfg) = read_reg(bus, REG_CONFIG) {
                    if cfg & CONFIG_OS_START != 0 {
                        out = checked(ch, cfg, read_reg(bus, REG_CONVERSION));
                    }
                }
            }
            if write_reg(bus, REG_CONFIG, st.config_word(ch)) {
                st.inflight = Some(ch);
            }
            out
        }
    }
}

/// Take the queue turn, run `unit`, return the sample. `None` until `ads1115_init`.
fn submit(unit: Unit) -> Option<Counts> {
    // Gate canary: the unit runs outside the queue, so another caller's unit can land between the ready check and the result read.
    let queued = !cfg!(feature = "ads1115-queue-canary");
    if queued {
        QUEUE.enter();
    }
    let mut st = { let g = ADC.lock(); Ads1115State { ..*g } };
    let out = if st.initialized {
        let mut bus = I2cDirect(I2cPort::new(st.bus, st.addr));
        let out = run_unit(&mut st, &mut bus, unit);
        ADC.lock().inflight = st.inflight;
        out
    } else {
        None
    };
    if queued {
        QUEUE.leave();
    }
    out
}

fn write_reg<B: I2cCall>(bus: &mut B, reg: u8, val: u16) -> bool {
    let data: [u8; 3] = [reg, (val >> 8) as u8, val as u8];
    write_bytes(bus, &data).is_ok()
}

fn read_reg<B: I2cCall>(bus: &mut B, reg: u8) -> Option<u16> {
    let mut buf = [0u8; 2];
    read_regs(bus, reg, &mut buf).ok()?;
    Some(((buf[0] as u16) << 8) | buf[1] as u16)
}

pub fn ads1115_init(i2c_bus: u8, addr: u8) {
    let mut state = ADC.lock();
    state.bus = i2c_bus;
    state.addr = addr;
    state.gain = GAIN_4_096V;
    state.rate = RATE_128;
    state.initialized = true;
    state.inflight = None;
}

/// Always sleeps: queue turn, then a poll (up to 125 ms at 8 SPS). An io_ring pass never serves it.
pub const fn read_may_sleep() -> bool {
    true
}

/// Signed counts for single-ended channel 0–3. One blocking unit on the device queue.
pub fn ads1115_read_raw(channel: u8) -> Option<i16> {
    convert(channel).map(|c| c.raw)
}

fn convert(channel: u8) -> Option<Counts> {
    if channel > 3 { return None; }
    submit(Unit::Blocking(channel))
}

/// Periodic sampler. Take the conversion the previous unit of this channel started, then start the next. Does not poll (three I2C transactions at most). The sample is one period old (1.2–125 ms, by rate).
/// `None` when this channel has nothing in flight (first call, a channel switch, or a blocking unit in between), the conversion is unfinished, the mux is a different channel, or the bus failed. Never another channel's sample.
pub fn ads1115_read_raw_pipelined(channel: u8) -> Option<i16> {
    convert_pipelined(channel).map(|c| c.raw)
}

fn convert_pipelined(channel: u8) -> Option<Counts> {
    if channel > 3 { return None; }
    if cfg!(feature = "ads1115-pipeline-canary") {
        // Gate canary: the blocking start-and-poll read this replaced.
        return convert(channel);
    }
    submit(Unit::Pipelined(channel))
}

pub fn ads1115_read_mv(channel: u8) -> Option<i32> {
    convert(channel).map(|c| c.mv)
}

/// Set the PGA for the conversions started from now on. Pass a `GAIN_*` constant.
pub fn ads1115_set_gain(gain: u16) {
    let mut state = ADC.lock();
    state.gain = gain & GAIN_MASK;
}

/// Set the data rate. Pass a `RATE_*` constant.
pub fn ads1115_set_rate(rate: u16) {
    let mut state = ADC.lock();
    state.rate = rate & RATE_MASK;
}

/// Data rate in force, as a `RATE_*` constant.
pub fn ads1115_rate() -> u16 {
    ADC.lock().rate
}

/// Battery millivolts behind a resistor divider. `divider_ratio` scales the pin (2 when a 1:1 divider halves Vbat).
/// Kconfig `ADS1115_PIPELINE` uses [`ads1115_read_raw_pipelined`]: one period older, and it does not poll. Otherwise the blocking read.
pub fn ads1115_read_battery_mv(channel: u8, divider_ratio: u32) -> Option<u32> {
    let mv = if azos_limits::ADS1115_PIPELINE {
        convert_pipelined(channel)?.mv
    } else {
        ads1115_read_mv(channel)?
    };
    if mv < 0 { return None; }
    Some(mv as u32 * divider_ratio)
}

pub fn ads1115_is_initialized() -> bool {
    ADC.lock().initialized
}

// The host checks the op class (`READ`, `EXEC` for the rate) before calling in, resolves [`AdcPort::queue`] to the producer end, and calls [`AdcPort::pump`] at [`AdcPort::next_due_ns`].

use azos_devif::adc::{self as iface, Batch, RecordSink, SampleQueue};
use azos_devif::{outcome, Cap, Out};

/// SPS for each `RATE_*` code, slowest first, so the first match is the slowest rate that covers a request.
const RATES_HZ: [(u16, u32); 8] = [
    (RATE_8, 8),
    (RATE_16, 16),
    (RATE_32, 32),
    (RATE_64, 64),
    (RATE_128, 128),
    (RATE_250, 250),
    (RATE_475, 475),
    (RATE_860, 860),
];

fn rate_hz() -> Option<u32> {
    let bits = ads1115_rate();
    RATES_HZ.iter().find(|&&(b, _)| b == bits).map(|&(_, hz)| hz)
}

/// `Adc` for one single-ended channel. `Clone` lets the host run a pass on a copy after dropping its lock.
#[derive(Clone)]
pub struct AdcPort {
    channel: u8,
    batch: Batch,
    queue: Option<Cap<SampleQueue>>,
}

impl AdcPort {
    /// Endpoint badge for `channel`. A channel this part lacks returns `NO_RESOURCE` on every op.
    pub const fn new(channel: u32) -> Self {
        AdcPort { channel: if channel > 255 { 255 } else { channel as u8 }, batch: Batch::idle(), queue: None }
    }

    fn check(&self) -> Result<(), u32> {
        if self.channel > 3 {
            Err(outcome::NO_RESOURCE)
        } else if !ads1115_is_initialized() {
            Err(outcome::NOT_READY)
        } else {
            Ok(())
        }
    }

    /// The queue a running batch fills. The host resolves it to the producer end passed to [`AdcPort::pump`].
    pub fn queue(&self) -> Option<Cap<SampleQueue>> {
        self.queue
    }

    /// When the host should next call [`AdcPort::pump`]. 0 means now. `None` when no batch is running.
    pub fn next_due_ns(&self) -> Option<u64> {
        self.batch.next_due_ns()
    }

    /// If a sample is due at `now_ns`, take it and push it to `sink`. Pipelined, no poll, so the first call yields nothing.
    /// `true` when a sample was taken.
    pub fn pump(&mut self, now_ns: u64, sink: &mut impl RecordSink) -> bool {
        if !self.batch.due(now_ns) {
            return false;
        }
        let Some(Counts { raw, mv }) = convert_pipelined(self.channel) else { return false };
        let record = self.batch.record(now_ns, self.channel, raw, mv);
        let delivered = sink.push(&record);
        self.batch.done(now_ns, delivered);
        if !self.batch.is_active() {
            self.queue = None;
        }
        true
    }
}

impl azos_devif::Adc for AdcPort {
    fn read(&mut self) -> Out<iface::Reading> {
        if let Err(c) = self.check() {
            return Out::err(c);
        }
        match convert(self.channel) {
            Some(Counts { raw, mv }) => Out::ok(iface::Reading { raw: raw as i32, mv }),
            None => Out::err(outcome::FAULT),
        }
    }

    fn set_rate(&mut self, hz: u32) -> Out<u32> {
        if !(1..=iface::RATE_MAX_HZ).contains(&hz) {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        if let Err(c) = self.check() {
            return Out::err(c);
        }
        match RATES_HZ.iter().find(|&&(_, r)| r >= hz) {
            Some(&(bits, actual)) => {
                ads1115_set_rate(bits);
                Out::ok(actual)
            }
            None => Out::err(outcome::UNSUPPORTED),
        }
    }

    fn rate(&self) -> Out<u32> {
        if let Err(c) = self.check() {
            return Out::err(c);
        }
        match rate_hz() {
            Some(hz) => Out::ok(hz),
            None => Out::err(outcome::FAULT),
        }
    }

    fn start_batch(&mut self, queue: Cap<SampleQueue>, count: u32) -> Out<()> {
        if let Err(c) = self.check() {
            return Out::err(c);
        }
        if self.batch.is_active() {
            return Out::err(outcome::BUSY);
        }
        let Some(hz) = rate_hz() else { return Out::err(outcome::FAULT) };
        self.batch.start(hz, count);
        self.queue = Some(queue);
        Out::ok(())
    }

    fn stop_batch(&mut self) -> Out<u32> {
        self.queue = None;
        Out::ok(self.batch.stop())
    }
}
