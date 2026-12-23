// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 buzzer driver. Requests replace the current sound and return after it starts.
//! The shared lock covers chip logic and PWM calls, never a wait.
//! The PC speaker is used only if its counter ticks; otherwise PWM is used.
//! The PWM channel has one holder, and writes are refused while the kernel host owns it.
//! A restart does not replay a sound that was playing.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use azos_buzzer::{Pwm, BUZZER_PWM_CHANNEL, SOURCE_MARKER};
use azos_devhost_api::buzzer::{BuzzerHost, Played};
use azos_devhost_api::ring3::serve;
use azos_devhost_api::{DeviceHost, HostLock};
use azos_safety_list::PlaceSpec;
use azos_libsys as sys;
use azos_drvkit::PortIo;
use azos_pcspk::{PcSpeaker, PORT_GATE, RANGE_GATE, RANGE_PIT};
use sys::dev::{PwmCall, PwmClient, Regs};

/// Returns monotonic milliseconds, or `None` when the clock page reads 0.
fn clock_ms() -> Option<u64> {
    match sys::vdso_now_ns() {
        0 => None,
        ns => Some(ns / 1_000_000),
    }
}

/// The kernel serves PWM per channel and refuses buzzer access to motor-bound channels.
struct EpPwm(PwmClient<Regs>);

impl Pwm for EpPwm {
    fn set_period_ns(&mut self, period_ns: u32) -> bool {
        sys::dev::succeeded(self.0.set_period(period_ns))
    }
    fn set_duty_pct(&mut self, pct: u32) -> bool {
        sys::dev::succeeded(self.0.set_duty_pct(pct))
    }
    fn enable(&mut self) -> bool {
        sys::dev::succeeded(self.0.enable())
    }
    fn disable(&mut self) -> bool {
        sys::dev::succeeded(self.0.disable())
    }
}

/// The PC speaker's two port ranges, open to the calling thread.
struct SpeakerPorts {
    pit: sys::device::IoPorts,
    gate: sys::device::IoPorts,
}

impl SpeakerPorts {
    /// Port grants are per calling thread. Opening fails if either range is denied or the ISA lacks port space.
    fn open() -> Option<Self> {
        let pit = sys::device::ioport_open(RANGE_PIT.0, RANGE_PIT.1).ok()?;
        let gate = sys::device::ioport_open(RANGE_GATE.0, RANGE_GATE.1).ok()?;
        Some(SpeakerPorts { pit, gate })
    }

    fn release(self) {
        let _ = (sys::device::ioport_close(self.pit), sys::device::ioport_close(self.gate));
    }

    fn range(&self, port: u16) -> &sys::device::IoPorts {
        if port == PORT_GATE { &self.gate } else { &self.pit }
    }
}

impl PortIo for SpeakerPorts {
    fn inb(&self, port: u16) -> u8 {
        self.range(port).inb(port)
    }
    fn outb(&self, port: u16, v: u8) {
        self.range(port).outb(port, v)
    }
}

/// The buzzer's channel: the PC speaker, or the kernel's PWM channel.
enum Channel {
    Speaker(PcSpeaker<SpeakerPorts>),
    Pwm(EpPwm),
}

impl Pwm for Channel {
    fn set_period_ns(&mut self, period_ns: u32) -> bool {
        match self {
            Channel::Speaker(s) => s.set_period_ns(period_ns),
            Channel::Pwm(p) => p.set_period_ns(period_ns),
        }
    }
    fn set_duty_pct(&mut self, pct: u32) -> bool {
        match self {
            Channel::Speaker(s) => s.set_duty_pct(pct),
            Channel::Pwm(p) => p.set_duty_pct(pct),
        }
    }
    fn enable(&mut self) -> bool {
        match self {
            Channel::Speaker(s) => s.enable(),
            Channel::Pwm(p) => p.enable(),
        }
    }
    fn disable(&mut self) -> bool {
        match self {
            Channel::Speaker(s) => s.disable(),
            Channel::Pwm(p) => p.disable(),
        }
    }
}

/// Silent check at 1 kHz; enough `OUT2` reads to see both levels.
const CHECK_PERIOD_NS: u32 = 1_000_000;
const CHECK_READS: u32 = 1 << 16;

/// The timer thread must open speaker ports for itself.
static SPEAKER: AtomicBool = AtomicBool::new(false);

fn speaker() -> Option<PcSpeaker<SpeakerPorts>> {
    let mut spk = PcSpeaker::new(SpeakerPorts::open()?);
    if !spk.counter_runs(CHECK_PERIOD_NS, CHECK_READS) {
        sys::println(b"[buzzdrv] PC speaker ports open, PIT channel 2 does not tick: using the pwm endpoint");
        spk.into_ports().release();
        return None;
    }
    sys::println(b"[buzzdrv] PC speaker: PIT channel 2 ticks, ports 0x42-0x43 and 0x61 open in ring 3");
    Some(spk)
}

/// Chip logic and its last advance time, shared under a yielding spin lock.
struct Shared(sys::Lock<Option<Played<Channel>>>);

impl HostLock<Played<Channel>> for Shared {
    fn with<R>(&self, f: impl FnOnce(&mut Played<Channel>) -> R) -> R {
        let r = self.0.lock().as_mut().map(f);
        r.expect("buzz_drv: state used before it was set up")
    }
}

type Host = BuzzerHost<Channel, Shared>;

static HOST: Host = BuzzerHost::new(Shared(sys::Lock::new(None)));

/// Futex word changed whenever a call may have changed the sound.
static CHANGED: AtomicU32 = AtomicU32::new(0);

/// Advance first so a request that does not replace the sound cannot stretch a step.
/// Without a clock, only a park that ran to its end is known (`ran_ms`).
fn catch_up(st: &mut Played<Channel>, ran_ms: u32) {
    let e = match clock_ms() {
        Some(t) => {
            let e = t.saturating_sub(st.last_ms).min(u32::MAX as u64) as u32;
            st.last_ms = t;
            e
        }
        None => ran_ms,
    };
    st.drv.elapse(e);
}

/// A lost wake costs at most this many milliseconds.
const IDLE_PARK_MS: u32 = 1_000;

#[repr(C, align(16))]
struct Stack([u8; 8192]);
static mut TIMER_STACK: Stack = Stack([0; 8192]);

extern "C" fn timer_thread(_: u64, _: u64, _: u64) -> ! {
    // The ports are open per thread: this one ends a tone too.
    if SPEAKER.load(Ordering::Acquire) && SpeakerPorts::open().is_none() {
        sys::println(b"[buzzdrv] FAILED: the timer thread cannot open the speaker's ports");
        sys::exit(1);
    }
    loop {
        // Read before inspecting the sound so a concurrent call prevents sleep.
        let seen = CHANGED.load(Ordering::Acquire);
        let park = HOST.with(|st| {
            catch_up(st, 0);
            st.drv.player.park_ms()
        });
        let ms = if park == 0 { IDLE_PARK_MS } else { park };
        let _ = sys::futex::wait(&CHANGED, seen, ms as u64 * 1_000_000);
        // Without a clock, only a completed timeout advances the sound by the requested park duration.
        if clock_ms().is_none() {
            HOST.with(|st| st.drv.elapse(ms));
        }
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let channel = match speaker() {
        Some(spk) => {
            SPEAKER.store(true, Ordering::Release);
            Channel::Speaker(spk)
        }
        None => match sys::dev::lookup(sys::dev::key::PWM, BUZZER_PWM_CHANNEL) {
            Some(pwm) => Channel::Pwm(EpPwm(PwmClient::new(Regs(pwm)))),
            None => {
                sys::println(b"[buzzdrv] FAILED: no pwm endpoint for the buzzer channel");
                sys::exit(1);
            }
        },
    };
    // Silence the channel before serving. The kernel refuses standby writes while it owns the channel, so they can be ignored.
    *HOST.lock().0.lock() = Some(Played { last_ms: clock_ms().unwrap_or(0), ..Played::new(channel) });
    let _ = HOST.bind(None, &PlaceSpec::DEFAULT);
    // The thread entry ABI requires a private stack with a 16-byte-aligned top.
    let top = core::ptr::addr_of_mut!(TIMER_STACK) as usize + core::mem::size_of::<Stack>();
    if sys::thread::create(timer_thread, top, 0, core::ptr::null_mut()).is_err() {
        sys::println(b"[buzzdrv] FAILED: no thread for the timed steps");
        sys::exit(1);
    }
    sys::println(b"[buzzdrv] serving the Buzzer interface on endpoint.buzzer");
    // `tools/lint/chip_source_check.py` uses this marker to verify which chip logic the host runs.
    sys::print(b"[buzzdrv] ");
    sys::println(&SOURCE_MARKER);

    serve(
        &HOST,
        || HOST.with(|st| catch_up(st, 0)),
        || {
            // Wake the timer thread to recompute its park when a new sound may be due sooner.
            CHANGED.fetch_add(1, Ordering::Release);
            let _ = sys::futex::wake(&CHANGED, 1);
        },
    )
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(2);
}
