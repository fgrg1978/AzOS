// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! NMEA parser over UART (`$GPGGA`, `$GPRMC`), integer only.
//! With `simulated-fix` a fixed position is published at init. Otherwise nothing until a sentence parses.

#[cfg(all(feature = "simulated-fix", not(feature = "qemu")))]
compile_error!("a simulated position in an image that is not QEMU's: a board flies by what its receiver says or by none");

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use azos_channel::Channel;
use azos_rings::{Log, Writer};
use azos_sync::SpinLock;

mod nmea;
mod pulse;
pub use nmea::{Budget, GpsPosition};
pub use pulse::Pulse;
use nmea::Utc;

pub static CH_GPS: Channel<GpsPosition> = Channel::new(GpsPosition::new());

static GPS_READY: AtomicBool = AtomicBool::new(false);
/// A receiver feeds the parser: from then on a position is what it says, never the simulated one.
static RECEIVER: AtomicBool = AtomicBool::new(false);
/// Ticks of the last `ZDA` whose time was taken, 0 before one: with it, a date with two digits of a year is not needed.
static LAST_ZDA: AtomicU64 = AtomicU64::new(0);
/// Seconds a `ZDA` stands for, and seconds a fix vouches for the time beside it.
const ZDA_S: u64 = 10;
const FIX_S: u64 = 2;

static NMEA: SpinLock<nmea::Line> = SpinLock::new(nmea::Line::new());

/// Last position and when its sentence completed, published together so a reader never pairs a fix with another sentence's time.
#[derive(Clone, Copy)]
struct Parsed {
    pos: GpsPosition,
    /// Timebase ticks when the sentence behind `pos` completed (`max(1)`). 0 means none parsed yet.
    acq: u64,
}

static LAST: Log<Parsed, 1> = Log::new(Parsed { pos: GpsPosition::new(), acq: 0 });

/// `LAST`'s one writer, taken on the first publish. The lock masks preemption for the store.
static LAST_TX: SpinLock<Option<Writer<'static, Parsed, 1>>> = SpinLock::new(None);

fn last_publish(p: Parsed) {
    LAST.publish(&mut LAST_TX.lock(), p);
}

/// With `simulated-fix` a fixed position is a fix at once. Otherwise [`gps_read`] stays `None` until a sentence parses, so a board never fences on a position nobody measured.
pub fn gps_init() {
    #[cfg(feature = "simulated-fix")]
    {
        last_publish(Parsed {
            pos: GpsPosition {
                lat_deg7:    481_351_000,
                lon_deg7:    115_820_000,
                alt_mm:      519_000,
                hdop:        110,
                fix:         1,
                sats:        9,
                speed_cms:   0,
                course_cdeg: 0,
            },
            acq: 0,
        });
        GPS_READY.store(true, Ordering::Release);
        azos_records::kprintln!("[GPS] simulated position, until a receiver is attached");
    }
}

/// A receiver's line feeds [`gps_receive`]: what was simulated is no position any more.
pub fn gps_receiver_attached() {
    if !RECEIVER.swap(true, Ordering::AcqRel) {
        GPS_READY.store(false, Ordering::Release);
    }
}

fn simulated() -> bool {
    cfg!(feature = "simulated-fix") && !RECEIVER.load(Ordering::Acquire)
}

pub fn gps_read() -> Option<GpsPosition> {
    gps_read_stamped().map(|s| s.pos)
}

#[derive(Clone, Copy)]
pub struct StampedFix {
    pub pos: GpsPosition,
    /// Timebase ticks when the receiver's sentence carrying it completed. 0 means no sentence has been parsed (a fix nobody measured).
    pub acq: u64,
    /// The fix comes from `simulated-fix`, not from a receiver.
    pub synthetic: bool,
}

/// [`gps_read`] plus when the fix was acquired. A silent receiver leaves its last fix, so the stamp is the parse and the geofence's two-second staleness bound can see it age.
/// With `simulated-fix` the stamp is the simulated receiver's last sentence, one a second, and the fix is marked synthetic.
pub fn gps_read_stamped() -> Option<StampedFix> {
    if !GPS_READY.load(Ordering::Acquire) {
        return None;
    }
    let (_, last) = LAST.latest();
    let synthetic = simulated();
    #[cfg(feature = "simulated-fix")]
    let last = if synthetic { Parsed { acq: nmea::last_sentence(azos_time::now(), azos_time::freq()), ..last } } else { last };
    Some(StampedFix { pos: last.pos, acq: last.acq, synthetic })
}

/// The receiver's state. Never the position: a console and its log outlive the moment.
pub fn gps_info() {
    if !GPS_READY.load(Ordering::Acquire) {
        azos_records::kconsoleln!("[GPS] Not initialized");
        return;
    }
    let pos = LAST.latest().1.pos;
    let fix_str = match pos.fix {
        0 => "No fix",
        1 => "GPS",
        2 => "DGPS",
        4 => "RTK fixed",
        5 => "RTK float",
        _ => "Unknown",
    };
    azos_records::kconsoleln!("[GPS] Fix: {} ({} sats, HDOP {}.{:02})",
        fix_str, pos.sats, pos.hdop / 100, pos.hdop % 100);
}

/// Feed one UART byte. On `\n`, parse the sentence. `true` when that parse updated the position.
pub fn gps_feed_byte(b: u8) -> bool {
    feed(b, parse_sentence).unwrap_or(false)
}

/// Bytes the receiver sent, arrived at `now` ticks. The time the last sentence among them names, unix milliseconds, when the
/// receiver has a fix to know it by.
pub fn gps_receive(bytes: &[u8], now: u64) -> Option<u64> {
    let mut last = None;
    for &b in bytes {
        last = feed(b, |sentence| {
            parse_sentence(sentence);
            time_of(sentence, now)
        })
        .flatten()
        .or(last);
    }
    last
}

fn time_of(sentence: &[u8], now: u64) -> Option<u64> {
    let within = |at: u64, s: u64| at != 0 && now.saturating_sub(at) < s * azos_time::freq();
    match nmea::utc(sentence)? {
        Utc::Zda(ms) => {
            let (_, last) = LAST.latest();
            let known = last.pos.has_fix() && within(last.acq, FIX_S);
            known.then(|| {
                LAST_ZDA.store(now.max(1), Ordering::Relaxed);
                ms
            })
        }
        Utc::Rmc(ms) => (!within(LAST_ZDA.load(Ordering::Relaxed), ZDA_S)).then_some(ms),
    }
}

/// `f` of the sentence `b` ends, if it ends one.
fn feed<R>(b: u8, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    // Copied out and parsed with the accumulator lock released: the parse publishes under `LAST_TX`.
    let mut line = [0u8; nmea::LINE_CAP];
    let len = {
        let mut n = NMEA.lock();
        let s = n.push(b)?;
        line[..s.len()].copy_from_slice(s);
        s.len()
    };
    Some(f(&line[..len]))
}

fn parse_sentence(sentence: &[u8]) -> bool {
    // The copy of the last position and this sentence's completion time are published together.
    let mut pos = LAST.latest().1.pos;
    let parsed = nmea::parse(sentence, &mut pos);
    // Without `simulated-fix`, this is what makes `gps_read` answer.
    if parsed {
        // `max(1)`: 0 is "never parsed".
        last_publish(Parsed { pos, acq: azos_time::now().max(1) });
        GPS_READY.store(true, Ordering::Release);
    }
    parsed
}
