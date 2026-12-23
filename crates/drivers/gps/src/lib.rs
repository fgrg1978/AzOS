// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! NMEA parser over UART (`$GPGGA`, `$GPRMC`), integer only.
//! With `simulated-fix` a fixed position is published at init. Otherwise nothing until a sentence parses.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use azos_channel::Channel;
use azos_rings::{Log, Writer};
use azos_sync::SpinLock;

mod nmea;
pub use nmea::GpsPosition;

pub static CH_GPS: Channel<GpsPosition> = Channel::new(GpsPosition::new());

static GPS_UART_BUS: AtomicU8 = AtomicU8::new(0);
static GPS_READY: AtomicBool = AtomicBool::new(false);

/// NMEA sentence accumulator: the bytes of the sentence being received.
const NMEA_BUF_CAP: usize = 128;
struct Nmea {
    buf: [u8; NMEA_BUF_CAP],
    pos: usize,
}
static NMEA: SpinLock<Nmea> = SpinLock::new(Nmea { buf: [0u8; NMEA_BUF_CAP], pos: 0 });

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

/// Bind the receiver to `uart_bus`.
/// With `simulated-fix` a fixed position is a fix at once. Otherwise [`gps_read`] stays `None` until a sentence parses, so a board never fences on a position nobody measured.
pub fn gps_init(uart_bus: u8, _baud: u32) -> bool {
    GPS_UART_BUS.store(uart_bus, Ordering::Relaxed);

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
        azos_records::kprintln!("[GPS] Initialized on UART bus {} (simulated)", uart_bus);
    }
    #[cfg(not(feature = "simulated-fix"))]
    azos_records::kprintln!("[GPS] Initialized on UART bus {} (no position until a sentence parses)", uart_bus);
    true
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
/// With `simulated-fix` every read is a fresh emission, stamped now and marked synthetic.
pub fn gps_read_stamped() -> Option<StampedFix> {
    if !GPS_READY.load(Ordering::Acquire) {
        return None;
    }
    let (_, last) = LAST.latest();
    let (acq, synthetic) = if cfg!(feature = "simulated-fix") {
        (azos_time::now(), true)
    } else {
        (last.acq, false)
    };
    Some(StampedFix { pos: last.pos, acq, synthetic })
}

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

    let (lat_sign, lat_abs) = if pos.lat_deg7 < 0 { ("S", (-pos.lat_deg7) as u32) } else { ("N", pos.lat_deg7 as u32) };
    let (lon_sign, lon_abs) = if pos.lon_deg7 < 0 { ("W", (-pos.lon_deg7) as u32) } else { ("E", pos.lon_deg7 as u32) };
    azos_records::kconsoleln!("[GPS] Lat: {}{}.{:07}  Lon: {}{}.{:07}",
        lat_sign, lat_abs / 10_000_000, lat_abs % 10_000_000,
        lon_sign, lon_abs / 10_000_000, lon_abs % 10_000_000);

    let alt_sign = if pos.alt_mm < 0 { "-" } else { "" };
    let alt_abs = pos.alt_mm.unsigned_abs();
    azos_records::kconsoleln!("[GPS] Alt: {}{}.{:03} m  Speed: {}.{:02} m/s  Course: {}.{:02} deg",
        alt_sign, alt_abs / 1000, alt_abs % 1000,
        pos.speed_cms / 100, pos.speed_cms % 100,
        pos.course_cdeg / 100, pos.course_cdeg % 100);
}

/// Feed one UART byte. On `\n`, parse the sentence. `true` when that parse updated the position.
pub fn gps_feed_byte(b: u8) -> bool {
    // Copied out and parsed with the accumulator lock released: the parse publishes under `LAST_TX`.
    let mut line = [0u8; NMEA_BUF_CAP];
    let len = {
        let mut n = NMEA.lock();
        match b {
            b'$' => {
                n.buf[0] = b;
                n.pos = 1;
                return false;
            }
            b'\n' | b'\r' => {
                let len = n.pos;
                n.pos = 0;
                if len <= 6 {
                    return false;
                }
                line[..len].copy_from_slice(&n.buf[..len]);
                len
            }
            _ => {
                if n.pos < NMEA_BUF_CAP {
                    let at = n.pos;
                    n.buf[at] = b;
                    n.pos += 1;
                }
                return false;
            }
        }
    };
    parse_sentence(&line[..len])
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
