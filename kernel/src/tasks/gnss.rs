// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The satellite receiver on a serial port: its sentences are the position, and its time corrects the wall clock.
//! Only the port the topology's row names is a receiver (`[sensor.NAME]`, `azos,nmea-gnss`): a serial device plugged into
//! any other is not one. Runs on the device pump's task, with the row's line rate as its budget.

use azos_devif::uart::{Chunk, PARITY_NONE};
use azos_devif::outcome;
use azos_records::{kprintln, kwarn};
use azos_sync::SpinLock;
use azos_syscall::devices::{attach_client, PortClient, SerialLine};
use azos_time::clockdisc::Verdict;
use azos_topology::{SensorChip, SensorPlace};
use core::sync::atomic::{AtomicU64, Ordering};

/// A sentence leaves the receiver up to this long after the second it names.
const SENTENCE_LATE_NS: u64 = 1_000_000_000;
/// A pulse is stamped this long after its edge, at most, with an idle CPU.
const PULSE_LATE_NS: u64 = 20_000;
/// The clock is offered a time this often, and this long after it refused one.
const OFFER_S: u64 = 64;
const REFUSED_S: u64 = 3_600;

struct Receiver;
static RECEIVER: Receiver = Receiver;
static BUDGET: SpinLock<azos_gps::Budget> = SpinLock::new(azos_gps::Budget::new(0));
/// Ticks before which no time is offered to the clock.
static OFFER_AT: AtomicU64 = AtomicU64::new(0);

struct Line {
    edges: azos_drv_gpio::edges::Reader,
    pulse: azos_gps::Pulse,
}
static LINE: SpinLock<Option<Line>> = SpinLock::new(None);

/// Stamp the receiver's pulses on `pin`. Without an edge interrupt its time is its sentences'.
pub(crate) fn arm_pulse(pin: u32, enable_line: fn(u32) -> bool) {
    use azos_drv_gpio::gpio;
    let armed = azos_drv_gpio::claim::claim(pin) && gpio::gpio_irq_route(enable_line).is_some() && gpio::gpio_count_arm(pin);
    match gpio::gpio_edges(pin).filter(|_| armed) {
        Some(edges) => {
            *LINE.lock() = Some(Line { edges, pulse: azos_gps::Pulse::new(azos_time::TIMER_FREQ) });
            kprintln!("[GPS] pulse per second on GPIO {}", pin);
        }
        None => kwarn!("[GPS] GPIO {} gives no edge interrupt or is taken: the time comes from the sentences alone", pin),
    }
}

/// The edge at which it was `utc_ms`, if the pulses say.
fn edge_of(utc_ms: u64, now: u64) -> Option<u64> {
    use azos_rings::Next;
    let mut line = LINE.lock();
    let Line { edges, pulse } = line.as_mut()?;
    loop {
        match edges.next() {
            Next::Item(e) => pulse.edge(e.at, e.high),
            Next::Overrun(_) => pulse.lost(),
            Next::Empty => break pulse.of(utc_ms, now),
        }
    }
}

/// The rate of the row that names `port`.
fn rate_of(port: u32) -> Option<u32> {
    match azos_topology::get()?.sensor(SensorChip::Gnss)?.place {
        SensorPlace::Uart { port: p, baud } if u32::from(p) == port => Some(baud),
        _ => None,
    }
}

/// `line` came up as `port`: when that is the receiver's port, take it. `false` leaves the line to others.
pub(crate) fn line_up(line: &'static dyn SerialLine, port: u32) -> bool {
    let Some(baud) = rate_of(port) else { return false };
    // A receiver with a USB port of its own has no line rate to set and answers `UNSUPPORTED`.
    let _ = line.configure(baud, 8, PARITY_NONE, 1);
    *BUDGET.lock() = azos_gps::Budget::new(baud);
    let r = attach_client(port, &RECEIVER);
    if r.code == outcome::OK {
        azos_gps::gps_receiver_attached();
        kprintln!("[GPS] receiver on uart.{} ({} baud): no position until a sentence parses", port, baud);
    } else {
        kwarn!("[GPS] uart.{} is the receiver's and was not taken: attach answered {}", port, r.code);
    }
    true
}

impl PortClient for Receiver {
    fn rx(&self, chunk: &Chunk) -> bool {
        let (now, hz) = (azos_time::now(), azos_time::TIMER_FREQ);
        if !BUDGET.lock().take(now, hz, chunk.bytes().len()) {
            return false;
        }
        if let Some(utc_ms) = azos_gps::gps_receive(chunk.bytes(), now) {
            offer(utc_ms, now, hz);
        }
        true
    }

    fn tx(&self) -> Option<Chunk> {
        None
    }

    fn lost(&self) -> u32 {
        0
    }
}

fn offer(utc_ms: u64, now: u64, hz: u64) {
    if now < OFFER_AT.load(Ordering::Relaxed) {
        return;
    }
    let Some(utc_ns) = utc_ms.checked_mul(1_000_000) else { return };
    let (at, late) = match edge_of(utc_ms, now) {
        Some(edge) => (edge, PULSE_LATE_NS),
        None => (now, SENTENCE_LATE_NS),
    };
    let verdict = azos_syscall::clock::gnss_time(utc_ns, azos_abi::time::ticks_to_ns(at, hz), late);
    let wait = if matches!(verdict, Verdict::Refused { .. }) { REFUSED_S } else { OFFER_S };
    OFFER_AT.store(now + wait * hz, Ordering::Relaxed);
}
