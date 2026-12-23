// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The wake alarm of the RTC drivers and the UEFI runtime clock, against models that fire the way the devices do
//! (QEMU `goldfish_rtc.c` and `pl031.c`, the MC146818 status C flag, `GetWakeupTime`).

use azos_drvkit::PortIo;
use azos_rtc::civil::{bcd_to_bin, bin_to_bcd, DateTime};
use azos_rtc::efi::{self, Efi, EfiTime, Fault, Firmware, Wakeup};
use azos_rtc::goldfish::{self, Goldfish};
use azos_rtc::mc146818::{Mc146818, PORT_DATA, PORT_INDEX};
use azos_rtc::pl031::{self, Pl031};
use azos_rtc::{Alarm, Error, Rtc};

use std::cell::RefCell;
use std::rc::Rc;

/// 2026-10-17T12:34:56Z.
const T2026: u64 = 1_792_240_496;
const NS: u64 = 1_000_000_000;

#[derive(Default)]
struct GfModel {
    ns: u64,
    latched_hi: u32,
    alarm_next: u64,
    running: bool,
    pending: bool,
    enabled: bool,
    writes: Vec<usize>,
}

impl GfModel {
    fn advance(&mut self, secs: u64) {
        self.ns += secs * NS;
        if self.running && self.ns >= self.alarm_next {
            self.running = false;
            self.pending = true;
        }
    }
    fn line(&self) -> bool {
        self.pending && self.enabled
    }
}

#[derive(Clone)]
struct Gf(Rc<RefCell<GfModel>>);

impl Gf {
    fn read32(&self, off: usize) -> u32 {
        let mut m = self.0.borrow_mut();
        match off {
            goldfish::TIME_LOW => {
                m.latched_hi = (m.ns >> 32) as u32;
                m.ns as u32
            }
            goldfish::TIME_HIGH => m.latched_hi,
            goldfish::ALARM_STATUS => m.running as u32,
            goldfish::IRQ_ENABLED => m.enabled as u32,
            _ => 0,
        }
    }
    fn write32(&self, off: usize, v: u32) {
        let mut m = self.0.borrow_mut();
        m.writes.push(off);
        match off {
            goldfish::ALARM_HIGH => m.alarm_next = (m.alarm_next & 0xffff_ffff) | (v as u64) << 32,
            goldfish::ALARM_LOW => {
                m.alarm_next = (m.alarm_next & !0xffff_ffff) | v as u64;
                if m.alarm_next <= m.ns {
                    m.running = false;
                    m.pending = true;
                } else {
                    m.running = true;
                }
            }
            goldfish::IRQ_ENABLED => m.enabled = v & 1 != 0,
            goldfish::CLEAR_ALARM => m.running = false,
            goldfish::CLEAR_INTERRUPT => m.pending = false,
            _ => {}
        }
    }
}

registers32!(Gf, read32, write32);

fn goldfish(secs: u64) -> (Goldfish<Gf>, Rc<RefCell<GfModel>>) {
    let m = Rc::new(RefCell::new(GfModel { ns: secs * NS, ..GfModel::default() }));
    (Goldfish::new(Gf(m.clone())), m)
}

#[test]
fn goldfish_alarm_fires_once() {
    let (mut g, m) = goldfish(T2026);
    g.set_alarm(T2026 + 60).unwrap();
    assert!(m.borrow().running && m.borrow().enabled);
    assert_eq!(m.borrow().writes, [goldfish::CLEAR_INTERRUPT, goldfish::ALARM_HIGH, goldfish::ALARM_LOW, goldfish::IRQ_ENABLED]);
    m.borrow_mut().advance(59);
    assert_eq!(g.alarm_irq(), Ok(false));
    assert!(!m.borrow().line());
    m.borrow_mut().advance(1);
    assert!(m.borrow().line());
    assert_eq!(g.alarm_irq(), Ok(true));
    assert!(!m.borrow().line(), "the interrupt is acknowledged");
    assert_eq!(g.alarm_irq(), Ok(false), "once per alarm");
    m.borrow_mut().advance(3600);
    assert!(!m.borrow().line());
}

/// **Canary:** the low word first arms the alarm against a stale high word: a time already past, so it fires at once.
#[test]
fn goldfish_alarm_commits_on_low() {
    let (mut g, m) = goldfish(T2026);
    m.borrow_mut().alarm_next = 1 << 32;
    g.set_alarm(T2026 + 60).unwrap();
    assert!(m.borrow().running, "armed for the time asked");
    assert!(!m.borrow().pending, "nothing fired before its time");
    assert_eq!(m.borrow().alarm_next, (T2026 + 60) * NS);
}

#[test]
fn goldfish_alarm_refuses_past() {
    let (mut g, m) = goldfish(T2026);
    m.borrow_mut().writes.clear();
    assert_eq!(g.set_alarm(T2026), Err(Error::Range));
    assert_eq!(g.set_alarm(T2026 - 1), Err(Error::Range));
    assert_eq!(g.set_alarm(u64::MAX / 2), Err(Error::Range), "past 584 years of nanoseconds");
    assert!(m.borrow().writes.is_empty(), "a refused alarm writes nothing");
}

#[test]
fn goldfish_clear_alarm_disarms() {
    let (mut g, m) = goldfish(T2026);
    g.set_alarm(T2026 + 5).unwrap();
    g.clear_alarm().unwrap();
    m.borrow_mut().advance(10);
    assert!(!m.borrow().line());
    assert_eq!(g.alarm_irq(), Ok(false));
}

#[derive(Default)]
struct PlModel {
    secs: u32,
    mr: u32,
    im: u32,
    is: u32,
    drift: u32,
    writes: Vec<(usize, u32)>,
}

impl PlModel {
    fn advance(&mut self, n: u32) {
        for _ in 0..n {
            self.secs = self.secs.wrapping_add(1);
            if self.secs == self.mr {
                self.is = 1;
            }
        }
    }
    fn line(&self) -> bool {
        self.is & self.im != 0
    }
}

#[derive(Clone)]
struct Pl(Rc<RefCell<PlModel>>);

const PL031_ID: [u32; 8] = [0x31, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1];

impl Pl {
    fn read32(&self, off: usize) -> u32 {
        let mut m = self.0.borrow_mut();
        match off {
            pl031::RTCDR => {
                let v = m.secs;
                let d = m.drift;
                m.advance(d);
                v
            }
            pl031::RTCMIS => m.is & m.im,
            0xfe0..=0xffc if off % 4 == 0 => PL031_ID[(off - 0xfe0) / 4],
            _ => 0,
        }
    }
    fn write32(&self, off: usize, v: u32) {
        let mut m = self.0.borrow_mut();
        m.writes.push((off, v));
        match off {
            pl031::RTCMR => {
                m.mr = v;
                if m.mr == m.secs {
                    m.is = 1;
                }
            }
            pl031::RTCIMSC => m.im = v & 1,
            pl031::RTCICR => m.is &= !v,
            _ => {}
        }
    }
}

registers32!(Pl, read32, write32);

fn pl031(secs: u32) -> (Pl031<Pl>, Rc<RefCell<PlModel>>) {
    let m = Rc::new(RefCell::new(PlModel { secs, ..PlModel::default() }));
    (Pl031::probe(Pl(m.clone())).unwrap(), m)
}

#[test]
fn pl031_alarm_fires_once() {
    let (mut p, m) = pl031(T2026 as u32);
    p.set_alarm(T2026 + 30).unwrap();
    assert_eq!((m.borrow().mr, m.borrow().im), ((T2026 + 30) as u32, 1));
    m.borrow_mut().advance(29);
    assert_eq!(p.alarm_irq(), Ok(false));
    m.borrow_mut().advance(1);
    assert!(m.borrow().line());
    assert_eq!(p.alarm_irq(), Ok(true));
    assert_eq!(p.alarm_irq(), Ok(false), "once per alarm");
}

#[test]
fn pl031_alarm_ack_clears_line() {
    let (mut p, m) = pl031(T2026 as u32);
    p.set_alarm(T2026 + 2).unwrap();
    m.borrow_mut().advance(2);
    assert!(m.borrow().line());
    p.alarm_irq().unwrap();
    assert!(!m.borrow().line());
    assert_eq!(m.borrow().is, 0, "the raw status is cleared too");
}

/// **Canary:** no check of the counter after arming: an alarm the counter already passed is reported armed, and it fires 2^32 s later.
#[test]
fn pl031_late_arm_is_refused() {
    let (mut p, m) = pl031(T2026 as u32);
    m.borrow_mut().drift = 1;
    assert_eq!(p.set_alarm(T2026 + 1), Err(Error::Range));
    assert_eq!(m.borrow().im, 0, "a refused alarm stays masked");
}

#[test]
fn pl031_alarm_refuses_range() {
    let (mut p, m) = pl031(T2026 as u32);
    m.borrow_mut().writes.clear();
    assert_eq!(p.set_alarm(T2026), Err(Error::Range));
    assert_eq!(p.set_alarm(1 << 32), Err(Error::Range), "past 2106");
    assert!(m.borrow().writes.is_empty());
    p.set_alarm(T2026 + 9).unwrap();
    p.clear_alarm().unwrap();
    m.borrow_mut().advance(9);
    assert_eq!(p.alarm_irq(), Ok(false), "a cleared alarm does not fire");
}

const CENTURY: u8 = 0x32;
const DAY_ALRM: u8 = 0x7d;
const MON_ALRM: u8 = 0x7e;

struct CmosModel {
    secs: u64,
    binary: bool,
    h24: bool,
    regs: [u8; 128],
    index: u8,
}

impl CmosModel {
    fn new(secs: u64, binary: bool, h24: bool) -> Self {
        let b = (if binary { 4 } else { 0 }) | (if h24 { 2 } else { 0 });
        let mut regs = [0u8; 128];
        regs[0x0b] = b;
        CmosModel { secs, binary, h24, regs, index: 0 }
    }

    fn enc(&self, v: u8) -> u8 {
        if self.binary { v } else { bin_to_bcd(v) }
    }

    fn dec(&self, v: u8) -> u8 {
        if self.binary { v } else { bcd_to_bin(v).unwrap() }
    }

    fn hour_reg(&self, hour: u8) -> u8 {
        if self.h24 {
            self.enc(hour)
        } else {
            self.enc(if hour % 12 == 0 { 12 } else { hour % 12 }) | if hour >= 12 { 0x80 } else { 0 }
        }
    }

    fn reg(&mut self, r: u8) -> u8 {
        let t = DateTime::from_epoch(self.secs).unwrap();
        match r {
            0x00 => self.enc(t.sec),
            0x02 => self.enc(t.min),
            0x04 => self.hour_reg(t.hour),
            0x07 => self.enc(t.day),
            0x08 => self.enc(t.month),
            0x09 => self.enc((t.year % 100) as u8),
            0x32 => self.enc((t.year / 100) as u8),
            0x0a => 0x26,
            0x0c => {
                let c = self.regs[0x0c];
                self.regs[0x0c] = 0;
                c
            }
            0x0d => 0x80,
            _ => self.regs[r as usize],
        }
    }

    /// One second on; the alarm flag rises when the time matches the alarm registers, armed or not.
    fn advance(&mut self, n: u64) {
        for _ in 0..n {
            self.secs += 1;
            let t = DateTime::from_epoch(self.secs).unwrap();
            let sec = self.dec(self.regs[0x01]) == t.sec;
            let min = self.dec(self.regs[0x03]) == t.min;
            let hour = self.regs[0x05] == self.hour_reg(t.hour);
            let day = self.regs[DAY_ALRM as usize] == 0 || self.dec(self.regs[DAY_ALRM as usize]) == t.day;
            let mon = self.regs[MON_ALRM as usize] == 0 || self.dec(self.regs[MON_ALRM as usize]) == t.month;
            if sec && min && hour && day && mon {
                self.regs[0x0c] |= 0x20;
            }
        }
    }
}

#[derive(Clone)]
struct Cmos(Rc<RefCell<CmosModel>>);

impl PortIo for Cmos {
    fn inb(&self, port: u16) -> u8 {
        assert_eq!(port, PORT_DATA);
        let mut m = self.0.borrow_mut();
        let r = m.index;
        m.reg(r)
    }
    fn outb(&self, port: u16, v: u8) {
        let mut m = self.0.borrow_mut();
        if port == PORT_INDEX {
            m.index = v;
            return;
        }
        let r = m.index as usize;
        m.regs[r] = v;
    }
}

fn cmos(secs: u64, binary: bool, h24: bool) -> (Mc146818<Cmos>, Rc<RefCell<CmosModel>>) {
    let m = Rc::new(RefCell::new(CmosModel::new(secs, binary, h24)));
    (Mc146818::new(Cmos(m.clone()), Some(CENTURY), 1000), m)
}

#[test]
fn cmos_alarm_all_formats() {
    for (binary, h24) in [(false, true), (true, true), (false, false), (true, false)] {
        for t in [T2026, 1_767_225_600 + 11 * 3600 + 3599, 1_767_225_600 + 23 * 3600 + 3590] {
            let (mut c, m) = cmos(t, binary, h24);
            c.set_alarm(t + 90).unwrap();
            assert_ne!(m.borrow().regs[0x0b] & 0x20, 0, "the alarm interrupt is enabled");
            m.borrow_mut().advance(89);
            assert_eq!(c.alarm_irq(), Ok(false), "binary={binary} 24h={h24} t={t}");
            m.borrow_mut().advance(1);
            assert_eq!(c.alarm_irq(), Ok(true), "binary={binary} 24h={h24} t={t}");
            assert_eq!(c.alarm_irq(), Ok(false), "reading status C clears the flag");
        }
    }
}

/// **Canary:** a day or more ahead is taken: the registers carry no date, so the alarm fires at the next match, today.
#[test]
fn cmos_alarm_day_horizon() {
    let (mut c, m) = cmos(T2026, true, true);
    assert_eq!(c.set_alarm(T2026), Err(Error::Range));
    assert_eq!(c.set_alarm(T2026 + 86_400), Err(Error::Range));
    c.set_alarm(T2026 + 86_399).unwrap();
    assert_eq!(m.borrow().regs[0x01..=0x05], [55, 0, 34, 0, 12][..], "seconds, minutes and hours of the target");

    let (c, m) = cmos(T2026, true, true);
    let mut c = c.with_date_alarm(Some(DAY_ALRM), None);
    assert_eq!(c.set_alarm(T2026 + 28 * 86_400), Err(Error::Range));
    c.set_alarm(T2026 + 2 * 86_400).unwrap();
    m.borrow_mut().advance(86_400 + 3600);
    assert_eq!(c.alarm_irq(), Ok(false), "the day alarm holds it back a day");
    m.borrow_mut().advance(86_400 - 3600 - 1);
    assert_eq!(c.alarm_irq(), Ok(false));
    m.borrow_mut().advance(1);
    assert_eq!(c.alarm_irq(), Ok(true));

    let (c, _) = cmos(T2026, false, false);
    let mut c = c.with_date_alarm(Some(DAY_ALRM), Some(MON_ALRM));
    assert_eq!(c.set_alarm(T2026 + 365 * 86_400), Err(Error::Range));
    c.set_alarm(T2026 + 200 * 86_400).unwrap();
}

/// **Canary:** status C is not read before the alarm is enabled: a flag left by an earlier match is reported as this alarm.
#[test]
fn cmos_alarm_stale_flag_cleared() {
    let (mut c, m) = cmos(T2026, false, true);
    m.borrow_mut().regs[0x0c] = 0x20;
    c.set_alarm(T2026 + 60).unwrap();
    assert_eq!(c.alarm_irq(), Ok(false), "the old flag is gone");
}

#[test]
fn cmos_clear_alarm_disarms() {
    let (mut c, m) = cmos(T2026, false, true);
    c.set_alarm(T2026 + 30).unwrap();
    c.clear_alarm().unwrap();
    assert_eq!(m.borrow().regs[0x0b] & 0x20, 0);
    m.borrow_mut().advance(30);
    assert_eq!(c.alarm_irq(), Ok(false), "the flag rises, but nobody armed it");
}

struct FwModel {
    time: EfiTime,
    wake: Option<EfiTime>,
    pending: bool,
    calls: Vec<&'static str>,
    next: Option<Fault>,
    fail_always: Option<Fault>,
}

#[derive(Clone)]
struct Fw(Rc<RefCell<FwModel>>);

fn at(year: u16, month: u8, day: u8, hour: u8, minute: u8, timezone: i16) -> EfiTime {
    EfiTime { year, month, day, hour, minute, second: 0, nanosecond: 0, timezone, daylight: 0 }
}

impl Fw {
    fn go<T>(&self, name: &'static str, ok: impl FnOnce(&mut FwModel) -> T) -> Result<T, Fault> {
        let mut m = self.0.borrow_mut();
        m.calls.push(name);
        if let Some(f) = m.next.take().or(m.fail_always) {
            return Err(f);
        }
        Ok(ok(&mut *m))
    }
}

impl Firmware for Fw {
    fn get_time(&mut self) -> Result<EfiTime, Fault> {
        self.go("get_time", |m| m.time)
    }
    fn set_time(&mut self, t: &EfiTime) -> Result<(), Fault> {
        self.go("set_time", |m| m.time = *t)
    }
    fn get_wakeup(&mut self) -> Result<Wakeup, Fault> {
        self.go("get_wakeup", |m| Wakeup { enabled: m.wake.is_some(), pending: m.pending, time: m.wake.unwrap_or(m.time) })
    }
    fn set_wakeup(&mut self, t: Option<&EfiTime>) -> Result<(), Fault> {
        self.go("set_wakeup", |m| {
            m.wake = t.copied();
            m.pending = false;
        })
    }
}

const ALL: u32 = efi::SUPPORTED_GET_TIME | efi::SUPPORTED_SET_TIME | efi::SUPPORTED_GET_WAKEUP | efi::SUPPORTED_SET_WAKEUP;

fn firmware(time: EfiTime, supported: u32) -> (Efi<Fw>, Rc<RefCell<FwModel>>) {
    let m = Rc::new(RefCell::new(FwModel { time, wake: None, pending: false, calls: Vec::new(), next: None, fail_always: None }));
    (Efi::new(Fw(m.clone()), supported, 3), m)
}

/// A zone of 480 minutes is Pacific Standard Time: local 12:00 is 20:00 UTC. **Canary:** the zone applied with the other sign.
#[test]
fn efi_zone_to_utc() {
    let utc = DateTime { year: 2026, month: 10, day: 17, hour: 20, min: 0, sec: 0 }.to_epoch().unwrap();
    let (mut e, _) = firmware(at(2026, 10, 17, 12, 0, 480), ALL);
    assert_eq!(e.read(), Ok(utc));
    let (mut e, _) = firmware(at(2026, 10, 17, 20, 0, efi::UNSPECIFIED_TIMEZONE), ALL);
    assert_eq!(e.read(), Ok(utc), "no zone: the time is UTC");
    let (mut e, _) = firmware(at(2026, 10, 17, 21, 30, -90), ALL);
    assert_eq!(e.read(), Ok(utc), "east of Greenwich");
}

#[test]
fn efi_refuses_bad_fields() {
    let bad = [
        at(1899, 1, 1, 0, 0, 0),
        at(2026, 13, 1, 0, 0, 0),
        at(2026, 2, 30, 0, 0, 0),
        at(2026, 1, 1, 24, 0, 0),
        at(2026, 1, 1, 0, 0, 1441),
        at(2026, 1, 1, 0, 0, -1441),
        EfiTime { nanosecond: 1_000_000_000, ..at(2026, 1, 1, 0, 0, 0) },
        EfiTime { daylight: efi::IN_DAYLIGHT, ..at(2026, 7, 1, 12, 0, 60) },
    ];
    for t in bad {
        let (mut e, _) = firmware(t, ALL);
        assert_eq!(e.read(), Err(Error::Lost), "{t:?}");
    }
}

#[test]
fn efi_set_writes_utc() {
    let (mut e, m) = firmware(at(2000, 1, 1, 0, 0, 0), ALL);
    e.set(T2026).unwrap();
    assert_eq!(m.borrow().time, EfiTime { second: 56, ..at(2026, 10, 17, 12, 34, efi::UNSPECIFIED_TIMEZONE) });
    assert_eq!(e.read(), Ok(T2026));
    assert_eq!(e.set(1 << 40), Err(Error::Range), "past year 9999");
}

#[test]
fn efi_skips_unsupported_calls() {
    let (mut e, m) = firmware(at(2026, 10, 17, 12, 0, 0), efi::SUPPORTED_GET_TIME);
    assert!(e.read().is_ok());
    assert_eq!(e.set(T2026), Err(Error::NoDevice));
    assert_eq!(e.set_alarm(T2026 + 60), Err(Error::NoDevice));
    assert_eq!(m.borrow().calls, ["get_time", "get_time"], "only the listed call reached the firmware");
}

/// **Canary:** a timeout does not stop later calls: the firmware that hung is entered again.
#[test]
fn efi_timeout_stops_calls() {
    let (mut e, m) = firmware(at(2026, 10, 17, 12, 0, 0), ALL);
    m.borrow_mut().next = Some(Fault::Timeout);
    assert_eq!(e.read(), Err(Error::Bus));
    assert!(e.stopped());
    assert_eq!(e.read(), Err(Error::Bus));
    assert_eq!(e.set(T2026), Err(Error::Bus));
    assert_eq!(m.borrow().calls, ["get_time"], "firmware that timed out is not entered again");
}

#[test]
fn efi_device_errors_in_row() {
    let (mut e, m) = firmware(at(2026, 10, 17, 12, 0, 0), ALL);
    m.borrow_mut().fail_always = Some(Fault::Device);
    assert_eq!(e.read(), Err(Error::Bus));
    assert_eq!(e.read(), Err(Error::Bus));
    m.borrow_mut().fail_always = None;
    assert!(e.read().is_ok(), "two in a row are below the limit, and a success resets the count");
    m.borrow_mut().fail_always = Some(Fault::Device);
    for _ in 0..3 {
        assert_eq!(e.read(), Err(Error::Bus));
    }
    m.borrow_mut().fail_always = None;
    let n = m.borrow().calls.len();
    assert_eq!(e.read(), Err(Error::Bus));
    assert_eq!(m.borrow().calls.len(), n, "three in a row stop the calls");
}

#[test]
fn efi_status_maps_to_errors() {
    for (fault, err) in [(Fault::Unsupported, Error::NoDevice), (Fault::Invalid, Error::Range), (Fault::Device, Error::Bus)] {
        let (mut e, m) = firmware(at(2026, 10, 17, 12, 0, 0), ALL);
        m.borrow_mut().next = Some(fault);
        assert_eq!(e.read(), Err(err), "{fault:?}");
        assert!(!e.stopped());
    }
}

#[test]
fn efi_alarm_round_trip() {
    let (mut e, m) = firmware(at(2026, 10, 17, 12, 34, efi::UNSPECIFIED_TIMEZONE), ALL);
    let now = e.read().unwrap();
    m.borrow_mut().calls.clear();
    assert_eq!(e.set_alarm(now), Err(Error::Range));
    assert_eq!(m.borrow().calls, ["get_time"], "a past time is refused before the firmware is asked to wake");
    e.set_alarm(now + 3600).unwrap();
    assert_eq!(m.borrow().wake, Some(at(2026, 10, 17, 13, 34, efi::UNSPECIFIED_TIMEZONE)));
    assert_eq!(e.alarm_irq(), Ok(false), "armed, not pending");
    m.borrow_mut().pending = true;
    assert_eq!(e.alarm_irq(), Ok(true));
    assert_eq!(m.borrow().wake, None, "the wakeup is disabled once taken");
    assert_eq!(e.alarm_irq(), Ok(false));
    e.set_alarm(now + 60).unwrap();
    e.clear_alarm().unwrap();
    assert_eq!(m.borrow().wake, None);
}
