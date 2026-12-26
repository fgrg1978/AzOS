// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device that can type, plugged in after boot, is not heard until somebody types on it the code the trusted screen shows.
//! The first keyboard and the first serial console present at boot need no code, unless no signed row admits them. Trust ends when the device leaves its port.
//! A device copies any id it likes. An accepted keyboard lets in one that cannot type a code. A signed row that names it does so at boot, and later with Kconfig `USB_HID_TRUST_NAMED`.

use crate::admit::{record, Admission, Reason};
use crate::class::{Claim, WHOLE_DEVICE};

pub const DIGITS: usize = 6;
/// Wrong codes in a row from one root port before its devices are refused.
pub const TRIES: u32 = 3;
/// No code is shown for that port for this long after. Each further refusal doubles it, up to [`LOCK_DOUBLINGS`] times.
pub const LOCK_MS: u64 = 60_000;
const LOCK_DOUBLINGS: u32 = 10;
/// How long the screen says that a port is locked. The next code takes its place sooner.
pub const NOTICE_MS: u64 = 10_000;
/// One entry per device: every HID interface may be a device of its own, and the serial console.
const MAX_ENTRIES: usize = azos_limits::USB_HID_MAX_IFACES as usize + 1;

const BOOT_MS: u64 = azos_limits::USB_HID_BOOT_MS;
const CONFIRM_MS: u64 = azos_limits::USB_HID_CONFIRM_S as u64 * 1000;

/// For so many milliseconds from the host's start the ids of a device a row admits are enough for it to type, and any device can have them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootLimit(pub u64);

/// What the boot says of this build's rules and `rows`. `None`: no device types without a code for its ids at boot alone. With `trust_named` they are enough at any time.
/// `serial`: a serial device becomes the console.
pub fn boot_limit(on: bool, trust_named: bool, boot_ms: u64, serial: bool, rows: &Admission) -> Option<BootLimit> {
    (on && !trust_named && boot_ms != 0 && rows.admits_typing(serial)).then_some(BootLimit(boot_ms))
}

impl core::fmt::Display for BootLimit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "for {} ms from now a device with the ids of a [usb.*] row can type without a code, also one that copied them (USB_HID_BOOT_MS=0: every device is asked)", self.0)
    }
}

/// Root ports with a [`Tally`] of their own.
const PORTS: usize = 16;

/// A root port of a controller. A device can pose as a hub and move below it, but reaches no root port except the two (USB 2 and USB 3) of its own
/// connector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootPort {
    pub controller: u8,
    /// From 1.
    pub port: u8,
}

/// The name a person reads with the code.
impl core::fmt::Display for RootPort {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "USB {}, port {}", self.controller, self.port)
    }
}

/// ASCII digits. No `Debug`: a code must not reach a log.
#[derive(Clone, Copy)]
pub struct Code([u8; DIGITS]);

impl Code {
    /// `random` is 64 bits from a seeded generator.
    pub const fn from_random(random: u64) -> Code {
        let mut rest = random;
        let mut d = [0; DIGITS];
        let mut i = 0;
        while i < DIGITS {
            d[i] = b'0' + (rest % 10) as u8;
            rest /= 10;
            i += 1;
        }
        Code(d)
    }

    pub const fn ascii(&self) -> &[u8; DIGITS] {
        &self.0
    }
}

/// Where only a person can read.
pub trait Prompt {
    /// Draw a code and show it, for the device behind `at`, in place of any other, with the `left_ms` there are to type it. `None`:
    /// that cannot be done, and the device is refused.
    fn challenge(&mut self, at: RootPort, left_ms: u64) -> Option<Code>;
    /// Say, in place of any code, that too many wrong ones were typed behind `at` and that it gets none for `left_ms`.
    fn locked(&mut self, at: RootPort, left_ms: u64);
    /// Whether the machine is contained now: no approval stands in for a code.
    fn contained(&self) -> bool;
    /// Whether the trusted screen shows the code, and not a serial line alone.
    fn on_screen(&self) -> bool;
    /// Take the code, or what [`Prompt::locked`] said, off the screen.
    fn withdraw(&mut self);
}

/// A device as the core sees it, through one of its interfaces.
#[derive(Clone, Copy, Debug)]
pub struct Subject {
    pub claim: Claim,
    pub root_port: u8,
    pub vid_pid: u32,
    pub triple: u32,
    /// What this device was before a reset of the controller it stayed plugged in over.
    pub before: Option<Claim>,
    /// A signed row names its vendor, product and class.
    pub named: bool,
    /// No signed row admits it. It types a code whenever it was plugged in, and takes no listed device's place.
    pub unlisted: bool,
    /// An administrator approved it, which stands in for the code only on a machine with no trusted screen.
    pub approved: bool,
    /// It came while the machine was contained: nothing but its code lets it in, and it is a keyboard only.
    pub contained: bool,
}

impl Subject {
    fn at(&self) -> RootPort {
        RootPort { controller: self.claim.controller(), port: self.root_port }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Keyboard,
    Serial,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Nothing that can type was found on it.
    Unasked,
    Asked,
    Trusted,
    Refused,
}

/// The claim without its interface: one enumeration of one device.
fn device(claim: Claim) -> Claim {
    Claim(claim.0 | (WHOLE_DEVICE as u64) << 32)
}

#[derive(Clone, Copy)]
struct Entry {
    who: Subject,
    at_boot: bool,
    standing: Standing,
    /// [`Gate::ticket`] when it came.
    came: u64,
}

/// What a root port has spent.
#[derive(Clone, Copy)]
struct Tally {
    at: RootPort,
    /// Wrong codes since the last right one. A replug does not clear them.
    wrong: u32,
    locked_until_ms: u64,
    /// [`Gate::ticket`] when a device behind it was last asked. 0: never.
    asked: u64,
}

impl Tally {
    /// Port 0 is no root port.
    const NONE: Tally = Tally::new(RootPort { controller: 0, port: 0 });

    const fn new(at: RootPort) -> Tally {
        Tally { at, wrong: 0, locked_until_ms: 0, asked: 0 }
    }
}

/// The one device being asked.
struct Trial {
    device: Claim,
    at: RootPort,
    code: Code,
    typed: [u8; DIGITS],
    /// Digits typed. More than [`DIGITS`] is a wrong code.
    n: usize,
    entered: bool,
    /// The last digits typed on accepted keyboards with Ctrl and Alt held, for the new device.
    vouch: [u8; DIGITS],
    /// The last digits typed on accepted keyboards otherwise, and whether they were the code. Programs saw them.
    open: [u8; DIGITS],
    leaked: bool,
    /// The last digits typed on the other devices that are not let in, and whether they were the code.
    stray: [u8; DIGITS],
    strayed: bool,
    /// Where that code was typed. `None`: on a device the gate does not hold.
    strayed_at: Option<RootPort>,
    /// A new code does not extend it.
    until_ms: u64,
    /// A code of this trial was on the trusted screen.
    on_screen: bool,
    /// A wrong code was typed behind its port.
    wrong: bool,
}

impl Trial {
    fn new(device: Claim, at: RootPort, code: Code, until_ms: u64) -> Trial {
        Trial { device, at, code, typed: [0; DIGITS], n: 0, entered: false, vouch: [0; DIGITS], open: [0; DIGITS], leaked: false, stray: [0; DIGITS], strayed: false, strayed_at: None, until_ms, on_screen: false, wrong: false }
    }

    fn verdict(&self, now_ms: u64) -> Option<bool> {
        if now_ms >= self.until_ms {
            return Some(false);
        }
        self.entered.then(|| self.n == DIGITS && self.typed == self.code.0).or(self.strayed.then_some(false))
    }
}

pub struct Gate {
    on: bool,
    /// A signed row that names a device lets it in after boot too.
    trust_named: bool,
    entries: [Option<Entry>; MAX_ENTRIES],
    trial: Option<Trial>,
    /// A code is on the screen and its device left.
    stale: bool,
    /// When what [`Prompt::locked`] said goes.
    notice_until_ms: Option<u64>,
    /// Trusted devices that left. [`Subject::before`] may name one.
    left: [Claim; MAX_ENTRIES],
    left_next: usize,
    started_ms: Option<u64>,
    boot_keyboard: bool,
    boot_serial: bool,
    tallies: [Tally; PORTS],
    /// The last ticket given: the order devices came and ports were asked in.
    ticket: u64,
    /// [`Gate::take_unanswered`].
    unanswered: Option<Claim>,
    /// Devices not let in.
    pub refused: u32,
    /// Devices that were asked for a code and let in.
    pub let_in: u32,
}

impl Gate {
    /// `on` off (Kconfig `USB_HID_CONFIRM`) trusts every device that did not come under containment.
    pub const fn new(on: bool) -> Gate {
        Self::with_policy(on, azos_limits::USB_HID_TRUST_NAMED)
    }

    pub const fn with_policy(on: bool, trust_named: bool) -> Gate {
        Gate {
            on,
            trust_named,
            entries: [None; MAX_ENTRIES],
            trial: None,
            stale: false,
            notice_until_ms: None,
            left: [Claim(0); MAX_ENTRIES],
            left_next: 0,
            started_ms: None,
            boot_keyboard: false,
            boot_serial: false,
            tallies: [Tally::NONE; PORTS],
            ticket: 0,
            unanswered: None,
            refused: 0,
            let_in: 0,
        }
    }

    fn at_boot(&mut self, now_ms: u64) -> bool {
        let start = *self.started_ms.get_or_insert(now_ms);
        now_ms.saturating_sub(start) < BOOT_MS
    }

    fn find(&mut self, claim: Claim) -> Option<&mut Entry> {
        let d = device(claim);
        self.entries.iter_mut().flatten().find(|e| device(e.who.claim) == d)
    }

    fn next_ticket(&mut self) -> u64 {
        self.ticket += 1;
        self.ticket
    }

    /// The tally of `at`. With no room, the port that owes the fewest codes, and was asked longest ago, is forgotten.
    fn tally(&mut self, at: RootPort) -> &mut Tally {
        let i = self.tallies.iter().position(|t| t.at == at).unwrap_or_else(|| {
            let i = (0..PORTS).min_by_key(|&i| (self.tallies[i].wrong, self.tallies[i].asked)).unwrap_or(0);
            self.tallies[i] = Tally::new(at);
            i
        });
        &mut self.tallies[i]
    }

    /// The next device to ask: of the port asked longest ago, the one that came first. A device that lets its time run out, or
    /// leaves and comes back, waits behind the other ports.
    fn next_up(&self) -> Option<Subject> {
        let asked = |at: RootPort| self.tallies.iter().find(|t| t.at == at).map_or(0, |t| t.asked);
        let waiting = self.entries.iter().flatten().filter(|e| e.standing == Standing::Asked);
        waiting.min_by_key(|e| (asked(e.who.at()), e.came)).map(|e| e.who)
    }

    /// The core gave a driver this device. Called when it appears, before anything is read from it.
    pub fn seen(&mut self, who: &Subject, now_ms: u64) {
        let at_boot = self.at_boot(now_ms);
        if self.find(who.claim).is_some() {
            return;
        }
        let came = self.next_ticket();
        if let Some(slot) = self.entries.iter_mut().find(|e| e.is_none()) {
            *slot = Some(Entry { who: *who, at_boot, standing: Standing::Unasked, came });
        }
    }

    /// Something on the device can type. A device that was never [`Gate::seen`] is refused.
    pub fn meet(&mut self, claim: Claim, kind: Kind) -> Standing {
        if !self.on && !self.keys_only(claim) {
            return Standing::Trusted;
        }
        let left = self.left;
        let trust_named = self.trust_named;
        let taken = match kind {
            Kind::Keyboard => self.boot_keyboard,
            Kind::Serial => self.boot_serial,
        };
        let Some(e) = self.find(claim) else { return Standing::Refused };
        if e.standing != Standing::Unasked {
            return e.standing;
        }
        let reason = if e.who.before.is_some_and(|b| left.contains(&device(b))) {
            Reason::KeptOverReset
        } else if e.at_boot && !taken && !e.who.contained && !e.who.unlisted {
            Reason::FirstAtBoot
        } else if !e.who.contained && e.who.named && (e.at_boot || trust_named) {
            Reason::NamedByRow
        } else {
            e.standing = Standing::Asked;
            return Standing::Asked;
        };
        e.standing = Standing::Trusted;
        let who = e.who;
        if reason == Reason::FirstAtBoot {
            match kind {
                Kind::Keyboard => self.boot_keyboard = true,
                Kind::Serial => self.boot_serial = true,
            }
        }
        record(who.claim.controller(), who.root_port, who.vid_pid, who.triple, reason);
        Standing::Trusted
    }

    /// The device came while the machine was contained: what it says beside its keys goes nowhere. One the gate does not
    /// know, which left or was never [`Gate::seen`], is held to the same.
    pub fn keys_only(&mut self, claim: Claim) -> bool {
        self.find(claim).is_none_or(|e| e.who.contained)
    }

    /// Whether its keys are taken for keys. [`Gate::meet`] without asking it for a code.
    pub fn lets_type(&mut self, claim: Claim) -> bool {
        !self.on && !self.keys_only(claim) || self.find(claim).is_some_and(|e| e.standing == Standing::Trusted)
    }

    /// A keyboard of a device the gate lets type.
    pub fn has_keyboard(&self) -> bool {
        self.entries.iter().flatten().any(|e| e.standing == Standing::Trusted && e.who.triple == 0x03_01_01)
    }

    /// A keyboard no signed row admits whose code was on a serial line alone and that nobody typed, once. It was refused, and may wait for an administrator.
    pub fn take_unanswered(&mut self) -> Option<Claim> {
        self.unanswered.take()
    }

    /// One byte typed on a device that is not trusted. It goes nowhere else. The code on another device than the one asked
    /// lets neither in, and is a wrong one of the port it was typed behind.
    pub fn text(&mut self, claim: Claim, byte: u8) {
        let at = self.find(claim).map(|e| e.who.at());
        let Some(t) = self.trial.as_mut() else { return };
        if t.device != device(claim) {
            if byte.is_ascii_digit() {
                t.stray.rotate_left(1);
                t.stray[DIGITS - 1] = byte;
                if t.stray == t.code.0 {
                    (t.strayed, t.strayed_at) = (true, at);
                }
            }
            return;
        }
        if t.entered {
            return;
        }
        match byte {
            b'\r' | b'\n' => t.entered = true,
            0x08 | 0x7f => t.n = t.n.saturating_sub(1),
            b'0'..=b'9' => {
                if let Some(d) = t.typed.get_mut(t.n) {
                    *d = byte;
                }
                t.n = t.n.saturating_add(1);
            }
            _ => {}
        }
    }

    pub fn asking(&self) -> bool {
        self.trial.is_some()
    }

    /// One digit typed on an accepted keyboard. The code typed `on_purpose` (Ctrl and Alt held) lets in, this once, the
    /// device being asked. Typed otherwise, a program has read it: another takes its place and no attempt is counted.
    pub fn heard(&mut self, digit: u8, on_purpose: bool) {
        let Some(t) = self.trial.as_mut() else { return };
        let last = if on_purpose { &mut t.vouch } else { &mut t.open };
        last.rotate_left(1);
        last[DIGITS - 1] = digit;
        t.leaked |= t.open == t.code.0;
    }

    /// Once a turn, with or without a device: judge the code that was typed, and ask the next device.
    /// No device waits for a code or for its turn to be asked, and the screen says nothing that has to go.
    pub fn at_rest(&self) -> bool {
        self.trial.is_none() && !self.stale && self.notice_until_ms.is_none() && self.unanswered.is_none() && self.entries.iter().flatten().all(|e| e.standing != Standing::Asked)
    }

    pub fn tend(&mut self, now_ms: u64, prompt: &mut dyn Prompt) {
        self.at_boot(now_ms);
        if let Some(t) = self.trial.as_ref() {
            let (until, at) = (t.until_ms, t.at);
            let typed_at = if t.entered { Some(at) } else { t.strayed_at };
            let silent = (!t.on_screen && !t.wrong && !t.entered && !t.strayed).then_some(t.device);
            if t.vouch == t.code.0 {
                self.end(Reason::Vouched);
            } else {
                match t.verdict(now_ms) {
                    None if t.leaked => self.new_code(now_ms, until, false, prompt),
                    None => {}
                    Some(true) => {
                        self.tally(at).wrong = 0;
                        self.end(Reason::Confirmed);
                    }
                    Some(false) if now_ms >= until => {
                        if let Some(d) = silent.filter(|&d| self.find(d).is_some_and(|e| e.who.unlisted && !e.who.approved)) {
                            self.unanswered = Some(d);
                        }
                        self.end(Reason::ConfirmRefused);
                    }
                    Some(false) => {
                        let last = typed_at.is_some_and(|by| self.strike(by, now_ms, prompt) && by == at);
                        if last { self.end(Reason::ConfirmRefused) } else { self.new_code(now_ms, until, typed_at == Some(at), prompt) }
                    }
                }
            }
        }
        while self.trial.is_none() {
            let Some(who) = self.next_up() else { break };
            let at = who.at();
            let locked = now_ms < self.tally(at).locked_until_ms;
            let code = if !prompt.contained() && !who.contained && who.approved && !prompt.on_screen() {
                Err(Reason::Approved)
            } else if locked {
                self.say_locked(at, now_ms, prompt);
                Err(Reason::ConfirmRefused)
            } else {
                prompt.challenge(at, CONFIRM_MS).ok_or(Reason::CannotAsk)
            };
            match code {
                Ok(code) => {
                    self.tally(at).asked = self.next_ticket();
                    self.trial = Some(Trial { on_screen: prompt.on_screen(), ..Trial::new(device(who.claim), at, code, now_ms.saturating_add(CONFIRM_MS)) });
                    (self.stale, self.notice_until_ms) = (false, None);
                    record(who.claim.controller(), who.root_port, who.vid_pid, who.triple, Reason::AwaitingConfirm);
                }
                Err(reason) => self.settle(who.claim, reason),
            }
        }
        let over = self.notice_until_ms.is_some_and(|until| now_ms >= until);
        if over {
            self.notice_until_ms = None;
        }
        // A notice took the place of the code.
        let stale = core::mem::take(&mut self.stale) && self.notice_until_ms.is_none();
        if stale || over {
            prompt.withdraw();
        }
    }

    fn say_locked(&mut self, at: RootPort, now_ms: u64, prompt: &mut dyn Prompt) {
        let left = self.tally(at).locked_until_ms.saturating_sub(now_ms);
        prompt.locked(at, left);
        self.notice_until_ms = Some(now_ms.saturating_add(NOTICE_MS));
    }

    /// A wrong code typed behind `at`. `true`: it was the last one, and the port is locked.
    fn strike(&mut self, at: RootPort, now_ms: u64, prompt: &mut dyn Prompt) -> bool {
        let t = self.tally(at);
        t.wrong = t.wrong.saturating_add(1);
        let last = t.wrong.is_multiple_of(TRIES);
        if last {
            t.locked_until_ms = now_ms.saturating_add(LOCK_MS << (t.wrong / TRIES - 1).min(LOCK_DOUBLINGS));
            self.say_locked(at, now_ms, prompt);
        }
        last
    }

    /// The device being asked gets another code, in the time that is left.
    fn new_code(&mut self, now_ms: u64, until_ms: u64, wrong: bool, prompt: &mut dyn Prompt) {
        let Some((device, at, shown, was_wrong)) = self.trial.as_ref().map(|t| (t.device, t.at, t.on_screen, t.wrong)) else { return };
        match prompt.challenge(at, until_ms.saturating_sub(now_ms)) {
            Some(code) => {
                self.trial = Some(Trial { on_screen: shown || prompt.on_screen(), wrong: wrong || was_wrong, ..Trial::new(device, at, code, until_ms) });
                self.notice_until_ms = None;
            }
            None => self.end(Reason::CannotAsk),
        }
    }

    fn end(&mut self, reason: Reason) {
        if let Some(t) = self.trial.take() {
            self.stale = true;
            self.settle(t.device, reason);
        }
    }

    fn settle(&mut self, claim: Claim, reason: Reason) {
        let Some(e) = self.find(claim) else { return };
        e.standing = if reason.admitted() { Standing::Trusted } else { Standing::Refused };
        let who = e.who;
        self.refused = self.refused.saturating_add(!reason.admitted() as u32);
        self.let_in = self.let_in.saturating_add(reason.admitted() as u32);
        record(who.claim.controller(), who.root_port, who.vid_pid, who.triple, reason);
    }

    /// The device left.
    pub fn forget(&mut self, claim: Claim) {
        let d = device(claim);
        if self.trial.as_ref().is_some_and(|t| t.device == d) {
            self.trial = None;
            self.stale = true;
        }
        let Some(slot) = self.entries.iter_mut().find(|e| e.is_some_and(|e| device(e.who.claim) == d)) else { return };
        if slot.take().is_some_and(|e| e.standing == Standing::Trusted) {
            self.left[self.left_next] = d;
            self.left_next = (self.left_next + 1) % MAX_ENTRIES;
        }
    }
}
