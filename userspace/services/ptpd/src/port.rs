// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! IEEE 1588 end-to-end delay. Measurement only. The kernel PLL/FLL (`azos_time::clockdisc`) is what moves the clock.
//! `offset_ns` is reference minus wall, positive when the wall clock is behind. PTP stores that same quantity as `offsetFromMaster` with the opposite sign. `delay_ns` is the round trip, twice the mean path delay, matching the SNTP feeder.
//! Master stamps are TAI and the wall clock is UTC. Announce `currentUtcOffset` puts them on one scale before they are combined. A master that fails [`Foreign::utc_known`] yields no sample. Taking one would step a 37 s error into the clock.
//! `t2` and `t4` are the wall clock after the datagram is taken off the socket. `t3` is just before the send. The leftover error is receive-path latency: the host poll period plus kernel queueing. It sits on one side of the exchange, so half of it shows up in the offset. The grandmaster rate ratio is ignored. Over a 125 ms Sync, 10 ppm is under a nanosecond, smaller than the timestamp error.

use crate::bmc::{Foreign, Table, DEFAULT_INTERVAL_NS};
use crate::masters::{Identity, Masters};
use crate::wire::{self, flag, mt, Body, Header, PortId, MSG_MAX, TS_1588};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sampled {
    Slewed,
    Stepped,
    Filtered,
    /// The clock refused this step.
    Refused,
    /// The call never reached the interface, or the interface failed.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Following the grandmaster with this identity.
    Master([u8; 8]),
    MasterLost,
    /// Master time is not PTP scale with a valid UTC offset, so no sample is offered.
    NoUtc,
    /// An Announce from a grandmaster the `[clock]` row does not list. Said once per change of identity.
    Ignored(Identity),
    Sample { offset_ns: i64, delay_ns: u64, how: Sampled },
}

pub trait Host {
    /// Software transmit stamp: wall clock just before the send. `None` if the message did not leave.
    fn send(&mut self, msg: &[u8]) -> Option<i128>;
    /// `trusted`: the master is one the `[clock]` row pins, so the sample goes under the pinned label.
    fn sample(&mut self, offset_ns: i64, delay_ns: u64, trusted: bool) -> Sampled;
    fn event(&mut self, e: Event);
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// `domainNumber` this port serves (the topology's `[clock] ptp_domain`).
    pub domain: u8,
    /// This clock's identity: any 8 bytes unique on the network.
    pub identity: [u8; 8],
    /// Grandmasters to follow and to trust, from the `[clock]` row.
    pub masters: Masters,
}

/// Delay_Req spacing until a Delay_Resp states the master's interval.
pub const DELAY_REQ_INTERVAL_NS: u64 = 1_000_000_000;
/// Sync spacing assumed until a Sync states one.
pub const DEFAULT_SYNC_INTERVAL_NS: u64 = 1_000_000_000;
/// Sync intervals before a Sync is too old to pair. A gap of one or two Syncs is still usable. A longer silence would fold half the drift or step into the offset.
pub const STALE_SYNCS: u64 = 3;
/// How far two software stamps of one exchange may disagree, ns. The host loop's poll period is most of the receive latency.
const STAMP_JITTER_NS: i128 = 2_000_000;
/// Fastest wall-versus-monotonic rate still treated as slewing, ppm. Slew and frequency correction are 500 ppm each (`azos_time::clockdisc`); the rest is the oscillator.
const RATE_PPM_MAX: i128 = 1_500;
/// A header interval is `2^n` seconds. Exponents outside this window are ignored.
const LOG_MIN: i8 = -7;
const LOG_MAX: i8 = 4;

/// Nanoseconds for a header `logMessageInterval`. `default` covers 0x7F and any exponent outside `LOG_MIN`..=`LOG_MAX`.
fn interval_ns(log: i8, default: u64) -> u64 {
    if !(LOG_MIN..=LOG_MAX).contains(&log) {
        return default;
    }
    if log >= 0 {
        1_000_000_000u64 << log
    } else {
        1_000_000_000u64 >> -log
    }
}

/// Shift a PTP (TAI) stamp onto the UTC wall clock.
fn to_utc(t: i128, utc_offset: i16) -> i128 {
    t - utc_offset as i128 * 1_000_000_000
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Measure {
    /// Reference minus wall clock.
    pub offset_ns: i64,
    /// Round trip of this exchange.
    pub delay_ns: u64,
}

fn clamp_i64(v: i128) -> i64 {
    v.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// `t1` and `t4` are the master's, corrections already folded in. `t2` and `t3` are the wall clock.
/// Matching legs make the offset exact. Unequal legs leave it off by half the difference. Path asymmetry is a bias this exchange cannot see. The delay is the sum of the legs either way.
pub fn e2e_measure(t1: i128, t2: i128, t3: i128, t4: i128) -> Option<Measure> {
    let (forward, back) = (t2 - t1, t4 - t3);
    let round_trip = forward + back;
    if round_trip < -STAMP_JITTER_NS {
        return None;
    }
    let delay_ns = u64::try_from(round_trip.max(0)).ok()?;
    Some(Measure { offset_ns: clamp_i64((back - forward) / 2), delay_ns })
}

/// True when the wall clock moved against monotonic time by more than slewing explains.
/// `w0`/`m0`, then `w1`/`m1`, are wall and monotonic readings in ns. A step, or some other writer set the clock.
pub fn clock_moved(w0: i128, m0: u64, w1: i128, m1: u64) -> bool {
    let mono = m1 as i128 - m0 as i128;
    let wall = w1 - w0;
    (wall - mono).abs() > STAMP_JITTER_NS + mono.abs() * RATE_PPM_MAX / 1_000_000
}

/// Sync is in hand. Its Follow_Up has not arrived.
#[derive(Clone, Copy, Debug)]
struct SyncRx {
    seq: u16,
    t2: i128,
    /// Monotonic arrival time, ns.
    at: u64,
    /// Sync correction, ns.
    correction: i128,
}

/// Departure time is known. `t1` is the master's PTP time plus both corrections. `t2` is local.
#[derive(Clone, Copy, Debug)]
struct SyncDone {
    t1: i128,
    t2: i128,
    at: u64,
}

#[derive(Clone, Copy, Debug)]
struct DelayReqTx {
    seq: u16,
    /// Monotonic time of the send, ns.
    at: u64,
    t3: i128,
    sync: SyncDone,
}

pub struct Port {
    cfg: Config,
    id: PortId,
    table: Table,
    master: Option<Foreign>,
    /// `NoUtc` already reported for the current master.
    warned: bool,
    /// The last grandmaster `Ignored` reported.
    ignored: Option<Identity>,
    sync: Option<SyncRx>,
    last_sync: Option<SyncDone>,
    sync_interval: u64,
    dreq: Option<DelayReqTx>,
    dreq_seq: u16,
    next_dreq: u64,
    dreq_interval: u64,
}

impl Port {
    pub fn new(cfg: Config) -> Port {
        Port {
            cfg,
            id: PortId { clock: cfg.identity, port: 1 },
            table: Table::new(),
            master: None,
            warned: false,
            ignored: None,
            sync: None,
            last_sync: None,
            sync_interval: DEFAULT_SYNC_INTERVAL_NS,
            dreq: None,
            dreq_seq: 0,
            next_dreq: 0,
            dreq_interval: DELAY_REQ_INTERVAL_NS,
        }
    }

    fn header(&self, msg_type: u8, domain: u8, seq: u16) -> Header {
        Header::new(TS_1588, msg_type, domain, self.id, seq)
    }

    /// One message. `now` is monotonic ns. `t_rx` is the wall clock when the datagram was taken off the socket.
    pub fn rx<H: Host>(&mut self, h: &mut H, now: u64, t_rx: i128, buf: &[u8]) {
        let Ok((hdr, body)) = wire::parse(buf) else { return };
        // Drop it: wrong profile, wrong domain, or our own message coming back.
        if hdr.transport_specific != TS_1588 || hdr.domain != self.cfg.domain || hdr.source.clock == self.id.clock {
            return;
        }
        match body {
            Body::Announce(a) => {
                if !self.cfg.masters.follows(&a.identity) {
                    if self.ignored != Some(a.identity) {
                        self.ignored = Some(a.identity);
                        h.event(Event::Ignored(a.identity));
                    }
                } else if hdr.flags & flag::ALTERNATE_MASTER == 0 && a.steps_removed < 255 {
                    let iv = interval_ns(hdr.log_interval, DEFAULT_INTERVAL_NS);
                    self.table.announce(hdr.source, hdr.flags, &a, iv, now);
                    self.select(h, now);
                }
            }
            Body::Sync { origin } => self.on_sync(&hdr, origin, now, t_rx),
            Body::FollowUp { precise_origin } => self.on_follow_up(&hdr, precise_origin),
            Body::DelayResp { receive, requesting } => self.on_delay_resp(h, &hdr, receive, requesting, now, t_rx),
            Body::DelayReq => {}
        }
    }

    /// Selection, expiry, Sync age, and the next Delay_Req. Once per pass of the host loop.
    pub fn tick<H: Host>(&mut self, h: &mut H, now: u64) {
        self.select(h, now);
        // Once Syncs stop, a Delay_Req has nothing left to pair with.
        let stale = self.sync_interval.saturating_mul(STALE_SYNCS);
        if self.last_sync.is_some_and(|s| now.saturating_sub(s.at) > stale) {
            self.last_sync = None;
        }
        if self.master.is_some() && self.last_sync.is_some() && now >= self.next_dreq {
            self.send_delay_req(h, now);
        }
    }

    fn select<H: Host>(&mut self, h: &mut H, now: u64) {
        let best = self.table.best(now);
        let same = match (&self.master, &best) {
            (Some(a), Some(b)) => a.sender == b.sender && a.data.identity == b.data.identity,
            (None, None) => true,
            _ => false,
        };
        if !same {
            // Master changed. Measurements against the previous one do not carry over.
            self.sync = None;
            self.last_sync = None;
            self.dreq = None;
            self.sync_interval = DEFAULT_SYNC_INTERVAL_NS;
            self.warned = false;
            self.dreq_interval = DELAY_REQ_INTERVAL_NS;
            h.event(match &best {
                Some(b) => Event::Master(b.data.identity),
                None => Event::MasterLost,
            });
        }
        // Refresh the timescale announced by the master we follow.
        self.master = best;
    }

    fn from_master(&self, hdr: &Header) -> bool {
        self.master.is_some_and(|m| m.sender == hdr.source)
    }

    fn on_sync(&mut self, hdr: &Header, origin: i128, at: u64, t_rx: i128) {
        if !self.from_master(hdr) {
            return;
        }
        self.sync_interval = interval_ns(hdr.log_interval, DEFAULT_SYNC_INTERVAL_NS);
        let correction = hdr.correction_ns();
        if hdr.flags & flag::TWO_STEP != 0 {
            self.sync = Some(SyncRx { seq: hdr.seq, t2: t_rx, at, correction });
        } else {
            // One-step Sync already carries its departure time.
            self.sync = None;
            self.last_sync = Some(SyncDone { t1: origin + correction, t2: t_rx, at });
        }
    }

    fn on_follow_up(&mut self, hdr: &Header, precise_origin: i128) {
        if !self.from_master(hdr) {
            return;
        }
        let Some(s) = self.sync.take_if(|s| s.seq == hdr.seq) else { return };
        self.last_sync = Some(SyncDone { t1: precise_origin + s.correction + hdr.correction_ns(), t2: s.t2, at: s.at });
    }

    /// Pass a measurement up when the master's time can be placed on the wall clock.
    fn offer<H: Host>(&mut self, h: &mut H, m: Measure) {
        let Some(master) = self.master else { return };
        if !master.utc_known() {
            if !self.warned {
                self.warned = true;
                h.event(Event::NoUtc);
            }
            return;
        }
        let how = h.sample(m.offset_ns, m.delay_ns, self.cfg.masters.trusts(&master.data.identity));
        if how == Sampled::Stepped {
            // Stamps taken so far belong to the clock as it was. An old `t2` beside a new `t3` feeds half the step straight back into the discipline.
            self.sync = None;
            self.last_sync = None;
            self.dreq = None;
        }
        h.event(Event::Sample { offset_ns: m.offset_ns, delay_ns: m.delay_ns, how });
    }

    fn send_delay_req<H: Host>(&mut self, h: &mut H, now: u64) {
        let Some(sync) = self.last_sync else { return };
        self.dreq_seq = self.dreq_seq.wrapping_add(1);
        let hdr = self.header(mt::DELAY_REQ, self.cfg.domain, self.dreq_seq);
        let mut out = [0u8; MSG_MAX];
        let n = wire::encode_request(&mut out, &hdr);
        // The next request is due even when this one is never answered.
        self.next_dreq = now.saturating_add(self.dreq_interval);
        self.dreq = h.send(&out[..n]).map(|t3| DelayReqTx { seq: self.dreq_seq, at: now, t3, sync });
        if self.dreq.is_some_and(|d| clock_moved(sync.t2, sync.at, d.t3, now)) {
            // The wall clock moved after the Sync. Stamps from before do not pair with stamps taken now.
            self.dreq = None;
            self.last_sync = None;
        }
    }

    fn on_delay_resp<H: Host>(&mut self, h: &mut H, hdr: &Header, receive: i128, requesting: PortId, now: u64, t_rx: i128) {
        if !self.from_master(hdr) || requesting != self.id {
            return;
        }
        let Some(d) = self.dreq.take_if(|d| d.seq == hdr.seq) else { return };
        let Some(m) = self.master else { return };
        // The master names the interval, counted from the request it is answering.
        self.dreq_interval = interval_ns(hdr.log_interval, self.dreq_interval).max(125_000_000);
        self.next_dreq = d.at.saturating_add(self.dreq_interval);
        if clock_moved(d.t3, d.at, t_rx, now) {
            // The clock was set while the request was in flight, so `t3` is still on the old clock.
            self.last_sync = None;
            return;
        }
        // Both reference times, on the wall clock's scale. The Delay_Resp correction is residence time on the way back.
        let t1 = to_utc(d.sync.t1, m.utc_offset);
        let t4 = to_utc(receive - hdr.correction_ns(), m.utc_offset);
        if let Some(measure) = e2e_measure(t1, d.sync.t2, d.t3, t4) {
            self.offer(h, measure);
        }
    }
}
