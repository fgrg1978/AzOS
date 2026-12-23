// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which servers to believe: the intersection algorithm of RFC 5905 section 11.2.1 (Marzullo), with the distance test of
//! section 11.2.1 first. A server whose interval no majority overlaps is a falseticker and moves nothing.

use crate::wire::Reply;

/// Servers held at once.
pub const MAX: usize = 8;
/// MAXDIST of RFC 5905 (Figure 6): a server further than this from its reference is not fit.
pub const MAX_DIST_NS: u64 = 1_000_000_000;

/// One server's latest measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub id: u8,
    pub offset_ns: i64,
    pub delay_ns: u64,
    pub root_dist_ns: u64,
    /// Named by the configuration. A server a DHCP lease names is not: it takes part but cannot carry the vote.
    pub configured: bool,
}

impl Candidate {
    pub const NONE: Candidate = Candidate { id: 0, offset_ns: 0, delay_ns: 0, root_dist_ns: 0, configured: false };

    pub fn new(id: u8, offset_ns: i64, delay_ns: u64, reply: &Reply, configured: bool) -> Self {
        let root_dist_ns = (delay_ns / 2).saturating_add(reply.root_delay_ns / 2).saturating_add(reply.root_disp_ns);
        Candidate { id, offset_ns, delay_ns, root_dist_ns, configured }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chosen {
    pub id: u8,
    pub offset_ns: i64,
    pub delay_ns: u64,
    pub survivors: usize,
}

/// The measurement to offer, or `None`: fewer than `min_sources` configured servers agree, no majority agrees, or the
/// agreeing servers are mostly not configured.
pub fn select(cands: &[Candidate], min_sources: usize) -> Option<Chosen> {
    let mut fit = [Candidate::NONE; MAX];
    let mut n = 0;
    for c in cands.iter().filter(|c| c.root_dist_ns <= MAX_DIST_NS).take(MAX) {
        fit[n] = *c;
        n += 1;
    }
    let fit = &fit[..n];
    let (low, high) = if cfg!(feature = "ntpd-no-intersection-canary") { spread(fit)? } else { intersection(fit)? };
    let agrees = |c: &&Candidate| (c.offset_ns as i128) >= low && (c.offset_ns as i128) <= high;
    let lease_votes = cfg!(feature = "ntp-dhcp-majority-canary");
    let alive = fit.iter().filter(agrees).count();
    let configured = fit.iter().filter(agrees).filter(|c| c.configured).count();
    let counted = if lease_votes { alive } else { configured };
    let floor = if cfg!(feature = "ntpd-min-sources-ignored-canary") { 1 } else { min_sources.max(1) };
    if counted < floor || (!lease_votes && configured * 2 <= alive) {
        return None;
    }
    let best = fit.iter().filter(agrees).filter(|c| lease_votes || c.configured).min_by_key(|c| c.root_dist_ns)?;
    Some(Chosen { id: best.id, offset_ns: best.offset_ns, delay_ns: best.delay_ns, survivors: alive })
}

/// RFC 5905 section 11.2.1: the smallest interval that holds the midpoints of at least `n - allow` candidates, each
/// candidate being the interval offset +- root distance, for the smallest `allow` (falsetickers) under half of `n`.
fn intersection(c: &[Candidate]) -> Option<(i128, i128)> {
    let n = c.len();
    if n == 0 {
        return None;
    }
    let mut edges = [(0i128, 0i8); 3 * MAX];
    for (i, k) in c.iter().enumerate() {
        let (o, d) = (k.offset_ns as i128, k.root_dist_ns as i128);
        edges[3 * i] = (o - d, -1);
        edges[3 * i + 1] = (o, 0);
        edges[3 * i + 2] = (o + d, 1);
    }
    let edges = &mut edges[..3 * n];
    edges.sort_unstable();
    let mut allow = 0;
    while 2 * allow < n {
        let (mut found, mut chime) = (0, 0i32);
        let mut low = None;
        for &(e, t) in edges.iter() {
            chime -= t as i32;
            if chime >= (n - allow) as i32 {
                low = Some(e);
                break;
            }
            if t == 0 {
                found += 1;
            }
        }
        chime = 0;
        let mut high = None;
        for &(e, t) in edges.iter().rev() {
            chime += t as i32;
            if chime >= (n - allow) as i32 {
                high = Some(e);
                break;
            }
            if t == 0 {
                found += 1;
            }
        }
        if let (Some(l), Some(h)) = (low, high) {
            if found <= allow && l <= h {
                return Some((l, h));
            }
        }
        allow += 1;
    }
    None
}

/// What the canary does instead: an interval wide enough to take every candidate, so nothing is a falseticker.
fn spread(c: &[Candidate]) -> Option<(i128, i128)> {
    let lo = c.iter().map(|k| k.offset_ns as i128).min()?;
    let hi = c.iter().map(|k| k.offset_ns as i128).max()?;
    Some((lo, hi))
}
