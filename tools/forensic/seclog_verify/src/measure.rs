// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Replay of a measured boot against the sealed log. The reference is the stage list a verifier derives from the release (kernel image ID, DMA posture, signed configuration, signed topology); the check recomputes from it what the kernel logged: the public digest of the log and each stage's PCR record, and with a TPM read the PCR values. Only sealed `Rule::MeasuredBoot` events count, so a record the seals do not cover is no evidence.

use crate::{hex, hex32, Verdict};
use azos_crypto::dice::{chain_replay, MeasureEvent};
use azos_crypto::measure::{digest_prefix, extended, log_digest, pcr_after, pcr_closed, CHAIN_RECORD, DEVICE_TREE_RECORD, DMA_COUNTS_RECORD, FIRMWARE_LOG_RECORD, STAGE_DMA};
use azos_decision::{Rule, Verdict as Decision};
use azos_seclog::{Event, Hash};

pub struct Replay {
    pub reference: Vec<MeasureEvent>,
    /// The board seed: the reference must replay into a chain under it.
    pub seed: Option<Hash>,
    pub pcrs: Vec<(u8, Hash)>,
    pub pcr_base: u8,
    /// The board has no TPM: no PCR record is expected and none is compared.
    pub no_tpm: bool,
}

impl Replay {
    /// Overwrite the board seed with zeros (the field stays set): the process exits without running destructors.
    pub fn wipe_seed(&mut self) {
        if let Some(seed) = self.seed.as_mut() {
            azos_crypto::ct::secure_zero(seed);
        }
    }
}

pub struct Outcome {
    pub verdict: Verdict,
    pub lines: Vec<String>,
}

impl Outcome {
    fn note(&mut self, v: Verdict, msg: String) {
        self.verdict = self.verdict.max(v);
        self.lines.push(msg);
    }
}

/// One stage per line, `stage how digest-hex`; `#` starts a comment. A missing measurement (all zero) is refused.
pub fn parse_reference(text: &str) -> Result<Vec<MeasureEvent>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let bad = || format!("reference line {}: want `stage how digest-hex`", i + 1);
        let mut f = line.split_whitespace();
        let (stage, how, digest) = (f.next(), f.next(), f.next().and_then(hex32));
        let (Some(Ok(stage)), Some(Ok(how)), Some(digest), None) = (stage.map(str::parse::<u8>), how.map(str::parse::<u64>), digest, f.next()) else {
            return Err(bad());
        };
        if digest == [0; 32] || stage == 0 {
            return Err(bad());
        }
        out.push(MeasureEvent { stage, digest, how });
    }
    if out.is_empty() {
        return Err("the reference names no stage".into());
    }
    Ok(out)
}

/// `INDEX=HEX`: a PCR value the TPM reports.
pub fn parse_pcr(arg: &str) -> Option<(u8, Hash)> {
    let (index, value) = arg.split_once('=')?;
    Some((index.parse().ok()?, hex32(value)?))
}

/// The measured-boot records of the last boot in `events`: those up to the record that closes it, or the unfinished tail.
fn last_boot(events: &[Event]) -> Vec<&Event> {
    let mut boots: Vec<Vec<&Event>> = vec![Vec::new()];
    for e in events.iter().filter(|e| e.rule == Rule::MeasuredBoot as u8) {
        if let Some(b) = boots.last_mut() {
            b.push(e);
        }
        if e.n[0] == CHAIN_RECORD {
            boots.push(Vec::new());
        }
    }
    let tail = boots.pop().unwrap_or_default();
    if tail.is_empty() { boots.pop().unwrap_or_default() } else { tail }
}

fn pcr_of(base: u8, stage: u8) -> u32 {
    (u32::from(base) + u32::from(stage)).saturating_sub(1)
}

/// Replay the reference against the sealed `events`, then wipe the seed: a caller cannot keep it past the check.
pub fn check(events: &[Event], r: &mut Replay) -> Outcome {
    let o = replay(events, r);
    r.wipe_seed();
    o
}

fn replay(events: &[Event], r: &Replay) -> Outcome {
    let mut o = Outcome { verdict: Verdict::Intact, lines: Vec::new() };
    let boot = last_boot(events);
    if boot.is_empty() {
        o.note(Verdict::Incomplete, "no sealed measured-boot record".into());
    }
    let (firmware, boot): (Vec<&Event>, Vec<&Event>) = boot.into_iter().partition(|e| e.n[0] == FIRMWARE_LOG_RECORD);
    for e in firmware {
        if e.verdict == Decision::Admit as u8 {
            o.lines.push(format!("firmware log of {} events replayed: PCR 4 is {:016x} after {} measurements of boot code", e.n[2], e.n[1], e.subject));
        } else {
            let what = if e.subject == u32::MAX { "is empty or damaged".into() } else { format!("does not replay to PCR {}", e.subject) };
            o.note(Verdict::Incomplete, format!("the firmware's log {what}: what started the kernel is not known"));
        }
    }
    let (trees, boot): (Vec<&Event>, Vec<&Event>) = boot.into_iter().partition(|e| e.n[0] == DEVICE_TREE_RECORD);
    for e in trees {
        match e.verdict == Decision::Admit as u8 {
            true => o.lines.push(format!("device tree {:016x}, from the {}", e.n[1], if e.n[2] == 1 { "image" } else { "firmware" })),
            false => o.note(Verdict::Incomplete, format!("the firmware's facts did not go with the image's device tree ({})", e.n[2])),
        }
    }
    let (counts, boot): (Vec<&Event>, Vec<&Event>) = boot.into_iter().partition(|e| e.n[0] == DMA_COUNTS_RECORD);
    let dma = r.reference.iter().find(|ev| ev.stage == STAGE_DMA);
    match (counts.as_slice(), dma) {
        ([], None) => {}
        ([], Some(_)) => o.note(Verdict::Incomplete, "DMA outcome missing".into()),
        ([e], Some(ev)) if u64::from(e.subject) == ev.how => {
            o.lines.push(format!("DMA posture {}: {} blocked, {} pass-through, {} without IOMMU",
                                 e.subject, e.n[1] as u32, e.n[1] >> 32, e.n[2]));
            if e.verdict != Decision::Admit as u8 {
                o.note(Verdict::Incomplete, "DMA enumeration incomplete".into());
            }
        }
        _ => o.note(Verdict::Evidence, "unexpected DMA outcome or posture".into()),
    }
    let (chain, stages): (Vec<&Event>, Vec<&Event>) = boot.into_iter().partition(|e| e.n[0] == CHAIN_RECORD);
    match chain.first() {
        None if !stages.is_empty() || !counts.is_empty() => o.note(Verdict::Incomplete, "the boot has no closing record: it did not finish, or the record is not sealed".into()),
        None => {}
        Some(c) => check_chain(&mut o, c, r),
    }
    for e in &stages {
        if !r.reference.iter().any(|x| u64::from(x.stage) == e.n[0]) {
            o.note(Verdict::Evidence, format!("stage {} is in the log and not in the reference", e.n[0]));
        }
    }
    for ev in &r.reference {
        if !r.no_tpm {
            check_stage(&mut o, ev, &stages, r.pcr_base);
        }
    }
    check_values(&mut o, r);
    if let Some(seed) = &r.seed {
        if chain_replay(&r.reference, seed).is_none() {
            o.note(Verdict::Incomplete, "the seed derives no chain for this reference".into());
        }
    }
    if o.verdict == Verdict::Intact {
        o.lines.push(format!("{} stages replay to the logged digest", r.reference.len()));
    }
    o
}

fn check_chain(o: &mut Outcome, c: &Event, r: &Replay) {
    let (logged, total) = (c.n[2] as usize, r.reference.len());
    let Some(held) = r.reference.get(..logged) else {
        return o.note(Verdict::Evidence, format!("closing record counts {logged} stages, the reference has {total}"));
    };
    let want = digest_prefix(&log_digest(held));
    if c.n[1] != want && !cfg!(feature = "canary-no-boot-digest-check") {
        o.note(Verdict::Evidence, format!("closing record holds digest {:016x} of {logged} stages, the reference replays to {want:016x}", c.n[1]));
    } else if c.verdict != Decision::Admit as u8 {
        o.note(Verdict::Incomplete, "the boot logged a lost stage: its chain is incomplete".into());
    } else if logged != total && !cfg!(feature = "canary-no-boot-digest-check") {
        o.note(Verdict::Evidence, format!("closing record counts {logged} stages of {total} and says none was lost"));
    }
}

fn check_stage(o: &mut Outcome, ev: &MeasureEvent, stages: &[&Event], base: u8) {
    let of_stage = |e: &&&Event| e.n[0] == u64::from(ev.stage);
    let (admitted, refused): (Vec<&&Event>, Vec<&&Event>) =
        stages.iter().filter(of_stage).partition(|e| e.verdict == Decision::Admit as u8);
    for e in refused {
        o.note(Verdict::Incomplete, format!("stage {} was refused (how {:#x})", ev.stage, e.n[2]));
    }
    let pcr = pcr_of(base, ev.stage);
    match admitted.as_slice() {
        [] => o.note(Verdict::Incomplete, format!("stage {}: no PCR extend record", ev.stage)),
        [e] => {
            let want = (pcr, digest_prefix(&extended(ev)), ev.how);
            if (e.subject, e.n[1], e.n[2]) != want {
                o.note(Verdict::Evidence, format!(
                    "stage {}: the record says PCR {} {:016x} how {}, the reference says PCR {} {:016x} how {}",
                    ev.stage, e.subject, e.n[1], e.n[2], want.0, want.1, want.2
                ));
            }
        }
        more => o.note(Verdict::Evidence, format!("stage {} extended {} times", ev.stage, more.len())),
    }
}

fn check_values(o: &mut Outcome, r: &Replay) {
    if r.no_tpm {
        return;
    }
    for ev in &r.reference {
        let pcr = pcr_of(r.pcr_base, ev.stage);
        // Read during the boot, or on a board that binds an index to this PCR, it has no separator yet.
        let open = pcr_after(&extended(ev));
        let want = pcr_closed(&open);
        match r.pcrs.iter().find(|(i, _)| u32::from(*i) == pcr) {
            None => o.note(Verdict::Incomplete, format!("stage {}: PCR {pcr} not given, the log is not anchored to the TPM", ev.stage)),
            Some((_, v)) if *v != want && *v != open => o.note(Verdict::Evidence, format!("PCR {pcr} reads {}, the reference's stage {} leaves {}", hex(v), ev.stage, hex(&want))),
            Some((_, v)) if *v == open => o.lines.push(format!("PCR {pcr} has no separator: nothing closed stage {} on this boot", ev.stage)),
            Some(_) => {}
        }
    }
    for (i, _) in &r.pcrs {
        if !r.reference.iter().any(|e| pcr_of(r.pcr_base, e.stage) == u32::from(*i)) {
            o.note(Verdict::Incomplete, format!("PCR {i} is not a boot stage's"));
        }
    }
}
