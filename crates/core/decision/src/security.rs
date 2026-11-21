// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The security records (Kconfig `SEC_LOG`): the decision records of the
//! security rules, copied into the record substrate's security ring within a
//! rate cap. Behind the `security` feature: the substrate and the sealed log
//! need 64-bit atomics, and AzOS-micro (riscv32imac) builds this crate
//! without them.

use super::*;

pub use azos_seclog::Class as SecClass;

/// The rules whose records are security records, and their class.
const SECURITY_RULES: [(Rule, SecClass); 23] = [
    (Rule::AudioCapture, SecClass::Microphone),
    (Rule::CamCapture, SecClass::Camera),
    (Rule::EnvelopeEgress, SecClass::Egress),
    (Rule::GuestEgress, SecClass::Egress),
    (Rule::CapDenial, SecClass::CapDenial),
    (Rule::Neverallow, SecClass::CapDenial),
    (Rule::CapQuota, SecClass::CapDenial),
    (Rule::ExecGrant, SecClass::ImageLoad),
    (Rule::Livepatch, SecClass::ImageLoad),
    (Rule::BootChain, SecClass::ImageLoad),
    (Rule::MeasuredBoot, SecClass::ImageLoad),
    (Rule::EnvelopeOta, SecClass::Update),
    (Rule::PackageInstall, SecClass::Update),
    (Rule::KeyRotation, SecClass::Update),
    (Rule::BootMetaRepair, SecClass::Update),
    (Rule::Login, SecClass::Login),
    (Rule::UsbAuthorize, SecClass::Usb),
    (Rule::HardeningFallback, SecClass::Hardening),
    (Rule::Partition, SecClass::Hardening),
    (Rule::EstopRelease, SecClass::Safety),
    (Rule::SafeState, SecClass::Safety),
    (Rule::EffectDeadline, SecClass::Safety),
    (Rule::SafetyLine, SecClass::Safety),
];

/// [`Rule::security_class`] of a stored record's rule number: what a reader
/// of the records (`azos_decisions`) has.
pub const fn security_class_of(rule: u8, n0: u64) -> Option<SecClass> {
    let limited = rule == Rule::RefusalLimited as u8;
    let r = if limited { n0 } else { rule as u64 };
    let mut i = 0;
    while i < SECURITY_RULES.len() {
        if SECURITY_RULES[i].0 as u64 == r {
            return Some(if limited { SecClass::Limited } else { SECURITY_RULES[i].1 });
        }
        i += 1;
    }
    None
}

/// The security rules whose record's subject is a task id: their events
/// carry its lineage. Another rule's subject is a row, a port, a stage or a
/// Domain, which a task id lookup would misname.
const TASK_SUBJECT: [Rule; 9] = [
    Rule::AudioCapture,
    Rule::CamCapture,
    Rule::EnvelopeEgress,
    Rule::EnvelopeOta,
    Rule::CapDenial,
    Rule::CapQuota,
    Rule::ExecGrant,
    Rule::SafetyLine,
    Rule::EffectDeadline,
];

impl Rule {
    /// Is a record of this rule about a task, its subject the task's id?
    pub const fn subject_is_task(self) -> bool {
        if cfg!(feature = "canary-lineage-any-subject") {
            return true;
        }
        let mut i = 0;
        while i < TASK_SUBJECT.len() {
            if TASK_SUBJECT[i] as u8 == self as u8 {
                return true;
            }
            i += 1;
        }
        false
    }

    /// The class of the sealed security log (Kconfig `SEC_LOG`) a record of
    /// this rule belongs to, every verdict alike; `n0` is the record's first
    /// number, which names the rule a [`Rule::RefusalLimited`] report held
    /// back. `None`: not a security record.
    pub const fn security_class(self, n0: u64) -> Option<SecClass> {
        security_class_of(self as u8, n0)
    }
}

/// Security records copied, and held back by the rate cap, by class
/// (`azos_seclog::CLASSES`): the sealer's account of what a loss was.
static SEC_COPIED: [core::sync::atomic::AtomicU32; azos_seclog::CLASSES] =
    [const { core::sync::atomic::AtomicU32::new(0) }; azos_seclog::CLASSES];
static SEC_HELD: [core::sync::atomic::AtomicU32; azos_seclog::CLASSES] =
    [const { core::sync::atomic::AtomicU32::new(0) }; azos_seclog::CLASSES];

/// The security records copied so far and those the rate cap held back,
/// by class; a copy is counted once its record is in the ring. Also the
/// subjects the cap held back most since boot, `(subject, count)`.
pub fn security_tally() -> (
    [u32; azos_seclog::CLASSES],
    [u32; azos_seclog::CLASSES],
    [(u32, u32); azos_seclog::Held::SUBJECTS],
) {
    let mut t = ([0u32; azos_seclog::CLASSES], [0u32; azos_seclog::CLASSES], [(0, 0); azos_seclog::Held::SUBJECTS]);
    for i in 0..azos_seclog::CLASSES {
        t.0[i] = SEC_COPIED[i].load(Ordering::Acquire);
        t.1[i] = SEC_HELD[i].load(Ordering::Relaxed);
    }
    t.2 = sec_cap(|c| c.top);
    t
}

/// The security records' rate cap (Kconfig `SEC_LOG_PER_S`): a bucket for
/// the classes a task can raise in a loop (capability denials, the decision
/// layer's reports of them, egress, logins, microphone records), a quarter of
/// it for each of the first two and half of it for the others, a quarter of
/// that for each subject (the record's bucket: its Domain where the caller
/// names it), and half of it for each subject across them, so a flood of one
/// class or one application leaves the others room. Image loads and camera
/// attaches, which a task raises once per exec or attach, have a share of the
/// whole's rate and a subject's quarter of it. The other classes (update,
/// USB, hardening) are kernel-driven and have a quarter of the rate each; no
/// class spends another's, and the classes of a share of their own do not
/// spend the bucket. A record costs 1000 of the bucket's tokens and 4000 of a
/// share's, both refilled at the whole's rate: no division drops a
/// remainder, and the time the tokens did not account for is kept for the
/// next call.
struct SecCap {
    busy: AtomicBool,
    s: core::cell::UnsafeCell<SecTokens>,
}

/// Subjects with a share of their own, and the subjects held most.
const SEC_SUBJECTS: usize = 32;

/// The `subj` class key of a subject's share across the classes a task can raise in a loop.
const SEC_ANY: u8 = u8::MAX;

struct SecTokens {
    at: u64,
    all: u64,
    class: [u64; azos_seclog::CLASSES],
    /// `(class, subject, tokens)`; class 0: free.
    subj: [(u8, u32, u64); SEC_SUBJECTS],
    /// Egress destinations each subject was last let out to: a socket that
    /// alternates between them is not a new destination each time.
    dests: [(u32, u64); SEC_SUBJECTS],
    next_dest: usize,
    top: [(u32, u32); azos_seclog::Held::SUBJECTS],
    started: bool,
    /// The full digests whose [`azos_seclog::Image`] record this boot has
    /// written, the oldest replaced first: a digest that fell out is written
    /// again, never lost.
    images: [[u8; 32]; IMAGES_SEEN],
    images_next: usize,
    images_filled: usize,
}

// SAFETY: `s` is touched only with `busy` held.
unsafe impl Sync for SecCap {}

static SEC_CAP: SecCap = SecCap {
    busy: AtomicBool::new(false),
    s: core::cell::UnsafeCell::new(SecTokens {
        at: 0,
        all: 0,
        class: [0; azos_seclog::CLASSES],
        subj: [(0, 0, 0); SEC_SUBJECTS],
        dests: [(0, 0); SEC_SUBJECTS],
        next_dest: 0,
        top: [(0, 0); azos_seclog::Held::SUBJECTS],
        started: false,
        images: [[0; 32]; IMAGES_SEEN],
        images_next: 0,
        images_filled: 0,
    }),
};

fn sec_cap<R>(f: impl FnOnce(&mut SecTokens) -> R) -> R {
    while SEC_CAP.busy.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: `busy` is held.
    let r = f(unsafe { &mut *SEC_CAP.s.get() });
    SEC_CAP.busy.store(false, Ordering::Release);
    r
}

const fn sec_paced(class: SecClass) -> bool {
    matches!(class, SecClass::CapDenial | SecClass::Limited | SecClass::Egress | SecClass::Login | SecClass::Microphone)
}

const fn sec_per_subject(class: SecClass) -> bool {
    matches!(class, SecClass::Egress | SecClass::Login | SecClass::Microphone | SecClass::ImageLoad | SecClass::Camera | SecClass::Safety)
}

/// What the cap says of a record.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SecAdmit {
    Copy,
    Hold,
    /// An egress admit to a destination the subject was let out to last: no
    /// new destination, nothing to record.
    Repeat,
}

/// The slot of `(key, subject)`'s share. A new subject takes the slot whose
/// holder has waited longest (the fullest) but `keep`: it starts with a full
/// share.
fn sec_slot(t: &mut SecTokens, key: u8, subject: u32, rate: u64, keep: Option<usize>) -> usize {
    if let Some(i) = t.subj.iter().position(|x| x.0 == key && x.1 == subject) {
        return i;
    }
    let i = (0..SEC_SUBJECTS).filter(|&i| Some(i) != keep).max_by_key(|&i| if t.subj[i].0 == 0 { u64::MAX } else { t.subj[i].2 }).unwrap_or(0);
    t.subj[i] = (key, subject, rate);
    i
}

/// Count a record held back against `subject` in the table of the subjects
/// held most. The subject held least gives its place up and its count on: a
/// count can only be too high, it never hides a heavy subject, and a count
/// saturates.
#[doc(hidden)]
pub fn hold_noted(top: &mut [(u32, u32); azos_seclog::Held::SUBJECTS], subject: u32) {
    match top.iter().position(|x| x.0 == subject && x.1 != 0) {
        Some(i) => top[i].1 = top[i].1.saturating_add(1),
        None => {
            let i = (0..top.len()).min_by_key(|&i| top[i].1).unwrap_or(0);
            top[i] = (subject, top[i].1.saturating_add(1));
        }
    }
}

/// May a security record of `class` whose bucket is `subject` (a Domain's
/// key, or the subject itself) be copied now? `dest`: an egress admit's
/// destination; it counts as the Domain's last only once its record is copied.
fn sec_admit(class: SecClass, subject: u32, dest: Option<u64>) -> SecAdmit {
    const ONE: u64 = 1000;
    const SHARE: u64 = 4 * ONE;
    // A subject's records of every class together: half the whole a second.
    const ANY_COST: u64 = 2 * ONE;
    let rate = azos_limits::SEC_LOG_PER_S as u64 * ONE;
    let (now, hz) = (clock_now(), CLOCK_HZ.load(Ordering::Relaxed).max(1));
    sec_cap(|t| {
        if !t.started {
            (t.at, t.all, t.class, t.started) = (now, rate, [rate; azos_seclog::CLASSES], true);
        }
        // A clock installed or set back since: the count starts again from now.
        if now < t.at {
            t.at = now;
        }
        let gained = (now.saturating_sub(t.at) as u128 * rate as u128 / hz as u128).min(u64::MAX as u128) as u64;
        if gained > 0 {
            // The ticks the tokens account for; the rest waits for the next call.
            t.at += (gained as u128 * hz as u128 / rate as u128) as u64;
            t.all = (t.all + gained).min(rate);
            for x in t.class.iter_mut() {
                *x = (*x + gained).min(rate);
            }
            for x in t.subj.iter_mut() {
                x.2 = (x.2 + gained).min(rate);
            }
        }
        let c = class as usize;
        if dest.is_some_and(|d| t.dests.contains(&(subject, d))) {
            return SecAdmit::Repeat;
        }
        let canary = cfg!(feature = "canary-global-security-bucket");
        let (ordinary, raised) = (sec_paced(class), sec_per_subject(class));
        // The canary leaves the classes a task raises once per call to the whole's tokens alone.
        let old = canary && matches!(class, SecClass::Microphone | SecClass::ImageLoad | SecClass::Camera);
        let class_slot = (raised && !old).then(|| sec_slot(t, class as u8, subject, rate, None));
        let any_slot = (ordinary && !canary).then(|| sec_slot(t, SEC_ANY, subject, rate, class_slot));
        // A class of its own share spends it and not the whole's.
        let own = !ordinary && !canary;
        let shared = (ordinary && !old) || own;
        // A class shared by subjects takes half the whole, a subject a quarter.
        let class_cost = if class_slot.is_some() { SHARE / 2 } else { SHARE };
        let ok = (own || t.all >= ONE)
            && (!shared || t.class[c] >= class_cost)
            && class_slot.is_none_or(|i| t.subj[i].2 >= SHARE)
            && any_slot.is_none_or(|i| t.subj[i].2 >= ANY_COST);
        if ok {
            if !own {
                t.all -= ONE;
            }
            if shared {
                t.class[c] -= class_cost;
            }
            if let Some(i) = class_slot {
                t.subj[i].2 -= SHARE;
            }
            if let Some(i) = any_slot {
                t.subj[i].2 = t.subj[i].2.saturating_sub(ANY_COST);
            }
            if let Some(d) = dest {
                t.dests[t.next_dest] = (subject, d);
                t.next_dest = (t.next_dest + 1) % SEC_SUBJECTS;
            }
            return SecAdmit::Copy;
        }
        hold_noted(&mut t.top, subject);
        SecAdmit::Hold
    })
}

azos_common::ro_hook! {
    /// The lineage of live task `tid`: the task that created it and its
    /// Domain key, `(0, 0)` when it is gone. Loads only: a security copy is
    /// written from fault and e-stop paths.
    static LINEAGE: fn(u32) -> (u32, u32);
}

/// Install the lineage source (the kernel, at boot, with the scheduler).
pub fn set_lineage(f: fn(u32) -> (u32, u32)) {
    LINEAGE.set(f);
}

const IMAGES_SEEN: usize = azos_limits::SEC_LOG_IMAGE_SEEN as usize;

/// Is this the first time `digest` is noted since it was last replaced?
fn image_first(digest: &[u8; 32]) -> bool {
    if cfg!(feature = "canary-image-every-exec") {
        return true;
    }
    sec_cap(|t| {
        let first = !t.images[..t.images_filled].contains(digest);
        if first {
            t.images[t.images_next] = *digest;
            t.images_next = (t.images_next + 1) % IMAGES_SEEN;
            t.images_filled = (t.images_filled + 1).min(IMAGES_SEEN);
        }
        first
    })
}

/// The [`azos_seclog::Image`] record of an exec the kernel admitted
/// (Kconfig `SEC_LOG_IMAGE`): the image's full digest, the exec record's
/// basis, and what `about` looks up only for a digest not yet recorded: its
/// package (zero for a shipped image) and its topology row. Written once a
/// digest a boot, before the exec's event, so the event's digest prefix
/// names a record of the same boot.
pub fn image_admitted(digest: &[u8; 32], basis: u8, about: impl FnOnce() -> ([u8; 32], u32)) {
    if !(azos_limits::SEC_LOG_IMAGE || cfg!(feature = "canary-image-ignores-option")) || !azos_records::SECURITY {
        return;
    }
    let Some(w) = azos_records::writer(azos_records::SOURCE_SECURITY) else { return };
    if !image_first(digest) {
        return;
    }
    let (package, topology_row_id) = about();
    let r = azos_seclog::Image { digest: *digest, package, basis, topology_row_id };
    let h = azos_records::Head {
        ts: clock_now(),
        clock: azos_records::CLOCK_TIMEBASE,
        kind: azos_seclog::kind::IMAGE,
        len: azos_seclog::Image::LEN as u16,
        cpu: 0,
        flags: CLOCK_FLAGS.get().map_or(0, |f| f()),
    };
    w.publish(&h, |p| p.bytes(0, &r.encode()));
}

/// Copy a record to the security ring (`azos_seclog`'s event), within the
/// rate cap; what the cap holds back is counted by class, and the sealer
/// declares it in the chain.
#[inline(never)]
pub(super) fn copy(class: SecClass, r: &Receipt, n: [u64; 3], seq: u64) {
    let Receipt { rule, verdict, subject, bucket, .. } = *r;
    let Some(w) = azos_records::writer(azos_records::SOURCE_SECURITY) else { return };
    let dest = (rule == Rule::EnvelopeEgress && verdict == Verdict::Admit).then_some(n[0]);
    match sec_admit(class, bucket, dest) {
        SecAdmit::Copy => {}
        SecAdmit::Repeat => return,
        SecAdmit::Hold => {
            SEC_HELD[class as usize].fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    let (parent, domain) = match LINEAGE.get() {
        Some(f) if rule.subject_is_task() && !cfg!(feature = "canary-lineage-unwritten") => f(subject),
        _ => (0, 0),
    };
    let e = azos_seclog::Event {
        image_hash_prefix: r.image,
        topology_row_id: r.row,
        parent,
        domain,
        ..azos_seclog::Event::of(seq, subject, rule as u8, verdict as u8, class, n)
    };
    let h = azos_records::Head {
        ts: clock_now(),
        clock: azos_records::CLOCK_TIMEBASE,
        kind: azos_seclog::kind::EVENT,
        len: azos_seclog::Event::LEN as u16,
        cpu: 0,
        flags: CLOCK_FLAGS.get().map_or(0, |f| f()),
    };
    w.publish(&h, |p| p.bytes(0, &e.encode()));
    SEC_COPIED[class as usize].fetch_add(1, Ordering::Release);
}
