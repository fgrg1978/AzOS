// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which core errata reach this kernel, by `MIDR_EL1` and `REVIDR_EL1`, and what it does about each. The ranges are Linux's
//! (`arch/arm64/kernel/cpu_errata.c`); those of 835769 and 855873 are Trusted Firmware-A's (`ERRATA_A53_*`).

use super::Midr;

/// `Mitigated` says how.
pub type Verdict = azos_arch_api::vuln::Verdict<&'static str>;

/// The choices of the build an answer depends on.
#[derive(Clone, Copy)]
pub struct Build {
    /// Kconfig `A64_ERRATUM_835769`.
    pub compiled_around_835769: bool,
    /// The kernel enters guests (Kconfig `VIRT_HOSTED`).
    pub guests: bool,
}

pub struct Erratum {
    pub id: u32,
    part: u16,
    /// The last affected `(variant, revision)`; every one before it is too.
    last: (u8, u8),
    /// The `REVIDR_EL1` bits that say this part has it fixed.
    fixed: u64,
    pub verdict: fn(Build) -> Option<Verdict>,
}

const ANY: (u8, u8) = (0xf, 0xf);

const fn all(id: u32, part: u16, last: (u8, u8), verdict: fn(Build) -> Option<Verdict>) -> Erratum {
    Erratum { id, part, last, fixed: 0, verdict }
}

const CLEAN: fn(Build) -> Option<Verdict> = |_| Some(Verdict::Vulnerable("a cache clean may not write the line back"));
const REPEAT_TLBI: fn(Build) -> Option<Verdict> = |_| Some(Verdict::Vulnerable("one TLBI may leave a stale entry"));
/// Only a kernel that switches to a guest's translation regime meets it.
const GUEST_AT: fn(Build) -> Option<Verdict> =
    |b| if b.guests { Some(Verdict::Vulnerable("a speculative walk during a guest switch")) } else { None };

static TABLE: [Erratum; 13] = [
    Erratum {
        id: 843419, part: Midr::PART_CORTEX_A53, last: (0, 4), fixed: 1 << 8,
        verdict: |_| Some(Verdict::Mitigated("linked around")),
    },
    all(835769, Midr::PART_CORTEX_A53, (0, 4), |b| {
        Some(if b.compiled_around_835769 { Verdict::Mitigated("compiled around") } else { Verdict::Vulnerable("this kernel is not compiled around it (A64_ERRATUM_835769)") })
    }),
    all(855873, Midr::PART_CORTEX_A53, ANY, |_| Some(Verdict::Vulnerable("an eviction may overtake a cache clean unless the firmware set the core's fix"))),
    all(819472, Midr::PART_CORTEX_A53, (0, 1), CLEAN),
    all(824069, Midr::PART_CORTEX_A53, (0, 2), CLEAN),
    all(826319, Midr::PART_CORTEX_A53, (0, 2), CLEAN),
    all(827319, Midr::PART_CORTEX_A53, (0, 2), CLEAN),
    all(1024718, Midr::PART_CORTEX_A55, ANY, |_| Some(Verdict::Mitigated("the hardware dirty state stays off"))),
    all(2441007, Midr::PART_CORTEX_A55, ANY, REPEAT_TLBI),
    all(1286807, Midr::PART_CORTEX_A76, (3, 0), REPEAT_TLBI),
    all(1165522, Midr::PART_CORTEX_A76, (2, 0), GUEST_AT),
    all(1319537, Midr::PART_CORTEX_A57, ANY, GUEST_AT),
    all(1319367, Midr::PART_CORTEX_A72, ANY, GUEST_AT),
];

/// Does the core with this identity have `e`?
fn has(e: &Erratum, midr: Midr, revidr: u64) -> bool {
    // The bit means the fix only in the last affected revision; an earlier one does not define it.
    let fixed = (midr.variant, midr.revision) == e.last && revidr & e.fixed != 0;
    midr.implementer == Midr::IMPL_ARM && midr.part_num == e.part && (midr.variant, midr.revision) <= e.last && !fixed
}

/// The errata of the core with this identity that this build meets.
pub fn of(midr: Midr, revidr: u64, build: Build) -> impl Iterator<Item = (u32, Verdict)> {
    TABLE.iter().filter(move |e| has(e, midr, revidr)).filter_map(move |e| (e.verdict)(build).map(|v| (e.id, v)))
}

/// One bit for each erratum the core is open to, by its row: the same bit on every CPU.
pub fn open_mask(midr: Midr, revidr: u64, build: Build) -> u64 {
    TABLE.iter().enumerate()
        .filter(|(_, e)| has(e, midr, revidr) && (e.verdict)(build).is_some_and(|v| v.open().is_some()))
        .fold(0, |m, (i, _)| m | 1 << i)
}
