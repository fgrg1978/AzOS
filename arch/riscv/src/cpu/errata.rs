// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Defects of riscv64 cores, by the three ids the SBI base extension reads for this hart.

use azos_arch_api::vuln::Verdict;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CoreId {
    pub vendor: usize,
    pub arch: usize,
    pub imp: usize,
}

const THEAD: usize = 0x5b7;

/// GhostWrite (CVE-2024-44067): a vector store of some T-Head C9xx cores writes physical memory past the page tables, from any
/// privilege. Only a vector unit that is off closes it. Those cores answer 0 for the other two ids and nothing tells the affected
/// ones apart, so all of them count, as in Linux (`arch/riscv/errata/thead/errata.c`). A core that does not name itself counts too.
pub const fn ghostwrite(id: Option<CoreId>) -> Verdict<&'static str> {
    match id {
        Some(CoreId { vendor: THEAD, arch: 0, imp: 0 }) => Verdict::Mitigated("the vector unit stays off"),
        Some(_) => Verdict::NotAffected("not a T-Head C9xx core"),
        None => Verdict::Unknown("the firmware does not name the core: the vector unit stays off"),
    }
}

/// May the vector unit of a core with this id be used?
pub const fn vector_allowed(id: Option<CoreId>) -> bool {
    matches!(ghostwrite(id), Verdict::NotAffected(_))
}
