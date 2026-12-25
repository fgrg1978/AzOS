// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The keys of a package's row that touch other rows. A package does not choose them: what protects a Domain from its neighbours cannot be the
//! neighbour's word.

use super::{Topology, TRUST_CLASS_MAX};

/// The most `cpu_weight` a package's row may have: one task of the default priority.
pub const PACKAGE_CPU_WEIGHT_MAX: u16 = 100;

/// A key a package's row asks too much of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PackageKey {
    /// `trust_class` is given, not asked for. Also when no class is left to give.
    TrustClass,
    /// `partition_id` is another's.
    Partition,
    /// `cpu_weight` above [`PACKAGE_CPU_WEIGHT_MAX`].
    CpuWeight,
    /// `kmem_kib` above what the signer's `mem_pages_max` allows.
    KernelMemory,
}

/// The kernel memory (KiB) a row of a signer with `pages` frames may hold: as many bytes as its frames, and no less than a row that declares none gets.
fn kernel_memory_max(pages: u32) -> u32 {
    let own = azos_limits::KMEM_DEFAULT_KIB as u32 + pages / azos_limits::KMEM_DEFAULT_PAGES_DIV as u32;
    own.max(pages.saturating_mul(4))
}

impl<'a> Topology<'a> {
    /// Row `row` came in a package of the `signer`-th signer. Every row of the package is marked before any is bound.
    pub fn mark_package_row(&mut self, row: usize, signer: usize) {
        self.tasks[row].package_of = signer as u8 + 1;
    }

    /// Set the keys of the marked row `row` that are not the package's to choose, or name the one it asks too much of.
    /// A filled row has its slot's, which are the topology's word; what the slot leaves out is set the same.
    pub fn bind_package_row(&mut self, row: usize) -> Result<(), PackageKey> {
        let t = self.tasks[row];
        let signer = (t.package_of as usize).wrapping_sub(1);
        let given = self.package_trust_class(signer).ok_or(PackageKey::TrustClass)?;
        let pages = self.signers().get(signer).map_or(0, |s| s.mem_pages_max);
        if !t.filled {
            if t.trust_class != 0 {
                return Err(PackageKey::TrustClass);
            }
            if t.partition_id != 0 && self.tasks().iter().any(|o| o.partition_id == t.partition_id && o.package_of != t.package_of) {
                return Err(PackageKey::Partition);
            }
            if t.cpu_weight > PACKAGE_CPU_WEIGHT_MAX {
                return Err(PackageKey::CpuWeight);
            }
            if t.kmem_kib > kernel_memory_max(pages) {
                return Err(PackageKey::KernelMemory);
            }
        }
        let t = &mut self.tasks[row];
        t.time_protection = true;
        if t.trust_class == 0 {
            t.trust_class = given;
        }
        // 0 is the default of the build, and no limit where the build has none.
        if t.kmem_kib == 0 && azos_limits::KMEM_DEFAULT_KIB == 0 {
            t.kmem_kib = kernel_memory_max(pages);
        }
        Ok(())
    }

    /// The trust class of the packages of the `signer`-th signer: counted down from the highest, past those the topology's own rows name. Never 0.
    fn package_trust_class(&self, signer: usize) -> Option<u8> {
        let own = |c: u8| {
            self.tasks().iter().any(|t| t.package_of == 0 && t.trust_class == c)
                || self.fills[..self.fills_len as usize].iter().any(|(_, slot)| slot.trust_class == c)
        };
        (1..=TRUST_CLASS_MAX).rev().filter(|&c| !own(c)).nth(signer)
    }
}
