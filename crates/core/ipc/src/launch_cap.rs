// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The resource is the number of an image name, matched against the digest's profile and not the path the caller typed, or of a
//! package id ([`PACKAGE_RESOURCE`] set). A number is of one target for good: when nothing holds it any more its row serves another
//! target under a new number.

use crate::cap::{targets, Cap, CapPerms};
use azos_abi::cap::launch_name::{parse, Target};
use azos_abi::cap::{ty, CapKind};
use azos_decision::{numbers::DenialWhy, Rule, Verdict};
use azos_sync::SpinLock;

pub use azos_abi::cap::launch_name::{is_valid as name_is_valid, MAX as LAUNCH_NAME_MAX};

/// Image names the launch grants held at once can name.
pub const MAX_LAUNCH_NAMES: usize = azos_limits::LAUNCH_NAMES_MAX;
/// Packages they can name.
pub const MAX_LAUNCH_PACKAGES: usize = azos_limits::LAUNCH_PACKAGES_MAX;

/// Bit 31. An image-name resource never has it.
pub const PACKAGE_RESOURCE: u32 = 1 << 31;

/// Low bits of a number: its row. The bits up to 31 count the targets the row had.
const ROW_BITS: u32 = 10;
/// The last target count that fits. A row past it is not used again.
const LAST_USE: u32 = (1 << (31 - ROW_BITS)) - 1;
const _: () = assert!(MAX_LAUNCH_NAMES <= 1 << ROW_BITS && MAX_LAUNCH_PACKAGES <= 1 << ROW_BITS);

#[derive(Clone, Copy)]
struct Row<const L: usize> {
    target: Option<[u8; L]>,
    /// Targets it had before this one.
    uses: u32,
    /// Grants being minted: no table shows them yet.
    minting: u32,
    /// [`Rows::begun`] when the last of them began.
    last: u64,
}

struct Rows<const L: usize, const N: usize> {
    rows: [Row<L>; N],
    /// Grants begun on any row.
    begun: u64,
}

struct Table<const L: usize, const N: usize> {
    /// The bit every number of the table has.
    mark: u32,
    rows: SpinLock<Rows<L, N>>,
}

static NAMES: Table<LAUNCH_NAME_MAX, MAX_LAUNCH_NAMES> = Table::new(0);
static PACKAGES: Table<32, MAX_LAUNCH_PACKAGES> = Table::new(PACKAGE_RESOURCE);

impl<const L: usize, const N: usize> Table<L, N> {
    const fn new(mark: u32) -> Self {
        let rows = [Row { target: None, uses: 0, minting: 0, last: 0 }; N];
        Self { mark, rows: SpinLock::new(Rows { rows, begun: 0 }) }
    }

    fn number(&self, i: usize, uses: u32) -> u32 {
        self.mark | uses << ROW_BITS | i as u32
    }

    /// The number of `target`, when it has one.
    fn find(&self, target: &[u8; L]) -> Option<u32> {
        let t = self.rows.lock();
        let i = t.rows.iter().position(|r| r.target.as_ref() == Some(target))?;
        Some(self.number(i, t.rows[i].uses))
    }

    /// `mint` with the number of `target`, which keeps it until `mint` returns and then for as long as a capability has it.
    /// `None` when every row is some held grant's.
    fn grant<T>(&self, target: [u8; L], mint: impl FnOnce(u32) -> T) -> Option<T> {
        let (i, number) = self.begin(target).or_else(|| {
            self.free_unheld(|| {});
            self.begin(target)
        })?;
        let minted = mint(number);
        self.rows.lock().rows[i].minting -= 1;
        Some(minted)
    }

    fn begin(&self, target: [u8; L]) -> Option<(usize, u32)> {
        let mut t = self.rows.lock();
        let i = t.rows.iter().position(|r| r.target == Some(target))
            .or_else(|| t.rows.iter().position(|r| r.target.is_none() && r.uses <= LAST_USE))?;
        t.begun += 1;
        let last = t.begun;
        let r = &mut t.rows[i];
        (r.target, r.last) = (Some(target), last);
        r.minting += 1;
        Some((i, self.number(i, r.uses)))
    }

    /// Free the rows no capability names. The tables are read with no lock of this one, so a row a grant began on meanwhile stays:
    /// `scanned` runs between the reading and the freeing.
    fn free_unheld(&self, scanned: impl FnOnce()) {
        let start = self.rows.lock().begun;
        let mut held = [0u64; (1 << ROW_BITS) / 64];
        crate::cap_store::each_resource_held(ty::LAUNCH, |r| {
            if r & PACKAGE_RESOURCE == self.mark {
                let i = (r & ((1 << ROW_BITS) - 1)) as usize;
                held[i / 64] |= 1 << (i % 64);
            }
        });
        scanned();
        let mut t = self.rows.lock();
        for (i, r) in t.rows.iter_mut().enumerate() {
            if r.target.is_some() && r.minting == 0 && r.last <= start && held[i / 64] & 1 << (i % 64) == 0 {
                (r.target, r.uses) = (None, r.uses + 1);
            }
        }
    }
}

/// `name` as the table keeps it; `None` for one [`name_is_valid`] refuses, which is any longer one.
fn padded(name: &[u8]) -> Option<[u8; LAUNCH_NAME_MAX]> {
    if !name_is_valid(name) {
        return None;
    }
    let mut out = [0; LAUNCH_NAME_MAX];
    out[..name.len()].copy_from_slice(name);
    Some(out)
}

/// The number of image `name`, given now if it has none; `None` for a name [`name_is_valid`] refuses or a full table.
pub fn launch_resource(name: &[u8]) -> Option<u32> {
    NAMES.grant(padded(name)?, |r| r)
}

/// The number image `name` has. An image no held grant names has none, and no capability can name it.
pub fn launch_resource_of(name: &[u8]) -> Option<u32> {
    NAMES.find(&padded(name)?)
}

/// The number package `id` has; `None` when no held grant names it.
pub fn package_resource_of(id: &[u8; 32]) -> Option<u32> {
    PACKAGES.find(id)
}

/// Mint a `Cap<Launch>` on `target` (an image name, or `pkg.` and a package
/// id, `launch_name::parse`) into `tid`: `EXEC`, and `DUP` when the row says
/// `transfer` (its holder may lend the Domain of the child it starts), never
/// `TRANSFER`: who may start an image is the topology's to say, not a holder's.
/// Any other right is refused. A target past its table is refused with a
/// `cap-denial` record against `tid`.
pub fn launch_grant_cap(tid: u32, target: &str, perms: CapPerms) -> Option<Cap<targets::Launch>> {
    let perms = match perms {
        CapPerms::EXEC => CapPerms::EXEC,
        p if p == CapPerms::EXEC.union(CapPerms::DELEGATE) => CapPerms::EXEC.union(CapPerms::DUP),
        _ => return None,
    };
    let mint = |r| crate::cap_store::grant::<targets::Launch>(tid, perms, r);
    let minted = match parse(target.as_bytes())? {
        Target::Image(name) => NAMES.grant(padded(name)?, mint),
        Target::Package(id) => PACKAGES.grant(id, mint),
    };
    minted.unwrap_or_else(|| {
        azos_decision::record(
            Rule::CapDenial,
            Verdict::Refuse,
            tid,
            [CapKind::Node.denial_code() as u64, DenialWhy::LaunchTableFull.code(), 0],
        );
        None
    })
}

/// `free_unheld` of the packages, with `scanned` in its window.
#[cfg(not(target_os = "none"))]
#[doc(hidden)]
pub fn __free_packages_for_tests(scanned: impl FnOnce()) {
    PACKAGES.free_unheld(scanned);
}

/// [`launch_grant_cap`]'s step on a package, with a `mint` of the test's.
#[cfg(not(target_os = "none"))]
#[doc(hidden)]
pub fn __grant_package_for_tests<T>(id: [u8; 32], mint: impl FnOnce(u32) -> T) -> Option<T> {
    PACKAGES.grant(id, mint)
}
