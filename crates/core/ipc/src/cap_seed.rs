// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Mint topology rows into a task's cap table. The task's slot must already be claimed.
//! The first `cap_store` op on a reused slot wipes the previous owner's table, so seed before anything else writes it.

use crate::cap::{CapHandle, CapKind, CapPerms, DirRights, RowEntry};

/// `NoMinter` is a gap. `Refused` means the row's minter declined, so the task has less than the topology says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SeedOutcome {
    Minted(CapHandle),
    /// This kind has no typed minter.
    NoMinter,
    /// The kind has a minter and the minter said no.
    Refused,
    /// A new directory root did not fit in the shared table.
    TreeTableFull,
    /// A device row names a part this machine does not have: nothing was asked of a minter, so nothing was refused.
    Absent,
}

/// The bus selector of a device grant that names a device rather than a number, a port range or a queue.
fn device_selector(target: &str) -> Option<&str> {
    if let Some(s) = target.strip_prefix("irq.") {
        return (!s.bytes().all(|b| b.is_ascii_digit())).then_some(s);
    }
    target
        .strip_prefix("irqs.")
        .or_else(|| target.strip_prefix("mmio."))
        .or_else(|| target.strip_prefix("ioport.").filter(|s| s.contains(':')))
}

/// Canary `seed-absent-refused-canary`: a part the machine lacks is told as a refusal again.
fn device_absent(target: &str) -> bool {
    !cfg!(feature = "seed-absent-refused-canary") && device_selector(target).is_some_and(azos_drv_bus::hwbus::absent)
}

/// A seeded mint: what the minter said, or that it could not run for want of room.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Seeding {
    Outcome(SeedOutcome),
    /// The mint was refused by a full table or a kernel-memory charge. The task would run with less than its topology declares, for a reason that is no decision of the topology.
    NoRoom,
}

/// Run `mint`, the minter of a grant of its row, for a fork's child: the handle, and what a template may keep of it ([`RowEntry`]). `None` when there was
/// no room: the child would hold less than its row says, so the fork fails, and no template remembers it as a grant the row does not
/// give.
pub fn seed_fork_grant(child: u32, mint: impl FnOnce() -> SeedOutcome) -> Option<(RowEntry, Option<CapHandle>)> {
    match seed_with_room_check(child, mint) {
        Seeding::NoRoom => None,
        Seeding::Outcome(SeedOutcome::Minted(h)) => Some((crate::cap_store::with_table(child, |t| t.row_entry(h))?, Some(h))),
        Seeding::Outcome(_) => Some((RowEntry::Nothing, None)),
    }
}

/// Run `mint` for `tid` and tell a refusal for want of room (a full table, a refused charge) from any other. Under canary `seed-room-ignored-canary` every refusal is a plain one.
pub fn seed_with_room_check(tid: u32, mint: impl FnOnce() -> SeedOutcome) -> Seeding {
    // What a mint charges, it charges to the Domain of the task it is for.
    let key = crate::cap_store::domain_key_of(tid);
    let charges = crate::cap_store::kmem_refusals(key);
    let outcome = mint();
    if outcome == SeedOutcome::TreeTableFull {
        return Seeding::NoRoom;
    }
    let no_room = outcome == SeedOutcome::Refused
        && !cfg!(feature = "seed-room-ignored-canary")
        && (crate::cap_store::kmem_refusals(key) != charges
            || crate::cap_store::with_table(tid, |t| !t.has_free_slot()).unwrap_or(true));
    if no_room { Seeding::NoRoom } else { Seeding::Outcome(outcome) }
}

pub fn seed_one_cap_outcome(
    tid: u32,
    kind: CapKind,
    perms: CapPerms,
    target: &str,
) -> SeedOutcome {
    seed_one_cap_ops(tid, kind, perms, target, 0)
}

/// The classes a grant of a directory gives: those with a bit of `perms`, and those `ops` spells as [`DirRights`] bits. The row's
/// `transfer` is the right to lend. `None` for a bit that names no class.
fn dir_rights(perms: CapPerms, ops: u64) -> Option<DirRights> {
    let lent = CapPerms::DELEGATE;
    let perms = if perms.contains(lent) { perms.bits() & !CapPerms::DUP.bits() } else { perms.bits() };
    DirRights::from_bits(ops).filter(|above| DirRights::ABOVE_PERMS.allows(*above))?;
    DirRights::from_bits(u64::from(perms) | ops)
}

/// `ops` bit n is IDL op n, and on a directory the [`DirRights`] bits a [`CapPerms`] has none for. 0 is every op. A non-zero mask is refused except on a kernel-hosted interface and on a device row, where bit n is op class n: the capability names exactly those classes, so a per-kind class (10..=15) is held only when a row lists it. Canary `seed-class-mask-dropped-canary`: the seed drops the class mask.
pub fn seed_one_cap_ops(
    tid: u32,
    kind: CapKind,
    perms: CapPerms,
    target: &str,
    ops: u64,
) -> SeedOutcome {
    let classes = if kind == CapKind::Device && !cfg!(feature = "seed-class-mask-dropped-canary") { ops } else { 0 };
    let dir = kind == CapKind::Node && target.starts_with('/');
    if ops != 0 && !dir && kind != CapKind::Device && (kind != CapKind::Endpoint || azos_devif::parse_target(target).is_none()) {
        return SeedOutcome::Refused;
    }
    // No row is named here, so there is no badge to stamp: [`seed_row_cap_ops`] mints it.
    if is_infer_call(kind, target, perms) {
        return SeedOutcome::Refused;
    }
    if kind == CapKind::Device && device_absent(target) {
        return SeedOutcome::Absent;
    }
    fn done(o: Option<CapHandle>) -> SeedOutcome {
        match o {
            Some(h) => SeedOutcome::Minted(h),
            None => SeedOutcome::Refused,
        }
    }
    done(match kind {
        // `"trace"` only, and only READ|WRITE.
        CapKind::Log if CapPerms::RW.contains(perms) => parse_bare_name(target, "trace")
            .and_then(|()| crate::cap::trace_grant_cap(tid, perms))
            .map(|c| c.raw()),
        CapKind::Log => None,
        CapKind::Device => device_seed(tid, perms, target, classes),
        // A leading `/` is a directory tree. Anything else is an image name. Descriptors are minted by the opener, not here.
        CapKind::Node if dir => {
            let rights = match dir_rights(perms, ops) {
                Some(rights) => rights,
                None => return SeedOutcome::Refused,
            };
            match crate::file_cap::seed_tree(tid, target, rights) {
                Ok(grant) => grant.map(|c| c.raw()),
                Err(crate::file_cap::TreeError::Invalid) => None,
                Err(crate::file_cap::TreeError::Full) => {
                    azos_decision::record(
                        azos_decision::Rule::CapDenial, azos_decision::Verdict::Refuse, tid,
                        [kind.denial_code() as u64, azos_decision::numbers::DenialWhy::TreeTableFull.code(), 0],
                    );
                    return SeedOutcome::TreeTableFull;
                }
            }
        }
        // `swap.NAME` is the right to swap the area of that `[swap.NAME]` row.
        CapKind::Node if target.starts_with(azos_abi::cap::swap_name::PREFIX) => {
            crate::swap_cap::swap_grant_cap(tid, target, perms).map(|c| c.raw())
        }
        CapKind::Node => crate::launch_cap::launch_grant_cap(tid, target, perms)
            .map(|c| c.raw()),
        // A devif spelling is kernel-hosted and badged. Anything else is `endpoint.<name>`. `"endpoint.0"` is refused, not endpoint zero.
        CapKind::Endpoint => match azos_devif::parse_target(target) {
            // Drivetrain endpoints need the actuation profile.
            #[cfg(not(feature = "profile-actuation"))]
            Some((iface, _)) if iface.key == azos_devif::key::MOTOR => None,
            // A missing partition must not be minted: a later table could give that range another meaning. Rights are read and/or write only.
            Some((iface, _))
                if iface.key == azos_devif::key::BLOCK && !block_grantable(target, perms) => None,
            Some((iface, badge)) => crate::endpoint::kernel_endpoint_cap_ops(tid, perms, iface.key, badge, ops)
                .map(|c| c.raw()),
            // Calling grants (no READ) on power, input and the compositor are badged. READ is the server and stays unbadged.
            // Input with EXEC is the trusted surface (focus after the Secure Attention Key). Compositor with EXEC is a safety display.
            None => match azos_devif::power::runtime::grant_badge(target, perms.bits()).or_else(|| {
                if target == azos_devif::decisions::ENDPOINT {
                    azos_devif::decisions::grant_badge(perms.bits())
                } else if target == azos_devif::input::ENDPOINT {
                    azos_devif::input::grant_badge(perms.bits())
                } else if target == azos_devif::compositor::ENDPOINT {
                    azos_devif::compositor::grant_badge(perms.bits())
                } else if target == azos_devif::acpi::ENDPOINT {
                    azos_devif::acpi::grant_badge(perms.bits())
                } else {
                    None
                }
            }) {
                // Decisions lend is export-only: the badge is sticky, so a derived copy cannot read past it.
                Some(badge) if target == azos_devif::decisions::ENDPOINT && !perms.contains(CapPerms::READ) => {
                    parse_endpoint_name(target)
                        .and_then(|n| crate::endpoint::endpoint_named_cap_sticky(tid, perms, n, badge))
                        .map(|c| c.raw())
                }
                Some(badge) if !perms.contains(CapPerms::READ) => parse_endpoint_name(target)
                    .and_then(|n| crate::endpoint::endpoint_named_cap_badged(tid, perms, n, badge))
                    .map(|c| c.raw()),
                _ => parse_endpoint_name(target)
                    .and_then(|n| crate::endpoint::endpoint_named_cap(tid, perms, n))
                    .map(|c| c.raw()),
            },
        },
        // Only `"tasks"` with READ. `"task.7"` looks like one task and is refused, not trimmed.
        CapKind::Domain if target == "tasks" && perms == CapPerms::READ => {
            crate::cap_store::grant::<crate::cap::targets::Task>(tid, perms, 0)
                .map(|c| c.raw())
        }
        // `"victim.<ROW>"` is authority the task asks for later, row by row (`CAP_INFO_VICTIM`, `mint_victim`): the Domain it names may not exist yet, and a restart is another one.
        CapKind::Domain if target.starts_with(VICTIM_PREFIX) => return SeedOutcome::NoMinter,
        CapKind::Domain => None,
        // Unknown targets are `Refused`, not `NoMinter`: a region missing at boot has no name to seed.
        CapKind::MemObj => shm_mint(tid, target, perms),
        CapKind::Net => net_grant(tid, perms, target),
        // Early return so a missing minter is `NoMinter`, not the `Refused` that `done(None)` would report.
        _ => return SeedOutcome::NoMinter,
    })
}

/// `"irq.<N>"`, `"irq.<selector>"`, `"irqs.<selector>"` (a PCI function that shares its line), `"msi.<k>"`, `"mmio.<selector>"`, `"ioport.<first>.<count>"`, `"ioport.<selector>"`, `"nicq.<nic>.<queue>"`. Anything else is refused.
fn device_seed(tid: u32, perms: CapPerms, target: &str, classes: u64) -> Option<CapHandle> {
    if let Some(n) = parse_dotted(target, "irq") {
        // A line a kernel device raises stays the kernel's. Topology grants the bind seed. The live ACK capability is issued by PORT_BIND.
        if !crate::mmio_cap::mmio_line_numbered(n) {
            crate::irq_bind::line_refused(tid, n, azos_decision::numbers::LineWhy::KernelLine);
            return None;
        }
        return crate::irq_bind::irq_grant_cap_classes(tid, n, perms, classes, &crate::mmio_cap::mmio_line_numbered).map(|c| c.raw());
    }
    if let Some(selector) = target.strip_prefix("irq.") {
        let line = crate::mmio_cap::mmio_device_line(tid, selector)?;
        return crate::irq_bind::irq_grant_cap_classes(tid, line, perms, classes, &crate::mmio_cap::mmio_line_free).map(|c| c.raw());
    }
    if let Some(selector) = target.strip_prefix("irqs.") {
        return crate::mmio_cap::irq_shared_grant(tid, selector, perms).map(|c| c.raw());
    }
    if let Some(k) = parse_dotted(target, "msi") {
        return crate::irq_bind::irq_grant_msi_cap_classes(tid, k, perms, classes).map(|c| c.raw());
    }
    if let Some(selector) = target.strip_prefix("mmio.") {
        return crate::mmio_cap::mmio_grant_cap_classes(tid, selector, perms, classes).map(|c| c.raw());
    }
    if let Some(spec) = target.strip_prefix("ioport.") {
        return crate::ioport_cap::ioport_grant_cap_classes(tid, spec, perms, classes).map(|c| c.raw());
    }
    if let Some(spec) = target.strip_prefix("nicq.") {
        return nicq_grant_cap(tid, spec, perms, classes).map(|c| c.raw());
    }
    None
}

azos_common::ro_hook! {
    /// The interface of the NIC at a place on its bus (`pci@02.0/00.0`). A hook: the NIC table and the stack are above this crate.
    static NIC_BY_PLACE: fn(&str) -> Option<u8>;
}

/// Once, before any task is seeded.
pub fn set_nic_by_place(f: fn(&str) -> Option<u8>) {
    NIC_BY_PLACE.set(f);
}

/// The interface `nic` names: where a NIC sits, or with `by_order` `eth<N>`, which is interface `N + 1`: which NIC that is follows
/// the order they came up in. A leading zero is refused.
pub(crate) fn nic_ifindex(nic: &str, by_order: bool) -> Option<u8> {
    if nic.contains('@') {
        return NIC_BY_PLACE.get()?(nic);
    }
    if !by_order && !cfg!(feature = "nicq-eth-always-canary") {
        return None;
    }
    parse_plain_u8(nic.strip_prefix("eth")?)?.checked_add(1)
}

/// `<nic>.<queue>`, exactly `READ|WRITE`. Whether an `eth<N>` and the queue exist is decided at attach, not here.
fn nicq_grant_cap(tid: u32, spec: &str, perms: CapPerms, classes: u64) -> Option<crate::cap::Cap<crate::cap::targets::NicQueue>> {
    if perms != CapPerms::RW {
        return None;
    }
    // A place holds dots of its own.
    let (nic, queue) = spec.rsplit_once('.')?;
    let ifindex = nic_ifindex(nic, azos_limits::NET_NICQ_ETH_NAMES)?;
    let queue = parse_plain_u8(queue)?;
    if usize::from(ifindex) > azos_limits::NET_MAX_INTERFACES {
        return None;
    }
    let generation = NIC_GENERATION.get().map_or(0, |f| f(ifindex));
    let resource = azos_abi::nic_queue::at_generation(azos_abi::nic_queue::resource(ifindex, queue.into()), generation);
    crate::cap_store::grant_classes::<crate::cap::targets::NicQueue>(tid, perms, resource, classes)
}

pub type NicGeneration = fn(u8) -> u16;

azos_common::ro_hook! {
    /// Which NIC interface `ifindex` has now (`azos_net::ip::iface_generation`). Unset: the first.
    static NIC_GENERATION: NicGeneration;
}

/// Once, before any task is seeded.
pub fn set_nic_generation(f: NicGeneration) {
    NIC_GENERATION.set(f);
}

/// The network authority of a row: exactly `READ|WRITE`, so it never leaves the row, an op mask that opens the constructors `target`
/// names and the read of the node's address, and the scope `target` limits them to.
fn net_grant(tid: u32, perms: CapPerms, target: &str) -> Option<CapHandle> {
    if perms != CapPerms::RW {
        return None;
    }
    let (makes, scope) = azos_abi::net::grant::parse(target.as_bytes())?;
    let classes = makes | 1 << azos_abi::invoke::CLASS_READ;
    let scope = if scope == azos_abi::net::grant::Scope::ANY { None } else { Some(crate::cap_store::net_scope::number_of(&scope)?) };
    crate::cap_store::grant_network(tid, classes, scope).map(|c| c.raw())
}

/// No sign and no leading zero. `"0"` is the one number that starts with `0`.
fn parse_plain_u8(s: &str) -> Option<u8> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The target prefix of a grant of a row's Domain.
pub const VICTIM_PREFIX: &str = "victim.";

pub type ShmMinter = fn(u32, &str, CapPerms) -> Option<CapHandle>;

azos_common::ro_hook! {
    /// Unset means none installed. A hook rather than a call: the regions pull in the frame allocator, which the host suite does not carry.
    static SHM_MINTER: ShmMinter;
}

/// Once, before any task is seeded.
pub fn set_shm_inspect_minter(f: ShmMinter) {
    SHM_MINTER.set(f);
}

fn shm_mint(tid: u32, target: &str, perms: CapPerms) -> Option<CapHandle> {
    let f = SHM_MINTER.get()?;
    f(tid, target, perms)
}

/// `WRITE` on `endpoint.names`, badged with the row's identity. `Refused` for badge 0: callers must stay distinguishable.
pub fn seed_names_import(tid: u32, badge: u32) -> SeedOutcome {
    match crate::endpoint::endpoint_named_cap_badged(tid, CapPerms::WRITE, NAMES_ENDPOINT, badge) {
        Some(c) => SeedOutcome::Minted(c.raw()),
        None => SeedOutcome::Refused,
    }
}

/// The badge of the topology's row `row` at a server that tells rows apart: its index plus one, so no row is 0 (an
/// unbadged call). The topology is installed once, so a restarted row keeps it and no two rows share one.
pub const fn row_badge(row: usize) -> u32 {
    row as u32 + 1
}

/// Any grant on the inference service but the serving one (`READ`).
pub fn is_infer_call(kind: CapKind, target: &str, perms: CapPerms) -> bool {
    kind == CapKind::Endpoint && target == azos_devif::infer::ENDPOINT && !perms.contains(CapPerms::READ)
}

/// [`seed_one_cap_ops`] for a grant of the topology's row `row`. A call right on the inference service carries
/// [`row_badge`]: the service keeps the quota, the log and the receipts of its callers by it.
pub fn seed_row_cap_ops(tid: u32, row: usize, kind: CapKind, perms: CapPerms, target: &str, ops: u64) -> SeedOutcome {
    if !is_infer_call(kind, target, perms) {
        return seed_one_cap_ops(tid, kind, perms, target, ops);
    }
    let name = if ops == 0 { parse_endpoint_name(target) } else { None };
    match name.and_then(|n| crate::endpoint::endpoint_named_cap_badged(tid, perms, n, row_badge(row))) {
        Some(c) => SeedOutcome::Minted(c.raw()),
        None => SeedOutcome::Refused,
    }
}

pub fn is_packages_call(kind: CapKind, target: &str, perms: CapPerms) -> bool {
    kind == CapKind::Endpoint && target == "endpoint.packages" && !perms.contains(CapPerms::READ)
}

/// Call right on `endpoint.packages`. `badge` is the row's `ota` ceiling. The installer reads the kernel's stamp.
pub fn seed_packages_call(tid: u32, perms: CapPerms, badge: u32) -> SeedOutcome {
    let minted = if cfg!(feature = "packages-call-unbadged-canary") {
        crate::endpoint::endpoint_named_cap(tid, perms, PACKAGES_ENDPOINT)
    } else {
        crate::endpoint::endpoint_named_cap_badged(tid, perms, PACKAGES_ENDPOINT, badge)
    };
    match minted {
        Some(c) => SeedOutcome::Minted(c.raw()),
        None => SeedOutcome::Refused,
    }
}

pub const PACKAGES_ENDPOINT: &[u8] = b"packages";

/// Same bytes as `azos_topology::NAMES_ENDPOINT`. This crate cannot depend on that one.
pub const NAMES_ENDPOINT: &[u8] = b"names";

/// [`seed_one_cap_outcome`] as `Option`. `NoMinter` and `Refused` both become `None`.
pub fn seed_one_cap(
    tid: u32,
    kind: CapKind,
    perms: CapPerms,
    target: &str,
) -> Option<CapHandle> {
    match seed_one_cap_outcome(tid, kind, perms, target) {
        SeedOutcome::Minted(h) => Some(h),
        _ => None,
    }
}

/// Create `endpoint.<name>` unclaimed if it is missing. `true` when this call created it. Before anything is spawned.
pub fn declare_topology_endpoint(target: &str) -> bool {
    parse_endpoint_name(target).is_some_and(crate::endpoint::endpoint_declare)
}

/// The tail is a name, not an index. A further `.` would look like a second level, and a non-ASCII byte can look identical on screen while comparing differently.
fn parse_endpoint_name(target: &str) -> Option<&[u8]> {
    let name = target.strip_prefix("endpoint.")?;
    let b = name.as_bytes();
    if b.is_empty() || b.len() > crate::endpoint::ENDPOINT_NAME_MAX {
        return None;
    }
    if !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-') {
        return None;
    }
    Some(b)
}

fn parse_dotted(s: &str, prefix: &str) -> Option<u32> {
    let rest = s.strip_prefix(prefix)?.strip_prefix('.')?;
    rest.parse::<u32>().ok()
}

/// `READ|WRITE` on the kernel console for every admitted task. Not a topology word. The image profile narrows what a confined image may do with it.
pub fn seed_console(tid: u32) -> Option<CapHandle> {
    crate::cap::console_grant_cap(tid).map(|c| c.raw())
}

/// The partition of `block.gpt.<GUID>` must be there, on one disk and no other. Rights are read and/or write. `block.install_target` is a right to ask, so no disk has to be there, and it is both.
fn block_grantable(target: &str, perms: CapPerms) -> bool {
    let bits = perms.bits();
    bits != 0
        && bits & !CapPerms::RW.bits() == 0
        && if target == "block.install_target" {
            azos_drv_block::install::ON && bits == CapPerms::RW.bits()
        } else {
            target
                .strip_prefix("block.gpt.")
                .and_then(|guid| azos_devif::block::guid_from_text(guid.as_bytes()))
                .is_some_and(|g| azos_drv_block::registry::grantable(&g))
        }
}

/// Exact word only. `"trace.0"` is refused the way `"endpoint.0"` is.
fn parse_bare_name(target: &str, want: &str) -> Option<()> {
    if target == want { Some(()) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cap::CapError;

    /// **Canary.** Seed `READ` only in `seed_console`: the `WRITE` check is red.
    #[test]
    fn the_console_is_seeded_read_and_write() {
        let _g = crate::harness::serial();
        let tid = tests_support::fresh_tid();
        let h = seed_console(tid).expect("the console is minted");
        assert_eq!(h.kind(), azos_abi::cap::ty::CONSOLE.raw());
        assert!(crate::cap_store::get(tid, crate::cap::Cap::<crate::cap::targets::Console>::from_raw(h), CapPerms::RW).is_ok());
        let again = crate::cap_store::read_table(tid, |t| t.lookup(azos_abi::cap::ty::CONSOLE, 0)).flatten();
        assert_eq!(again, Some(h));
        assert!(seed_one_cap(tid, CapKind::Log, CapPerms::RW, "console").is_none(), "no row word names the console");
    }

    /// **Canary.** Make the `_` arm of `seed_one_cap_outcome` return
    /// `Refused`: `Port`, which has no minter, is then reported as a refusal
    /// and this test goes red.
    #[test]
    fn a_kind_with_no_minter_is_not_reported_as_a_refusal() {
        let _g = crate::harness::serial();
        let tid = tests_support::fresh_tid();

        assert_eq!(
            seed_one_cap_outcome(tid, CapKind::Port, CapPerms::RW, "port"),
            SeedOutcome::NoMinter,
        );

        assert_eq!(
            seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::WRITE, "pwm.left"),
            SeedOutcome::Refused,
        );

        crate::endpoint::__endpoint_reset_for_tests();
        assert!(matches!(
            seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::WRITE, "pwm.0"),
            SeedOutcome::Minted(_),
        ));

        assert!(seed_one_cap(tid, CapKind::Port, CapPerms::RW, "port").is_none());
        assert!(seed_one_cap(tid, CapKind::Endpoint, CapPerms::WRITE, "pwm.left").is_none());
    }

    #[test]
    fn a_second_server_on_one_endpoint_name_is_a_refusal_not_a_gap() {
        // The endpoint pool is process-global. Another suite wipes it under this lock.
        let _g = crate::harness::serial();
        crate::endpoint::__endpoint_reset_for_tests();
        let server = tests_support::fresh_tid();
        let other = tests_support::fresh_tid();
        assert!(matches!(
            seed_one_cap_outcome(server, CapKind::Endpoint, CapPerms::READ, "endpoint.svc"),
            SeedOutcome::Minted(_),
        ));
        assert_eq!(
            seed_one_cap_outcome(other, CapKind::Endpoint, CapPerms::READ, "endpoint.svc"),
            SeedOutcome::Refused,
            "a second declared server was reported as a missing minter",
        );
        assert!(matches!(
            seed_one_cap_outcome(other, CapKind::Endpoint, CapPerms::WRITE, "endpoint.svc"),
            SeedOutcome::Minted(_),
        ));
        assert_eq!(
            seed_one_cap_outcome(other, CapKind::Endpoint, CapPerms::WRITE, "svc"),
            SeedOutcome::Refused,
        );
    }

    /// **Canaries.** `packages-call-unbadged-canary`: the call grant on
    /// `endpoint.packages` is minted without a badge (it reads 0). Make `seed_names_import` call `endpoint_named_cap` (no
    /// badge): the badge reads 0 and the first assertion goes red. Drop the
    /// `READ` refusal in `endpoint_named_cap_badged`: the last assertion goes
    /// red.
    #[test]
    fn the_names_import_carries_the_rows_badge() {
        let _g = crate::harness::serial();
        crate::endpoint::__endpoint_reset_for_tests();
        let a = tests_support::fresh_tid();
        let b = tests_support::fresh_tid();
        let server = tests_support::fresh_tid();
        assert!(matches!(
            seed_one_cap_outcome(server, CapKind::Endpoint, CapPerms::READ, "endpoint.names"),
            SeedOutcome::Minted(_)
        ));
        let SeedOutcome::Minted(ha) = seed_names_import(a, 7) else { panic!("row a refused") };
        let SeedOutcome::Minted(hb) = seed_names_import(b, 9) else { panic!("row b refused") };
        let badge_of = |tid: u32, h: CapHandle| {
            crate::cap_store::with_table(tid, |t| t.ext_of(h)).flatten().map(|e| e.badge)
        };
        assert_eq!(badge_of(a, ha), Some(7));
        assert_eq!(badge_of(b, hb), Some(9));
        let sh = crate::cap_store::with_table(server, |t| t.lookup(crate::cap::ty::ENDPOINT, 0)).flatten().unwrap();
        assert_eq!(badge_of(server, sh), Some(0));
        assert_eq!(
            crate::endpoint::endpoint_dest_for(a, ha.to_word()),
            crate::endpoint::endpoint_dest_for(b, hb.to_word())
        );
        assert_eq!(seed_names_import(tests_support::fresh_tid(), 0), SeedOutcome::Refused);
        assert!(crate::endpoint::endpoint_named_cap_badged(a, CapPerms::READ, b"fresh", 3).is_none());
        assert!(crate::endpoint::endpoint_named_cap_badged(a, CapPerms::RW, b"fresh", 3).is_none());
        assert!(crate::cap_store::grant_badged::<crate::cap::targets::Endpoint>(a, CapPerms::WRITE, 0, 0).is_none());

        assert!(is_packages_call(CapKind::Endpoint, "endpoint.packages", CapPerms::WRITE));
        assert!(!is_packages_call(CapKind::Endpoint, "endpoint.packages", CapPerms::READ));
        assert!(!is_packages_call(CapKind::Endpoint, "endpoint.names", CapPerms::WRITE));
        let SeedOutcome::Minted(slow) = seed_packages_call(a, CapPerms::WRITE, azos_common::envelope::ota_badge(2))
        else { panic!("the slow row was refused") };
        let SeedOutcome::Minted(full) = seed_packages_call(b, CapPerms::WRITE, azos_common::envelope::ota_badge(0))
        else { panic!("the full row was refused") };
        assert_eq!(badge_of(a, slow), Some(azos_common::envelope::ota_badge(2)));
        assert_eq!(badge_of(b, full), Some(azos_common::envelope::ota_badge(0)));
        assert_eq!(
            crate::endpoint::endpoint_dest_for(a, slow.to_word()),
            crate::endpoint::endpoint_dest_for(b, full.to_word())
        );
    }

    /// **Canary.** Drop the `is_infer_call` refusal of `seed_one_cap_ops`: the call right is minted with no badge.
    #[test]
    fn infer_call_needs_a_row() {
        let _g = crate::harness::serial();
        crate::endpoint::__endpoint_reset_for_tests();
        let tid = tests_support::fresh_tid();
        let badge_of = |h: CapHandle| crate::cap_store::with_table(tid, |t| t.ext_of(h)).flatten().map(|e| e.badge);
        let SeedOutcome::Minted(serving) = seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::READ, "endpoint.infer")
        else { panic!("the serving grant was refused") };
        assert_eq!(
            seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::WRITE, "endpoint.infer"),
            SeedOutcome::Refused,
            "a call right with no row behind it",
        );
        let SeedOutcome::Minted(calling) = seed_row_cap_ops(tid, 0, CapKind::Endpoint, CapPerms::WRITE, "endpoint.infer", 0)
        else { panic!("the calling grant was refused") };
        assert_eq!(badge_of(serving), Some(0));
        assert_eq!(badge_of(calling), Some(row_badge(0)));
        assert!(crate::endpoint::endpoint_dest_for(tid, calling.to_word()).is_ok(), "the calling grant reaches the endpoint");
    }

    #[test]
    fn seeds_device_endpoints_by_target_convention() {
        let _g = crate::harness::serial();
        let tid = tests_support::fresh_tid();
        crate::endpoint::__endpoint_reset_for_tests();
        let gpio = seed_one_cap(tid, CapKind::Endpoint, CapPerms::RW, "gpio.5").unwrap();
        let i2c = seed_one_cap(tid, CapKind::Endpoint, CapPerms::RW, "i2c.0.0x68").unwrap();
        let pwm = seed_one_cap(tid, CapKind::Endpoint, CapPerms::WRITE, "pwm.2").unwrap();

        let _ = (gpio, i2c, pwm);
        let holds = |key: u16, badge: u32, need: CapPerms| {
            crate::cap_store::with_table(tid, |t| crate::endpoint::table_holds_host_badge_right(t, key, badge, need))
                .unwrap()
        };
        use azos_devif::{i2c as i2c_if, key};
        assert!(holds(key::GPIO, 5, CapPerms::READ) && !holds(key::GPIO, 6, CapPerms::READ));
        assert!(holds(key::I2C, i2c_if::badge(0, 0x68), CapPerms::WRITE));
        assert!(!holds(key::I2C, i2c_if::badge(0, 0x69), CapPerms::READ));
        assert!(holds(key::PWM, 2, CapPerms::WRITE) && !holds(key::PWM, 2, CapPerms::READ));
    }

    #[test]
    #[cfg(not(feature = "profile-actuation"))]
    fn motor_has_no_minter_without_the_actuation_profile() {
        let _g = crate::harness::serial();
        crate::endpoint::__endpoint_reset_for_tests();
        let tid = tests_support::fresh_tid();
        assert_eq!(
            seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::RW, "motor.0"),
            SeedOutcome::Refused,
        );
        assert!(seed_one_cap(tid, CapKind::Endpoint, CapPerms::RW, "motor.0").is_none());
    }

    #[test]
    #[cfg(feature = "profile-actuation")]
    fn motor_mints_when_the_actuation_profile_is_enabled() {
        let _g = crate::harness::serial();
        crate::endpoint::__endpoint_reset_for_tests();
        let tid = tests_support::fresh_tid();
        assert_eq!(
            seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::RW, "motor.left"),
            SeedOutcome::Refused,
            "a malformed target",
        );
        assert_eq!(
            seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::RW, "motor.2"),
            SeedOutcome::Refused,
            "a wheel the drivetrain does not have",
        );
        assert!(seed_one_cap(tid, CapKind::Endpoint, CapPerms::RW, "motor.0").is_some());
        assert!(seed_one_cap(tid, CapKind::Endpoint, CapPerms::RW, "motor.1").is_some());
        let holds = |badge: u32| {
            crate::cap_store::with_table(tid, |t| {
                crate::endpoint::table_holds_host_badge_right(t, azos_devif::key::MOTOR, badge, CapPerms::WRITE)
            })
            .unwrap()
        };
        assert!(holds(0) && holds(1));
    }

    #[test]
    fn unparseable_or_unminted_kinds_are_skipped_not_panicked() {
        let tid = tests_support::fresh_tid();
        assert!(seed_one_cap(tid, CapKind::Queue, CapPerms::READ, "7").is_none());
        assert!(seed_one_cap(tid, CapKind::Endpoint, CapPerms::READ, "sensor").is_none());
        assert!(seed_one_cap(tid, CapKind::Endpoint, CapPerms::READ, "sensor.imu").is_none());
        assert!(seed_one_cap(tid, CapKind::Endpoint, CapPerms::READ, "sensor.255").is_none());
        assert!(seed_one_cap(tid, CapKind::Domain, CapPerms::READ, "task").is_none());
    }

    /// **Canary.** Drop the `perms == CapPerms::READ` condition from the arm:
    /// the `RW` grant is then minted and this test goes red.
    #[test]
    fn the_task_view_grant_is_read_on_tasks_only() {
        let tid = tests_support::fresh_tid();
        match seed_one_cap_outcome(tid, CapKind::Domain, CapPerms::READ, "tasks") {
            SeedOutcome::Minted(_) => {}
            _ => panic!("Cap<Task> READ on \"tasks\" must mint"),
        }
        assert!(crate::cap_store::with_table(tid, |t| {
            t.holds_kind_resource_with(crate::cap::ty::TASK, 0, CapPerms::READ)
        }).unwrap_or(false));
        let other = tests_support::fresh_tid();
        assert_eq!(seed_one_cap_outcome(other, CapKind::Domain, CapPerms::RW, "tasks"), SeedOutcome::Refused);
        assert_eq!(seed_one_cap_outcome(other, CapKind::Domain, CapPerms::READ, "task.7"), SeedOutcome::Refused);
        assert_eq!(seed_one_cap_outcome(other, CapKind::Domain, CapPerms::READ, "task"), SeedOutcome::Refused);
        assert!(!crate::cap_store::with_table(other, |t| {
            t.holds_kind_resource_with(crate::cap::ty::TASK, 0, CapPerms::READ)
        }).unwrap_or(false));
    }

    /// A wired seed carries just the line (generation zero). Line zero is never a PLIC source.
    #[test]
    fn irq_cap_mints_within_the_plic_range_and_refuses_outside_it() {
        let tid = tests_support::fresh_tid();
        let irq3 = seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.3").unwrap();
        use crate::cap::{targets, Cap};
        assert_eq!(
            crate::cap_store::get(tid, Cap::<targets::Irq>::from_raw(irq3), CapPerms::READ),
            Ok(3)
        );
        assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.0").is_none(), "line 0");
        assert!(
            seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.999999").is_none(),
            "past MAX_IRQS"
        );
        assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq").is_none(), "malformed target");
    }

    #[test]
    fn an_msi_slot_is_not_minted_without_platform_msi() {
        let tid = tests_support::fresh_tid();
        assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "msi.3").is_none());
        assert!(seed_one_cap(tid, CapKind::Device, CapPerms::READ, "msi.x").is_none(), "malformed slot");
    }

    #[test]
    fn without_seeding_the_typed_consumer_path_sees_stale() {
        use crate::cap::{targets::Socket, Cap};
        let tid = tests_support::fresh_tid();
        let forged: Cap<Socket> = Cap::NULL;
        assert_eq!(
            crate::cap_store::get(tid, forged, CapPerms::WRITE),
            Err(CapError::Stale)
        );
    }

    mod tests_support {
        use std::sync::atomic::{AtomicU32, Ordering};
        /// `endpoint.rs` uses TIDs 1..=4 and wipes them. Starting at 1 would empty a table this suite is still reading.
        static NEXT_ID: AtomicU32 = AtomicU32::new(5);

        pub fn fresh_tid() -> u32 {
            let tid = NEXT_ID.fetch_add(1, Ordering::SeqCst);
            let slot = tid as usize;
            // The topology bridge's counter starts at 22. Sharing a slot shares a table.
            assert!(
                tid < 22,
                "cap_seed tests reached the topology bridge's TID range (22..)"
            );
            azos_sched::shim_bind(tid, slot);
            tid
        }
    }
}
