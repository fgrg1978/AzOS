// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Hypervisor monitor row: its image, memory budget and capability list.

use super::*;

/// The backends of the example guest: the console its banner leaves by, the
/// disk and the NIC of an AzOS kernel's virtio drivers.
pub(super) const EXAMPLE_GUEST_DEVICES: [&[u8]; 3] = [b"virtio-console", b"virtio-blk", b"virtio-net"];

const _: () = assert!(
    !EXAMPLE_GUEST_ROW || crate::types::GUEST_DEVICES >= EXAMPLE_GUEST_DEVICES.len(),
    "the example guest lists three backends: TOPOLOGY_GUEST_DEVICES is below 3"
);

/// The example guest's row: one vCPU, `HV_EXAMPLE_GUEST_MEM_MIB` of RAM, the
/// `cautious` envelope (its NIC may reach the network, nothing physical).
pub(super) fn example_guest() -> crate::types::GuestSpec<'static> {
    let mut g = crate::types::GuestSpec::empty();
    g.name = MaybeStr::from_bytes(b"azos");
    g.cpus = 1;
    g.mem_mib = azos_limits::HV_EXAMPLE_GUEST_MEM_MIB as u32;
    for (slot, name) in g.devices.iter_mut().zip(EXAMPLE_GUEST_DEVICES) {
        *slot = MaybeStr::from_bytes(name);
    }
    g.devices_len = EXAMPLE_GUEST_DEVICES.len() as u8;
    g.envelope = crate::types::Envelope::Cautious;
    g
}

/// `VMMD.ELF`'s authority over the VM it serves, `vm.0`: `READ` (state and
/// config) and `EXEC` (create and give it back, attach its RAM, trap page and
/// NIC, register its device windows). Nothing on a running guest: that is the
/// vCPU's below.
pub(super) const VMMD_VM: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ.union(CapPerms::EXEC),
    target: MaybeStr::from_bytes(b"vm.0"), transfer: false, actuator: false, ops: 0,
};

/// The vCPU endpoints the built-in row grants: `vcpu.0.k` for each vCPU the
/// pool can hold (Kconfig `HV_MAX_VCPUS`), at most [`VMMD_VCPUS_MAX`]. A guest
/// row names its own CPU count and `VMMD.ELF` looks up one endpoint for
/// each; a vCPU the guest does not have is a grant nothing answers.
pub(super) const VMMD_VCPU_GRANTS: usize = {
    let pool = azos_limits::HV_MAX_VCPUS as usize;
    if pool < VMMD_VCPUS_MAX { pool } else { VMMD_VCPUS_MAX }
};

pub(super) const VMMD_VCPU_NAMES: [&[u8]; VMMD_VCPUS_MAX] = [
    b"vcpu.0.0", b"vcpu.0.1", b"vcpu.0.2", b"vcpu.0.3", b"vcpu.0.4", b"vcpu.0.5", b"vcpu.0.6", b"vcpu.0.7",
    b"vcpu.0.8", b"vcpu.0.9", b"vcpu.0.10", b"vcpu.0.11", b"vcpu.0.12", b"vcpu.0.13", b"vcpu.0.14", b"vcpu.0.15",
];

/// What it does to a vCPU: start and stop it (`EXEC`), raise a virtual
/// interrupt line and wake it when a device model has answered (`WRITE`), and
/// ask whether it runs or why it stopped (`READ`).
pub(super) const fn vmmd_vcpu(k: usize) -> CapSpec<'static> {
    CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::EXEC),
        target: MaybeStr::from_bytes(VMMD_VCPU_NAMES[k]), transfer: false, actuator: false, ops: 0,
    }
}

/// The server half of `endpoint.vmctl`: `READ` claims it for `VMMD.ELF`.
pub(super) const VMMD_CTL: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_VMCTL), transfer: false, actuator: false, ops: 0,
};

pub(super) const VMMD_DISK_TREE: CapSpec = CapSpec {
    kind: CapKind::Node,
    perms: CapPerms::RW,
    target: MaybeStr::from_bytes(VMMD_TREE), transfer: false, actuator: false, ops: 0,
};

/// `VMMD.ELF`'s authority: its VM and its vCPUs, the endpoint it serves
/// `VmCtl` on, and the guest's tree, its own directory, where the disk image,
/// the guest kernels and the command line are. No motor, pin or network
/// authority: a guest's reach is exactly this.
pub(super) const VMMD_CAPS: [CapSpec<'static>; VMMD_VCPU_GRANTS + 3] = {
    let mut caps = [VMMD_VM; VMMD_VCPU_GRANTS + 3];
    caps[0] = VMMD_VM;
    let mut k = 0;
    while k < VMMD_VCPU_GRANTS {
        caps[1 + k] = vmmd_vcpu(k);
        k += 1;
    }
    caps[1 + VMMD_VCPU_GRANTS] = VMMD_CTL;
    caps[2 + VMMD_VCPU_GRANTS] = VMMD_DISK_TREE;
    caps
};
