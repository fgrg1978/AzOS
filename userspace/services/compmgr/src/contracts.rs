// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Strongest `#[on_failure(..)]` of the interface on that endpoint.
//! An endpoint missing from this list has no contract and must not fall
//! back to `rest_for_one`. The `compmgr_contracts` host test fails if a
//! served endpoint is unlisted.

use azos_idl::{OnFailure, OpInfo};

/// Endpoints, and the op tables of the interfaces served on them.
pub const SERVED: &[(&[u8], &[OpInfo])] = &[
    (b"endpoint.names", &azos_names::NamesIdl::OPS),
    (b"endpoint.term", &azos_term::TerminalIdl::OPS),
    // Login ops declare no failure contract, so a dead login restarts the
    // terminal server behind it. The server asks again from the locked
    // console. That is where a session comes back after its service dies
    // and the shell dies with it.
    (b"endpoint.login", &azos_login::LoginIdl::OPS),
    (b"endpoint.decisions", &azos_decisions::DecisionsIdl::OPS),
    (b"endpoint.packages", &azos_packages::PackagesIdl::OPS),
    // Ring-3 host of the buzzer, one of two hosts the driver moves between
    // (`kernel/src/buzzer.rs`). Ops are idempotent and declare no contract.
    // A caller whose call was lost asks again.
    (b"endpoint.buzzer", &azos_devif::BuzzerIdl::OPS),
    // INA219 ring-3 host (`kernel/src/powermon.rs`). Reads are idempotent
    // and declare no failure contract.
    (b"endpoint.powermon", &azos_devif::PowerMonIdl::OPS),
    (b"endpoint.vmctl", &azos_devif::VmCtlIdl::OPS),
    // Focus is a warrant its holders keep. Ops declare no failure contract:
    // `release` and `status` are idempotent, and a lost `take_focus` is
    // asked again.
    (b"endpoint.input", &azos_devif::InputIdl::OPS),
    // Client windows and the trusted path live here. A failing compositor
    // is restarted. Its windows go with it, `attach` is asked again, and
    // the kernel gives the screen back when the claim holder dies.
    (b"endpoint.compositor", &azos_compositor::CompositorIdl::OPS),
    // `MLSRV.ELF` also answers `Decisions` and `InferLog` on this endpoint.
    // `Infer` is the interface the endpoint is for.
    (b"endpoint.infer", &azos_devif::infer::InferIdl::OPS),
    // Audio server (`AUDIOD.ELF`, Kconfig AUDIOD). `Sound`'s `open` is
    // `degrade`: a client whose stream was lost to a restart carries on
    // without sound.
    (b"endpoint.audio", &azos_devif::SoundIdl::OPS),
    // Ring-3 ext4 (`EXT4D.ELF`, Kconfig FS_EXT4_RING3) serves `Dir`. An open
    // file's `Node` is a badged right on the same endpoint. No failure
    // contract: a client whose open file was lost opens it again.
    (b"endpoint.ext4", &azos_devif::DirIdl::OPS),
    // The ACPI service (`ACPID.ELF`, Kconfig X86_ACPI_SERVICE). Every op is
    // `degrade`: a client without it knows no battery and no lid. A restarted
    // service has run the start of the firmware's devices again.
    (b"endpoint.acpi", &azos_devif::AcpiIdl::OPS),
];

/// Strongest failure contract among the ops of `ops` this build serves.
/// `None` when none declares one.
pub fn strongest(ops: &[OpInfo]) -> Option<OnFailure> {
    ops.iter().filter(|o| o.served()).filter_map(|o| o.on_failure).max_by_key(|f| crate::tree::severity(*f))
}

/// Op table of the interface served on `endpoint`. A driver's `DevicePower`
/// endpoint is known by its form, whatever the device.
pub fn ops_of(endpoint: &[u8]) -> Option<&'static [OpInfo]> {
    if core::str::from_utf8(endpoint).is_ok_and(|e| azos_devif::power::runtime::endpoint_device(e).is_some()) {
        return Some(&azos_devif::power::DevicePowerIdl::OPS);
    }
    SERVED.iter().find(|(e, _)| *e == endpoint).map(|(_, ops)| *ops)
}

/// Failure contract of the interface served on `endpoint`.
pub fn contract_of(endpoint: &[u8]) -> Option<OnFailure> {
    ops_of(endpoint).and_then(strongest)
}
