// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the installed topology says about safety: the key that releases the emergency stop, and the position sources the fence trusts.

use azos_actuation::estop::KeyPin;
use azos_actuation::operator_key::{provision, Barred, Provision, VolumeKey};
use azos_topology::signed::SourceAction;
use azos_topology::Installed;

use crate::kprintln;

/// After the topology install, whose result it takes (the topology, and where it came from), and before any task or release path exists. The flight recorder, which holds the
/// pin of earlier boots, is up since the devices phase.
pub(crate) fn install_safety_authority((topology, source): (Installed, SourceAction)) {
    #[cfg(feature = "geofence")]
    if let Some(g) = topology.geofence() {
        azos_behavior::safety::geofence_set_deployed_sources(g.position_sources as u32);
        kprintln!("[GEOFENCE] position sources the topology trusts: {:#x} (the build's: {:#x})",
            g.position_sources, azos_limits::GEOFENCE_POSITION_SOURCES);
    }
    let set_refused = matches!(source, SourceAction::FallbackInvalid(_));
    // The built-in topology has neither the fence's sources, the battery rows nor the safe states of this machine. A device that never accepted a signed one lost nothing.
    if set_refused && super::topology::read_topo_floor() >= 1 {
        super::config_auth::latch_for_lost_protection(azos_actuation::estop::STOP_SETTING_TOPOLOGY);
    }
    let authority = provision(&topology.operator_pubkey(), azos_limits::ESTOP_DEV_RELEASE, set_refused, volume_key);
    let releasable = matches!(authority, Provision::Signed(KeyPin::Installed) | Provision::Unsigned);
    match authority {
        Provision::Signed(KeyPin::Installed) => {
            kprintln!("[ESTOP] operator release authority provisioned from signed topology ([operator] section)")
        }
        Provision::Signed(KeyPin::Changed) => azos_records::kerr!("[ESTOP] the topology's [operator] key differs from the one \
                   this robot pinned — key refused and recorded, every release refused"),
        Provision::Signed(KeyPin::NotDurable) => azos_records::kerr!("[ESTOP] the topology's [operator] key could not be pinned \
                   in the flight recorder — key refused, every release refused"),
        Provision::Signed(KeyPin::Zero) => azos_records::kwarn!("[ESTOP] topology declared an [operator] key but it was \
                   rejected — every release refused"),
        Provision::Unsigned => azos_records::kwarn!("[ESTOP] /fat/OPERATOR.PUB loaded (UNSIGNED, development build only, \
                   recorded) — release authority provisioned"),
        Provision::Barred(Barred::Pinned) => azos_records::kerr!("[ESTOP] this robot pinned a signed operator key and the topology in \
                   force has none: /fat/OPERATOR.PUB not read, recorded, every release refused"),
        Provision::Barred(Barred::SetRefused) => azos_records::kerr!("[ESTOP] the volume's signed topology was refused: \
                   /fat/OPERATOR.PUB not read, recorded, every release refused"),
        Provision::BadVolumeKey => azos_records::kwarn!("[ESTOP] /fat/OPERATOR.PUB wrong-size/all-zero — no release authority \
                   provisioned, every release refused"),
        Provision::NoVolumeKey => azos_records::kwarn!("[ESTOP] /fat/OPERATOR.PUB absent — no release authority provisioned, \
                   every release refused"),
        Provision::Nothing => azos_records::kwarn!("[ESTOP] no [operator] key in the signed topology; this build ignores \
                   /fat/OPERATOR.PUB — every release refused"),
    }
    if !releasable && azos_actuation::estop::estop_is_active() {
        azos_records::kerr!("[ESTOP] LATCHED, and NOBODY can release it: this boot has no operator key ({}). Sign a topology with an \
                   [operator] key, restart and send its release", if set_refused { "the signed topology was refused" } else { "the line above says why" });
    }
}

/// `/fat/OPERATOR.PUB`, asked for only by a development build without a signed key.
fn volume_key() -> VolumeKey {
    let mut fds = azos_fs::ScratchFds::new();
    let fd = azos_fs::vfs_open(&mut fds, b"/fat/OPERATOR.PUB", azos_fs::O_RDONLY);
    if fd < 0 {
        return VolumeKey::Absent;
    }
    // One byte more than a key, to tell a longer file.
    let mut buf = [0u8; 33];
    let n = azos_fs::vfs_read(&mut fds, fd, buf.as_mut_ptr(), buf.len());
    azos_fs::vfs_close(&mut fds, fd);
    match buf.first_chunk::<32>() {
        Some(key) if n == 32 => VolumeKey::Key(*key),
        _ => VolumeKey::Malformed,
    }
}

#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn topology_is_read_only_after_its_install() {
        match azos_topology::early_read() {
            None => Ok(()),
            Some(_) => Err("something read the topology before it was installed (the [TOPO] line of the boot names it)"),
        }
    }
}
