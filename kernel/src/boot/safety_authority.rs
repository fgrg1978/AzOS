// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the installed topology says about safety: the key that releases the emergency stop, and the position sources the fence trusts.

use azos_actuation::estop::KeyPin;
use azos_actuation::logger::OperatorPin;
use azos_actuation::operator_key::{provision, Barred, Provision, VolumeKey};
use azos_actuation::operator_rotation::{self, By, Choice, Confirmed, Stored};
use azos_drv_api::block::Durability;
use azos_topology::operator_record::{self, Record};
use azos_topology::paired::Fault;
use azos_topology::signed::SourceAction;
use azos_topology::Installed;

use crate::kprintln;
use super::record_pair::{pair_agrees, read_pair, rewrite_pair, Paired};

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
    let signed = topology.operator_pubkey();
    // The topology key answers for a lost operator key, so only a topology it signed may declare a change.
    let rotation = topology.operator_rotation().filter(|_| source == SourceAction::Signed);
    let key = match operator_rotation::choose(stored_pin(), &signed, rotation) {
        Choice::Topology => signed,
        Choice::Until(old) => {
            kprintln!("[ESTOP] the topology changes the operator key: accepted, in force once this boot is confirmed");
            old
        }
        Choice::Kept(old, why) => {
            azos_records::kerr!("[ESTOP] the topology's change of operator key is refused ({:?}) and recorded: the old key stays", why);
            old
        }
        Choice::Nobody(why) => {
            azos_records::kerr!("[ESTOP] no operator key ({:?}), recorded: every release refused", why);
            say_nobody_releases(set_refused);
            return;
        }
    };
    let authority = provision(&key, azos_limits::ESTOP_DEV_RELEASE, set_refused, volume_key);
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
    if !releasable {
        say_nobody_releases(set_refused);
    }
    if !cfg!(feature = "boot-slots") {
        confirm_operator_key();
    }
}

/// Said when the machine is latched and this boot has no key that could release it.
fn say_nobody_releases(set_refused: bool) {
    if azos_actuation::estop::estop_is_active() {
        azos_records::kerr!("[ESTOP] LATCHED, and NOBODY can release it: this boot has no operator key ({}). Sign a topology with an \
                   [operator] key, restart and send its release", if set_refused { "the signed topology was refused" } else { "the line above says why" });
    }
}

/// The pin beside the topology floor.
fn stored_pin() -> Stored {
    match read_pair(Paired::TopologyFloor) {
        Ok(cur) => match operator_record::decode(&cur.sector) {
            Record::Absent => Stored::Absent,
            Record::Damaged => Stored::Damaged,
            Record::Whole(fp, sequence) => Stored::Pin(OperatorPin { fp, sequence }),
        },
        Err(Fault::Damaged | Fault::Conflict) => Stored::Damaged,
        // A store that is ours and does not read is not one that was never written.
        Err(Fault::Unreadable) if super::config_auth::tail_writable() => Stored::Damaged,
        Err(Fault::Unreadable) => Stored::Absent,
    }
}

/// Both copies: with one, a decayed newer copy would bring the old key back.
fn store_pin(pin: &OperatorPin) -> bool {
    if stored_pin() == Stored::Pin(*pin) && pair_agrees(Paired::TopologyFloor) {
        return true;
    }
    match rewrite_pair(Paired::TopologyFloor, true, |s| operator_record::encode(s, &pin.fp, pin.sequence)) {
        Durability::Durable => true,
        Durability::Unconfirmed => {
            azos_records::kwarn!("[ESTOP] the operator key's record is written, durability unconfirmed");
            true
        }
        Durability::Failed => false,
    }
}

/// The boot is confirmed: an accepted change of key takes effect, and the key in force has its record.
pub(super) fn confirm_operator_key() {
    match operator_rotation::confirm(store_pin) {
        Confirmed::Nothing | Confirmed::Same(true) => {}
        Confirmed::Same(false) => azos_records::kwarn!("[ESTOP] the operator key has no record beside the topology floor: only the flight recorder pins it"),
        Confirmed::Changed(by) => kprintln!("[ESTOP] operator key changed, recorded ({})", match by {
            By::OldKey => "the old key signed the handover",
            By::TopologyKey => "the old key is lost: the topology key signed for it",
            By::EarlierBoot => "an earlier boot stored it",
        }),
        Confirmed::NotStored => azos_records::kerr!("[ESTOP] the new operator key could not be stored, recorded: the old key stays until a later boot"),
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
