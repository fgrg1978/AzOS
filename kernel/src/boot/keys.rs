// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_crypto::keystore::Backend;
use azos_syscall::keys::{has_root, install_volume_root, root_vaulted, VolumeRoot};

use crate::kprintln;

/// A change of a key that the last session began and did not end is told with what the medium holds now. The update key chain and
/// the accounts are read. One of an SSH key is ended first, so nothing it left counts later. One that cannot be told or ended stays open
/// for the next boot.
fn tell_cut_changes() {
    use azos_decision::numbers::{record_key_change, KeyAct, KeyWhy};
    for change in azos_actuation::logger::key_changes_open().into_iter().flatten() {
        let made = if change.act.is_ssh() {
            azos_syscall::first_user::end_ssh_change(change.act, change.subject, change.key)
        } else {
            chain_change_made(&change)
        };
        let (why, said) = match made {
            Some(true) => (KeyWhy::FoundMade, "it was made"),
            Some(false) if change.act == KeyAct::SshKeySet && !azos_syscall::first_user::has_ssh_key() => (
                KeyWhy::FoundNotMade,
                "it was not made, and a key set before it logs nobody in any more: set the key again on the console",
            ),
            Some(false) => (KeyWhy::FoundNotMade, "it was not made"),
            None => (KeyWhy::FoundUnknown, "nobody can say whether it was made, or its end was not kept: the next boot looks again"),
        };
        record_key_change(change.act, change.subject, change.key, why);
        azos_records::kwarn!("[KEYS] a change of a key was begun before this boot and not finished ({:?}, number {}, {:016x}): {}",
                             change.act, change.subject, change.key, said);
        if let Some(made) = made {
            azos_actuation::logger::key_change_end(&change, made);
        }
    }
}

#[cfg(feature = "key-rotation")]
fn chain_change_made(change: &azos_actuation::logger::KeyChange) -> Option<bool> {
    azos_ota::key_set_last_is(change.subject, change.key)
}

/// This image reads no chain.
#[cfg(not(feature = "key-rotation"))]
fn chain_change_made(_: &azos_actuation::logger::KeyChange) -> Option<bool> {
    None
}

/// After the mounts (the volume root is a file) and the entropy step (a first boot draws both secrets from the pool).
pub(crate) fn install_keystore_roots() {
    // arch-only: the resident monitor exists on aarch64 alone (ARCH_HAS_HYP_MONITOR).
    #[cfg(all(target_arch = "aarch64", feature = "hyp-monitor"))]
    crate::entry::aarch64::ext::hyp_monitor::install_vault();
    #[cfg(feature = "tpm")]
    super::tpm::install_keystore_root();
    azos_syscall::link_key::set_measured_chain(super::measure::chain_cdi);
    super::identity::make();
    super::measure::finish();
    match install_volume_root() {
        VolumeRoot::Off | VolumeRoot::Read => {}
        VolumeRoot::Created => kprintln!("[KEYS] {}: made, the volume backend has its root", azos_limits::KEYSTORE_VOLUME_ROOT_PATH),
        VolumeRoot::Failed => azos_records::kwarn!(
            "[KEYS] {} cannot be read or made (no file system, a file that is not 32 bytes, or an \
             unseeded entropy pool): the volume backend has no root", azos_limits::KEYSTORE_VOLUME_ROOT_PATH),
    }
    super::accounts::settle();
    tell_cut_changes();
    super::config_auth::number_launches();
    super::accounts::say_console_shut();
    let yn = |b: Backend| match (has_root(b), root_vaulted(b)) {
        (false, _) => "no",
        (true, false) => "kernel",
        (true, true) => "vaulted",
    };
    kprintln!("[KEYS] roots: boot {}, tpm_nv {}, volume {}; {} handles, {} per owner",
              yn(Backend::Boot), yn(Backend::TpmNv), yn(Backend::Volume),
              azos_limits::KEYSTORE_KEYS, azos_limits::KEYSTORE_KEYS_PER_OWNER);
    // arch-only: as above.
    #[cfg(all(target_arch = "aarch64", feature = "hyp-monitor"))]
    crate::entry::aarch64::ext::hyp_monitor::report_roots(azos_syscall::keys::roots_in_kernel());
}
