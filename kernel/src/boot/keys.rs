// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_crypto::keystore::Backend;
use azos_syscall::keys::{has_root, install_volume_root, root_vaulted, VolumeRoot};

use crate::kprintln;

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
    super::config_auth::number_launches();
    super::accounts::say_console_shut();
    super::identity::show_code();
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
