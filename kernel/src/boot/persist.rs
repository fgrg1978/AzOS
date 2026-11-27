// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Signed CONFIG.INI, the link key and the operator key, before the network and the first task.

use crate::*;

#[inline(always)]
pub(crate) fn recover_persistent_state() {
    kprintln!("========================================");
    kprintln!(" Phase G2: Persistent State Recovery");
    kprintln!("========================================");
    {
        // CONFIG.SIG v2. A provisioned device that loses that authority latches the e-stop.
        load_signed_config();
        azos_config::cfg_apply();
        kprintln!("[CFG] {} entries", azos_config::cfg_count());

        #[cfg(feature = "boot-slots")]
        boot_validate_and_verify_slots();

        // The key is the reserved tail, not a FAT file a USB export would copy.
        // `link-provisioning-enforced` is compile-time. The load always runs. Only refusing to boot is gated.
        fn link_key_read(
            key: &mut [u8; azos_crypto::secure_channel::PSK_BYTES],
        ) -> Result<(), azos_crypto::secure_channel::LinkKeyFault> {
            use azos_crypto::secure_channel::{link_key_record_decode, LinkKeyFault, LINK_KEY_RECORD_BYTES};
            let mut rec = [0u8; LINK_KEY_RECORD_BYTES];
            if crate::reserved_tail::read(crate::reserved_tail::LINK_KEY, &mut rec).is_err() {
                return Err(LinkKeyFault::Absent);
            }
            let r = link_key_record_decode(&rec);
            azos_crypto::ct::secure_zero(&mut rec);
            let mut k = r?;
            key.copy_from_slice(&k);
            azos_crypto::ct::secure_zero(&mut k);
            Ok(())
        }
        #[cfg(feature = "use-robot")]
        let mut link_keyed = false;
        #[cfg(feature = "use-robot")]
        let link_key_reason: &str;
        #[cfg(feature = "use-robot")]
        {
            // Checked here, not kept. The behaviour engine reads the sector again when it dials.
            let mut key_buf = [0u8; azos_crypto::secure_channel::PSK_BYTES];
            let read = link_key_read(&mut key_buf);
            azos_crypto::ct::secure_zero(&mut key_buf);
            match read {
                Ok(()) => {
                    kprintln!("[SECCHAN] link key loaded ({} bytes, reserved sector {}) — \
                               companion link authenticated",
                        key_buf.len(), crate::reserved_tail::LINK_KEY);
                    link_keyed = true;
                    link_key_reason = "key loaded";
                }
                Err(azos_crypto::secure_channel::LinkKeyFault::Malformed) => {
                    azos_records::kerr!("[SECCHAN] link key REFUSED: reserved sector {} holds no valid \
                               link-key record (magic, version or integrity tag wrong, or a zero \
                               key) — companion link down",
                        crate::reserved_tail::LINK_KEY);
                    link_key_reason = "key sector malformed (no valid link-key record)";
                }
                Err(azos_crypto::secure_channel::LinkKeyFault::Absent) => {
                    azos_records::kwarn!("[SECCHAN] link key absent (reserved sector {} unreadable, \
                               not ours, or all-zero) — companion link down",
                        crate::reserved_tail::LINK_KEY);
                    link_key_reason = "key sector absent/unprovisioned";
                }
            }
            azos_crypto::ct::secure_zero(&mut key_buf);
        }

        // Same reader as the load. syscall cannot call reserved_tail::read (that module lives above it).
        fn read_link_key_for_ring3(
            out: &mut [u8; azos_syscall::link_key::LINK_KEY_BYTES],
        ) -> bool {
            link_key_read(out).is_ok()
        }
        azos_syscall::link_key::set_link_key_read_hook(read_link_key_for_ring3);

        {
            const OPERATOR_KEY_BYTES: usize = 32;
            // Unsigned /fat/OPERATOR.PUB only on a dev build whose signed topology has no key.
            #[cfg(feature = "geofence")]
            if let Some(g) = azos_topology::get().and_then(|t| t.geofence()) {
                azos_behavior::safety::geofence_set_deployed_sources(g.position_sources as u32);
                kprintln!("[GEOFENCE] position sources the topology trusts: {:#x} (the build's: {:#x})",
                    g.position_sources, azos_limits::GEOFENCE_POSITION_SOURCES);
            }
            let topology_op_key = azos_topology::get()
                .map(|t| t.operator_pubkey())
                .filter(|k| *k != [0u8; OPERATOR_KEY_BYTES]);
            use azos_actuation::estop::{operator_key_source, OperatorKeySource};
            match operator_key_source(topology_op_key.is_some(), azos_limits::BUILD_TYPE_DEV) {
                OperatorKeySource::SignedTopology => {
                    let key = topology_op_key.unwrap_or([0u8; OPERATOR_KEY_BYTES]);
                    use azos_actuation::estop::{operator_key_pin_install, KeyPin};
                    match operator_key_pin_install(&key) {
                        KeyPin::Installed => kprintln!("[ESTOP] operator release authority \
                                   provisioned from signed topology ([operator] section)"),
                        KeyPin::Changed => azos_records::kerr!("[ESTOP] the topology's [operator] \
                                   key differs from the one this robot pinned — key refused and \
                                   recorded, every release refused"),
                        KeyPin::NotDurable => azos_records::kerr!("[ESTOP] the topology's [operator] \
                                   key could not be pinned in the flight recorder — key refused, \
                                   every release refused"),
                        KeyPin::Zero => azos_records::kwarn!("[ESTOP] topology declared an \
                                   [operator] key but it was rejected — every release refused"),
                    }
                }
                OperatorKeySource::UnsignedFatDevOnly => {
                    let mut op_key_buf = [0u8; OPERATOR_KEY_BYTES];
                    let mut fd_table = azos_fs::ScratchFds::new();
                    let fd = azos_fs::vfs_open(&mut fd_table, b"/fat/OPERATOR.PUB",
                                                    azos_fs::O_RDONLY);
                    if fd >= 0 {
                        let n = azos_fs::vfs_read(&mut fd_table, fd,
                                                       op_key_buf.as_mut_ptr(),
                                                       op_key_buf.len());
                        azos_fs::vfs_close(&mut fd_table, fd);
                        if n == OPERATOR_KEY_BYTES as i32
                            && azos_actuation::estop::operator_authority_init(&op_key_buf)
                        {
                            azos_records::kwarn!("[ESTOP] /fat/OPERATOR.PUB loaded (UNSIGNED, \
                                       development build only) — release authority provisioned");
                        } else {
                            azos_records::kwarn!("[ESTOP] /fat/OPERATOR.PUB missing/wrong-size/all-zero — \
                                       no release authority provisioned, every release refused");
                        }
                    } else {
                        azos_records::kwarn!("[ESTOP] /fat/OPERATOR.PUB absent — no release authority \
                                   provisioned, every release refused");
                    }
                }
                OperatorKeySource::None => {
                    azos_records::kwarn!("[ESTOP] no [operator] key in the signed topology; a release \
                               build ignores /fat/OPERATOR.PUB — every release refused");
                }
            }
            // A warrant names this device. Without a record a release build refuses every release.
            match boot::read_device_record() {
                Some(r) => azos_actuation::estop::release_device_init(&r.device_id),
                None => azos_records::kwarn!("[ESTOP] no device record: release warrants bind no robot \
                           ({})", if azos_limits::BUILD_TYPE_DEV { "development build: the zero id" }
                                  else { "every release refused" }),
            }
        }

        // No runtime flag. `link-provisioning-enforced` refuses a keyless boot. Every build records the refusal.
        #[cfg(feature = "use-robot")]
        {
            if !link_keyed {
                const LOGIN_METHOD_COMPANION_LINK: u64 = 5;
                const LOGIN_NO_KEY: u64 = 4;
                let receipt = azos_decision::record_receipt(
                    azos_decision::Rule::Login,
                    azos_decision::Verdict::Refuse,
                    0,
                    [LOGIN_METHOD_COMPANION_LINK, 0, LOGIN_NO_KEY],
                );
                if azos_crypto::secure_channel::link_provisioning_enforced() {
                    azos_records::kerr!("[SECCHAN] FATAL: companion link has no key — {} — \
                               link-provisioning-enforced is compiled in, refusing to boot \
                               ({})",
                        link_key_reason, recorded(receipt));
                    loop { azos_arch::Cpu::wait_for_interrupt(&azos_arch::ARCH); }
                }
                azos_records::kwarn!("[SECCHAN] WARNING: companion link has no key — {} \
                           (link-provisioning-enforced not compiled in — booting anyway, \
                           the link stays down; {})",
                    link_key_reason, recorded(receipt));
            }
        }

        #[cfg(feature = "net")]
        install_net_config();

        // CONFIG.INI may only lower sched_hz, never below SCHED_HZ_FLOOR.
        let sched_hz_default = azos_limits::SCHED_HZ as u32;
        let sched_hz_floor = azos_limits::SCHED_HZ_FLOOR as u32;
        let cfg_hz = azos_config::cfg_get_u32(b"sched_hz", sched_hz_default);
        let sched_hz_res = azos_config::resolve_sched_hz(
            cfg_hz, sched_hz_default, sched_hz_floor);
        azos_time::sched_hz_set(sched_hz_res.effective as u64);
        if sched_hz_res.clamped {
            azos_records::kwarn!("[CFG] sched_hz: CONFIG.INI requested {} Hz, clamped to {} Hz \
                       (compile-time default {} Hz, floor {} Hz)",
                sched_hz_res.requested, sched_hz_res.effective,
                sched_hz_default, sched_hz_floor);
        }
        kprintln!("[CFG] sched_hz={}", azos_time::sched_hz_get());

        #[cfg(feature = "use-robot")]
        azos_behavior::layer_set_enabled(1,
            azos_config::BEHAVIOR_L1_ENABLED.load(Ordering::Relaxed));
        #[cfg(feature = "use-robot")]
        azos_behavior::layer_set_enabled(2,
            azos_config::BEHAVIOR_L2_ENABLED.load(Ordering::Relaxed));
        #[cfg(feature = "use-robot")]
        azos_behavior::layer_set_enabled(3,
            azos_config::BEHAVIOR_L3_ENABLED.load(Ordering::Relaxed));

        #[cfg(feature = "use-robot")]
        let bport = azos_config::BEHAVIOR_SERVER_PORT.load(Ordering::Relaxed);
        #[cfg(feature = "use-robot")]
        if bport > 0 {
            let bip = azos_config::behavior_server_ip_bytes();
            kprintln!("[CFG] VLA server: {}.{}.{}.{}:{}",
                bip[0], bip[1], bip[2], bip[3], bport);
        }

        #[cfg(feature = "use-robot")]
        azos_robot::set_ticks_per_m(
            azos_config::CFG_TICKS_PER_M.load(Ordering::Relaxed));
        #[cfg(feature = "use-robot")]
        azos_robot::set_wheel_base_mm(
            azos_config::CFG_WHEEL_BASE_MM.load(Ordering::Relaxed));
        #[cfg(feature = "use-robot")]
        kprintln!("[CFG] encoder: tpm={} wb={}mm",
            azos_robot::ticks_per_m(), azos_robot::wheel_base_mm());

    }
    azos_fs::inode_leak_probe();
    kprintln!();
}

/// 0 means the decision was not stored. The id stays off the console.
#[cfg(feature = "use-robot")]
fn recorded(receipt: u64) -> &'static str {
    if receipt == 0 { "decision not stored" } else { "decision recorded" }
}
