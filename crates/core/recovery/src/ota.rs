// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The console's `ota` command and the `ota-recv` task (Kconfig `BOOT_SLOTS`):
//! the A/B slots' status, verification, rollback and the image receive.

use super::*;

/// `ota`: slot status, CRC verify, rollback, TCP receive, and the key set.
pub(super) fn cmd_ota(args: &[&[u8]; MAX_ARGS], argc: usize) {
    if argc < 2 {
        azos_records::kconsoleln!("Usage: ota <recv|status|verify|rollback>");
        azos_records::kconsoleln!("  recv <port>  — receive firmware over TCP");
        azos_records::kconsoleln!("  status       — show OTA slot info");
        azos_records::kconsoleln!("  verify       — CRC-32 check firmware slots");
        azos_records::kconsoleln!("  rollback     — revert to last good slot");
        azos_records::kconsoleln!("  keys [apply <path>] — the update key set; apply a signed record file");
        azos_records::kconsoleln!("  bootmeta repair — rewrite a refused BOOTMETA (recovery slot only)");
        return;
    }

    if args[1] == b"status" {
        cmd_ota_status();
    } else if args[1] == b"verify" {
        cmd_ota_verify();
    } else if args[1] == b"rollback" {
        cmd_ota_rollback();
    } else if args[1] == b"bootmeta" && argc >= 3 && args[2] == b"repair" {
        cmd_ota_bootmeta_repair();
    } else if args[1] == b"keys" {
        #[cfg(feature = "key-rotation")]
        crate::keys::cmd_ota_keys(args, argc);
        #[cfg(not(feature = "key-rotation"))]
        azos_records::kconsoleln!("[OTA] 'ota keys' needs key rotation (KEY_ROTATION); this image was built without it");
    } else if args[1] == b"recv" {
        if argc < 3 {
            azos_records::kconsoleln!("Usage: ota recv <port>");
            return;
        }
        let port = parse_u16(args[2]);
        if port == 0 {
            azos_records::kconsoleln!("[OTA] Invalid port");
            return;
        }
        if !authority::check_power_row(authority_policy::CMD_OTA_RECV) {
            return;
        }
        cmd_ota_recv(port);
    } else {
        azos_records::kconsoleln!("[OTA] Unknown subcommand. Use: recv, status, verify, rollback");
    }
}

fn cmd_ota_status() {
    let meta = azos_ota::ota_read_boot_meta();
    let slot_char = azos_ota::ota_slot_char;
    azos_records::kconsoleln!("[OTA] Active slot:  {}", slot_char(meta.active_slot));
    azos_records::kconsoleln!("[OTA] Boot count:   {}/{}", meta.boot_count,
        azos_ota::CFG_OTA_MAX_BOOT_ATTEMPTS.load(core::sync::atomic::Ordering::Relaxed));
    azos_records::kconsoleln!("[OTA] Last good:    {}", slot_char(meta.last_good));
    azos_records::kconsoleln!("[OTA] Slot A: fw={} size={} crc={:#010x}",
        meta.fw_version_a, meta.image_size_a, meta.image_crc_a);
    azos_records::kconsoleln!("[OTA] Slot B: fw={} size={} crc={:#010x}",
        meta.fw_version_b, meta.image_size_b, meta.image_crc_b);
    azos_records::kconsoleln!("[OTA] Platform:     {}", match azos_ota::ota_current_platform() {
        azos_ota::OTA_PLATFORM_QEMU => "QEMU",
        azos_ota::OTA_PLATFORM_VF2  => "VisionFive 2",
        azos_ota::OTA_PLATFORM_K1   => "SpacemiT K1",
        _ => "unknown",
    });
}

fn cmd_ota_verify() {
    for (label, slot) in [
        ("A", azos_ota::SLOT_A),
        ("B", azos_ota::SLOT_B),
    ] {
        let (ver, size, crc) = azos_ota::ota_slot_info(slot);
        if size == 0 {
            azos_records::kconsoleln!("[OTA] Slot {} — empty (no firmware)", label);
            continue;
        }
        if azos_ota::ota_verify_slot(slot) {
            azos_records::kconsoleln!(
                "[OTA] Slot {} — OK  (fw={}, size={}, crc={:#010x})",
                label, ver, size, crc);
        } else {
            azos_records::kconsoleln!(
                "[OTA] Slot {} — CRC FAIL or missing file (expected size={}, crc={:#010x})",
                label, size, crc);
        }
    }
}

/// `ota bootmeta repair`: rewrite a refused BOOTMETA from the recovery image, recorded either way.
fn cmd_ota_bootmeta_repair() {
    if !authority::check_power_row(authority_policy::CMD_OTA_BOOTMETA_REPAIR) {
        return;
    }
    #[cfg(feature = "boot-slots")]
    match azos_ota::ota_repair_boot_meta() {
        Ok(m) => {
            let floors = [u64::from(m.min_fw_version), u64::from(m.min_sec_epoch), u64::from(m.min_key_seq)];
            azos_decision::record(azos_decision::Rule::BootMetaRepair, azos_decision::Verdict::Admit, 0, floors);
            azos_records::kconsoleln!("[OTA] BOOTMETA repaired: min_fw_version={} min_sec_epoch={} min_key_seq={}; reboot",
                m.min_fw_version, m.min_sec_epoch, m.min_key_seq);
        }
        Err(why) => {
            azos_decision::record(azos_decision::Rule::BootMetaRepair, azos_decision::Verdict::Refuse, why as u32, [0; 3]);
            azos_records::kconsoleln!("[OTA] BOOTMETA repair REFUSED: {:?}", why);
        }
    }
    #[cfg(not(feature = "boot-slots"))]
    azos_records::kconsoleln!("[OTA] 'ota bootmeta repair' needs the A/B slots (BOOT_SLOTS)");
}

fn cmd_ota_rollback() {
    if !authority::check_power_row(authority_policy::CMD_OTA_ROLLBACK) {
        return;
    }
    match families::ota_rollback() {
        families::Rollback::Already(slot) => {
            azos_records::kconsoleln!("[OTA] Already on last good slot ({})",
                azos_ota::ota_slot_char(slot));
        }
        families::Rollback::BadSlot(slot, bad) => {
            azos_records::kconsoleln!(
                "[OTA] REFUSED: slot {} failed secure-boot verification \
                 (bad_slots={:#04x}). Install a signed image instead.",
                azos_ota::ota_slot_char(slot), bad);
        }
        families::Rollback::BelowFloor(slot) => {
            azos_records::kconsoleln!(
                "[OTA] REFUSED: slot {} is below an anti-rollback floor and would be refused at boot.",
                azos_ota::ota_slot_char(slot));
        }
        families::Rollback::Done(old, new) => {
            azos_records::kconsoleln!("[OTA] Rolled back: {} → {} (reboot to apply)",
                azos_ota::ota_slot_char(old), azos_ota::ota_slot_char(new));
        }
    }
}

/// Unlink a staged file. A refusal (the delete gate, a read-only volume)
/// leaves it for the next transfer's `O_TRUNC` and is named on the console.
fn remove_staged(path: &[u8]) {
    if let Err(e) = azos_fs::vfs_unlink(path) {
        azos_records::kconsoleln!("[OTA] staged file not removed: {:?}", e);
    }
}

/// Copy `KERN_X.TMP` onto `KERN_X.BIN`. FAT32 has no atomic rename: a power
/// loss mid-copy leaves the TMP, a truncated BIN, and BOOTMETA still on the
/// other slot. A failed copy leaves the TMP. `O_TRUNC` has already freed the
/// BIN's clusters; closing that window needs a rename in `crates/fs`.
fn ota_promote_tmp_to_bin(tmp_path: &[u8], bin_path: &[u8]) -> bool {
    // Bounded by OTA_MAX_IMAGE_SIZE, so the copy ends.
    static mut PROMOTE_BUF: [u8; 4096] = [0u8; 4096];
    let buf = unsafe { &mut *(&raw mut PROMOTE_BUF) };

    let mut src_fdt = azos_fs::ScratchFds::new();
    let src_fd = azos_fs::vfs_open(&mut src_fdt, tmp_path, azos_fs::O_RDONLY);
    if src_fd < 0 {
        return false;
    }

    // `O_TRUNC` frees the existing BIN before any byte of the copy is written.
    let mut dst_fdt = azos_fs::ScratchFds::new();
    let dst_fd = azos_fs::vfs_open(&mut dst_fdt, bin_path,
        azos_fs::O_WRONLY | azos_fs::O_CREAT | azos_fs::O_TRUNC);
    if dst_fd < 0 {
        azos_fs::vfs_close(&mut src_fdt, src_fd);
        return false;
    }

    loop {
        let got = azos_fs::vfs_read(&mut src_fdt, src_fd,
                                          buf.as_mut_ptr(), buf.len());
        if got <= 0 { break; }
        let wrote = azos_fs::vfs_write(&mut dst_fdt, dst_fd,
                                            buf.as_ptr(), got as usize);
        if wrote != got {
            azos_fs::vfs_close(&mut src_fdt, src_fd);
            azos_fs::vfs_close(&mut dst_fdt, dst_fd);
            return false;
        }
    }
    azos_fs::vfs_close(&mut src_fdt, src_fd);
    azos_fs::vfs_close(&mut dst_fdt, dst_fd);

    // .BIN must be durable before the TMP is dropped.
    let _ = azos_fs::fat32_sync();

    remove_staged(tmp_path);

    true
}

/// Seconds of application silence that close a TCP peer the stack still
/// calls live (keepalive only reaps a dead one). Counted in `TIMER_FREQ`,
/// not a raw tick count (VF2 is 4 MHz, K1 24 MHz, aarch64 1 GHz).
const OTA_PAYLOAD_IDLE_TIMEOUT_S: u64 = 30;

fn cmd_ota_recv(port: u16) {
    let platform = azos_ota::ota_current_platform();

    let listen_fd = azos_net::socket_create(azos_abi::net::SocketKind::TCP4);
    if listen_fd < 0 {
        azos_records::kconsoleln!("[OTA] socket_create failed");
        return;
    }

    let addr = azos_net::SockAddr::v4([0; 4], port);

    if azos_net::socket_bind(listen_fd, &addr) < 0 ||
       azos_net::socket_listen_bound(listen_fd) < 0 {
        azos_records::kconsoleln!("[OTA] bind/listen failed");
        azos_net::socket_close(listen_fd);
        return;
    }

    // After bind+listen: a test that matches this line requires the socket to accept.
    azos_records::kconsoleln!("[OTA] Listening on port {}", port);

    static mut OTA_HDR_BUF: [u8; 24] = [0u8; 24];
    let hdr_buf = unsafe { &mut *(&raw mut OTA_HDR_BUF) };

    // Payload failures continue on this listener. Only the setup failures above return.
    'session: loop {
    let target_slot = azos_ota::ota_inactive_slot();
    let final_path  = azos_ota::ota_slot_path(target_slot);
    // Stage as .TMP; promote only after the payload checks out.
    let target_path = if target_slot == azos_ota::SLOT_A {
        azos_ota::OTA_SLOT_A_TMP_PATH
    } else {
        azos_ota::OTA_SLOT_B_TMP_PATH
    };
    azos_records::kconsoleln!("[OTA] Awaiting connection — target slot {}",
        if target_slot == azos_ota::SLOT_A { 'A' } else { 'B' });

    // Probes that close before a valid header are retried.
    let (client_fd, header) = 'accept_loop: loop {
        // Sleep between accept polls: a bare yield here starves every lower
        // priority on this hart. The transfer loop below stays tight.
        let cfd = loop {
            azos_net::net_poll();
            let r = azos_net::socket_accept(listen_fd);
            if r >= 0 { break r; }
            listen_poll_sleep();
        };
        azos_records::kconsoleln!("[OTA] Client connected — receiving header...");

        let mut hdr_got = 0usize;
        hdr_buf.fill(0);
        let header_ok = 'recv_hdr: loop {
            azos_net::net_poll();
            let n = azos_net::socket_recv(cfd, &mut hdr_buf[hdr_got..
                azos_ota::OTA_HEADER_SIZE]);
            if n > 0 {
                hdr_got += n as usize;
                if hdr_got >= azos_ota::OTA_HEADER_SIZE { break 'recv_hdr true; }
            } else if n < 0 {
                azos_records::kconsoleln!("[OTA] Connection lost during header — retry");
                azos_net::socket_close(cfd);
                break 'recv_hdr false;
            }
            // A stall before the header must not pin the hart.
            listen_poll_sleep();
        };
        if !header_ok { continue 'accept_loop; }

        let hdr = match azos_ota::ota_parse_header(hdr_buf) {
            Some(h) => h,
            None => {
                azos_records::kconsoleln!("[OTA] Invalid header (bad magic or version)");
                azos_net::socket_close(cfd);
                continue 'accept_loop;
            }
        };

        if !azos_ota::ota_validate_header(&hdr, platform,
                                              azos_ota::OTA_MAX_IMAGE_SIZE) {
            azos_records::kconsoleln!("[OTA] Header validation failed (platform={}, size={})",
                hdr.platform_id, hdr.image_size);
            azos_net::socket_close(cfd);
            continue 'accept_loop;
        }

        // A trial in progress, or a boot not yet confirmed, is not replaced under its confirmation.
        if let Err(why) = azos_ota::ota_recv_guard() {
            azos_records::kconsoleln!("[OTA] REFUSED: {:?} — nothing written", why);
            azos_net::socket_close(cfd);
            continue 'accept_loop;
        }

        // A required signature arrives with the image. Overwriting the inactive
        // slot's live sidecar before the push finishes would mismatch the rollback target.
        if azos_ota::ota_stream_refused_pure(&hdr, azos_ota::secure_boot_enforced_at_compile_time()
            || azos_limits::OTA_SIG_MANDATORY)
        {
            azos_records::kconsoleln!(
                "[OTA] REFUSED: this build requires the image's signature and the stream carries none \
                 (tools/dev/ota_send.py --sig <KERN_x.SIG>) — nothing written");
            azos_net::socket_close(cfd);
            continue 'accept_loop;
        }

        // Advisory only. `hdr.fw_version` is the unsigned wire header, not the
        // version inside the signature. `min_fw_version` is BOOTMETA on a
        // removable card, or 0 from the unauthenticated fallback. This rejects
        // a stale honest push before the transfer; the signature check is the gate.
        let current_meta = azos_ota::ota_read_boot_meta();
        if !azos_ota::ota_check_rollback_pure(hdr.fw_version, current_meta.min_fw_version) {
            azos_records::kconsoleln!(
                "[OTA] Anti-rollback (advisory): incoming fw={} < floor={} — rejected",
                hdr.fw_version, current_meta.min_fw_version);
            azos_net::socket_close(cfd);
            continue 'accept_loop;
        }

        break 'accept_loop (cfd, hdr);
    };

    // Leave listen_fd open: some stacks tear down accepted sockets when the listener closes.
    azos_records::kconsoleln!("[OTA] Header OK — fw={} size={} crc={:#010x}",
        header.fw_version, header.image_size, header.image_crc32);

    let mut fd_table = azos_fs::ScratchFds::new();
    let file_fd = azos_fs::vfs_open(&mut fd_table, target_path,
        azos_fs::O_WRONLY | azos_fs::O_CREAT | azos_fs::O_TRUNC);
    if file_fd < 0 {
        azos_records::kconsoleln!("[OTA] Cannot create target file");
        azos_net::socket_close(client_fd);
        continue 'session;
    }

    // Raw image bytes, no header on disk: U-Boot boots the .BIN directly.
    static mut OTA_CHUNK: [u8; 4096] = [0u8; 4096];
    let chunk = unsafe { &mut *(&raw mut OTA_CHUNK) };
    let mut crc_state = azos_ota::Crc32State::new();
    // The image, then (header flag SIGNED) its signature file.
    let mut remaining = azos_ota::ota_stream_len(&header, azos_ota::OTA_SIDECAR_LEN);
    let mut image_left = header.image_size as usize;
    let mut total_written = 0usize;
    let mut sidecar = [0u8; azos_ota::OTA_SIDECAR_LEN];
    let mut sidecar_got = 0usize;

    azos_records::kconsoleln!("[OTA] Receiving {} bytes...", header.image_size);

    let mut idle_iters: u32 = 0;
    // Reset on every byte. `TIMER_FREQ`, not a raw tick count.
    let mut idle_deadline = azos_time::now()
        + azos_time::TIMER_FREQ * OTA_PAYLOAD_IDLE_TIMEOUT_S;
    while remaining > 0 {
        azos_net::net_poll();
        let max_recv = remaining.min(chunk.len());
        let n = azos_net::socket_recv(client_fd, &mut chunk[..max_recv]);
        if n > 0 {
            // Clamp to `max_recv`. An over-report underflows `remaining`, and
            // `overflow-checks` with `panic = "abort"` resets the board. The
            // CRC then rejects the transfer.
            let got = (n as usize).min(max_recv);
            let (to_file, to_sidecar) = azos_ota::ota_split_stream(image_left, got);
            sidecar[sidecar_got..sidecar_got + to_sidecar].copy_from_slice(&chunk[to_file..got]);
            sidecar_got += to_sidecar;
            image_left -= to_file;
            crc_state.update(&chunk[..to_file]);
            if azos_fs::vfs_write(&mut fd_table, file_fd, chunk.as_ptr(), to_file) != to_file as i32 {
                azos_records::kconsoleln!("[OTA] Write to .TMP failed ({}/{} bytes received) — deleting partial .TMP",
                    total_written, header.image_size);
                azos_fs::vfs_close(&mut fd_table, file_fd);
                azos_net::socket_close(client_fd);
                let _ = azos_fs::vfs_unlink(target_path);
                continue 'session;
            }
            remaining -= got;
            total_written += to_file;
            idle_iters = 0;
            idle_deadline = azos_time::now()
                + azos_time::TIMER_FREQ * OTA_PAYLOAD_IDLE_TIMEOUT_S;
            // Don't yield while data is waiting: a yield lets the peer's window fill.
            continue;
        } else if n < 0 {
            azos_records::kconsoleln!("[OTA] Connection lost ({}/{} bytes received)",
                total_written, header.image_size);
            break;
        }
        // Idle branch only: a peer that is sending never reaches this.
        if azos_time::now() >= idle_deadline {
            azos_records::kconsoleln!(
                "[OTA] Payload idle for {}s ({}/{} bytes received) — closing",
                OTA_PAYLOAD_IDLE_TIMEOUT_S, total_written, header.image_size);
            break;
        }
        // A few polls before yielding, so a packet that just missed this recv is not a quantum late.
        idle_iters = idle_iters.saturating_add(1);
        if idle_iters >= 8 {
            idle_iters = 0;
            azos_sched::task_yield();
        }
    }

    azos_fs::vfs_close(&mut fd_table, file_fd);
    azos_net::socket_close(client_fd);

    if remaining > 0 {
        azos_records::kconsoleln!("[OTA] INCOMPLETE — deleting partial .TMP");
        remove_staged(target_path);
        continue 'session;
    }

    // CRC before promotion: a mismatch must not replace the live slot.
    let computed_crc = crc_state.finalize();
    if computed_crc != header.image_crc32 {
        azos_records::kconsoleln!("[OTA] CRC MISMATCH: computed={:#010x} expected={:#010x}",
            computed_crc, header.image_crc32);
        azos_records::kconsoleln!("[OTA] Deleting corrupt .TMP");
        remove_staged(target_path);
        continue 'session;
    }

    // Authenticate before promotion and before `active_slot` moves. CRC is
    // the sender's, not a signature. Promotion overwrites the inactive slot,
    // normally `last_good`; a refused image must leave `KERN_*.BIN` untouched,
    // and a slot the boot gate will reject (`wfi` forever) must not become
    // active. Install uses `secure_boot_enforced_at_compile_time()`, not the
    // runtime-relaxable check, so it agrees with boot. `OTA_SIG_MANDATORY`
    // may be stricter, never looser.
    // Flush first: the write went through `vfs_*` on `/fat`, the verifier
    // reads `/KERN_X.TMP` via `fat32_open`. The bytes checked are the bytes on disk.
    let _ = azos_fs::fat32_sync();

    // The signature covers `{fw_version, payload_size, sha256(image)}`.
    // `auth_fw_version` is the anti-rollback input (0 when not Verified);
    // `header.fw_version` is display only.
    let signed_stream = header.flags & azos_ota::OTA_FLAG_SIGNED != 0;
    let (trust, trust_reason, auth_fw_version) = if signed_stream {
        azos_ota::secure_boot_verify_staged_with_sidecar(target_slot, &sidecar[..sidecar_got])
    } else {
        azos_ota::secure_boot_verify_staged_detailed(target_slot)
    };
    let enforced = azos_ota::secure_boot_enforced_at_compile_time();
    // `OTA_SIG_MANDATORY` refuses an unsigned image even where the boot gate would run it.
    let required = enforced || azos_limits::OTA_SIG_MANDATORY;

    if trust != azos_ota::BootTrust::Verified {
        // `Failed`: a `.SIG` is present and wrong. Refuse on every build.
        // An all-zero dev pubkey short-circuits to `Unverified`/`NoTrustedKey`
        // and never reads a `.SIG`.
        if azos_ota::ota_install_refused_pure(false, trust == azos_ota::BootTrust::Failed, required) {
            azos_records::kconsoleln!(
                "[OTA] REFUSED: staged image for slot {} is {} ({}) — \
                 {}; live slot left untouched, deleting .TMP",
                if target_slot == azos_ota::SLOT_A { 'A' } else { 'B' },
                trust.as_str(), trust_reason.as_str(),
                if enforced {
                    "secure-boot-enforced is compiled in, refusing to install"
                } else if required {
                    "Kconfig OTA_SIG_MANDATORY refuses an image without a valid signature"
                } else {
                    "a present-but-invalid or unverifiable signature is never installed"
                });
            // Slot letter, not the path: `{:?}` on `&[u8]` is a list of byte values.
            azos_records::kconsoleln!(
                "[OTA] REFUSED: sign the image with tools/sign/sign_ota.py --fw-version <N> \
                 and push it with tools/dev/ota_send.py --sig <KERN_{}.SIG>",
                if target_slot == azos_ota::SLOT_A { 'A' } else { 'B' });
            remove_staged(target_path);
            continue 'session;
        }

        // Dev path: install, and say so. "CRC OK" is not authentication.
        azos_records::kconsoleln!(
            "[OTA] ##### WARNING: INSTALLING AN UNAUTHENTICATED IMAGE #####");
        azos_records::kconsoleln!(
            "[OTA] ##### trust={} reason={}",
            trust.as_str(), trust_reason.as_str());
        azos_records::kconsoleln!(
            "[OTA] ##### This image's origin is UNPROVEN — CRC-32 is computed \
             by the sender and authenticates nothing. Anyone who can reach \
             this TCP port can install code that runs as this robot's kernel.");
        azos_records::kconsoleln!(
            "[OTA] ##### Do NOT ship a build in this state: install a prod key \
             (tools/sign/gen_prod_key.py) and build --features secure-boot-enforced.");
    } else {
        // Authoritative floor: `auth_fw_version` from the signature, not the
        // unsigned wire header. A signed old image cannot pass by claiming a higher one.
        let current_meta = azos_ota::ota_read_boot_meta();
        if !azos_ota::ota_check_rollback_pure(auth_fw_version, current_meta.min_fw_version) {
            azos_records::kconsoleln!(
                "[OTA] REFUSED: staged image for slot {} carries a VALID signature for \
                 fw={}, below the anti-rollback floor of {} — live slot left untouched, \
                 deleting .TMP",
                if target_slot == azos_ota::SLOT_A { 'A' } else { 'B' },
                auth_fw_version, current_meta.min_fw_version);
            remove_staged(target_path);
            continue 'session;
        }
        azos_records::kconsoleln!(
            "[OTA] Signature VERIFIED for staged slot {} image (fw={})",
            if target_slot == azos_ota::SLOT_A { 'A' } else { 'B' }, auth_fw_version);
    }

    // On copy failure the TMP stays. `O_TRUNC` can still empty `.BIN` mid-copy;
    // closing that needs a FAT32 rename.
    if let Err(why) = azos_ota::ota_recv_guard() {
        azos_records::kconsoleln!("[OTA] REFUSED: {:?} — live slot left untouched, deleting .TMP", why);
        let _ = azos_fs::vfs_unlink(target_path);
        continue 'session;
    }
    let promote_ok = ota_promote_tmp_to_bin(target_path, final_path);
    if !promote_ok {
        azos_records::kconsoleln!(
            "[OTA] Promote {:?} → final failed — leaving .TMP in place for a retry \
             (was: deleted here too, destroying the only verified copy — U11-3)",
            target_path);
        continue 'session;
    }

    // The live sidecar is replaced only with the image it describes. A cut
    // between promotion and this write mismatches the slot until the push is repeated.
    if signed_stream && trust == azos_ota::BootTrust::Verified {
        if let Err(step) = azos_ota::ota_write_sidecar(target_slot, &sidecar[..sidecar_got]) {
            azos_records::kconsoleln!(
                "[OTA] REFUSED: the signature file of slot {} was not written ({}) — the slot stays \
                 mismatched until the push is repeated; the record is not moved",
                if target_slot == azos_ota::SLOT_A { 'A' } else { 'B' }, step);
            continue 'session;
        }
    }

    azos_records::kconsoleln!("[OTA] CRC OK — {} bytes written to slot {}",
        total_written, if target_slot == azos_ota::SLOT_A { 'A' } else { 'B' });

    // `active_slot` moves only after verify, or an explicit unenforced install.
    // Withdraw the slot's previous set first: a cut leaves a slot nobody boots,
    // and the record zeroes its epoch so boot does not take the old set for this kernel.
    if azos_ota::ota_unstage_slot(target_slot).is_err() {
        azos_records::kconsoleln!("[OTA] WARNING: the previous system set of slot {} could not be withdrawn; \
            its epoch is cleared and the boot ignores it",
            if target_slot == azos_ota::SLOT_A { 'A' } else { 'B' });
    }
    // Only a `Verified` install records `auth_fw_version`. An unverified
    // install must not pin the anti-rollback floor from the sender's `fw_version`.
    if let Err(why) = azos_ota::ota_commit_kernel_install(
        target_slot, header.fw_version,
        (trust == azos_ota::BootTrust::Verified).then_some(auth_fw_version),
        header.image_size, header.image_crc32)
    {
        azos_records::kconsoleln!("[OTA] REFUSED: {:?} — BOOTMETA left as it was", why);
        continue 'session;
    }

    azos_records::kconsoleln!("[OTA] Active slot → {} (fw={}). Reboot to apply.",
        if target_slot == azos_ota::SLOT_A { 'A' } else { 'B' },
        header.fw_version);

    // Stay up for another push (the other slot, or a retry) before the reboot.
    } // 'session: loop
}

/// Kernel task entry for CONFIG.INI `ota_auto_recv_port`.
/// `port_arg` is that port; spawned when the key is non-zero.
pub fn ota_recv_task_entry(port_arg: usize) {
    azos_records::kconsoleln!("[OTA] Auto-recv task running on port {}", port_arg);
    cmd_ota_recv(port_arg as u16);
}
