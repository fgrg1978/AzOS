// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The identity an installed machine makes for itself at its first boot: the board seed, the device id, "no user yet" and a topology floor of 0.
//! The installer copies none from its medium and leaves a mark ([`LinkKeyFault::Waiting`]). A board provisioned by the host
//! tool has no mark, and a record that was taken away is not one either: nothing is made for those.

use azos_crypto::board_seed::{self, Use, SEED_LEN};
use azos_crypto::ct::secure_zero;
use azos_crypto::keystore as ks;
use azos_crypto::secure_channel::{is_link_key_made_here, link_key_made_here, link_key_record_decode, LinkKeyFault, LINK_KEY_RECORD_BYTES};
use azos_drv_api::block::Durability;
use azos_sync::SpinLock;
use azos_topology::adopted::Adopted;
use azos_topology::device_record::{topo_floor_encode, DeviceRecord, DEVICE_ID_LEN, DEVICE_RECORD_LEN, TOPO_FLOOR_LEN};
use azos_topology::first_user;

use super::record_pair::{blank_damaged, read_pair, rewrite_pair, Paired};
use super::{config_auth, topology, trusted_screen};
use crate::{kprintln, reserved_tail};

fn seed_record() -> Option<[u8; LINK_KEY_RECORD_BYTES]> {
    let mut rec = [0u8; LINK_KEY_RECORD_BYTES];
    reserved_tail::read(reserved_tail::LINK_KEY, &mut rec).is_ok().then_some(rec)
}

/// The medium's signed files, noted before anything has loaded one: what holds them in memory is lent out later.
static MEDIUM: SpinLock<Option<Adopted>> = SpinLock::new(None);

/// The files this machine took over from its medium, if it made its own identity.
pub(super) fn adopted() -> Option<Adopted> {
    let mut rec = seed_record()?;
    let seed = is_link_key_made_here(&rec).then(|| link_key_record_decode(&rec).ok()).flatten();
    secure_zero(&mut rec);
    let mut seed = seed?;
    let key = seal_key(&seed, ks::ADOPTED_SEAL);
    secure_zero(&mut seed);
    let mut key = key?;
    let sector = read_pair(Paired::Device).ok()?;
    let device = DeviceRecord::decode(&sector.sector)?;
    let held = Adopted::open(&sector.sector, &device.device_id, &key);
    secure_zero(&mut key);
    held
}

fn seal_key(seed: &[u8; SEED_LEN], info: &[u8]) -> Option<[u8; SEED_LEN]> {
    let mut root = board_seed::derive(seed, Use::Keystore)?;
    let key = ks::first_user_key(&root, info);
    secure_zero(&mut root);
    key
}

/// Make the identity if this disk still waits for one. Called again later in the boot, when more entropy came in.
pub(super) fn make() {
    if !seed_record().is_some_and(|r| link_key_record_decode(&r) == Err(LinkKeyFault::Waiting)) {
        return;
    }
    let medium = *MEDIUM.lock().get_or_insert_with(|| {
        config_auth::with_medium_config(|ini| topology::with_medium_caps(|caps| Adopted::of(ini, caps)))
    });
    let mut seed = [0u8; SEED_LEN];
    let mut id = [0u8; DEVICE_ID_LEN];
    // Keys from an unseeded pool could be guessed.
    if !(azos_crypto::entropy::seeded() && azos_crypto::entropy::fill(&mut seed) && azos_crypto::entropy::fill(&mut id)) {
        azos_records::kwarn!("[IDENTITY] this machine has none yet: there is not enough entropy to make it");
        return;
    }
    let made = write(&seed, id, &medium);
    secure_zero(&mut seed);
    if made {
        config_auth::forget_device_record();
        kprintln!("[IDENTITY] first boot of this disk: the machine made its own keys and device id");
    } else {
        azos_records::kerr!("[IDENTITY] the disk did not take this machine's identity: the next boot tries again");
    }
}

/// The seed goes last: until it is there the mark is, and a boot that was cut starts again from nothing.
fn write(seed: &[u8; SEED_LEN], device_id: [u8; DEVICE_ID_LEN], medium: &Adopted) -> bool {
    let (Some(mut seal), Some(mut taken)) = (seal_key(seed, ks::FIRST_USER_SEAL), seal_key(seed, ks::ADOPTED_SEAL)) else { return false };
    let nobody = first_user::nobody(&seal);
    secure_zero(&mut seal);
    blank_damaged(Paired::Device);
    let kept = rewrite_pair(Paired::Device, true, |s| {
        s[..DEVICE_RECORD_LEN].copy_from_slice(&DeviceRecord { device_id, floor: 0 }.encode());
        s[first_user::AT..][..first_user::LEN].copy_from_slice(&nobody);
        medium.seal(s, &device_id, &taken);
    });
    secure_zero(&mut taken);
    if kept == Durability::Failed {
        return false;
    }
    // A machine that has seen no signed topology holds a floor of 0. With no record it would be unreadable, and a strict profile refuses every set then.
    blank_damaged(Paired::TopologyFloor);
    let floor = rewrite_pair(Paired::TopologyFloor, true, |s| s[..TOPO_FLOOR_LEN].copy_from_slice(&topo_floor_encode(0)));
    if floor == Durability::Failed {
        return false;
    }
    let mut rec = link_key_made_here(seed);
    let done = reserved_tail::write_made_seed(&rec).is_ok()
        && Durability::of(true, azos_drv_block::blkdev::flush()) != Durability::Failed;
    secure_zero(&mut rec);
    done
}

static SHOWN: SpinLock<Option<trusted_screen::Shown>> = SpinLock::new(None);

/// The first user is made: the code is worth nothing now.
pub(super) fn user_made() {
    let shown = SHOWN.lock().take();
    if let Some(shown) = shown {
        trusted_screen::clear(shown);
    }
}

/// Whoever installed the machine has no label to read its code from. While nobody is its user, the code is on the trusted
/// screen, so the boot asks once it has brought one up. A board provisioned by the host tool never shows it.
pub(super) fn show_code() {
    let own = seed_record().is_some_and(|mut r| {
        let own = is_link_key_made_here(&r);
        secure_zero(&mut r);
        own
    });
    if !own || !azos_limits::CONSOLE_FIRST_USER || azos_topology::get().is_none_or(|t| !t.logins().is_empty()) {
        return;
    }
    let Some(code) = azos_syscall::first_user::code_while_nobody() else { return };
    let text = ks::first_user_code_text(code);
    let line = TrustedLine::of(&text);
    let shown = trusted_screen::show(
        &[b"This machine has no user yet", b"Its code, to make the first one:", &text, b"Log in with it now"],
        line.bytes(),
    );
    if shown.is_some() {
        *SHOWN.lock() = shown;
        kprintln!("[IDENTITY] the code for the first user is on the trusted screen");
    } else {
        azos_records::kerr!("[IDENTITY] no trusted screen to show the first user's code on: nobody can be made here");
    }
}

const BEFORE: &[u8] = b"\n[TRUSTED] This machine has no user yet. Its code, to make the first one: ";

/// The code as it goes to the serial line.
struct TrustedLine([u8; BEFORE.len() + 15]);

impl TrustedLine {
    fn of(code: &[u8; 14]) -> Self {
        let mut b = [b'\n'; BEFORE.len() + 15];
        b[..BEFORE.len()].copy_from_slice(BEFORE);
        b[BEFORE.len()..][..14].copy_from_slice(code);
        Self(b)
    }

    fn bytes(&self) -> &[u8] {
        &self.0
    }
}
