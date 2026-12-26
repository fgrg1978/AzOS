// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Package server, package tool and ported tool rows.

use super::*;

/// The package installer's endpoint: `PKGD.ELF` serves the `Packages` object
/// on it (`READ`), `AZPKG.ELF` calls it (`WRITE`).
pub(super) const RESOURCE_ENDPOINT_PACKAGES: &[u8] = b"endpoint.packages";

/// The caller half of `endpoint.packages`: the right to ask the installer.
pub(super) const PACKAGES_CALL: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_PACKAGES), transfer: false, actuator: false, ops: 0,
};

/// The server half: `READ` claims the endpoint for `PKGD.ELF`.
pub(super) const PACKAGES_SERVE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_PACKAGES), transfer: false, actuator: false, ops: 0,
};

/// Where the package volume is mounted (`azos_pkg::apply::STAGE_MOUNT`).
pub const PKG_MOUNT: &[u8] = b"/pkg";

/// The built-in `[volume.pkg]` row (Kconfig `PKG_VOLUME`): what the installer installs on, and the kernel applies from.
pub(super) const PKG_VOLUME: VolumeSpec<'static> = VolumeSpec {
    name: MaybeStr::from_bytes(b"pkg"),
    partition: match crate::guid_from_text(azos_limits::PKG_VOLUME_PARTITION.as_bytes()) {
        Some(guid) => guid,
        None => panic!("PKG_VOLUME_PARTITION is not a GPT GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)"),
    },
    mount: MaybeStr::from_bytes(PKG_MOUNT),
    read_only: false,
    aead: false,
    verity_root: None,
    format: VolumeFormat::Azvol,
};
const _: () = assert!(
    azos_limits::PKG_VOLUME as usize + EXT4D_ROW as usize <= crate::MAX_VOLUMES,
    "TOPOLOGY_MAX_VOLUMES holds fewer rows than the built-in volumes (PKG_VOLUME, FS_EXT4_RING3)"
);

/// The package volume, the installer's alone to change. It lists the staged names, asks the free space and removes there.
const PKG_VOLUME_TREE: CapSpec = CapSpec::folder(PKG_MOUNT, DirRights::WORK);

/// The slot directories of a whole-system update, on the boot volume. It removes there too: a package unstaged, one whose install
/// failed, a staged file that cannot be read.
pub(super) const PKG_STAGE_TREE: CapSpec = CapSpec::folder(b"/fat/PKG", KEEP.union(DirRights::DELETE));

/// READ on the kernel-hosted `ota` endpoint: the installer reads which slot is
/// the inactive one (`Ota::status`) to stage a whole-system update into it. It
/// holds no WRITE, so the slot switch stays the kernel's and `OTA.ELF`'s. Like
/// every interface grant the kernel withholds it from an image whose seccomp
/// row does not list the interface (the row does).
pub(super) const PKG_OTA_STATUS: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(b"ota"), transfer: false, actuator: false, ops: 0,
};

/// WRITE on the kernel's `powerassert` endpoint: the installer keeps the
/// machine out of system suspend while it serves a request (a package and
/// its journal record, an update streamed to the boot slot). WRITE there is
/// only `hold` and `release`: not the `power` endpoint, whose WRITE is the
/// shutdown. The seccomp row lists the interface.
pub(super) const PKG_POWER_ASSERT: CapSpec =
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::WRITE, target: MaybeStr::from_bytes(b"powerassert"), transfer: false, actuator: false, ops: 0 };

/// `PKGD.ELF`'s authority: the right to serve `endpoint.packages`, the
/// staging tree, to read the boot slots, to draw entropy and to keep the
/// machine awake while it works. Its own directory is `/fat` read-only
/// ([`FAT_LISTED`]): the signed topology it judges a package against is at the
/// volume's root, and the staging tree beneath it is its write authority there. With Kconfig
/// `PKG_VOLUME` it also writes the package volume. `fetch` dials over HTTPS
/// ([`PKG_FETCH_NET`]).
pub(super) const PKGD_CAPS: &[CapSpec] =
    if azos_limits::PKG_VOLUME { PKGD_CAPS_ON_VOLUME } else { PKGD_CAPS_ON_VOLUME.split_at(PKGD_CAPS_ON_VOLUME.len() - 1).0 };

/// The package volume's tree last.
const PKGD_CAPS_ON_VOLUME: &[CapSpec] = &[
    PACKAGES_SERVE, PKG_STAGE_TREE, PKG_OTA_STATUS, ENTROPY_READ, FAT_LISTED, PKG_POWER_ASSERT, INSPECT_DEVICE_CAP, PKG_FETCH_NET,
    PKG_VOLUME_TREE,
];

/// A fetch is one HTTPS connection; a development build that may fetch over TFTP (Kconfig `PKG_FETCH_TFTP`) speaks UDP too.
pub(super) const PKG_FETCH_NET: CapSpec = net_grant(if azos_limits::PKG_FETCH_TFTP { b"connect+dgram" } else { b"connect" });

/// `AZPKG.ELF`'s authority: the right to ask `endpoint.packages`. The shell lends it the package file a person names, wherever
/// that is; started without one (over SSH) it opens a file beneath `/fat`.
pub(super) const PKG_CAPS: &[CapSpec] = &[PACKAGES_CALL, FAT_RO];
