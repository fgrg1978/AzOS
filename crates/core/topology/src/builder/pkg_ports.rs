// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Package server, package tool and ported tool rows.

use super::*;

/// The package installer's endpoint: `PKGD.ELF` serves the `Packages` object
/// on it (`READ`), `PKG.ELF` calls it (`WRITE`).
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

/// Where the installer stages: the one tree it may change.
pub(super) const PKG_STAGE_TREE: CapSpec = CapSpec {
    kind: CapKind::Node,
    perms: CapPerms::RW,
    target: MaybeStr::from_bytes(b"/fat/PKG"), transfer: false, actuator: false, ops: 0,
};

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
/// ([`FAT_RO`]): the signed topology it judges a package against is at the
/// volume's root, and the staging tree beneath it is its write authority. `fetch` dials over HTTPS
/// ([`PKG_FETCH_NET`]).
pub(super) const PKGD_CAPS: &[CapSpec] =
    &[PACKAGES_SERVE, PKG_STAGE_TREE, PKG_OTA_STATUS, ENTROPY_READ, FAT_RO, PKG_POWER_ASSERT, INSPECT_DEVICE_CAP, PKG_FETCH_NET];

/// A fetch is one HTTPS connection; a development build that may fetch over TFTP (Kconfig `PKG_FETCH_TFTP`) speaks UDP too.
pub(super) const PKG_FETCH_NET: CapSpec = net_grant(if azos_limits::PKG_FETCH_TFTP { b"connect+dgram" } else { b"connect" });

/// `PKG.ELF`'s authority: the right to ask `endpoint.packages`. It opens the
/// package file it is told to, beneath the read-only root directory
/// ([`ROOT_RO`]).
pub(super) const PKG_CAPS: &[CapSpec] = &[PACKAGES_CALL, ROOT_RO];
