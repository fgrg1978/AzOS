// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Package server, package tool and ported tool rows.

use super::*;

/// Frame budgets of `RG.ELF` and `FD.ELF`: the image itself (a `std` program of
/// 3.3 to 3.8 and 2.4 to 2.9 MB, about 900 and 700 frames), the stack and the hardened
/// allocator's blocks, which the kernel charges whole when they are mapped; a
/// search keeps its regex automata and a few read buffers per thread.
pub(super) const RG_MEM_PAGES: u32 = 2048;

pub(super) const FD_MEM_PAGES: u32 = 1536;

/// Frame budget of `KIBI.ELF`: the image (a `std` program of about 0.2 MB),
/// the stack, the hardened allocator's blocks and the rows of the file it
/// edits.
pub(super) const KIBI_MEM_PAGES: u32 = 512;

/// The package installer's endpoint: `PKGD.ELF` serves the `Packages` object
/// on it (`READ`), `PKG.ELF` calls it (`WRITE`).
pub(super) const RESOURCE_ENDPOINT_PACKAGES: &[u8] = b"endpoint.packages";

/// The caller half of `endpoint.packages`: the right to ask the installer.
pub(super) const PACKAGES_CALL: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_PACKAGES), transfer: false, ops: 0,
};

/// The server half: `READ` claims the endpoint for `PKGD.ELF`.
pub(super) const PACKAGES_SERVE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_PACKAGES), transfer: false, ops: 0,
};

/// Where the installer stages: the one tree it may change.
pub(super) const PKG_STAGE_TREE: CapSpec = CapSpec {
    kind: CapKind::Node,
    perms: CapPerms::RW,
    target: MaybeStr::from_bytes(b"/fat/PKG"), transfer: false, ops: 0,
};

/// The part of `PKGD.ELF`'s budget that is not its buffers: a `std` image of
/// about 1 MiB (250 pages, `RPCQUIC.ELF`'s size class), the stack and a TLS
/// handshake's heap (the allocator's headers and quarantine included).
///
/// Only the image share is measured (0.85 to 1.0 MiB, riscv64 to x86_64, so up
/// to 253 pages). The other ~260 pages are a ceiling for the stack and the
/// handshake's heap, not a measurement: it stays an estimate until a boot with
/// the installer's row reports its peak (`[AUTORUN]`/census `[MEM]` rows).
/// The boot loader's staging copy is not part of it, nor of the census peak:
/// those frames are charged to no Domain and go back before the program's
/// budget is installed.
pub(super) const PKGD_STD_PAGES: u64 = 512;

/// READ on the kernel-hosted `ota` endpoint: the installer reads which slot is
/// the inactive one (`Ota::status`) to stage a whole-system update into it. It
/// holds no WRITE, so the slot switch stays the kernel's and `OTA.ELF`'s. Like
/// every interface grant the kernel withholds it from an image whose seccomp
/// row does not list the interface (the row does).
pub(super) const PKG_OTA_STATUS: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(b"ota"), transfer: false, ops: 0,
};

/// WRITE on the kernel's `powerassert` endpoint: the installer keeps the
/// machine out of system suspend while it serves a request (a package and
/// its journal record, an update streamed to the boot slot). WRITE there is
/// only `hold` and `release`: not the `power` endpoint, whose WRITE is the
/// shutdown. The seccomp row lists the interface.
pub(super) const PKG_POWER_ASSERT: CapSpec =
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::WRITE, target: MaybeStr::from_bytes(b"powerassert"), transfer: false, ops: 0 };

/// `PKGD.ELF`'s authority: the right to serve `endpoint.packages`, the
/// staging tree, to read the boot slots, to draw entropy and to keep the
/// machine awake while it works. Its own directory is `/fat` read-only
/// ([`FAT_RO`]): the signed topology it judges a package against is at the
/// volume's root, and the staging tree beneath it is its write authority. The network it dials for `fetch` is its
/// seccomp profile's (the socket ops), as for the relay of the QUIC link.
pub(super) const PKGD_CAPS: &[CapSpec] =
    &[PACKAGES_SERVE, PKG_STAGE_TREE, PKG_OTA_STATUS, ENTROPY_READ, FAT_RO, PKG_POWER_ASSERT, INSPECT_DEVICE_CAP];

/// The part of `PKG.ELF`'s budget that is not the file: a small image, its
/// stack and page tables.
pub(super) const PKG_IMAGE_PAGES: u64 = 32;

/// `PKG.ELF`'s authority: the right to ask `endpoint.packages`. It opens the
/// package file it is told to, beneath the read-only root directory
/// ([`ROOT_RO`]).
pub(super) const PKG_CAPS: &[CapSpec] = &[PACKAGES_CALL, ROOT_RO];
