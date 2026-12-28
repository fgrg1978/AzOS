// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The disk an application was loaded from: asked of a made-up firmware, written in the device tree, read back as the kernel does.

use crate::handoff::chosen;
use crate::TREE;
use azos_arch_api::BootPartition;
use azos_fdt_write::Fdt;
use azos_uefi::disk::{for_tree, BootPath};
use azos_uefi::fdt::{with_handoff, HANDOFF_ROOM};
use azos_uefi::tables::{BootServices, Handle, PciRootBridge, Status, INVALID_PARAMETER, NOT_FOUND, SUCCESS};
use std::cell::RefCell;

/// UEFI 2.10: 9.1 (loaded image), 10.2 (device path), 13.9 (block I/O), and PCI root bridge I/O, 14.2.
const LOADED_IMAGE: [u8; 16] = 0x5b1b31a1_9562_11d2_8e3f_00a0c969723b_u128.to_be_bytes();
const DEVICE_PATH: [u8; 16] = 0x09576e91_6d3f_11d2_8e39_00a0c969723b_u128.to_be_bytes();
const BLOCK_IO: [u8; 16] = 0x964e5b21_6459_11d2_8e39_00a0c969723b_u128.to_be_bytes();
const ROOT_BRIDGE: [u8; 16] = 0x2f707ebb_4a1a_11d4_9a38_0090273fc14d_u128.to_be_bytes();

const IMAGE: usize = 0x10;
const DEVICE: usize = 0x20;

#[derive(Default)]
struct Fake {
    /// `EFI_LOADED_IMAGE_PROTOCOL`: its device is the word at 24.
    loaded: [usize; 4],
    path: Option<Vec<u8>>,
    blocks: Option<Box<u64>>,
    bridges: Vec<Box<PciRootBridge>>,
}

thread_local!(static FAKE: RefCell<Fake> = RefCell::default());

/// A GUID in memory: its first three fields are little endian.
fn is(guid: *const u8, text: [u8; 16]) -> bool {
    let [a, b, c, d, e, f, g, h, rest @ ..] = text;
    // SAFETY: the application passes 16 bytes.
    let asked = unsafe { guid.cast::<[u8; 16]>().read() };
    asked[..8] == [d, c, b, a, f, e, h, g] && asked[8..] == rest
}

unsafe extern "efiapi" fn handle_protocol(handle: Handle, guid: *const u8, out: *mut Handle) -> Status {
    FAKE.with_borrow(|f| {
        let bridge = (handle as usize).checked_sub(1).and_then(|i| f.bridges.get(i));
        let found: Option<Handle> = match handle as usize {
            IMAGE if is(guid, LOADED_IMAGE) => Some((&raw const f.loaded).cast_mut().cast()),
            DEVICE if is(guid, DEVICE_PATH) => f.path.as_ref().map(|p| p.as_ptr().cast_mut().cast()),
            DEVICE if is(guid, BLOCK_IO) => f.blocks.as_ref().map(|b| (&raw const **b).cast_mut().cast()),
            _ if is(guid, ROOT_BRIDGE) => bridge.map(|b| (&raw const **b).cast_mut().cast()),
            _ => None,
        };
        let Some(found) = found else { return INVALID_PARAMETER };
        // SAFETY: the application's out-pointer.
        unsafe { out.write(found) };
        SUCCESS
    })
}

unsafe extern "efiapi" fn locate_handle(_: u32, guid: *const u8, _: Handle, size: *mut usize, out: *mut Handle) -> Status {
    let n = if is(guid, ROOT_BRIDGE) { FAKE.with_borrow(|f| f.bridges.len()) } else { 0 };
    if n == 0 {
        return NOT_FOUND;
    }
    for i in 0..n {
        // SAFETY: the application gives room for more bridges than a test has.
        unsafe { out.add(i).write((i + 1) as Handle) };
    }
    // SAFETY: as above.
    unsafe { size.write(n * size_of::<Handle>()) };
    SUCCESS
}

unsafe extern "efiapi" fn configuration(_: *const PciRootBridge, out: *mut *const u8) -> Status {
    // SAFETY: the application's out-pointer.
    unsafe { out.write(std::ptr::null()) };
    SUCCESS
}

unsafe extern "efiapi" fn no_configuration(_: *const PciRootBridge, _: *mut *const u8) -> Status {
    INVALID_PARAMETER
}

unsafe extern "efiapi" fn allocate_pages(_: u32, _: u32, _: usize, _: *mut u64) -> Status {
    INVALID_PARAMETER
}
unsafe extern "efiapi" fn get_memory_map(_: *mut usize, _: *mut u8, _: *mut usize, _: *mut usize, _: *mut u32) -> Status {
    INVALID_PARAMETER
}
unsafe extern "efiapi" fn exit_boot_services(_: Handle, _: usize) -> Status {
    INVALID_PARAMETER
}
unsafe extern "efiapi" fn locate_protocol(_: *const u8, _: Handle, _: *mut Handle) -> Status {
    NOT_FOUND
}

/// The two answers of a firmware whose image came from device `device`, with these protocols on it. `bridges`: whether each PCI root bridge says what it has.
fn asked(device: usize, path: Option<Vec<u8>>, blocks: bool, bridges: &[bool]) -> (Option<BootPath>, Option<BootPath>) {
    let bridge = |&says: &bool| {
        let configuration: unsafe extern "efiapi" fn(*const PciRootBridge, *mut *const u8) -> Status =
            if says { configuration } else { no_configuration };
        Box::new(PciRootBridge { before_configuration: [0; 17], configuration, segment: 0 })
    };
    FAKE.set(Fake { loaded: [0, 0, 0, device], path, blocks: blocks.then(Box::default), bridges: bridges.iter().map(bridge).collect() });
    let mut services = std::mem::MaybeUninit::<BootServices>::zeroed();
    let p = services.as_mut_ptr();
    // SAFETY: every field that zero bytes do not make valid is a function pointer, and all six are written.
    let services = unsafe {
        (&raw mut (*p).allocate_pages).write(allocate_pages);
        (&raw mut (*p).get_memory_map).write(get_memory_map);
        (&raw mut (*p).handle_protocol).write(handle_protocol);
        (&raw mut (*p).locate_handle).write(locate_handle);
        (&raw mut (*p).exit_boot_services).write(exit_boot_services);
        (&raw mut (*p).locate_protocol).write(locate_protocol);
        services.assume_init_ref()
    };
    (services.boot_disk(IMAGE as Handle), for_tree(services, IMAGE as Handle))
}

const GUID: [u8; 16] = [7; 16];

/// The path of partition [`GUID`] of the disk at function 1 of device 3 under the first root bridge.
fn partition() -> Vec<u8> {
    let mut p = vec![2, 1, 12, 0, 0xD0, 0x41, 0x03, 0x0A, 0, 0, 0, 0, 1, 1, 6, 0, 1, 3, 4, 1, 42, 0];
    p.extend([0; 20]);
    p.extend(GUID);
    p.extend([2, 2, 0x7f, 0xff, 4, 0]);
    p
}

/// **Each application asks for the disk its own image came from**, and a kernel with a tree gets the way to it only when there is one root bridge.
#[test]
fn firmware_names_the_disk() {
    let at = |steps| Some(BootPath { partition: GUID, pci: [[3, 1], [0; 2], [0; 2], [0; 2]], steps, named: true, ..Default::default() });
    assert_eq!(asked(DEVICE, Some(partition()), false, &[true]), (at(1), at(1)));
    assert_eq!(asked(DEVICE, Some(partition()), false, &[true, true]), (at(1), at(0)), "the tree may describe the other bridge");
    assert_eq!(asked(DEVICE, Some(partition()), false, &[true, false]), (at(1), at(0)), "a bridge that says nothing is there");
    assert_eq!(asked(DEVICE, Some(partition()), false, &[]), (at(1), at(0)));
    let bare = Some(BootPath { named: true, ..Default::default() });
    assert_eq!(asked(DEVICE, Some(vec![0x7f, 0xff, 4, 0]), true, &[true]), (bare, bare), "a disk with no table");
    assert_eq!(asked(DEVICE, Some(vec![0x7f, 0xff, 4, 0]), false, &[true]), (None, None), "no disk");
    assert_eq!(asked(DEVICE, None, true, &[true]), (bare, bare), "a disk with no path");
    assert_eq!(asked(DEVICE, None, false, &[true]), (None, None));
    assert_eq!(asked(0, Some(partition()), true, &[true]), (None, None), "an image from no device");
}

fn told(tree: &[u8], disk: Option<&BootPath>) -> Option<BootPartition> {
    let mut out = vec![0xAA; tree.len() + HANDOFF_ROOM];
    with_handoff(tree, &[0x5a; 32], disk, true, None, &mut out).expect("a sound tree");
    BootPartition::handed(chosen(&out, b"azos,boot-disk")?)
}

/// **What the application learnt of its disk reaches the kernel whole**, before anything the firmware's tree says under that name.
#[test]
fn boot_disk_reaches_kernel() {
    let disk = BootPath { partition: GUID, pci: [[3, 1], [2, 0], [0; 2], [0; 2]], steps: 2, sata: 5, named: true, usb: false };
    let want = BootPartition { partition: Some(GUID), usb: false, disk: None, path: [(3, 1), (2, 0), (0, 0), (0, 0)], steps: 2, sata_port: Some(4) };
    assert_eq!(told(TREE, Some(&disk)), Some(want));
    let stick = BootPath { named: true, usb: true, ..Default::default() };
    let unnamed = BootPartition { partition: None, usb: true, disk: None, path: [(0, 0); 4], steps: 0, sata_port: None };
    assert_eq!(told(TREE, Some(&stick)), Some(unnamed));
    assert_eq!(told(TREE, None), None);
    assert_eq!(told(TREE, Some(&BootPath::default())), Some(BootPartition { usb: false, ..unnamed }));

    let mut out = vec![0; 512];
    let mut f = Fdt::new(&mut out);
    f.begin(b"");
    f.begin(b"chosen");
    f.str("azos,boot-disk", b"another disk, of 28 bytes..");
    f.end();
    f.end();
    let n = f.finish().unwrap();
    assert_eq!(told(&out[..n], Some(&disk)), Some(want), "the application's comes first");
    assert_eq!(told(&out[..n], None), None, "and so does its word that there is none");

    let good = disk.handed();
    assert_eq!(BootPartition::handed(&good), Some(want));
    let with = |at: usize, v: u8| {
        let mut b = good;
        b[at] = v;
        BootPartition::handed(&b)
    };
    let unread = Some(BootPartition { usb: false, ..unnamed });
    assert_eq!((with(24, 5), with(25, 2)), (unread, unread), "more steps than there are, a flag nothing gives: a disk all the same");
    assert_eq!((BootPartition::handed(&good[..27]), BootPartition::handed(&[0])), (unread, unread));
    assert_eq!(BootPartition::handed(&[]), None, "from no disk");

    let app = include_str!("../../../../arch/uefi/src/app.rs");
    assert!(app.contains("fdt::with_handoff(tree, digest, disk::for_tree(bs, image).as_ref(), seeded,"), "the application does not ask");
}

/// **The disk is taken from the firmware's tree on either tree the kernel runs on**: the one joined to the image's does not carry it.
#[test]
fn boot_disk_outlives_the_firmware_tree() {
    let disk = BootPath { partition: GUID, named: true, ..Default::default() };
    let mut out = vec![0; TREE.len() + HANDOFF_ROOM];
    with_handoff(TREE, &[0x5a; 32], Some(&disk), true, None, &mut out).expect("a sound tree");
    assert_eq!(azos_dtb::dt_image::boot_disk(azos_dtb::check(&out).unwrap()), Some(&disk.handed()[..]));
    assert_eq!(azos_dtb::dt_image::boot_disk(azos_dtb::check(TREE).unwrap()), None);
    let source = include_str!("../../../../kernel/src/boot/dt_source.rs");
    let before = source.find("let disk = boot_disk(firmware.tree()).and_then(BootPartition::handed);").expect("the firmware's tree is not asked");
    assert!(before < source.find("let done = merge(image, firmware,").unwrap());
    assert!(source.contains("|(tree, _, disk)| (Ok(tree), disk))"), "with the image's tree the disk is lost");
    assert!(source.contains("tree.ok().and_then(azos_dtb::dt_image::boot_disk)") && source.contains("(fw_table, tree, disk.and_then(BootPartition::handed))"));
    let early = include_str!("../../../../kernel/src/boot/early.rs");
    assert!(early.contains("let (fw_table, checked, own_disk) = unsafe { super::dt_source::select(fw_table) };"));
    assert!(early.contains("super::boot_part::note(a.boot_partition().or(own_disk), "), "the kernel does not read it");
}
