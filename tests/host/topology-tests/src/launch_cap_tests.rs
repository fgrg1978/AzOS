// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::cap::{targets, Cap, CapPerms};
use crate::cap_seed::{seed_one_cap_outcome, SeedOutcome};
use crate::cap_store;
use azos_abi::cap::{CapKind, DirRights};
use azos_topology::{default_minimal, parse_caps, MaybeStr, ParseError, Topology};

use super::cap_seed_bridge_tests::fresh_tid;

/// **Canary.** Remove the `CapKind::Node` arm from
/// `seed_one_cap_outcome`: the seed reads `NoMinter`.
#[test]
fn a_launch_row_parses_and_mints_exec_on_an_image_name_only() {
    let mut topo = Topology::empty();
    let caps = b"[task.SH.ELF]\ncaps = [ { kind = \"node\", target = \"TOOLBOX.ELF\", perm = \"x\" } ]\n";
    assert!(parse_caps(caps, &mut topo).is_ok(), "the launch word must parse");
    assert_eq!(topo.caps_of(&topo.tasks()[0])[0].kind, CapKind::Node);
    let mut topo = Topology::empty();
    let pipe = b"[task.SH.ELF]\ncaps = [ { kind = \"pipe\", target = \"x\", perm = \"r\" } ]\n";
    assert_eq!(parse_caps(pipe, &mut topo), Err(ParseError::UnknownEnumValue),
               "a pipe end is never granted by a row");

    let tid = fresh_tid();
    let h = match seed_one_cap_outcome(tid, CapKind::Node, CapPerms::EXEC, "TOOLBOX.ELF") {
        SeedOutcome::Minted(h) => h,
        o => panic!("a launch grant on an image name was not minted: {o:?}"),
    };
    let r = cap_store::get(tid, Cap::<targets::Launch>::from_raw(h), CapPerms::EXEC)
        .expect("the launch grant resolves with EXEC");
    assert_eq!(crate::launch_cap::launch_resource_of(b"TOOLBOX.ELF"), Some(r));
    assert_eq!(crate::launch_cap::launch_resource_of(b"NOROW.ELF"), None,
               "an image no row names has no resource");
    for bad in ["toolbox.elf", "TOOLBOX", "LONGNAME9.ELF", "/fat/TOOLBOX.ELF", ""] {
        assert_eq!(seed_one_cap_outcome(tid, CapKind::Node, CapPerms::EXEC, bad),
                   SeedOutcome::Refused, "{bad:?}");
    }
    assert_eq!(seed_one_cap_outcome(tid, CapKind::Node, CapPerms::RW, "TOOLBOX.ELF"),
               SeedOutcome::Refused, "only EXEC is a launch right");
}

/// The shell's own row holds no hardware authority: a launch grant on
/// the tool image, directory trees, the full task
/// view and no endpoint at all: it reaches the terminal server through the
/// name server (`imports = ["term"]`, the kernel's badged `endpoint.names`
/// at spawn), not by a grant of its own. The tool image holds only the view, the introspection
/// regions, `READ` on the `net` and `clock` endpoints (`host`, `ntp`:
/// observation, never the right to move time) and, with Kconfig
/// DRV_VIRTIO_SND, `READ|WRITE` on `sound.0` (`beep`).
///
/// **Canary.** Give the shell a grant on `endpoint.term` back (the old
/// `TERM_CALL`): red on the no-endpoint assertion. Give the tool image
/// `WRITE` on `clock`: red on the endpoint assertion. Make the sound grant
/// `transfer`: red on its assertion.
#[test]
fn the_shell_row_holds_no_hardware_authority() {
    let topo = default_minimal();
    host_needs!(crate::optional_row(&topo, b"SH.ELF", azos_limits::USERSPACE_SH).is_some(), "CONFIG_USERSPACE_SH=y");
    let sh = crate::shipped_row(&topo, b"SH.ELF");
    for c in topo.caps_of(sh) {
        assert!(matches!(c.kind, CapKind::Node | CapKind::Domain),
                "SH.ELF holds {:?}: no endpoint, the name server lends it one", c.kind);
        assert_eq!(c.transfer, c.is_folder(), "the shell lends the directories its programs work in, and nothing else it holds");
        if c.target.as_bytes() == b"/" {
            assert_eq!(c.dir_rights(), Some(DirRights::VIEW | DirRights::LEND), "the root is looked at and read");
        }
    }
    host_needs!(crate::optional_row(&topo, b"TOOLBOX.ELF", azos_limits::USERSPACE_TOOLBOX).is_some(), "CONFIG_USERSPACE_TOOLBOX=y");
    let tb = crate::shipped_row(&topo, b"TOOLBOX.ELF");
    for c in topo.caps_of(tb) {
        // The task view, and the read-only introspection regions.
        match c.kind {
            CapKind::Domain => {}
            // The sound device's stream (`beep`): run, and nothing else.
            CapKind::Endpoint if c.target == MaybeStr::from_bytes(b"sound.0") => {
                assert!(azos_limits::DRV_VIRTIO_SND, "the grant is only there with the device");
                assert_eq!((c.perms, c.transfer), (CapPerms::RW, false), "a stream, not the right to pass it on");
            }
            CapKind::Endpoint if c.target == MaybeStr::from_bytes(b"endpoint.compositor") => {
                // `window` attaches a window of its own: the call right, not
                // transferable, not the serving half.
                assert_eq!((c.perms, c.transfer), (CapPerms::WRITE, false), "TOOLBOX.ELF only calls the compositor");
            }
            CapKind::Endpoint if c.target == MaybeStr::from_bytes(b"endpoint.input") => {
                // `input watch` asks the input server for the focus: the
                // call right, not transferable, not the serving half.
                assert_eq!((c.perms, c.transfer), (CapPerms::WRITE, false), "TOOLBOX.ELF only calls the input server");
            }
            // The audio server's endpoint (`beep` plays through it): the call
            // right, lent so the tool can derive its stream badge, never
            // `READ` (which would serve it), and no `sound.0` beside it.
            CapKind::Endpoint if c.target == MaybeStr::from_bytes(b"endpoint.audio") => {
                assert!(azos_topology::builder::AUDIOD_ROW, "the grant is only there with the server");
                assert_eq!((c.perms, c.transfer), (CapPerms::WRITE, true), "a caller, not the server");
            }
            // `fsck`: the check of a mounted volume, which counts and
            // writes nothing; `WRITE` is the right to hold the volume.
            CapKind::Endpoint if c.target == MaybeStr::from_bytes(b"volume.0") => {
                assert_eq!((c.perms, c.transfer), (CapPerms::WRITE, false), "the check, not the right to pass it on");
            }
            // `clock step`: the operator's step of the wall clock, not passed on.
            CapKind::Endpoint if c.target == MaybeStr::from_bytes(b"clock.step") => {
                assert_eq!((c.perms, c.transfer), (CapPerms::WRITE, false), "the step, not the right to pass it on");
            }
            // `sensors`: the machine's own state, never where it is or how it moves.
            CapKind::Endpoint if c.target.as_str().starts_with("sensor.") => {
                assert!(["sensor.9", "sensor.11", "sensor.12", "sensor.13", "sensor.14", "sensor.15"].contains(&c.target.as_str()));
                assert_eq!((c.perms, c.transfer), (CapPerms::READ, false), "TOOLBOX.ELF observes, it does not act");
            }
            // The resolver and the clock's state: observation only.
            CapKind::Endpoint => {
                assert!(c.target == MaybeStr::from_bytes(b"net") || c.target == MaybeStr::from_bytes(b"clock"),
                        "TOOLBOX.ELF holds an endpoint other than net, clock, sound.0 and the input server's");
                assert_eq!((c.perms, c.transfer), (CapPerms::READ, false), "TOOLBOX.ELF observes, it does not act");
            }
            // The root directory, read-only: it names, it cannot write.
            CapKind::Node => assert_eq!((c.perms, c.target), (CapPerms::READ, MaybeStr::from_bytes(b"/"))),
            CapKind::MemObj => assert!(
                c.target == MaybeStr::from_bytes(b"inspect.public") || c.target == MaybeStr::from_bytes(b"inspect.admin"),
                "TOOLBOX.ELF holds a memory object other than the introspection regions"),
            k => panic!("TOOLBOX.ELF holds {k:?}"),
        }
    }
    let sound = topo.caps_of(tb).iter().filter(|c| c.target == MaybeStr::from_bytes(b"sound.0")).count();
    // With the audio server the tool plays through it and holds no device of its own.
    assert_eq!(
        sound,
        usize::from(azos_limits::DRV_VIRTIO_SND && !azos_topology::builder::AUDIOD_ROW),
        "the sound grant follows Kconfig DRV_VIRTIO_SND, and is the server's with Kconfig AUDIOD",
    );
    assert!(!tb.start);
}

/// **The tool image looks and does not write.** `TOOLBOX.ELF` holds no
/// write tree: the tools that change files are `COREUTIL.ELF`'s.
///
/// **Canary.** `toolbox-write-canary` gives it `/fat` read-write: red.
#[test]
fn toolbox_holds_no_write_tree() {
    let topo = default_minimal();
    host_needs!(crate::optional_row(&topo, b"TOOLBOX.ELF", azos_limits::USERSPACE_TOOLBOX).is_some(), "CONFIG_USERSPACE_TOOLBOX=y");
    let tb = crate::shipped_row(&topo, b"TOOLBOX.ELF");
    for c in topo.caps_of(tb) {
        assert!(!c.dir_rights().is_some_and(|r| r.changes()),
                "TOOLBOX.ELF holds a write tree: {:?}", c.target.as_str());
    }
}

/// **The file tools' image holds files and nothing else**: the root
/// directory read-only and the shell's `/fat` and `/tmp` read-write (`/tmp`
/// alone under the lockdown); no endpoint, no region, no task view, no
/// launch right; never the USB stick.
///
/// **Canaries.** `coreutil-grant-canary` adds the `net` endpoint to the row:
/// red on the first assertion. `coreutil-write-canary` takes the trees out:
/// red on the second.
/// **The ext4 server holds its partition to read, its endpoint and its
/// region, and nothing else**: it parses untrusted bytes. Its volume row
/// is read-only and names the partition its grant names.
///
/// **Canary.** `ext4d-grant-canary` puts another partition in
/// the row as well: red on the partition grant.
#[test]
fn ext4d_holds_its_partition_endpoint_and_region_and_nothing_else() {
    // The grants, whether or not this build has the row.
    let part = format!("block.gpt.{}", azos_limits::FS_EXT4_RING3_PARTITION);
    let mut seen = 0;
    for c in azos_topology::builder::EXT4D_CAPS {
        let t = c.target.as_str();
        match (c.kind, t) {
            (CapKind::Endpoint, "endpoint.ext4") => assert!(c.perms == CapPerms::RW && c.transfer),
            (CapKind::MemObj, "fs.share") => {
                assert_eq!(c.perms, CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP));
                assert!(!c.transfer);
            }
            (CapKind::Endpoint, p) if p.starts_with("block.gpt.") => {
                assert_eq!(p, part, "the row names its own partition and no other");
                assert!(c.perms == CapPerms::READ && !c.transfer, "READ only on the partition");
            }
            other => panic!("EXT4D.ELF holds {other:?}"),
        }
        seen += 1;
    }
    assert_eq!(seen, 3);
    let topo = default_minimal();
    let row = topo.find_task(&MaybeStr::from_bytes(b"EXT4D.ELF"));
    assert_eq!(row.is_some(), azos_topology::builder::EXT4D_ROW);
    let vols: Vec<_> = topo.volumes().iter().filter(|v| v.format == azos_topology::VolumeFormat::Ext4).collect();
    if row.is_none() {
        assert!(vols.is_empty(), "an ext4 row without its server");
    }
    host_needs!(azos_topology::builder::EXT4D_ROW, "CONFIG_FS_EXT4_RING3=y");
    let row = row.expect("the row the option adds");
    assert_eq!(vols.len(), 1);
    let vol = vols[0];
    assert!(vol.read_only && !vol.aead && vol.verity_root.is_none());
    assert_eq!(Some(vol.partition), azos_devif::block::guid_from_text(azos_limits::FS_EXT4_RING3_PARTITION.as_bytes()));
    assert_eq!(vol.mount.as_str(), azos_limits::FS_EXT4_RING3_MOUNT);
    assert!(row.start, "the component manager starts it");
    assert_eq!(topo.caps_of(row).len(), azos_topology::builder::EXT4D_CAPS.len());
    assert!(topo.imports_of(row).is_empty());
    // The region is granted to this row alone.
    for r in topo.tasks().iter().filter(|r| r.name.as_bytes() != b"EXT4D.ELF") {
        assert!(!topo.caps_of(r).iter().any(|c| c.target.as_bytes() == b"fs.share"), "{} holds fs.share", r.name.as_str());
    }
}

/// **The package volume is declared with Kconfig `PKG_VOLUME` and not without it, and the installer alone changes it.**
/// A row with a write tree over `/pkg`, or beneath it, could put a program in a package's place.
/// Mutant `pkg-volume-reversed`.
// covers: CONFIG_PKG_VOLUME test
#[test]
fn package_volume_is_the_installers_alone() {
    use azos_topology::builder::{PKGD_ROW, PKG_MOUNT};
    let topo = default_minimal();
    let on = azos_limits::PKG_VOLUME;
    assert!(!on || PKGD_ROW, "a package volume and no installer");
    let vols: Vec<_> = topo.volumes().iter().filter(|v| v.mount.as_bytes() == PKG_MOUNT).collect();
    assert_eq!(vols.len(), usize::from(on));
    for v in vols {
        assert!(!v.read_only && !v.aead && v.verity_root.is_none() && v.format == azos_topology::VolumeFormat::Azvol);
        assert_eq!(Some(v.partition), azos_devif::block::guid_from_text(azos_limits::PKG_VOLUME_PARTITION.as_bytes()));
    }
    let writers: Vec<&str> = topo.tasks().iter()
        .filter(|r| trees_of(&topo, r).iter().any(|t| t.1 && (covers(t.0, PKG_MOUNT) || covers(PKG_MOUNT, t.0))))
        .map(|r| r.name.as_str()).collect();
    assert_eq!(writers, if on { &["PKGD.ELF"][..] } else { &[] });
}

/// **The installer alone changes where packages come from.** The source file names the server and pins its keys, so whoever may
/// write it, or put another directory in its place, picks the server. The kernel's own rule for a change is asked about every
/// tree a row holds, the ones on `/fat` included. Without an installer nothing reads the file.
#[test]
fn package_source_is_installers_alone() {
    use azos_topology::builder::{PKGD_ROW, PKG_MOUNT};
    let service = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../userspace/lib/packages/src/service.rs")).unwrap();
    assert!(service.contains("pub const SOURCE: &[u8] = b\"/fat/PKG/SOURCE.CFG\";"), "the source file has moved");
    let topo = default_minimal();
    host_needs!(crate::optional_row(&topo, b"PKGD.ELF", PKGD_ROW).is_some(), "CONFIG_HWCLASS_EMBEDDED=n+CONFIG_BOOT_SLOTS=y");
    let writers = |path: &[u8]| -> Vec<&str> {
        topo.tasks().iter()
            .filter(|r| trees_of(&topo, r).iter().any(|&(root, changes)| {
                let tree = crate::file_cap::tree_resource(root).expect("a tree of a shipped row has a place");
                changes && crate::file_cap::covers(tree, path, false, true).is_some()
            }))
            .map(|r| r.name.as_str()).collect()
    };
    assert_eq!(writers(b"/fat/PKG"), ["PKGD.ELF"]);
    assert_eq!(writers(b"/fat/PKG/SOURCE.CFG"), ["PKGD.ELF"]);
    // Another spelling of the same file, which the installer does not use.
    assert_eq!(writers(b"/fat/pkg./source.cfg"), [""; 0]);
    if azos_limits::PKG_VOLUME {
        assert_eq!(writers(&[PKG_MOUNT, b"/SOURCE.CFG"].concat()), ["PKGD.ELF"]);
    }
}

#[test]
fn coreutil_holds_files_and_nothing_else() {
    let topo = default_minimal();
    host_needs!(crate::optional_row(&topo, b"COREUTIL.ELF", azos_limits::USERSPACE_COREUTIL).is_some(), "CONFIG_USERSPACE_COREUTIL=y");
    let cu = crate::shipped_row(&topo, b"COREUTIL.ELF");
    for c in topo.caps_of(cu) {
        assert_eq!(c.kind, CapKind::Node, "COREUTIL.ELF holds {:?} {:?}: files only", c.kind, c.target.as_str());
        assert!(!c.transfer && !c.perms.contains(CapPerms::EXEC));
        let t = c.target.as_bytes();
        if t == b"/" {
            assert_eq!(c.perms, CapPerms::READ);
        } else {
            let scratch = if azos_topology::builder::PRIVATE_SCRATCH { &b"/tmp/COREUTIL"[..] } else { b"/tmp" };
            assert!(t == scratch || t == b"/fat", "COREUTIL.ELF holds the tree {:?}", c.target.as_str());
            assert_eq!(c.perms, CapPerms::RW);
        }
    }
    let rw = |t: &[u8]| topo.caps_of(cu).iter().any(|c| c.perms == CapPerms::RW && c.target.as_bytes() == t);
    assert_eq!(azos_topology::builder::scratch_of(&topo, cu).is_some(), azos_topology::builder::PRIVATE_SCRATCH);
    assert!(rw(b"/tmp") != azos_topology::builder::PRIVATE_SCRATCH, "the file tools write /tmp only where it is shared");
    assert_eq!(rw(b"/fat"), !azos_limits::CONSOLE_LOCKDOWN, "/fat unless the lockdown withholds it, as for the shell");
    assert!(topo.imports_of(cu).is_empty());
}

/// The Terminal object's endpoint has exactly one server and two holders
/// of the call right, both lenders: `TERMD.ELF` holds `READ` on
/// `endpoint.term` (it serves) with `WRITE` and `transfer` (it mints a
/// job's badged right), `NAMESD.ELF` `WRITE` with `transfer` (it lends),
/// and the shell, which imports `term`, holds no grant on it. The three images
/// start together when the native shell session is the console program.
///
/// **Canaries.** Give `SH.ELF` `READ` too (a second server): red on the
/// server count. Drop `TERM_INPUT_EVENTS` from `TERMD_CAPS`: red on the
/// region count. Drop `TERM_SERVE` from `TERMD_CAPS`: red on the server
/// assertion. Drop the `set_task_start` of the shell or the name server
/// next to the console row: red on the start assertion. Make `TERM_LEND`
/// `transfer: false`: red on the lend assertion (and on admission).
#[test]
fn the_terminal_endpoint_has_one_server_termd_and_one_caller_the_shell() {
    let topo = default_minimal();
    if crate::optional_row(&topo, b"TERMD.ELF", azos_limits::USERSPACE_TERMD).is_none() {
        assert!(!topo.tasks().iter().any(|t| topo.caps_of(t).iter().any(|c| c.target.as_bytes() == b"endpoint.term")));
        return;
    }
    let mut servers = Vec::new();
    let mut callers = Vec::new();
    for t in topo.tasks() {
        for c in topo.caps_of(t) {
            if c.kind == CapKind::Endpoint && c.target.as_bytes() == b"endpoint.term" {
                if c.perms.contains(CapPerms::READ) { servers.push(t.name.as_str().to_string()); }
                if c.perms.contains(CapPerms::WRITE) { callers.push(t.name.as_str().to_string()); }
            }
        }
    }
    assert_eq!(servers, ["TERMD.ELF"], "one server, the terminal server");
    assert_eq!(callers, ["TERMD.ELF", "NAMESD.ELF"], "the call right: the server's lending source and the name server");
    let td = topo.find_task(&MaybeStr::from_bytes(b"TERMD.ELF")).unwrap();
    assert!(topo.caps_of(td).iter().any(|c| c.target.as_bytes() == b"endpoint.term" && c.transfer),
            "the terminal server mints a job's badged right (DUP)");
    let nd = topo.find_task(&MaybeStr::from_bytes(b"NAMESD.ELF")).unwrap();
    assert!(topo.caps_of(nd).iter().any(|c| c.target.as_bytes() == b"endpoint.term" && c.transfer),
            "the name server can lend it (DUP)");
    let sh = topo.find_task(&MaybeStr::from_bytes(b"SH.ELF")).unwrap();
    assert_eq!(topo.imports_of(sh).iter().map(|n| n.as_bytes()).collect::<Vec<_>>(), [&b"term"[..]]);
    assert_eq!(topo.admission_check(), Ok(()), "the shell's import is something the name server can lend");
    let shell_console = azos_limits::CONSOLE_PATH == "/fat/TERMD.ELF";
    for row in [sh, td, nd] {
        assert_eq!(row.start, shell_console, "{} starts with the native shell session", row.name.as_str());
    }
    let termd = topo.find_task(&MaybeStr::from_bytes(b"TERMD.ELF")).unwrap();
    // Its endpoint, and the two kernel-owned regions it turns into keys and
    // a mouse: nothing else.
    // Where a USB device may wait for an administrator, also what the device says it is, to read only.
    let names = MaybeStr::from_bytes(b"inspect.usb");
    assert!(
        topo.caps_of(termd).iter().all(|c| c.kind == CapKind::Endpoint
            || (c.kind == CapKind::MemObj
                && (c.target == MaybeStr::from_bytes(b"input.events") || c.target == MaybeStr::from_bytes(b"console.screen"))
                && c.perms == CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP)
                && !c.transfer)
            || (c.kind == CapKind::MemObj && c.target == names && c.perms == CapPerms::READ.union(CapPerms::MAP) && !c.transfer)),
        "the terminal server holds its endpoint and the input regions, read-write and not transferable"
    );
    let asks = topo.caps_of(termd).iter().filter(|c| c.target == names).count();
    assert_eq!(asks, azos_topology::builder::TERM_ASKS_USB as usize, "the USB view only where it asks about USB devices");
    let regions = topo.caps_of(termd).iter().filter(|c| c.kind == CapKind::MemObj && c.target != names).count();
    assert_eq!(
        regions,
        azos_topology::builder::TERM_INPUT_RING as usize + (azos_topology::builder::TERM_INPUT_RING && azos_topology::builder::TERM_SCREEN_REGION) as usize,
        "one region per thing the kernel has"
    );
}

/// Every driver that publishes into the input event ring makes the kernel
/// build it and the terminal server hold it: the USB HID class driver as
/// much as virtio-input and PS/2 (`kernel/src/boot/usb_hid.rs` publishes
/// there). **Canary.** Drop `usb_hid` from `term_input_ring`: red on the
/// USB-only line.
#[test]
fn every_input_driver_that_publishes_events_has_the_ring() {
    use azos_topology::builder::{term_input_ring, TERM_INPUT_RING};
    assert!(term_input_ring(false, false, true), "a USB keyboard alone");
    assert!(term_input_ring(true, false, false) && term_input_ring(false, true, false));
    assert!(!term_input_ring(false, false, false), "no driver, no ring");
    assert_eq!(TERM_INPUT_RING, term_input_ring(azos_limits::DRV_VIRTIO_INPUT, azos_limits::DRV_PS2, azos_limits::USB_HID));
}

/// The monitor's control endpoint (`VmCtl`) has exactly one server and one
/// holder of the call right, and the tool image reaches it only through the
/// name server: `VMMD.ELF` holds `READ` on `endpoint.vmctl`, `NAMESD.ELF`
/// `WRITE` with `transfer`, and `TOOLBOX.ELF` imports `vmctl` and holds no
/// grant on it. All of it exists with the monitor's row (Kconfig HV) and
/// not under `CONSOLE_LOCKDOWN` for the import.
///
/// **Canaries.** Give `TOOLBOX.ELF` a grant on the endpoint (a second
/// holder): red on the callers. Make `VMCTL_LEND` `transfer: false`: red on
/// the lend assertion and on admission. Drop the `imports` of the tool
/// image: red on the import assertion.
#[test]
fn the_monitors_control_endpoint_has_one_server_and_the_tool_reaches_it_through_the_name_server() {
    let topo = default_minimal();
    let (mut servers, mut callers) = (Vec::new(), Vec::new());
    for t in topo.tasks() {
        for c in topo.caps_of(t) {
            if c.kind == CapKind::Endpoint && c.target.as_bytes() == b"endpoint.vmctl" {
                if c.perms.contains(CapPerms::READ) { servers.push(t.name.as_str().to_string()); }
                if c.perms.contains(CapPerms::WRITE) { callers.push(t.name.as_str().to_string()); }
            }
        }
    }
    host_needs!(crate::optional_row(&topo, b"TOOLBOX.ELF", azos_limits::USERSPACE_TOOLBOX).is_some(), "CONFIG_USERSPACE_TOOLBOX=y");
    let tb = crate::shipped_row(&topo, b"TOOLBOX.ELF");
    let imports: Vec<_> = topo.imports_of(tb).iter().map(|n| n.as_bytes()).collect();
    if azos_topology::builder::VMMD_ROW {
        assert_eq!(servers, ["VMMD.ELF"], "one server, the monitor");
        assert_eq!(callers, ["NAMESD.ELF"], "one holder of the call right, the name server");
        let nd = topo.find_task(&MaybeStr::from_bytes(b"NAMESD.ELF")).unwrap();
        assert!(topo.caps_of(nd).iter().any(|c| c.target.as_bytes() == b"endpoint.vmctl" && c.transfer), "the name server can lend it (DUP)");
        let want: &[&[u8]] = if azos_limits::CONSOLE_LOCKDOWN { &[] } else { &[b"vmctl"] };
        assert_eq!(imports, want);
    } else {
        assert!(servers.is_empty() && callers.is_empty(), "no monitor row, no control endpoint");
        assert!(imports.is_empty());
    }
    assert_eq!(topo.admission_check(), Ok(()), "what the tool imports is something the name server can lend");
}

/// The input server (Kconfig `INPUTD`): its endpoint has one server, which
/// holds ONE grant of it: `READ` (it serves) with the call right and
/// `transfer` (the source its warrants are derived from; two grants of one
/// endpoint would be found by `SYS_CAP_INFO` as the first only); the tool
/// image is the one caller; the focus page is granted to it read-write and
/// not transferable, and the terminal server's ring is not granted to it.
/// No row at all without the switch.
///
/// **Canaries.** Give `NAMESD.ELF` a grant on `endpoint.input`: red on the
/// callers. Make `INPUT_SERVE` `transfer: false`: red on the server
/// assertion (the server could not derive a lendable warrant). Drop
/// `TOOLBOX_CAPS_WITH_INPUT`: red on the caller assertion.
#[test]
fn the_input_servers_endpoint_has_one_server_and_the_tool_calls_it() {
    let topo = default_minimal();
    let (mut servers, mut callers, mut trusted, mut grants) = (Vec::new(), Vec::new(), Vec::new(), 0);
    for t in topo.tasks() {
        for c in topo.caps_of(t) {
            if c.kind == CapKind::Endpoint && c.target.as_bytes() == b"endpoint.input" {
                let name = t.name.as_str().to_string();
                grants += 1;
                if c.perms.contains(CapPerms::READ) {
                    assert!(c.perms.contains(CapPerms::WRITE) && c.transfer, "the server's one grant is call + serve + transfer");
                    servers.push(name);
                } else if c.perms.contains(CapPerms::WRITE) && c.perms.contains(CapPerms::EXEC) {
                    // The trusted surface's call right (the kernel badges it).
                    assert!(!c.transfer, "a caller's grant is not transferable");
                    assert_eq!(c.perms, CapPerms::WRITE.union(CapPerms::EXEC));
                    trusted.push(name);
                } else if c.perms.contains(CapPerms::WRITE) {
                    assert!(!c.transfer, "a caller's grant is not transferable");
                    callers.push(name);
                }
            }
        }
    }
    if azos_topology::builder::INPUTD_ROW {
        assert_eq!(servers, ["INPUTD.ELF"], "one server");
        let want: &[&str] = if azos_limits::CONSOLE_LOCKDOWN { &[] } else { &["TOOLBOX.ELF"] };
        assert_eq!(callers, want, "the tool image is the one caller");
        let want_trusted: &[&str] = if azos_topology::builder::COMPOSITOR_ROW { &["COMPSRV.ELF"] } else { &[] };
        assert_eq!(trusted, want_trusted, "the compositor is the one trusted surface");
        assert_eq!(grants, 1 + want.len() + want_trusted.len(), "no other grant of the endpoint, the server holds exactly one");
        let inputd = topo.find_task(&MaybeStr::from_bytes(b"INPUTD.ELF")).unwrap();
        assert!(inputd.start, "the server starts at boot");
        let regions: Vec<_> = topo.caps_of(inputd).iter().filter(|c| c.kind == CapKind::MemObj).collect();
        assert_eq!(regions.iter().map(|c| c.target.as_bytes()).collect::<Vec<_>>(), [&b"input.focus"[..]]);
        for r in &regions {
            assert_eq!(r.perms, CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP));
            assert!(!r.transfer);
        }
        assert_eq!(topo.caps_of(inputd).len(), 2, "its endpoint and the focus page: nothing of the terminal server's ring");
    } else {
        assert!(servers.is_empty() && callers.is_empty() && grants == 0, "no server row, no endpoint");
        assert!(topo.find_task(&MaybeStr::from_bytes(b"INPUTD.ELF")).is_none());
    }
    assert_eq!(topo.admission_check(), Ok(()));
}

/// **Discriminates** the focus split: the focus word,
/// which decides whether the console or the focus holder gets the keyboard,
/// is granted to the input server's row alone. Every other row, the
/// terminal server's first (it maps the event region read-write), holds no
/// capability on `input.focus`, so it cannot map, let alone write, the word.
///
/// **Canary.** Add `INPUTD_FOCUS` to `TERMD_CAPS` (the terminal server
/// could then set itself the holder): red here, and on the terminal
/// server's own row test.
#[test]
fn only_the_input_server_is_granted_the_focus_word() {
    let topo = default_minimal();
    let holders: Vec<String> = topo
        .tasks()
        .iter()
        .filter(|t| topo.caps_of(t).iter().any(|c| c.target.as_bytes() == b"input.focus"))
        .map(|t| t.name.as_str().to_string())
        .collect();
    let want: &[&str] = if azos_topology::builder::INPUTD_ROW { &["INPUTD.ELF"] } else { &[] };
    assert_eq!(holders, want, "the focus word is the input server's alone");
    if let Some(termd) = topo.find_task(&MaybeStr::from_bytes(b"TERMD.ELF")) {
        assert!(topo.caps_of(termd).iter().all(|c| c.target.as_bytes() != b"input.focus"), "the console cannot set who holds the keyboard");
    }
}

/// The shell and the tool image (`ps`) hold the
/// full task view — `Cap<Task>` `READ` on `"tasks"`, exactly — off the
/// console lockdown and not under it; the decision server holds it (the
/// warrant of the admin region its records are in), and with Kconfig
/// INSPECT the autorun row (its conformance images watch the task list);
/// no other default row holds it; and the grant mints.
///
/// **Canary.** Drop `TASK_VIEW_CAP` from `TOOLBOX_CAPS`: red on
/// "TOOLBOX.ELF lacks the task view".
#[test]
fn the_shell_and_ps_hold_the_full_task_view_off_the_lockdown_only() {
    use azos_abi::cap::CapPerms;
    let topo = default_minimal();
    let want = !azos_limits::CONSOLE_LOCKDOWN;
    for (i, t) in topo.tasks().iter().enumerate() {
        let views: Vec<_> = topo.caps_of(t).iter().filter(|c| c.kind == CapKind::Domain).collect();
        let named = |n: &[u8]| t.name == MaybeStr::from_bytes(n);
        if named(b"SH.ELF") || named(b"TOOLBOX.ELF") {
            assert_eq!(views.len(), want as usize, "{} lacks the task view (row {i})",
                       if named(b"SH.ELF") { "SH.ELF" } else { "TOOLBOX.ELF" });
            for c in views {
                assert_eq!((c.perms, c.target), (CapPerms::READ, MaybeStr::from_bytes(b"tasks")));
                assert!(!c.transfer);
            }
        } else if ((named(b"DECISD.ELF") || named(b"ABICHILD.ELF") || named(b"STRESS.ELF")) && azos_limits::INSPECT && azos_limits::INSPECT_ADMIN_PAGES != 0)
            || (named(b"autorun") && azos_limits::INSPECT)
        {
            assert_eq!(views.len(), 1, "row {i} lacks the task view");
        } else {
            assert!(views.is_empty(), "row {i} holds the task view");
        }
    }
    let tid = crate::cap_seed_bridge_tests::fresh_tid();
    assert!(matches!(
        crate::cap_seed::seed_one_cap_outcome(tid, CapKind::Domain, CapPerms::READ, "tasks"),
        crate::cap_seed::SeedOutcome::Minted(_)
    ));
}

/// The ported tools' authority (`PORT_TOOL_CAPS`, the grant of `RG.ELF` and `FD.ELF`):
/// exactly the read-only root directory and the `entropy` interface, no write tree,
/// no other endpoint. Asserted on the constant, so it does not depend on the
/// `.config` turning the tools on; and the rows, when a config does, hold exactly it.
///
/// **Canary.** Swap `WHY_ENTROPY` for `FAT_RW` in `PORT_TOOL_CAPS`: red on
/// "holds a write tree".
#[test]
fn the_ported_tools_hold_the_read_only_root_and_entropy_only() {
    use azos_abi::cap::CapPerms;
    use azos_topology::builder::PORT_TOOL_CAPS;
    assert_eq!(PORT_TOOL_CAPS.len(), 2, "more than the root and entropy");
    assert!(
        PORT_TOOL_CAPS.iter().all(|c| !c.dir_rights().is_some_and(|r| r.changes())),
        "a ported tool holds a write tree",
    );
    assert!(
        PORT_TOOL_CAPS.iter().any(|c| c.kind == CapKind::Node && c.target == MaybeStr::from_bytes(b"/") && c.perms == CapPerms::READ),
        "no read-only root directory",
    );
    assert!(PORT_TOOL_CAPS.iter().any(|c| c.kind == CapKind::Endpoint && c.perms == CapPerms::READ), "no entropy endpoint");

    let topo = default_minimal();
    for (image, on) in [(&b"RG.ELF"[..], azos_limits::USERSPACE_RG), (&b"FD.ELF"[..], azos_limits::USERSPACE_FD)] {
        let name = MaybeStr::from_bytes(image);
        let row = topo.tasks().iter().find(|t| t.name == name);
        assert_eq!(row.is_some(), on, "{} has a row exactly when its symbol is on", String::from_utf8_lossy(image));
        if let Some(t) = row {
            let held: Vec<_> = topo.caps_of(t).iter().map(|c| (c.kind, c.perms, c.target)).collect();
            let want: Vec<_> = PORT_TOOL_CAPS.iter().map(|c| (c.kind, c.perms, c.target)).collect();
            assert_eq!(held, want, "{} holds other than PORT_TOOL_CAPS", String::from_utf8_lossy(image));
        }
    }
}

/// A command from uutils holds the allocator's key and no folder: the one that opens files reads only what it is lent, and a
/// command that opens none can be lent nothing. The volume carries one shape of them.
///
/// **Canary.** `reads_files: true` in `commands::text`: red, naming `TRUE.ELF`. `uutils-root-canary`: red, `CAT.ELF` names a file.
#[test]
fn commands_hold_what_they_read() {
    use azos_topology::builder::COMMANDS;
    let topo = default_minimal();
    let (mut each, mut one) = (0, 0);
    for c in &COMMANDS {
        assert!(c.caps().iter().all(|g| g.kind != CapKind::Node), "{}: a folder of its own, whatever the volume carries", String::from_utf8_lossy(c.image));
    }
    for c in &COMMANDS {
        let name = String::from_utf8_lossy(c.image);
        assert_eq!(c.reads_files, matches!(c.image, b"CAT.ELF" | b"UUTILS.ELF"), "{name}");
        let row = topo.tasks().iter().find(|t| t.name.as_bytes() == c.image);
        assert_eq!(row.is_some(), c.carried, "{name}: a row exactly when the volume carries it");
        let Some(row) = row else { continue };
        if c.image == b"UUTILS.ELF" { one += 1 } else { each += 1 }
        let held = topo.caps_of(row);
        assert!(held.iter().any(|c| c.kind == CapKind::Endpoint && c.perms == CapPerms::READ && c.target.as_bytes() == b"entropy"));
        assert_eq!(held.len(), 1, "{name} names a file");
        assert_eq!(row.receives_dir, c.reads_files && azos_limits::FS_SUBDIR_CAPS, "{name}: a folder to work in");
    }
    assert_eq!((each, one), match (azos_limits::USERSPACE_COREUTIL, azos_limits::USERSPACE_UUTILS) {
        (false, _) => (0, 0),
        (true, false) => (6, 0),
        (true, true) => (0, 1),
    });
}

/// The ported editor (`KIBI.ELF`): the shell's write trees, the root and the
/// `entropy` interface, and NO right on the terminal: it receives the one
/// the shell lends its job (`receives = ["term"]`), which admission accepts
/// because `TERMD.ELF` serves `endpoint.term`. The shell may start it. With
/// the symbol off there is no row.
///
/// **Canaries.** Drop the `set_last_task_receives` of the row: red on the
/// receives assertion. Put `TERM_SERVE` in `KIBI_CAPS`: red on "holds a
/// right on the terminal".
#[test]
fn the_editor_receives_the_terminal_and_holds_no_right_on_it() {
    use azos_abi::cap::CapPerms;
    use azos_topology::builder::{KIBI_CAPS, KIBI_RECEIVES, TASK_KIBI_IMAGE};
    assert!(
        KIBI_CAPS.iter().all(|c| c.kind != CapKind::Endpoint || c.target.as_bytes() != b"endpoint.term"),
        "the editor holds a right on the terminal",
    );
    assert_eq!(KIBI_RECEIVES.iter().map(|n| n.as_bytes()).collect::<Vec<_>>(), [&b"term"[..]]);
    let scratch: &[u8] = if azos_topology::builder::PRIVATE_SCRATCH { b"/tmp/KIBI" } else { b"/tmp" };
    assert!(KIBI_CAPS.iter().any(|c| c.kind == CapKind::Node && c.target == MaybeStr::from_bytes(scratch) && c.perms == CapPerms::RW));
    let topo = default_minimal();
    let row = topo.tasks().iter().find(|t| t.name == MaybeStr::from_bytes(TASK_KIBI_IMAGE));
    assert_eq!(row.is_some(), azos_limits::USERSPACE_KIBI, "a row exactly when its symbol is on");
    if let Some(t) = row {
        assert_eq!(topo.receives_of(t).iter().map(|n| n.as_bytes()).collect::<Vec<_>>(), [&b"term"[..]]);
        assert!(topo.imports_of(t).is_empty(), "the editor would reach the terminal past its job's badge");
        assert_eq!(topo.admission_check(), Ok(()));
    }
    host_needs!(crate::optional_row(&topo, b"SH.ELF", azos_limits::USERSPACE_SH).is_some(), "CONFIG_USERSPACE_SH=y");
    let sh = crate::shipped_row(&topo, b"SH.ELF");
    assert_eq!(
        topo.caps_of(sh).iter().any(|c| c.perms == CapPerms::EXEC && c.target.as_bytes() == TASK_KIBI_IMAGE),
        azos_limits::USERSPACE_KIBI && !azos_limits::CONSOLE_LOCKDOWN,
        "the shell may start the editor when the volume carries it (not under the lockdown)",
    );
}

/// Kconfig INSPECT: the tool image (`inspect`) holds the public region and,
/// with an admin region configured, the admin one AFTER the task view (the
/// grant of `inspect.admin` asks the table for it: the admin warrant); both
/// `READ`, never `DUP`; nothing under the console lockdown; `WHY.ELF` holds
/// the public one only (`why woke`: metrics, no task names); no other default
/// row holds either; and a host without the kernel's minter refuses them.
///
/// **Canary.** Swap the admin and task-view entries of `TOOLBOX_CAPS`: red
/// on "the admin region precedes the task view". Add `INSPECT_ADMIN_CAP` to
/// `WHY_CAPS`: red on "WHY.ELF holds the admin region".
#[test]
fn the_tool_image_holds_the_introspection_regions_after_the_task_view() {
    use azos_abi::cap::CapPerms;
    let topo = default_minimal();
    let public = MaybeStr::from_bytes(b"inspect.public");
    let admin = MaybeStr::from_bytes(b"inspect.admin");
    let want_public = azos_limits::INSPECT && !azos_limits::CONSOLE_LOCKDOWN;
    let want_admin = want_public && azos_limits::INSPECT_ADMIN_PAGES != 0;
    for (i, t) in topo.tasks().iter().enumerate() {
        let caps = topo.caps_of(t);
        let held = |n: MaybeStr| caps.iter().filter(|c| c.kind == CapKind::MemObj && c.target == n).count();
        if t.name == MaybeStr::from_bytes(b"TOOLBOX.ELF") {
            assert_eq!(held(public), want_public as usize, "TOOLBOX.ELF public region");
            assert_eq!(held(admin), want_admin as usize, "TOOLBOX.ELF admin region");
            for c in caps.iter().filter(|c| c.kind == CapKind::MemObj && (c.target == public || c.target == admin)) {
                assert_eq!((c.perms, c.transfer), (CapPerms::READ.union(CapPerms::MAP), false));
            }
            if want_admin {
                let at = |f: &dyn Fn(&azos_topology::CapSpec) -> bool| caps.iter().position(|c| f(c)).unwrap();
                let view = at(&|c| c.kind == CapKind::Domain);
                let region = at(&|c| c.kind == CapKind::MemObj && c.target == admin);
                assert!(view < region, "the admin region precedes the task view");
            }
        } else if t.name == MaybeStr::from_bytes(b"WHY.ELF") {
            // `why woke` reads the wake log: the public region, read-only,
            // and not the admin one (no task names, no task view).
            assert_eq!(held(public), want_public as usize, "WHY.ELF public region");
            assert_eq!(held(admin), 0, "WHY.ELF holds the admin region");
            for c in caps.iter().filter(|c| c.kind == CapKind::MemObj && c.target == public) {
                assert_eq!((c.perms, c.transfer), (CapPerms::READ.union(CapPerms::MAP), false));
            }
            assert!(!caps.iter().any(|c| c.kind == CapKind::Domain), "WHY.ELF holds the task view");
        } else if azos_limits::INSPECT && azos_limits::INSPECT_ADMIN_PAGES != 0
            && (t.name == MaybeStr::from_bytes(b"DECISD.ELF")
                || t.name == MaybeStr::from_bytes(b"ABICHILD.ELF")
                || t.name == MaybeStr::from_bytes(b"STRESS.ELF")
                || t.name == MaybeStr::from_bytes(b"autorun"))
        {
            // The admin region (decision records, the task list) after the
            // task view, and the public one beside it.
            assert_eq!((held(public), held(admin)), (1, 1), "row {i} regions");
            let at = |f: &dyn Fn(&azos_topology::CapSpec) -> bool| caps.iter().position(|c| f(c)).unwrap();
            assert!(at(&|c| c.kind == CapKind::Domain) < at(&|c| c.kind == CapKind::MemObj && c.target == admin));
        } else if azos_limits::INSPECT && (t.name.as_bytes() == b"autorun"
            || [b"RNGDRV.ELF".as_slice(), b"RTCDRV.ELF", b"MEMPRESS.ELF"].contains(&t.name.as_bytes())) {
            assert_eq!((held(public), held(admin)), (1, 0), "row {i} public region");
        } else {
            assert_eq!(held(public) + held(admin), 0, "row {i} holds an introspection region");
        }
    }
    // No kernel here, no installed minter: the grant is refused, not skipped.
    let tid = crate::cap_seed_bridge_tests::fresh_tid();
    assert!(matches!(
        crate::cap_seed::seed_one_cap_outcome(tid, CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), "inspect.public"),
        crate::cap_seed::SeedOutcome::Refused
    ));
}

/// `POWER.ELF` holds the `power` and `energypolicy` endpoints RW and the power
/// monitor (`sensor.9`) READ, and nothing else, starts at boot only with Kconfig
/// `POWER_SERVICE_START`, with room for the shell's tool beside the service, and
/// the shell may start it only off the console lockdown.
/// Mutants `power-service-start-reversed`, `power-row-reversed`.
// covers: CONFIG_POWER_SERVICE_START test
#[test]
fn the_power_tool_row_holds_power_write_only_and_the_shell_may_launch_it() {
    use azos_abi::cap::CapPerms;
    let topo = default_minimal();
    host_needs!(crate::optional_row(&topo, b"POWER.ELF", azos_limits::USERSPACE_POWER).is_some(), "CONFIG_USERSPACE_POWER=y");
    let pw = crate::shipped_row(&topo, b"POWER.ELF");
    assert_eq!((pw.start, pw.instance_count()), if azos_limits::POWER_SERVICE_START { (true, 2) } else { (false, 1) });
    let caps = topo.caps_of(pw);
    // `power`, `energypolicy`, `sensor.9`, and the `DevicePower` endpoint of each device
    // it manages (`pm_endpoint_tests`).
    assert_eq!(caps.len(), if azos_topology::builder::INADRV_ROW { 5 } else { 4 });
    for (cap, endpoint) in caps.iter().zip([&b"power"[..], b"energypolicy"]) {
        // The canary keeps the endpoints and takes the right to act away.
        let perms = if cfg!(feature = "power-cap-canary") { CapPerms::READ } else { CapPerms::RW };
        assert_eq!((cap.kind, cap.perms, cap.target), (CapKind::Endpoint, perms, MaybeStr::from_bytes(endpoint)));
    }
    // The battery model's input: observe only.
    assert_eq!((caps[2].kind, caps[2].perms, caps[2].target), (CapKind::Endpoint, CapPerms::READ, MaybeStr::from_bytes(b"sensor.9")));
    host_needs!(crate::optional_row(&topo, b"SH.ELF", azos_limits::USERSPACE_SH).is_some(), "CONFIG_USERSPACE_SH=y");
    let sh = crate::shipped_row(&topo, b"SH.ELF");
    let launches_power = topo.caps_of(sh).iter()
        .any(|c| c.kind == CapKind::Node && c.target == MaybeStr::from_bytes(b"POWER.ELF"));
    assert_eq!(launches_power, !azos_limits::CONSOLE_LOCKDOWN || azos_limits::CONSOLE_LOGIN,
               "the shell launches POWER.ELF unless the console is locked down with nobody logged in");
}

/// Under the lockdown a tool looks a name up and does nothing else with the net endpoint.
#[test]
fn locked_console_only_resolves() {
    let topo = default_minimal();
    host_needs!(crate::optional_row(&topo, b"TOOLBOX.ELF", azos_limits::USERSPACE_TOOLBOX).is_some(), "CONFIG_USERSPACE_TOOLBOX=y");
    let tb = crate::shipped_row(&topo, b"TOOLBOX.ELF");
    let net: Vec<_> = topo.caps_of(tb).iter().filter(|c| c.target == MaybeStr::from_bytes(b"net")).collect();
    let want = if azos_limits::CONSOLE_LOCKDOWN { azos_topology::builder::NET_RESOLVE_OPS } else { 0 };
    assert_eq!(net.iter().map(|c| c.ops).collect::<Vec<_>>(), [want]);
    assert_eq!(azos_topology::builder::NET_RESOLVE_OPS, 1 << azos_devif::NetIdl::OP_RESOLVE);
    if azos_limits::CONSOLE_LOCKDOWN {
        let sound = usize::from(azos_limits::CONSOLE_LOGIN_SOUND);
        assert_eq!(topo.caps_of(tb).len(), 2 + sound, "the name lookup, the read-only root, and a person's sound");
    }
}

/// The four family tools. BEHAVIOR/CONFIG/OTA hold their own
/// endpoint RW only; FLIGHT holds the `flight` endpoint and the drivetrain
/// only under the gate's `flight-tool-drivetrain`, and then the autorun
/// row does not (one writer per motor, and the topology still admits).
/// Under
/// `family-cap-canary` every tool holds its endpoint with `READ` only.
/// None is started by the kernel; the shell may start each only off the
/// console lockdown.
#[test]
fn the_family_tool_rows_hold_their_family_right_and_the_shell_may_launch_them() {
    use azos_abi::cap::CapPerms;
    let topo = default_minimal();
    host_needs!(crate::optional_row(&topo, b"SH.ELF", azos_limits::USERSPACE_SH).is_some(), "CONFIG_USERSPACE_SH=y");
    let sh = crate::shipped_row(&topo, b"SH.ELF");
    use azos_topology::builder::{BEHAVIOR_ROW, FLIGHT_ROW};
    for (img, present) in [
        (&b"FLIGHT.ELF"[..], FLIGHT_ROW),
        (b"BEHAVIOR.ELF", BEHAVIOR_ROW),
        (b"CONFIG.ELF", azos_limits::USERSPACE_CONFIG),
        (b"OTA.ELF", azos_limits::USERSPACE_OTA),
    ] {
        let row = topo.find_task(&MaybeStr::from_bytes(img));
        assert_eq!(row.is_some(), present, "{:?}: a family tool's row follows its USERSPACE_ option", core::str::from_utf8(img));
        let launches = topo.caps_of(sh).iter()
            .any(|c| c.kind == CapKind::Node && c.target == MaybeStr::from_bytes(img));
        assert_eq!(launches, present && !azos_limits::CONSOLE_LOCKDOWN,
                   "{:?}: the shell may start a family tool the domain ships, outside the lockdown", core::str::from_utf8(img));
        let Some(row) = row else {
            continue;
        };
        assert!(!row.start, "{:?} is started by the kernel", core::str::from_utf8(img));
        let caps = topo.caps_of(row);
        let want_perms = if cfg!(feature = "family-cap-canary") { CapPerms::READ } else { CapPerms::RW };
        if img == b"FLIGHT.ELF" {
            if cfg!(feature = "family-cap-canary") {
                assert_eq!(caps.len(), 1);
                assert_eq!((caps[0].kind, caps[0].perms), (CapKind::Endpoint, CapPerms::READ));
                assert_eq!(caps[0].target, MaybeStr::from_bytes(b"flight"));
            } else if cfg!(feature = "flight-tool-drivetrain") && azos_topology::builder::DRIVETRAIN {
                // The drivetrain and the endpoint that arms it: flight is
                // pair-wide (`flight_without_drivetrain`).
                let mut got: Vec<_> = caps.iter()
                    .map(|c| (c.kind, c.perms, c.target.as_str().to_string())).collect();
                got.sort_by(|a, b| a.2.cmp(&b.2));
                assert_eq!(got, [(CapKind::Endpoint, CapPerms::RW, "flight".into()),
                                 (CapKind::Endpoint, CapPerms::RW, "motor.0".into()),
                                 (CapKind::Endpoint, CapPerms::RW, "motor.1".into())]);
            } else {
                assert!(caps.is_empty(), "the drivetrain is the autorun row's");
            }
        } else {
            let name: &[u8] = match img {
                b"BEHAVIOR.ELF" => b"behavior",
                b"CONFIG.ELF" => b"config",
                _ => b"ota",
            };
            assert_eq!(caps.len(), 1);
            assert_eq!((caps[0].kind, caps[0].perms), (CapKind::Endpoint, want_perms));
            assert_eq!(caps[0].target, MaybeStr::from_bytes(name));
        }
    }
    let autorun = topo.find_task(&MaybeStr::from_bytes(b"autorun")).expect("autorun row");
    let autorun_motors = topo.caps_of(autorun).iter().any(|c| c.kind == CapKind::Endpoint && c.target.as_str().starts_with("motor."));
    assert_eq!(autorun_motors,
               azos_topology::builder::DRIVETRAIN && !cfg!(feature = "flight-tool-drivetrain"));
    assert!(topo.admission_check().is_ok(), "one writer per motor");
}

/// **No launch grant names an image the volume does not carry.** Asked
/// both ways for every image of the shell's launch list, the shell keeps
/// the grant exactly when the list says the volume carries it, and no
/// other grant moves; an image the list does not name gets none. In the
/// built topology the grant (outside the lockdown) and the row both follow
/// the image's `USERSPACE_*` option, and one grant is dropped per image
/// left off the volume.
///
/// **Canaries.** `sh-unshipped-launch-canary` keeps every grant;
/// `sh-optin-launch-canary` counts TRACECTL, WHY, RG, FD and KIBI as
/// carried whatever their options say.
/// Mutant `install-row-reversed`.
// covers: CONFIG_USERSPACE_INSTALL test
#[test]
fn the_shell_launches_only_the_images_the_volume_carries() {
    use azos_topology::builder::{sh_launch_kept, SH_LAUNCHES, SH_LAUNCHES_DROPPED};
    let name = |img: &[u8]| String::from_utf8_lossy(img).into_owned();
    for (i, &(img, _)) in SH_LAUNCHES.iter().enumerate() {
        for carried in [false, true] {
            let mut list: Vec<(&[u8], bool)> = SH_LAUNCHES.iter().map(|&(n, _)| (n, true)).collect();
            list[i].1 = carried;
            assert_eq!(sh_launch_kept(img, &list), carried, "{} with carried={carried}", name(img));
            for &(other, _) in list.iter().filter(|&&(n, _)| n != img) {
                assert!(sh_launch_kept(other, &list), "{} moved with {}", name(other), name(img));
            }
        }
    }
    assert!(!sh_launch_kept(b"NOTLISTED.ELF", SH_LAUNCHES), "a grant for an image the list does not name");

    let options: [(&[u8], bool); 20] = [
        (b"TOOLBOX.ELF", azos_limits::USERSPACE_TOOLBOX),
        (b"COREUTIL.ELF", azos_limits::USERSPACE_COREUTIL),
        (b"POWER.ELF", azos_limits::USERSPACE_POWER),
        (b"FLIGHT.ELF", azos_limits::USERSPACE_FLIGHT),
        (b"BEHAVIOR.ELF", azos_limits::USERSPACE_BEHAVIOR),
        (b"CONFIG.ELF", azos_limits::USERSPACE_CONFIG),
        (b"OTA.ELF", azos_limits::USERSPACE_OTA),
        (b"TRACECTL.ELF", azos_limits::USERSPACE_TRACECTL),
        (b"WHY.ELF", azos_limits::USERSPACE_WHY),
        (b"RG.ELF", azos_limits::USERSPACE_RG),
        (b"FD.ELF", azos_limits::USERSPACE_FD),
        (b"KIBI.ELF", azos_limits::USERSPACE_KIBI),
        (b"CAT.ELF", azos_limits::USERSPACE_CAT),
        (b"TRUE.ELF", azos_limits::USERSPACE_TRUE),
        (b"FALSE.ELF", azos_limits::USERSPACE_FALSE),
        (b"PWD.ELF", azos_limits::USERSPACE_PWD),
        (b"BASENAME.ELF", azos_limits::USERSPACE_BASENAME),
        (b"DIRNAME.ELF", azos_limits::USERSPACE_DIRNAME),
        (b"UUTILS.ELF", azos_limits::USERSPACE_UUTILS),
        (b"INSTALL.ELF", azos_limits::USERSPACE_INSTALL),
    ];
    assert_eq!(
        SH_LAUNCHES.iter().map(|&(n, _)| n).collect::<Vec<_>>(),
        options.iter().map(|&(n, _)| n).collect::<Vec<_>>(),
        "the shell's launch list and this test name other images",
    );
    let topo = default_minimal();
    host_needs!(crate::optional_row(&topo, b"SH.ELF", azos_limits::USERSPACE_SH).is_some(), "CONFIG_USERSPACE_SH=y");
    let sh = crate::shipped_row(&topo, b"SH.ELF");
    for (img, on) in options {
        let grant = topo.caps_of(sh).iter()
            .any(|c| c.kind == CapKind::Node && c.perms == CapPerms::EXEC && c.target == MaybeStr::from_bytes(img));
        let allowed = !azos_limits::CONSOLE_LOCKDOWN || matches!(img, b"TOOLBOX.ELF" | b"COREUTIL.ELF" | b"INSTALL.ELF")
            || (img == b"POWER.ELF" && azos_topology::builder::LOCKED_POWER_LAUNCH)
            || azos_topology::builder::COMMANDS.iter().any(|c| c.image == img);
        assert_eq!(grant, on && allowed, "{}: the shell's launch grant under this policy", name(img));
        assert_eq!(topo.find_task(&MaybeStr::from_bytes(img)).is_some(), on, "{}: its row follows its option", name(img));
    }
    assert_eq!(SH_LAUNCHES_DROPPED, options.iter().filter(|&&(_, on)| !on).count(),
               "one grant dropped per image the volume does not carry");
}

/// Flight is pair-wide: a row holding `WRITE` on the `flight` endpoint
/// must hold `WRITE` on both wheels; `READ` alone arms nothing.
///
/// **Canary.** Make `flight_without_drivetrain` always `None`: the
/// one-wheel and no-wheel rows are admitted and this is red.
#[test]
#[cfg(feature = "profile-actuation")]
fn a_row_may_arm_flight_only_with_the_whole_drivetrain() {
    use azos_topology::{parse_caps, AdmissionError, ParseError, Topology};
    let flies = |motors: &str, perm: &str| {
        format!(
            "format = 1\n[task.F.ELF]\ncaps = [ {motors}{{ kind = \"endpoint\", target = \"flight\", perm = \"{perm}\" }} ]\n"
        )
    };
    let m0 = "{ kind = \"endpoint\", target = \"motor.0\", perm = \"rw\" }, ";
    let m1 = "{ kind = \"endpoint\", target = \"motor.1\", perm = \"rw\" }, ";
    let parse = |text: String| {
        let mut topo = Topology::empty();
        parse_caps(text.as_bytes(), &mut topo)
    };
    assert_eq!(parse(flies("", "rw")), Err(ParseError::Admission(AdmissionError::FlightWithoutDrivetrain)));
    assert_eq!(parse(flies(m0, "rw")), Err(ParseError::Admission(AdmissionError::FlightWithoutDrivetrain)));
    assert_eq!(parse(flies(&format!("{m0}{m1}"), "rw")), Ok(()));
    assert_eq!(parse(flies("", "r")), Ok(()), "READ arms nothing");
}

/// **A Linux row reads where it always could and writes only where its
/// row says.** Every Linux row holds the read-only root directory (its
/// guest opens `/fat/...` read-only: the personality, or `lxrt` through
/// `root_dir()`, finds it) and `/tmp` read-write, and no other tree. A
/// read-write `/` would let every guest write the volume.
///
/// **Canary.** Grant `/` read-write (`ROOT_LENT` with `DirRights::ALL`): the
/// write assertion goes red.
#[test]
fn linux_rows_hold_the_read_only_root_and_write_only_their_trees() {
    use azos_abi::cap::{CapKind, CapPerms};
    let topo = default_minimal();
    for row in topo.tasks().iter().filter(|r| r.abi == azos_topology::PersonalityId::LINUX) {
        let trees: Vec<_> = topo.caps_of(row).iter()
            .filter(|c| c.kind == CapKind::Node && c.target.as_bytes().first() == Some(&b'/'))
            .collect();
        let root = trees.iter().find(|c| c.target.as_bytes() == b"/")
            .unwrap_or_else(|| panic!("{} holds no root directory", row.name.as_str()));
        assert_eq!(root.perms, CapPerms::READ, "{}: the root directory writes", row.name.as_str());
        let scratch = azos_topology::builder::scratch_of(&topo, row);
        for c in trees.iter().filter(|c| c.dir_rights().is_some_and(|r| r.changes())) {
            let t = c.target.as_bytes();
            assert!((azos_limits::SHARED_TMP && t == azos_topology::builder::SCRATCH_ROOT) || Some(t) == scratch,
                "{} writes {}", row.name.as_str(), c.target.as_str());
        }
    }
}

/// The trees a row holds: its `Node` grants on a path, with their rights.
fn trees_of<'a>(topo: &'a azos_topology::Topology<'a>, row: &azos_topology::TaskSpec<'a>) -> Vec<(&'a [u8], bool)> {
    use azos_abi::cap::CapKind;
    topo.caps_of(row).iter()
        .filter(|c| c.kind == CapKind::Node && c.target.as_bytes().first() == Some(&b'/'))
        .map(|c| (c.target.as_str().as_bytes(), c.dir_rights().is_some_and(|r| r.changes())))
        .collect()
}

/// **A built-in row asks for the classes its program uses.** Only the shell and the test images, which start programs and give
/// them a directory to work in, may lend one; a service that keeps its own files lists none and, but the installer, removes none; the component
/// manager makes and empties the scratches and opens no file there.
///
/// **Canary (mutant `row-dir-lends`).** The directory of a service is granted with every class.
#[test]
fn rows_hold_only_their_classes() {
    use azos_abi::cap::DirRights;
    use azos_topology::builder as b;
    let topo = default_minimal();
    // `ABICHILD.ELF` is a row of the test builds alone.
    let lenders: [&[u8]; 5] = [b"SH.ELF", b"autorun", b"LXHELLO.ELF", b"LXTHR.ELF", b"ABICHILD.ELF"];
    for row in topo.tasks() {
        for c in topo.caps_of(row) {
            let lends = c.dir_rights().is_some_and(|r| r.meets(DirRights::LEND));
            assert!(!lends || lenders.contains(&row.name.as_bytes()), "{} may lend {}", row.name.as_str(), c.target.as_str());
        }
    }
    let keeps = DirRights::READ | DirRights::APPEND | DirRights::CREATE | DirRights::MODIFY;
    let manages = DirRights::LIST | DirRights::CREATE | DirRights::DELETE;
    for (image, dir, want) in [
        (&b"LOGD.ELF"[..], b::LOGD_TREE, keeps),
        (b"AUDREF.ELF", b::AUDREF_TREE, keeps),
        (b"PKGD.ELF", b"/fat/PKG", keeps | DirRights::DELETE),
        (b"PKGD.ELF", b::PKG_MOUNT, DirRights::WORK),
        (b"SH.ELF", azos_topology::types::USB_VOLUME_PATH, DirRights::ALL),
        (b"SSHD.ELF", b::FAT_TREE, keeps),
        (b"TRACECTL.ELF", b::FAT_TREE, keeps),
        (b"KIBI.ELF", b::FAT_TREE, keeps),
        (b"WHY.ELF", b::FAT_TREE, DirRights::READ),
        (b"VMMD.ELF", b::VMMD_TREE, DirRights::READ | DirRights::MODIFY),
        (b"COMPMGR.ELF", b::SCRATCH_ROOT, manages),
    ] {
        let Some(row) = topo.tasks().iter().find(|t| t.name.as_bytes() == image) else { continue };
        for c in topo.caps_of(row).iter().filter(|c| c.target.as_bytes() == dir) {
            assert_eq!(c.dir_rights(), Some(want), "{} on {}", row.name.as_str(), c.target.as_str());
        }
    }
}

/// Does the tree rooted at `root` cover `path` (the path itself or beneath it)?
fn covers(root: &[u8], path: &[u8]) -> bool {
    root == b"/" || path == root || (path.starts_with(root) && path.get(root.len()) == Some(&b'/'))
}

/// **A narrowed row holds the one directory its program opens beneath.**
/// Each row below holds no root directory, and its trees name one
/// directory (`libsys::fs::own_dir`): the only tree, or the only one held
/// read-only with the write trees beneath it. That directory is the one
/// its program names its files from, whose spelling the program's source
/// carries. A row and a program that disagreed would open the wrong files.
///
/// **Canary.** `narrowed-root-canary`: the rows that read `/fat` hold
/// the root directory instead.
#[test]
fn narrowed_rows_hold_their_dir() {
    use azos_topology::builder::{AUDREF_TREE, FAT_TREE, LOGD_TREE, VMMD_TREE};
    let src = |p: &str| std::fs::read_to_string(format!("{}/../../../{p}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    use azos_topology::builder as b;
    let rows: &[(&[u8], bool, &[u8], &str, &str)] = &[
        (b"LOGD.ELF", azos_limits::USERSPACE_LOGD, LOGD_TREE, "userspace/services/logd/src/main.rs", "sys::fs::own_dir()"),
        (b"AUDREF.ELF", b::AUDREF_ROW, AUDREF_TREE, "userspace/services/audref/src/main.rs", "sys::fs::own_dir()"),
        (b"TRACECTL.ELF", azos_limits::USERSPACE_TRACECTL, FAT_TREE, "userspace/services/tracectl/src/main.rs", "const OWN: &[u8] = b\"/fat\";"),
        (b"VMMD.ELF", b::VMMD_ROW, VMMD_TREE, "userspace/services/vmmd/src/main.rs", "const DISK: &[u8] = b\"DISK.IMG\\0\";"),
        (b"SSHD.ELF", b::SSHD_ROW, FAT_TREE, "userspace/services/sshd/src/main.rs", "const OWN: &[u8] = b\"/fat\";"),
        (b"MLSRV.ELF", azos_limits::USERSPACE_MLSRV, FAT_TREE, "userspace/services/infsrv/src/volume.rs", "pub const OWN: &[u8] = b\"/fat\";"),
        (b"PKGD.ELF", b::PKGD_ROW, FAT_TREE, "userspace/services/pkgd/src/main.rs", "const OWN: &[u8] = b\"/fat\";"),
        (b"STRESS.ELF", b::STRESS_ROW, FAT_TREE, "userspace/tests/stress/src/filed.rs", "sys::fs::open_own(NAME,"),
        (b"WHY.ELF", azos_limits::USERSPACE_WHY, FAT_TREE, "userspace/services/why/src/main.rs", "const OWN: &str = \"fat\";"),
        (b"AZPKG.ELF", b::PKGD_ROW, FAT_TREE, "userspace/services/azpkg/src/main.rs", "const OWN: &[u8] = b\"/fat\";"),
        (b"COMPCLI.ELF", b::COMPCLI_ROW, FAT_TREE, "userspace/services/companion_client/src/main.rs", "sys::fs::open_own(sys::cstr!(b\"CONFIG.INI\"),"),
    ];
    let topo = default_minimal();
    for &(image, ships, dir, file, needle) in rows {
        let Some(row) = crate::optional_row(&topo, image, ships) else { continue };
        let name = String::from_utf8_lossy(image);
        let trees = trees_of(&topo, row);
        assert!(trees.iter().all(|t| t.0 != b"/"), "{name} holds the root directory");
        let readers: Vec<_> = trees.iter().filter(|t| !t.1).collect();
        let own = if trees.len() == 1 { trees[0].0 } else {
            assert_eq!(readers.len(), 1, "{name}: no one directory names {trees:?}");
            readers[0].0
        };
        assert_eq!(own, dir, "{name}'s own directory");
        let volume = |t: &(&[u8], bool)| azos_limits::PKG_VOLUME && image == b"PKGD.ELF" && *t == (b::PKG_MOUNT, true);
        assert!(trees.iter().all(|t| covers(own, t.0) || volume(t)), "{name}: a tree outside {}", String::from_utf8_lossy(own));
        assert!(src(file).contains(needle), "{file} does not name its directory as `{needle}`");
    }
}

/// **A private scratch has a manager to make it**: nothing else creates the
/// directory a row is granted beneath `/tmp`, and a write beneath a missing
/// directory fails. Kconfig `SHARED_TMP` is not asked without the component
/// manager.
///
/// **Canary.** Ask `SHARED_TMP` without `USERSPACE_COMPMGR` (the config this
/// builds under then has private scratch and no manager): this goes red.
#[test]
fn private_scratch_requires_compmgr() {
    assert!(!azos_topology::builder::PRIVATE_SCRATCH || azos_topology::builder::COMPMGR_ROW);
}

/// **Every row's scratch is its own.** Without Kconfig `SHARED_TMP` each
/// row that writes beneath `/tmp` writes only its own directory there,
/// which no other row but the component manager (who makes it) may
/// change, and which a row without the root directory cannot open at
/// all. The libsys search bound is the kernel's count of seeded trees.
///
/// **Canary.** `shared-scratch-canary`: the rows share `/tmp`.
#[test]
fn scratch_is_private_per_row() {
    use azos_topology::builder::{scratch_of, SCRATCH_ROOT, TASK_COMPMGR_IMAGE};
    let fs = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../crates/core/libsys/src/fs.rs")).unwrap();
    assert!(fs.contains(&format!("pub const SEEDED_TREES: u32 = {};", crate::file_cap::MAX_TREES)));
    assert_eq!(SCRATCH_ROOT, crate::file_cap::SCRATCH_ROOT, "the kernel guards the tree the scratch is in");
    let topo = default_minimal();
    if azos_limits::SHARED_TMP {
        assert!(topo.tasks().iter().all(|r| scratch_of(&topo, r).is_none()));
        return;
    }
    let owned: Vec<(&str, &[u8])> = topo.tasks().iter()
        .filter_map(|r| scratch_of(&topo, r).map(|p| (r.name.as_str(), p))).collect();
    let sh = topo.find_task(&MaybeStr::from_bytes(b"SH.ELF")).is_some();
    assert!(!sh || owned.iter().any(|o| o.0 == "SH.ELF"), "the shell has no scratch of its own: {owned:?}");
    for (i, a) in owned.iter().enumerate() {
        assert!(owned[i + 1..].iter().all(|b| !covers(a.1, b.1) && !covers(b.1, a.1)), "{a:?} overlaps another scratch");
    }
    let mut distinct: Vec<&[u8]> = Vec::new();
    for row in topo.tasks() {
        let me = row.name.as_str();
        let trees = trees_of(&topo, row);
        for t in &trees {
            if !distinct.contains(&t.0) {
                distinct.push(t.0);
            }
        }
        let wide = trees.iter().any(|t| t.0 == b"/");
        for &(owner, path) in owned.iter().filter(|o| o.0 != me) {
            for t in &trees {
                if !covers(t.0, path) {
                    continue;
                }
                if me == core::str::from_utf8(TASK_COMPMGR_IMAGE).unwrap() {
                    assert_eq!(t.0, SCRATCH_ROOT);
                    continue;
                }
                assert!(!t.1, "{me} may change {owner}'s scratch through {}", String::from_utf8_lossy(t.0));
                assert!(wide, "{me} may open {owner}'s scratch through {}", String::from_utf8_lossy(t.0));
            }
        }
    }
    assert!(distinct.len() <= crate::file_cap::MAX_TREES, "{} distinct trees: {distinct:?}", distinct.len());
}

/// **Every tree of a build with every row has a place.** The hypervisor's, the installer's, the records', the USB volume's,
/// the Linux test rows' and the file test rows' trees are 17; past the table, the last one a row names would be refused at its
/// spawn.
/// Mutant `trees-sixteen`: the table holds 16.
#[test]
fn every_row_tree_fits() {
    const TREES: [&[u8]; 17] = [
        b"/", b"/tmp", b"/fat", b"/tmp/captest.d", b"/fat/VM", b"/fat/AUDIT", b"/pkg", b"/fat/PKG", b"/fat/LOG", b"/usb",
        b"/tmp/SH", b"/tmp/COREUTIL", b"/tmp/KIBI", b"/tmp/LXHELLO", b"/tmp/LXTHR", b"/tmp/ntest.d", b"/fat/NTEST.D",
    ];
    for t in TREES {
        assert!(crate::file_cap::tree_resource(t).is_some(), "{} has no place", String::from_utf8_lossy(t));
    }
}
