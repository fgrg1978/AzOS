// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// What each class of a directory lets its holder do (`DirRights`), asked through the calls themselves against the recording
// filesystem of `subdir_caps.rs`, which includes this file.

const LOG_FLAGS: OpenFlags = OpenFlags::WRITE.union(OpenFlags::APPEND);

/// Every call on a directory, on `/fat/a.TXT` through `d`, with its answer.
fn every_call(page: *mut u8, d: u64) -> Vec<(&'static str, i64)> {
    use azos_abi::invoke::UNLINK_DIR;
    let n = name(page, b"a.TXT\0");
    let out = SCRATCH as u64 + 0x800;
    vec![
        ("list", sys_readdirat(d, n, 0, out, 0x800).map_or_else(|e| e, |_| 0)),
        ("open to read", sys_file_openat_typed(d, n, OpenFlags::READ.bits())),
        ("open to add", sys_file_openat_typed(d, n, LOG_FLAGS.bits())),
        ("open to write", sys_file_openat_typed(d, n, OpenFlags::WRITE.bits())),
        ("make a file", sys_file_openat_typed(d, n, (OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::NEW).bits())),
        ("mkdir", sys_mkdirat(d, n)),
        ("unlink", sys_unlinkat(d, n, 0)),
        ("rmdir", sys_unlinkat(d, n, UNLINK_DIR)),
        ("truncate", sys_truncateat(d, n, 0)),
        ("times", sys_settimesat(d, n, 1, 1)),
    ]
}

/// **Each class lets its own calls through and no other's.** A refused one never reaches the filesystem.
#[test]
fn class_opens_only_its_calls() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    host_needs!(azos_caps::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let table: [(DirRights, &[&str]); 7] = [
        (DirRights::LIST, &["list"]),
        (DirRights::READ, &["open to read"]),
        (DirRights::APPEND, &["open to add"]),
        (DirRights::CREATE, &["make a file", "mkdir"]),
        (DirRights::MODIFY, &["open to add", "open to write", "truncate", "times"]),
        (DirRights::DELETE, &["unlink", "rmdir"]),
        (DirRights::LEND, &[]),
    ];
    for (class, may) in table {
        cap_store::reset(PARENT);
        let d = grant(PARENT, "/fat", class);
        let _ = calls();
        let answers = every_call(page, d);
        let reached: Vec<&str> = answers.iter().filter(|a| a.1 == FS_ANSWER).map(|a| a.0).collect();
        assert_eq!(reached, may, "{class:?}");
        assert_eq!(calls().len(), may.len(), "{class:?}: a refused call reached the filesystem");
        for (call, r) in answers.iter().filter(|a| a.1 != FS_ANSWER) {
            assert!([ecapperms(), Status::Denied.to_syscall_ret()].contains(r), "{class:?} {call}: {r}");
        }
    }
    cap_store::reset(PARENT);
    let d = grant(PARENT, "/fat", DirRights::WORK);
    assert!(every_call(page, d).iter().all(|a| a.1 == FS_ANSWER), "all of them together");
}

/// **Who may only make names never opens a file that is there.** The filesystem is asked for a new file; one that may rewrite
/// too is asked as the caller said.
#[test]
fn maker_opens_only_new_file() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    host_needs!(azos_caps::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let asked = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE;
    let new = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::NEW;
    for (held, want) in [(DirRights::CREATE, new), (DirRights::CREATE | DirRights::APPEND, new), (DirRights::CREATE | DirRights::MODIFY, asked)] {
        cap_store::reset(PARENT);
        let d = grant(PARENT, "/fat", held);
        let _ = calls();
        assert_eq!(sys_file_openat_typed(d, name(page, b"a.TXT\0"), asked.bits()), FS_ANSWER);
        assert_eq!(calls(), vec![format!("open /fat /fat/a.TXT {:#x}", want.bits())], "{held:?}");
    }
    // A log: it makes the file if it is not there and adds to it if it is.
    cap_store::reset(PARENT);
    let d = grant(PARENT, "/fat", DirRights::CREATE | DirRights::APPEND);
    let log = LOG_FLAGS | OpenFlags::CREATE;
    assert_eq!(sys_file_openat_typed(d, name(page, b"a.TXT\0"), log.bits()), FS_ANSWER);
    assert_eq!(calls().last(), Some(&format!("open /fat /fat/a.TXT {:#x}", log.bits())));
}

/// **A rename takes one name away and makes another**, and replaces a file only where names may be taken away. A file that
/// changes directory has to be one the caller may read.
#[test]
fn a_rename_needs_both_names() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    host_needs!(azos_caps::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let ren = |d: u64, a: &str, b: &str| {
        let from = name(page, format!("{a}\0").as_bytes());
        let to = format!("{b}\0");
        unsafe { core::ptr::copy_nonoverlapping(to.as_ptr(), page.add(0x400), to.len()) };
        sys_renameat(d, from, from + 0x400)
    };
    let refused = Status::Denied.to_syscall_ret();
    let both = DirRights::DELETE | DirRights::CREATE;
    for (held, same, other) in [
        (DirRights::DELETE, refused, refused),
        (DirRights::CREATE | DirRights::MODIFY, refused, refused),
        (both, FS_ANSWER, refused),
        (both | DirRights::READ, FS_ANSWER, FS_ANSWER),
    ] {
        cap_store::reset(PARENT);
        let d = grant(PARENT, "/fat", held);
        assert_eq!(ren(d, "a.TXT", "b.TXT"), same, "{held:?} in one directory");
        assert_eq!(ren(d, "a.TXT", "D/a.TXT"), other, "{held:?} to another");
    }

    cap_store::reset(PARENT);
    let root = grant(PARENT, "/", DirRights::VIEW);
    let _ = grant(PARENT, "/fat/IN", both | DirRights::READ);
    let _ = grant(PARENT, "/fat/OUT", DirRights::CREATE);
    let _ = calls();
    assert_eq!(ren(root, "fat/IN/a.TXT", "fat/OUT/a.TXT"), FS_ANSWER);
    assert_eq!(ren(root, "fat/IN/a.TXT", "fat/IN/b.TXT"), FS_ANSWER);
    assert_eq!(calls(), vec!["NoReplace / /fat/IN/a.TXT /fat/OUT/a.TXT", "rename / /fat/IN/a.TXT /fat/IN/b.TXT"]);
}

/// **A file goes on to another task only if its directory may be lent**: each directory that gave a part of the open has to
/// say so.
#[test]
fn file_lent_as_its_directory() {
    use crate::dir_gate::admit_open;
    let _g = serial();
    let _u = Uninstall;
    let _ = scene();
    let lend = |d: u64, f: OpenFlags| admit_open(d, b"/fat/a.TXT", f).map(|a| a.lend);
    let rw = OpenFlags::READ_WRITE;
    let kept = grant(PARENT, "/fat", DirRights::WORK);
    assert_eq!((lend(kept, OpenFlags::READ), lend(kept, rw)), (Ok(false), Ok(false)));
    cap_store::reset(PARENT);
    let lent = grant(PARENT, "/fat", DirRights::ALL);
    assert_eq!((lend(lent, OpenFlags::READ), lend(lent, rw)), (Ok(true), Ok(true)));
    cap_store::reset(PARENT);
    let root = grant(PARENT, "/", DirRights::VIEW);
    let _ = grant(PARENT, "/fat", DirRights::ALL);
    assert_eq!(lend(root, rw), Ok(false), "the root gave the reading and may not be lent");
}

/// **A rename shows nothing that was hidden.** The trees of a row may list or read more at the new name, or at a place beneath it,
/// than at the old one: then the rename is refused, in one directory too, through a handle the program minted too, however the name
/// is spelled, and a swap both ways.
#[test]
fn rename_shows_no_more() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    host_needs!(azos_caps::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let ren = |d: u64, a: &str, b: &str, mode: azos_abi::fs::RenameMode| {
        let from = name(page, format!("{a}\0").as_bytes());
        let to = format!("{b}\0");
        unsafe { core::ptr::copy_nonoverlapping(to.as_ptr(), page.add(0x400), to.len()) };
        super::sys_renameat_as(d, from, from + 0x400, mode as u64)
    };
    use azos_abi::fs::RenameMode::{Exchange, NoReplace};
    let refused = Status::Denied.to_syscall_ret();
    let names = DirRights::CREATE | DirRights::DELETE;
    for shown in [DirRights::LIST, DirRights::READ, DirRights::VIEW] {
        cap_store::reset(PARENT);
        let d = grant(PARENT, "/fat/D", names);
        let _ = grant(PARENT, "/fat/D/OUT", shown);
        assert_eq!(ren(d, "SECRET", "OUT", NoReplace), refused, "{shown:?}");
        assert_eq!(ren(d, "OUT", "SECRET", Exchange), refused, "{shown:?}: a swap");
        assert_eq!(ren(d, "OUT", "SECRET", NoReplace), FS_ANSWER, "{shown:?}: to where less is shown");
        let _ = grant(PARENT, "/fat/D/SECRET", shown);
        assert_eq!(ren(d, "SECRET", "OUT", NoReplace), FS_ANSWER, "{shown:?} at both");
        assert_eq!(ren(d, "OTHER", "out", NoReplace), refused, "{shown:?}: the same name on this volume");

        cap_store::reset(PARENT);
        let d = grant(PARENT, "/fat/D", names);
        let _ = grant(PARENT, "/fat/D/OUT/IN", shown);
        assert_eq!(ren(d, "SECRET", "OUT", NoReplace), refused, "{shown:?} beneath the new name");
        assert_eq!(ren(d, "SECRET", "OUTER", NoReplace), FS_ANSWER, "{shown:?}: beneath another name");
        let _ = grant(PARENT, "/fat/D/SECRET/IN", shown);
        assert_eq!(ren(d, "SECRET", "OUT", NoReplace), FS_ANSWER, "{shown:?} beneath both");

        if ON {
            cap_store::reset(PARENT);
            let d = grant(PARENT, "/fat/D", names);
            let _ = grant(PARENT, "/fat/D/X/OUT", shown);
            let x = sub(page, d, b"X\0", names) as u64;
            assert_eq!(ren(x, "SECRET", "OUT", NoReplace), refused, "{shown:?} through another tree than the handle");
            assert_eq!(ren(x, "SECRET", "ELSE", NoReplace), FS_ANSWER);
        }
    }
}

/// **A mint is judged before the name is looked at**: who lacks the class asked hears the same for a directory, a file and nothing.
#[test]
fn refused_mint_says_nothing() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    host_needs!(ON && azos_caps::cap::SLOT_EXT, "CONFIG_FS_SUBDIR_CAPS=y+CONFIG_CAP_SLOT_EXT=y");
    let d = grant(PARENT, "/fat", DirRights::APPEND);
    let _ = calls();
    for n in [&b"D\0"[..], b"F.TXT\0", b"MISSING\0"] {
        assert_eq!(sub(page, d, n, DirRights::READ), ecapperms(), "{}", s(n));
    }
    assert_eq!(calls(), Vec::<String>::new(), "the filesystem was asked");
}

/// **A program starts others where it was started.** A working directory is lent with `LEND`: the child lends it on, and its child
/// too. The one of a `jail` is not, and stays with its program.
#[test]
fn working_dir_goes_two_deep() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    let fat = grant(PARENT, "/fat", DirRights::ALL);
    for (rights, onward) in [(DirRights::ALL, true), (DirRights::WORK, false)] {
        cap_store::reset(CHILD);
        let job = sub(page, fat, b"JOB\0", DirRights::ALL) as u64;
        let roles = spawn_with(&[lend(job, Role::Dir, rights)], dir_row()).expect("lent");
        let held = azos_abi::ushell::role_entry(&roles, Role::Dir).expect("the role").handle as u64;
        let next = plan(CHILD, &[lend(held, Role::Dir, rights)]);
        assert_eq!(next.is_ok(), onward, "{rights:?}");
        assert!(onward || matches!(next, Err(Status::CapPerms)));
    }
}

/// **The scratch root lists the caller's own scratch.** Through the read-only root the names of the other rows' are left out; the
/// component manager, whose directory is the scratch root itself, sees them all.
#[test]
fn scratch_names_are_the_owners() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    let list = |d: u64, n: &[u8]| {
        let at = name(page, n);
        let r = sys_readdirat(d, at, 0, SCRATCH as u64 + 0x800, 0x800).expect("listed");
        let filled = unsafe { core::slice::from_raw_parts(page.add(0x800), r.used) };
        assert!(r.end);
        azos_abi::fs::DirItems::new(filled).map(|e| s(e.name)).collect::<Vec<_>>()
    };
    let all = ["KIBI", "SH", "LXHELLO"];
    let private = !azos_limits::SHARED_TMP;
    let root = grant(PARENT, "/", DirRights::VIEW);
    assert_eq!(list(root, b"tmp\0"), if private { vec![] } else { all.to_vec() });
    let _ = grant(PARENT, "/tmp/SH", DirRights::WORK);
    assert_eq!(list(root, b"tmp\0"), if private { vec!["SH"] } else { all.to_vec() });
    cap_store::reset(PARENT);
    let manager = grant(PARENT, "/tmp", DirRights::LIST);
    assert_eq!(list(manager, b".\0"), all);
}
