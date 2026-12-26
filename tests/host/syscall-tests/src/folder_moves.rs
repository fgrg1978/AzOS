// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A minted directory is the folder, not its name: what a rename, a swap, a removal and an unmount do to the handles on it, through
// the calls themselves against a file system that has names and folders. `subdir_caps.rs` includes this file.

/// Folders by path, each with a number that never repeats. `/fat` takes names that differ in case for one.
#[derive(Default)]
struct World {
    at: std::collections::BTreeMap<String, u64>,
    made: u64,
    /// The folder each open was made beneath.
    beneath: Vec<Option<u64>>,
}

static WORLD: Mutex<Option<World>> = Mutex::new(None);

fn world<R>(f: impl FnOnce(&mut World) -> R) -> R {
    f(WORLD.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_default())
}

fn spelled(p: &[u8]) -> String {
    let p = s(p);
    if p.starts_with("/fat") { p.to_ascii_uppercase().replacen("/FAT", "/fat", 1) } else { p }
}

impl World {
    fn make(&mut self, p: &str) -> u64 {
        self.made += 1;
        self.at.insert(spelled(p.as_bytes()), self.made);
        self.made
    }

    fn under(&self, p: &str) -> Vec<String> {
        let below = format!("{p}/");
        self.at.keys().filter(|k| *k == p || k.starts_with(&below)).cloned().collect()
    }

    fn shift(&mut self, from: &str, to: &str) -> Vec<(String, u64)> {
        self.under(from).into_iter().map(|k| (format!("{to}{}", &k[from.len()..]), self.at.remove(&k).unwrap())).collect()
    }
}

struct Named;

impl crate::file_ops::FileOps for Named {
    fn open_at(&self, r: &[u8], _: &[u8], _: OpenFlags) -> i64 {
        world(|w| {
            let id = w.at.get(&spelled(r)).copied();
            w.beneath.push(id);
        });
        FS_ANSWER
    }
    fn close(&self, _: i32) -> i64 { unreachable!() }
    fn read(&self, _: i32, _: azos_abi::fs::Place, _: &mut [u8]) -> i64 { unreachable!() }
    fn write(&self, _: i32, _: azos_abi::fs::Place, _: &[u8]) -> i64 { unreachable!() }
    fn dup(&self, _: i32) -> i64 { unreachable!() }
    fn mkdir(&self, _: &[u8], p: &[u8]) -> i64 { world(|w| w.make(&s(p))); 0 }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { unreachable!() }
    fn rmdir(&self, _: &[u8], p: &[u8]) -> i64 {
        world(|w| if w.at.remove(&spelled(p)).is_some() { 0 } else { Status::NotFound.to_syscall_ret() })
    }
    fn rename_as(&self, _: &[u8], a: &[u8], b: &[u8], mode: azos_abi::fs::RenameMode) -> i64 {
        world(|w| {
            let (a, b) = (spelled(a), spelled(b));
            if w.under(&a).is_empty() {
                return Status::NotFound.to_syscall_ret();
            }
            if a.ends_with("/TORN") {
                return Status::Io.to_syscall_ret();
            }
            use azos_abi::fs::RenameMode::{Exchange, Replace};
            match (mode, w.under(&b).len()) {
                (Exchange, _) | (_, 0) => {}
                // As azvol does: a folder takes the place of an empty one.
                (Replace, 1) => drop(w.at.remove(&b)),
                _ => return Status::Exists.to_syscall_ret(),
            }
            let mut moved = w.shift(&a, &b);
            moved.extend(w.shift(&b, &a));
            w.at.extend(moved);
            0
        })
    }
    fn names_fold(&self, p: &[u8]) -> Option<usize> { p.starts_with(b"/fat").then_some(4) }
    fn release_all(&self, _: u32) -> usize { unreachable!() }
    fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { unreachable!() }
    fn stat_beneath(&self, _: &[u8], p: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
        world(|w| w.at.get(&spelled(p)).copied()).ok_or(Status::NotFound.to_syscall_ret())?;
        Ok(azos_abi::fs::Stat { size: 0, kind: azos_abi::fs::NodeKind::Dir, rights: CapPerms::READ, atime: 0, mtime: 0, ctime: 0 })
    }
}

static NAMED: Named = Named;

/// [`scene`] over [`Named`] with the folders `made`, whose numbers it answers.
fn folders<const N: usize>(made: [&str; N]) -> (*mut u8, [u64; N]) {
    let page = scene();
    crate::file_ops::set_file_ops(&NAMED);
    world(|w| *w = World::default());
    (page, made.map(|p| world(|w| w.make(p))))
}

/// The folder an open through `d` is made beneath; the refusal otherwise.
fn opened(page: *mut u8, d: u64) -> Result<u64, i64> {
    world(|w| w.beneath.clear());
    match open(page, d, b"X.TXT\0") {
        FS_ANSWER => Ok(world(|w| w.beneath.pop()).flatten().expect("beneath a folder that is there")),
        refused => Err(refused),
    }
}

fn move_to(page: *mut u8, d: u64, a: &str, b: &str, mode: azos_abi::fs::RenameMode) -> i64 {
    let from = name(page, format!("{a}\0").as_bytes());
    let to = format!("{b}\0");
    unsafe { core::ptr::copy_nonoverlapping(to.as_ptr(), page.add(0x400), to.len()) };
    super::sys_renameat_as(d, from, from + 0x400, mode as u64)
}

fn stale() -> i64 { Status::CapStale.to_syscall_ret() }

/// **A handle goes where its folder goes**, when it is renamed or one above it is, however the name was spelled, and a new folder
/// that takes the old name is not it. What the row granted is a place and stays one.
///
/// **Canary.** `folder-stays-at-name-canary`: the handle keeps the name, and opens beneath the new folder.
#[test]
fn handle_follows_its_folder() {
    use azos_abi::fs::RenameMode::NoReplace;
    let _g = serial();
    let _u = Uninstall;
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    let (page, [a, b, _]) = folders(["/fat/A", "/fat/A/B", "/fat/AB"]);
    let fat = grant(PARENT, "/fat", DirRights::ALL);
    let place = grant(PARENT, "/fat/A", DirRights::VIEW);
    let ha = sub(page, fat, b"A\0", DirRights::WORK) as u64;
    let hb = sub(page, ha, b"b\0", DirRights::VIEW) as u64;
    let beside = sub(page, fat, b"AB\0", DirRights::VIEW) as u64;
    assert_eq!((opened(page, ha), opened(page, hb)), (Ok(a), Ok(b)));
    assert_eq!(move_to(page, fat, "a", "LONGER/NAME", NoReplace), 0);
    let new = world(|w| w.make("/fat/A"));
    assert_eq!((opened(page, ha), opened(page, hb)), (Ok(a), Ok(b)), "the folders, not who has their names now");
    assert_eq!(path_of(PARENT, hb), "/fat/LONGER/NAME/b");
    assert_eq!(path_of(PARENT, beside), "/fat/AB", "a name that starts alike is another folder");
    assert_eq!(opened(page, place), Ok(new), "a place");
    assert_eq!(move_to(page, ha, "B", "C", NoReplace), 0, "through the handle that moved");
    assert_eq!(opened(page, hb), Ok(b));
    assert_eq!(path_of(PARENT, hb), "/fat/LONGER/NAME/C");
}

/// **A swap moves both, a refused rename moves nothing.**
#[test]
fn swap_moves_both_folders() {
    use azos_abi::fs::RenameMode::{Exchange, NoReplace};
    let _g = serial();
    let _u = Uninstall;
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    let (page, [a, inner, b]) = folders(["/tmp/a", "/tmp/a/in", "/tmp/bbbb"]);
    let tmp = grant(PARENT, "/tmp", DirRights::ALL);
    let [ha, hi, hb] = [&b"a\0"[..], b"a/in\0", b"bbbb\0"].map(|n| sub(page, tmp, n, DirRights::VIEW) as u64);
    assert_eq!(move_to(page, tmp, "a", "bbbb", NoReplace), Status::Exists.to_syscall_ret());
    assert_eq!(move_to(page, tmp, "A", "c", NoReplace), Status::NotFound.to_syscall_ret(), "case tells names apart here");
    assert_eq!([ha, hi, hb].map(|h| path_of(PARENT, h)), ["/tmp/a", "/tmp/a/in", "/tmp/bbbb"]);
    assert_eq!(move_to(page, tmp, "a", "bbbb", Exchange), 0);
    assert_eq!([ha, hi, hb].map(|h| path_of(PARENT, h)), ["/tmp/bbbb", "/tmp/bbbb/in", "/tmp/a"]);
    assert_eq!([ha, hi, hb].map(|h| opened(page, h)), [Ok(a), Ok(inner), Ok(b)]);
}

/// **A folder put in the place of an empty one ends the handles on that one.** They never name what is at either name later.
///
/// **Canary (mutant `folder-replaced-as-a-swap`).** They go to the old name, and open beneath the next folder made there.
#[test]
fn replaced_folder_ends_its_handles() {
    use azos_abi::fs::RenameMode::Replace;
    let _g = serial();
    let _u = Uninstall;
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    let (page, [a, _]) = folders(["/tmp/a", "/tmp/b"]);
    let tmp = grant(PARENT, "/tmp", DirRights::ALL);
    let [ha, hb] = [&b"a\0"[..], b"b\0"].map(|n| sub(page, tmp, n, DirRights::VIEW) as u64);
    assert_eq!(move_to(page, tmp, "a", "b", Replace), 0);
    world(|w| w.make("/tmp/a"));
    assert_eq!((opened(page, ha), opened(page, hb)), (Ok(a), Err(stale())));
}

/// **Only the volume's own names fold.** The path of its mount is looked up byte for byte, so `/FAT` is another place than `/fat`, and
/// what happens in one moves and ends nothing in the other.
///
/// **Canary (mutant `folder-mount-folds`).** A rename under `/fat` takes the handle on `/FAT/a` along.
#[test]
fn mount_name_never_folds() {
    use azos_abi::{fs::RenameMode::NoReplace, invoke::UNLINK_DIR};
    let _g = serial();
    let _u = Uninstall;
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    let (page, [other, a, _]) = folders(["/FAT/A", "/fat/A", "/fat/C"]);
    let (root, fat) = (grant(PARENT, "/", DirRights::ALL), grant(PARENT, "/fat", DirRights::ALL));
    let beside = sub(page, root, b"FAT/A\0", DirRights::VIEW) as u64;
    let ha = sub(page, fat, b"A\0", DirRights::VIEW) as u64;
    assert_eq!(move_to(page, fat, "a", "B", NoReplace), 0);
    assert_eq!(sys_unlinkat(fat, name(page, b"c\0"), UNLINK_DIR), 0);
    assert_eq!((opened(page, beside), opened(page, ha)), (Ok(other), Ok(a)));
    assert_eq!(path_of(PARENT, beside), "/FAT/A");
}

/// **After an error of the medium nobody knows which name the folder has**: its handles end, at both names.
#[test]
fn torn_rename_ends_the_handles() {
    use azos_abi::fs::RenameMode::NoReplace;
    let _g = serial();
    let _u = Uninstall;
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    let (page, _) = folders(["/tmp/TORN"]);
    let tmp = grant(PARENT, "/tmp", DirRights::ALL);
    let h = sub(page, tmp, b"TORN\0", DirRights::VIEW) as u64;
    assert_eq!(move_to(page, tmp, "TORN", "x", NoReplace), Status::Io.to_syscall_ret());
    assert_eq!(opened(page, h), Err(stale()));
}

/// **A folder that is no more has no handle**: every call through it is `CapStale`, and a new folder of the name does not bring it
/// back. So for a volume taken out, whatever is put there later.
#[test]
fn removed_folder_ends_its_handles() {
    use azos_abi::invoke::UNLINK_DIR;
    let _g = serial();
    let _u = Uninstall;
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    let (page, _) = folders(["/fat/A", "/usb", "/usb/D"]);
    let (fat, root) = (grant(PARENT, "/fat", DirRights::ALL), grant(PARENT, "/", DirRights::ALL));
    let gone = sub(page, fat, b"A\0", DirRights::ALL) as u64;
    assert_eq!(sys_unlinkat(fat, name(page, b"a\0"), UNLINK_DIR), 0);
    let stick = sub(page, root, b"usb/D\0", DirRights::WORK) as u64;
    let kept = {
        world(|w| w.make("/fat/K"));
        sub(page, fat, b"K\0", DirRights::VIEW) as u64
    };
    azos_caps::file_cap::volume_gone(b"/usb", false);
    for p in ["/fat/A", "/usb", "/usb/D"] {
        world(|w| w.make(p));
    }
    for h in [gone, stick] {
        assert_eq!(opened(page, h), Err(stale()));
        assert_eq!(sys_mkdirat(h, name(page, b"N\0")), stale());
        assert_eq!(sub(page, h, b"N\0", DirRights::VIEW), stale());
        assert_eq!(stat_of(page, h), stale());
        assert_eq!(sys_close_typed(h), 0, "it closes as any other");
    }
    assert!(opened(page, kept).is_ok(), "another volume's stays");
    assert!(sub(page, fat, b"A\0", DirRights::VIEW) > 0, "the new folder is minted for itself");
}

fn stat_of(page: *mut u8, d: u64) -> i64 {
    let at = name(page, b".\0");
    sys_statat(d, at, at + 0x800)
}

/// **Only the row's directories complete each other.** A handle on a folder never answers for a name asked through another
/// directory: the folder may be elsewhere when the file system is asked.
#[test]
fn minted_answers_for_itself() {
    let _g = serial();
    let _u = Uninstall;
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    let (page, _) = folders(["/fat/A"]);
    let (root, fat) = (grant(PARENT, "/", DirRights::VIEW), grant(CHILD, "/fat", DirRights::ALL));
    azos_sched::set_current_task_tid(CHILD);
    let job = sub(page, fat, b"A\0", DirRights::ALL) as u64;
    azos_sched::set_current_task_tid(PARENT);
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    cap_store::move_kernel(CHILD, PARENT, &[CapXfer::new(table_handle(CHILD, job), false)], &mut out).expect("moved");
    let held = out[0].user_word(PARENT);
    assert_eq!(sys_mkdirat(held, name(page, b"N\0")), 0, "through the handle");
    assert_eq!(sys_mkdirat(root, name(page, b"fat/A/M\0")), Status::Denied.to_syscall_ret(), "not through the root");
}
